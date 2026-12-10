//! Query-lived point contexts compiled from persisted crate rows.
use super::root_bridges::{RootBridgePair, RootBridgeRules, assemble_root_bridges};
use super::rust_crate_rows::{RustCrateDeclaration, RustCrateExport};
use super::rust_reason_identity::normalize_reason_detail_for_identity;
use super::*;
use crate::analyzer::resolution::SharedNameInterner;
use crate::analyzer::resolution::mounted_site_semantic;
pub use brokk_bifrost_resolution::operation::rust::{
    RustCfgAuthority, RustConfigurationTarget, RustFileConfigurationTargets,
};
use brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown;
use rusqlite::params;

/// Production point-target query used by cross-crate planner regressions.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const POINT_TARGETS_SQL_FOR_TEST: &str = include_str!("rust_crate_point_targets.sql");

pub(super) const GENERATED_ITEM_SURFACE_REASON: &str = "GeneratedItemSurface";
pub(super) const UNLOWERED_EXPORT_REASON: &str = "UnloweredExportedDeclaration";

pub(in crate::analyzer::store) const SELECTED_MODULE_PLACEMENTS_SCHEMA_SQL: &str = concat!(
    include_str!("selected_container_placements.sql"),
    include_str!("rust_selected_module_placements.sql")
);
#[doc(hidden)]
pub const SELECTED_MODULE_PLACEMENTS_FILL_SQL: &str =
    include_str!("rust_selected_module_placements_fill.sql");

pub(super) const NAMING: &str = include_str!("rust_crate_point_naming.sql");
/// One file's selected blob and its selected mount ordinal, both keyed on the
/// same workspace-relative path, in one statement. Either can be absent: a
/// content mount has no file version and an unselected file has no mount.
pub(super) const FILE_BLOB_AND_MOUNT: &str = "SELECT (SELECT blobs.id FROM selected_workspace_file_versions AS files CROSS JOIN blobs ON blobs.lang=files.lang AND blobs.blob_oid=files.blob_oid AND blobs.parse_variant=files.parse_variant WHERE files.lang='rust' AND files.rel_path=?1), mount.mount_ordinal, mount.semantic_language FROM (SELECT 1) AS requested LEFT JOIN temp.selected_resolution_mounts AS mount ON mount.storage_language='rust' AND mount.persisted_relative_path=?1";
pub(super) const FILE_BLOB: &str = "SELECT blobs.id FROM selected_workspace_file_versions AS files CROSS JOIN blobs ON blobs.lang=files.lang AND blobs.blob_oid=files.blob_oid AND blobs.parse_variant=files.parse_variant WHERE files.lang='rust' AND files.rel_path=?1";
pub(super) const MACRO_IMPORT_TARGET_ARENA: &str =
    super::super::source_facts::SOURCE_OCCURRENCE_ARENA_SPANS_JSON_SQL;
#[doc(hidden)]
pub const SELECT_IMPORTED_MACRO_DEFINITION: &str = r#"
WITH RECURSIVE selected_members(
 workspace_id, generation, summary_id, unit_key, member_ordinal, blob_id, producer_blob_id
) AS MATERIALIZED (
 SELECT owner.workspace_id, owner.generation, owner.summary_id, owner.unit_key,
        member.member_ordinal, blob.id, member.blob_id
 FROM selected_workspace_file_versions AS files
 CROSS JOIN main.blobs AS blob
  ON blob.lang=files.lang AND blob.blob_oid=files.blob_oid AND blob.parse_variant=files.parse_variant
 AND blob.generation=files.generation
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal)=blob.id AND member.rel_path=files.rel_path
 CROSS JOIN selected_rust_unit_summaries AS owner
  ON owner.summary_id=member.summary_id
 WHERE files.lang='rust' AND files.rel_path=?1
), invocation AS MATERIALIZED (
 SELECT DISTINCT member.blob_id, invocation.occurrence_id, invocation.macro_name,
        expansion.context_occurrence_id
 FROM selected_members AS member
 -- A point request probes the one selected blob. Do not build a statement-local
 -- index over invocation offsets from every blob after ANALYZE.
 CROSS JOIN source_rust_macro_invocations AS invocation NOT INDEXED
  ON invocation.blob_id=member.blob_id AND invocation.start_byte=?2
 LEFT JOIN source_rust_item_macro_expansions AS expansion
  ON expansion.blob_id=invocation.blob_id
 AND expansion.invocation_occurrence_id=invocation.occurrence_id
), invocation_context AS (
 SELECT blob_id, MIN(context_occurrence_id) AS context_occurrence_id
 FROM invocation
 GROUP BY blob_id
 HAVING COUNT(*)=1 AND MIN(macro_name)=?3 AND MIN(context_occurrence_id) IS NOT NULL
), path_scope(blob_id, occurrence_id, parent_occurrence_id, context_kind) AS (
 SELECT context.blob_id, context.occurrence_id, context.parent_occurrence_id, context.context_kind
 FROM invocation_context AS invocation
 CROSS JOIN source_rust_item_contexts AS context
  ON context.blob_id=invocation.blob_id AND context.occurrence_id=invocation.context_occurrence_id
 UNION
 SELECT context.blob_id, context.occurrence_id, context.parent_occurrence_id, context.context_kind
 FROM path_scope AS child
 CROSS JOIN source_rust_item_contexts AS context
  ON context.blob_id=child.blob_id AND context.occurrence_id=child.parent_occurrence_id
 WHERE child.context_kind NOT IN (0,1)
), proven_scope AS MATERIALIZED (
 SELECT blob_id FROM path_scope GROUP BY blob_id
 HAVING SUM(context_kind IN (0,1))=1
), scoped_imports AS MATERIALIZED (
 SELECT DISTINCT source.blob_id, source.ordinal
 FROM selected_members AS member
 CROSS JOIN source_rust_import_targets AS source ON source.blob_id=member.blob_id
 CROSS JOIN source_rust_item_import_contexts AS import_context
  ON import_context.blob_id=source.blob_id
 AND import_context.declaration_occurrence_id=source.declaration_occurrence_id
 CROSS JOIN proven_scope AS proven ON +proven.blob_id=source.blob_id
 CROSS JOIN path_scope AS scope
  ON +scope.blob_id=source.blob_id AND +scope.occurrence_id=import_context.context_occurrence_id
 -- These bounded CTEs hold only one invocation's ancestry and imports. A
 -- scan avoids building automatic indexes over this request-local evidence.
 WHERE (source.bound_name=?3 OR source.is_glob=1)
  AND source.owner_start<=?2 AND ?2<source.owner_end
  AND (source.local_start IS NULL OR (source.local_start<=?2 AND ?2<source.local_end))
), named_routes AS MATERIALIZED (
 SELECT DISTINCT owner_member.workspace_id, owner_member.generation, route.target_unit_key,
        route.target_module_path, route.target_name,
        COALESCE(source.local_end-source.local_start, 9223372036854775807) AS local_extent,
        route.summary_id, owner_member.unit_key, route.module_path, route.bound_name,
        route.binder_scope, owner_member.blob_id, owner_member.producer_blob_id
 FROM selected_members AS owner_member
 CROSS JOIN source_rust_import_targets AS source
  ON source.blob_id=owner_member.blob_id AND source.is_glob=0
 AND source.bound_name=?3
 CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route
  INDEXED BY rust_resolution_unit_summary_import_routes_site
  ON route.summary_id=owner_member.summary_id
 AND route.member_ordinal=owner_member.member_ordinal
 AND route.import_id=source.source_import_id
 AND route.route_ordinal=source.ordinal
 AND route.binder_scope=source.native_scope
 AND route.namespace='macro' AND route.bound_name=?3
 WHERE EXISTS(SELECT 1 FROM scoped_imports AS scoped WHERE +scoped.blob_id=source.blob_id AND +scoped.ordinal=source.ordinal)
  AND source.owner_start<=?2 AND ?2<source.owner_end
  AND (source.local_start IS NULL
       OR (source.local_start<=?2 AND ?2<source.local_end))
), named_gap_sites(
 local_extent, summary_id, unit_key, module_path, bound_name,
 binder_scope, blob_id, producer_blob_id, has_any_route
) AS (
 SELECT local_extent, summary_id, unit_key, module_path, bound_name,
        binder_scope, blob_id, producer_blob_id, 1
 FROM named_routes
 UNION
 -- Include active explicit macro-eligible imports even when no macro endpoint
 -- has been proven yet, so an open inventory at the named binding still
 -- competes ahead of any same-scope glob and prevents false Missing results.
 SELECT COALESCE(source.local_end-source.local_start, 9223372036854775807),
        owner_member.summary_id, owner_member.unit_key, placement.module_path,
        source.bound_name, source.native_scope,
        owner_member.blob_id, owner_member.producer_blob_id,
        EXISTS(
         SELECT 1 FROM main.rust_resolution_unit_summary_import_routes AS any_route
          INDEXED BY rust_resolution_unit_summary_import_routes_site
         WHERE any_route.summary_id=owner_member.summary_id
          AND any_route.member_ordinal=owner_member.member_ordinal
          AND any_route.import_id=source.source_import_id
          AND any_route.route_ordinal=source.ordinal
          AND any_route.module_path=placement.module_path
        )
 FROM selected_members AS owner_member
 CROSS JOIN source_rust_import_targets AS source
  ON source.blob_id=owner_member.blob_id AND source.is_glob=0
 AND source.is_extern_crate=0
 AND (source.imported_name IS NULL OR source.imported_name<>'self')
 AND source.bound_name=?3 AND source.native_scope IS NOT NULL
 CROSS JOIN source_imports AS import_decl
  ON import_decl.blob_id=source.blob_id AND import_decl.import_id=source.source_import_id
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS ctx
  ON ctx.summary_id=owner_member.summary_id
 CROSS JOIN temp.rust_unit_summary_placements AS placement
  ON placement.summary_id=owner_member.summary_id
 AND placement.member_ordinal=owner_member.member_ordinal
 AND placement.scope_ordinal IS NOT NULL
 CROSS JOIN source_rust_module_scopes AS scope
  ON scope.blob_id=owner_member.producer_blob_id AND scope.ordinal=placement.scope_ordinal
 CROSS JOIN source_fact_manifests AS manifest
  ON manifest.blob_id=scope.blob_id
 LEFT JOIN source_rust_module_declarations AS decl
  ON decl.blob_id=scope.blob_id AND decl.declaration_id=scope.declaration_id
 WHERE owner_member.blob_id=owner_member.producer_blob_id
  AND EXISTS(SELECT 1 FROM scoped_imports AS scoped WHERE +scoped.blob_id=source.blob_id AND +scoped.ordinal=source.ordinal)
  AND source.owner_start<=?2 AND ?2<source.owner_end
  AND (source.local_start IS NULL
       OR (source.local_start<=?2 AND ?2<source.local_end))
  AND cr_cfg(source.cfg_condition, json(ctx.cfg_atoms))<>0
  AND import_decl.declaration_start_byte>=COALESCE(decl.body_start_byte, 0)
  AND import_decl.declaration_end_byte<=COALESCE(decl.body_end_byte, manifest.source_bytes)
  AND NOT EXISTS(
   SELECT 1 FROM source_rust_module_scopes AS inner_scope
   CROSS JOIN source_rust_module_declarations AS inner_decl
    ON inner_decl.blob_id=inner_scope.blob_id
   AND inner_decl.declaration_id=inner_scope.declaration_id
   WHERE inner_scope.blob_id=scope.blob_id AND inner_scope.ordinal<>scope.ordinal
    AND inner_decl.body_start_byte>=COALESCE(decl.body_start_byte, 0)
    AND inner_decl.body_end_byte<=COALESCE(decl.body_end_byte, manifest.source_bytes)
    AND import_decl.declaration_start_byte>=inner_decl.body_start_byte
    AND import_decl.declaration_end_byte<=inner_decl.body_end_byte
  )
), imported_routes(
 workspace_id, generation, target_unit_key, target_module_path, target_name,
 local_extent, is_glob
) AS (
 SELECT workspace_id, generation, target_unit_key, target_module_path, target_name,
        local_extent, 0
 FROM named_routes
 UNION ALL
 SELECT DISTINCT owner_member.workspace_id, owner_member.generation, route.target_unit_key,
        route.target_module_path, ?3,
        COALESCE(source.local_end-source.local_start, 9223372036854775807), 1
 FROM selected_members AS owner_member
 CROSS JOIN source_rust_import_targets AS source
  ON source.blob_id=owner_member.blob_id AND source.is_glob=1
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS route
  ON route.summary_id=owner_member.summary_id
 AND route.member_ordinal=owner_member.member_ordinal
 AND route.source_import_id=source.source_import_id
 AND route.route_ordinal=source.ordinal
 AND route.binder_scope=source.native_scope
 WHERE EXISTS(SELECT 1 FROM scoped_imports AS scoped WHERE +scoped.blob_id=source.blob_id AND +scoped.ordinal=source.ordinal)
  AND source.owner_start<=?2 AND ?2<source.owner_end
  AND (source.local_start IS NULL
       OR (source.local_start<=?2 AND ?2<source.local_end))
 -- Effective bindings preserve private parent imports reached through an
 -- actual child glob. Require the selected import site and the published
 -- binding certificate, rather than admitting the parent's source import.
 UNION ALL
 SELECT DISTINCT owner_member.workspace_id, owner_member.generation, binding.target_unit_key,
        binding.target_module_path, binding.target_name,
        COALESCE(source.local_end-source.local_start, 9223372036854775807), 1
 FROM selected_members AS owner_member
 CROSS JOIN source_rust_import_targets AS source
  ON source.blob_id=owner_member.blob_id AND source.is_glob=1
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS route
  ON route.summary_id=owner_member.summary_id AND route.member_ordinal=owner_member.member_ordinal
 AND route.source_import_id=source.source_import_id AND route.route_ordinal=source.ordinal
 AND route.binder_scope=source.native_scope
 CROSS JOIN main.rust_resolution_unit_summary_effective_bindings AS binding
  INDEXED BY rust_resolution_unit_summary_effective_bindings_member_name
  ON binding.summary_id=owner_member.summary_id AND binding.member_ordinal=owner_member.member_ordinal
 AND binding.module_path=route.module_path AND binding.name=?3 AND binding.namespace='macro'
 AND binding.binder_scope=source.native_scope AND binding.source_import_id=source.source_import_id
 AND binding.source_import_ordinal=source.ordinal
 CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
  INDEXED BY rust_summary_module_owner
  ON owner.summary_id=binding.summary_id AND owner.module_path=binding.module_path AND owner.kind='module'
 CROSS JOIN main.rust_resolution_unit_summary_binding_names AS certificate
  ON certificate.summary_id=owner.summary_id AND certificate.owner_handle=owner.owner_handle
 AND certificate.namespace='macro' AND certificate.name=?3
 AND (certificate.complete=1 OR (
  owner_member.blob_id=owner_member.producer_blob_id
  AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers AS blocker
   WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
    AND blocker.namespace='macro' AND blocker.name IN ('',?3))
  AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers AS blocker
   WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
    AND blocker.namespace='macro' AND blocker.name IN ('',?3)
    AND NOT (blocker.reason IS 'UnsupportedMacroGeneratedModule'
     AND blocker.boundary IS 'workspace_local'
     AND blocker.evidence_unit_key IS owner_member.unit_key
     AND blocker.evidence_module_path IS route.module_path
     AND blocker.evidence_kind IS 'macro' AND blocker.evidence_form IS 'local'
     AND blocker.evidence_reason IS 'UnsupportedMacroGeneratedModule'
     AND blocker.evidence_member_ordinal IS owner_member.member_ordinal
     AND blocker.evidence_invocation_occurrence_id IS NOT NULL
     AND EXISTS(SELECT 1 FROM source_rust_macro_invocations AS current_invocation
      WHERE current_invocation.blob_id=owner_member.blob_id
       AND current_invocation.occurrence_id=blocker.evidence_invocation_occurrence_id
       AND current_invocation.start_byte=?2 AND current_invocation.macro_name=?3)))
 ))
 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS alternative
  INDEXED BY rust_summary_alternatives_owner
  ON alternative.summary_id=owner.summary_id AND alternative.owner_handle=owner.owner_handle
 AND alternative.namespace='macro' AND alternative.name=?3 AND alternative.origin='glob'
 AND alternative.target_unit_key=binding.target_unit_key
 AND alternative.target_module_path=binding.target_module_path AND alternative.target_name=binding.target_name
 WHERE EXISTS(SELECT 1 FROM scoped_imports AS scoped WHERE +scoped.blob_id=source.blob_id AND +scoped.ordinal=source.ordinal)
  AND source.owner_start<=?2 AND ?2<source.owner_end
  AND (source.local_start IS NULL OR (source.local_start<=?2 AND ?2<source.local_end))
 -- Local glob alternatives are published on the local owner, but are not
 -- materialized as effective bindings. Match their provider to this route.
 UNION ALL
 SELECT DISTINCT owner_member.workspace_id, owner_member.generation, alternative.target_unit_key,
        alternative.target_module_path, alternative.target_name,
        source.local_end-source.local_start, 1
 FROM selected_members AS owner_member
 CROSS JOIN source_rust_import_targets AS source
  ON source.blob_id=owner_member.blob_id AND source.is_glob=1 AND source.local_start IS NOT NULL
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS route
  ON route.summary_id=owner_member.summary_id AND route.member_ordinal=owner_member.member_ordinal
 AND route.source_import_id=source.source_import_id AND route.route_ordinal=source.ordinal
 AND route.binder_scope=source.native_scope
 CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
  INDEXED BY rust_summary_local_owner
  ON owner.summary_id=route.summary_id AND owner.module_path=route.module_path AND owner.kind='local'
 AND owner.member_ordinal=owner_member.member_ordinal AND owner.native_scope=source.native_scope
 CROSS JOIN main.rust_resolution_unit_summary_binding_names AS certificate
  ON certificate.summary_id=owner.summary_id AND certificate.owner_handle=owner.owner_handle
 AND certificate.namespace='macro' AND certificate.name=?3
 AND (certificate.complete=1 OR (
  owner_member.blob_id=owner_member.producer_blob_id
  AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers AS blocker
   WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
    AND blocker.namespace='macro' AND blocker.name IN ('',?3))
  AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers AS blocker
   WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
    AND blocker.namespace='macro' AND blocker.name IN ('',?3)
    AND NOT (blocker.reason IS 'UnsupportedMacroGeneratedModule'
     AND blocker.boundary IS 'workspace_local'
     AND blocker.evidence_unit_key IS owner_member.unit_key
     AND blocker.evidence_module_path IS route.module_path
     AND blocker.evidence_kind IS 'macro' AND blocker.evidence_form IS 'local'
     AND blocker.evidence_reason IS 'UnsupportedMacroGeneratedModule'
     AND blocker.evidence_member_ordinal IS owner_member.member_ordinal
     AND blocker.evidence_invocation_occurrence_id IS NOT NULL
     AND EXISTS(SELECT 1 FROM source_rust_macro_invocations AS current_invocation
      WHERE current_invocation.blob_id=owner_member.blob_id
       AND current_invocation.occurrence_id=blocker.evidence_invocation_occurrence_id
       AND current_invocation.start_byte=?2 AND current_invocation.macro_name=?3)))
 ))
 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS alternative
  INDEXED BY rust_summary_alternatives_owner
  ON alternative.summary_id=owner.summary_id AND alternative.owner_handle=owner.owner_handle
 AND alternative.namespace='macro' AND alternative.name=?3 AND alternative.origin='glob'
 AND alternative.provider_form='module' AND alternative.provider_unit_key=route.target_unit_key
 AND alternative.provider_module_path=route.target_module_path
 WHERE EXISTS(SELECT 1 FROM scoped_imports AS scoped WHERE +scoped.blob_id=source.blob_id AND +scoped.ordinal=source.ordinal)
  AND source.owner_start<=?2 AND ?2<source.owner_end
  AND source.local_start<=?2 AND ?2<source.local_end
), targets(
 workspace_id, generation, unit_key, module_path, name, local_extent, is_glob
) AS (
 SELECT workspace_id, generation, target_unit_key, target_module_path, target_name,
        local_extent, is_glob
 FROM imported_routes
 UNION
 SELECT targets.workspace_id, targets.generation, export.target_unit_key,
        export.target_module_path, export.target_name,
        targets.local_extent, targets.is_glob
 FROM targets
 CROSS JOIN selected_rust_unit_summaries AS owner
  ON owner.workspace_id=targets.workspace_id
 AND owner.generation=targets.generation AND owner.unit_key=targets.unit_key
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS export
  ON export.summary_id=owner.summary_id AND export.module_path=targets.module_path
 AND export.namespace='macro' AND export.name=targets.name
 WHERE export.origin<>'declaration'
), candidates(rel_path, declaration_id, local_extent, is_glob) AS (
 SELECT DISTINCT member.rel_path, bridge.declaration_id,
        targets.local_extent, targets.is_glob
 FROM targets
 CROSS JOIN selected_rust_unit_summaries AS owner
  ON owner.workspace_id=targets.workspace_id
 AND owner.generation=targets.generation AND owner.unit_key=targets.unit_key
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS export
  ON export.summary_id=owner.summary_id AND export.module_path=targets.module_path
 AND export.namespace='macro' AND export.name=targets.name
 AND export.origin='declaration'
 CROSS JOIN temp.selected_rust_unit_members AS member
  ON member.summary_id=export.summary_id
 AND member.member_ordinal=export.declaration_member_ordinal
 CROSS JOIN source_native_declaration_bridges AS bridge
  -- Rust-only derived-from blob until #11183 M3 converts Rust child rows
  ON bridge.blob_id=member.blob_id AND bridge.source_site=(SELECT dense_id FROM temp.surface_dense WHERE blob_id=member.blob_id AND id_space=0 AND surface_ordinal=export.declaration_site_surface_ordinal)
)
SELECT rel_path, declaration_id, local_extent, is_glob
FROM candidates
UNION ALL
-- A known glob endpoint is not a complete answer when its binding inventory
-- is open, or when the published owner has distinct competing alternatives.
SELECT DISTINCT NULL, NULL,
       COALESCE(source.local_end-source.local_start, 9223372036854775807), 1
FROM selected_members AS member
CROSS JOIN source_rust_import_targets AS source
 ON source.blob_id=member.blob_id AND source.is_glob=1
CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS route
 ON route.summary_id=member.summary_id AND route.member_ordinal=member.member_ordinal
 AND route.source_import_id=source.source_import_id AND route.route_ordinal=source.ordinal
 AND route.binder_scope=source.native_scope
LEFT JOIN main.rust_resolution_unit_summary_binding_owners AS owner
 ON owner.summary_id=route.summary_id AND owner.module_path=route.module_path
 AND ((source.local_start IS NULL AND owner.kind='module')
      OR (source.local_start IS NOT NULL AND owner.kind='local'
       AND owner.member_ordinal=member.member_ordinal AND owner.native_scope=source.native_scope))
LEFT JOIN main.rust_resolution_unit_summary_binding_names AS certificate
 ON certificate.summary_id=owner.summary_id AND certificate.owner_handle=owner.owner_handle
 AND certificate.namespace='macro' AND certificate.name=?3
WHERE EXISTS(SELECT 1 FROM scoped_imports AS scoped
 WHERE +scoped.blob_id=source.blob_id AND +scoped.ordinal=source.ordinal)
 AND source.owner_start<=?2 AND ?2<source.owner_end
 AND (source.local_start IS NULL OR (source.local_start<=?2 AND ?2<source.local_end))
 AND ((source.local_start IS NOT NULL
  -- A local owner publishes certificates only for demanded or discovered
  -- names, so a missing certificate does not by itself make this glob an open
  -- candidate. When the owner is closed and this glob's provider is closed
  -- with a complete inventory that lacks the macro, the glob cannot supply
  -- the name and must not outrank the proven outer binding. An open or
  -- incomplete provider still competes. An incomplete local certificate is
  -- handled below, including the invocation self-blocker exception.
  AND (certificate.complete IS NULL AND owner.closed=1 AND NOT EXISTS(
    SELECT 1
    FROM selected_rust_unit_summaries AS provider_unit
     INDEXED BY selected_rust_unit_summaries_key
    CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS provider_owner
     INDEXED BY rust_summary_module_owner
     ON provider_owner.summary_id=provider_unit.summary_id
    AND provider_owner.kind='module'
    AND provider_owner.module_path=route.target_module_path
    LEFT JOIN main.rust_resolution_unit_summary_binding_names AS provider_certificate
     ON provider_certificate.summary_id=provider_owner.summary_id
    AND provider_certificate.owner_handle=provider_owner.owner_handle
    AND provider_certificate.namespace='macro' AND provider_certificate.name=?3
    WHERE provider_unit.unit_key=route.target_unit_key
    AND provider_owner.closed=1
    AND COALESCE(provider_certificate.complete, 1)=1
    AND NOT EXISTS(
     SELECT 1 FROM main.rust_resolution_unit_summary_binding_alternatives AS provider_alternative
      INDEXED BY rust_summary_alternatives_owner
     WHERE provider_alternative.summary_id=provider_owner.summary_id
      AND provider_alternative.owner_handle=provider_owner.owner_handle
      AND provider_alternative.namespace='macro' AND provider_alternative.name=?3)
   )))
 OR (COALESCE(certificate.complete, owner.closed, 0)=0 AND NOT (
  -- A published blocker can be ignored only when every blocker for this
  -- name is this invocation's own unopened output. Missing evidence and
  -- independent open inventory continue to block the glob.
  member.blob_id=member.producer_blob_id
  AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers AS blocker
   WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
    AND blocker.namespace='macro' AND blocker.name IN ('',?3))
  AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers AS blocker
   WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
    AND blocker.namespace='macro' AND blocker.name IN ('',?3)
    AND NOT (blocker.reason IS 'UnsupportedMacroGeneratedModule'
     AND blocker.boundary IS 'workspace_local'
     AND blocker.evidence_unit_key IS member.unit_key
     AND blocker.evidence_module_path IS route.module_path
     AND blocker.evidence_kind IS 'macro' AND blocker.evidence_form IS 'local'
     AND blocker.evidence_reason IS 'UnsupportedMacroGeneratedModule'
     AND blocker.evidence_member_ordinal IS member.member_ordinal
     AND blocker.evidence_invocation_occurrence_id IS NOT NULL
     AND EXISTS(SELECT 1 FROM source_rust_macro_invocations AS current_invocation
      WHERE current_invocation.blob_id=member.blob_id
       AND current_invocation.occurrence_id=blocker.evidence_invocation_occurrence_id
       AND current_invocation.start_byte=?2 AND current_invocation.macro_name=?3)))
 )) OR EXISTS(
  SELECT 1 FROM main.rust_resolution_unit_summary_binding_alternatives AS first
   INDEXED BY rust_summary_alternatives_owner
  CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS other
   INDEXED BY rust_summary_alternatives_owner
   ON other.summary_id=first.summary_id AND other.owner_handle=first.owner_handle
  AND other.namespace=first.namespace AND other.name=first.name
  WHERE first.summary_id=owner.summary_id AND first.owner_handle=owner.owner_handle
   AND first.namespace='macro' AND first.name=?3
   AND (first.target_unit_key IS NOT other.target_unit_key
    OR first.target_module_path IS NOT other.target_module_path
    OR first.target_name IS NOT other.target_name
    OR first.target_form IS NOT other.target_form
    OR first.target_container_path IS NOT other.target_container_path
    OR first.target_kind IS NOT other.target_kind
    OR first.target_namespace IS NOT other.target_namespace
    OR first.target_origin IS NOT other.target_origin
    OR first.target_member_ordinal IS NOT other.target_member_ordinal
    OR first.target_site IS NOT other.target_site
    OR first.target_declaration_id IS NOT other.target_declaration_id)
 ))
UNION ALL
-- If a potentially visible import has lost its range evidence, it can compete
-- at any rank. A proved different module may still be excluded by its context.
SELECT DISTINCT NULL, NULL, 0, 0
FROM selected_members AS member
CROSS JOIN source_rust_import_targets AS source ON source.blob_id=member.blob_id
CROSS JOIN main.rust_resolution_unit_summary_contexts AS context ON context.summary_id=member.summary_id
WHERE (source.bound_name=?3 OR source.is_glob=1 OR (source.is_glob IS NULL AND source.bound_name IS NULL))
 AND (source.owner_start IS NULL OR source.owner_end IS NULL)
 AND (source.cfg_condition IS NULL OR cr_cfg(source.cfg_condition, json(context.cfg_atoms)) IS NOT 0)
 AND (NOT EXISTS(SELECT 1 FROM proven_scope WHERE +blob_id=source.blob_id)
      OR NOT EXISTS(SELECT 1 FROM source_rust_item_import_contexts AS item
       WHERE item.blob_id=source.blob_id AND item.declaration_occurrence_id=source.declaration_occurrence_id)
      OR EXISTS(SELECT 1 FROM source_rust_item_import_contexts AS item
       CROSS JOIN path_scope AS scope
        ON +scope.blob_id=item.blob_id AND +scope.occurrence_id=item.context_occurrence_id
       WHERE item.blob_id=source.blob_id AND item.declaration_occurrence_id=source.declaration_occurrence_id))
UNION ALL
-- Missing or ambiguous invocation/import context cannot justify an endpoint.
SELECT DISTINCT NULL, NULL, COALESCE(source.local_end-source.local_start, 9223372036854775807), source.is_glob
FROM selected_members AS member
CROSS JOIN source_rust_import_targets AS source ON source.blob_id=member.blob_id
CROSS JOIN main.rust_resolution_unit_summary_contexts AS context ON context.summary_id=member.summary_id
WHERE (source.bound_name=?3 OR source.is_glob=1)
 AND source.owner_start<=?2 AND ?2<source.owner_end
 AND (source.local_start IS NULL OR (source.local_start<=?2 AND ?2<source.local_end))
 AND cr_cfg(source.cfg_condition, json(context.cfg_atoms)) IS NOT 0
 AND (NOT EXISTS(SELECT 1 FROM proven_scope WHERE +blob_id=source.blob_id)
      OR NOT EXISTS(SELECT 1 FROM source_rust_item_import_contexts AS import_context
        WHERE import_context.blob_id=source.blob_id
         AND import_context.declaration_occurrence_id=source.declaration_occurrence_id))
UNION ALL
-- A gap at a named binding competes at the same rank as its proven endpoints.
SELECT DISTINCT NULL, NULL, route.local_extent, 0
FROM named_gap_sites AS route
CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
 ON gap.summary_id=route.summary_id AND gap.gap_kind='open_export_inventory'
 AND gap.subject=route.module_path || '::' || route.bound_name
CROSS JOIN json_each(gap.detail,'$.evidence') AS evidence
WHERE json_extract(evidence.value,'$.subject_level')='binding'
 AND json_extract(evidence.value,'$.namespace')='macro'
 AND json_extract(evidence.value,'$.reason')='OpenBoundary'
 AND (
  (json_extract(evidence.value,'$.member_blob')=route.producer_blob_id
   AND json_extract(evidence.value,'$.binder_scope')=route.binder_scope)
  OR (json_extract(evidence.value,'$.member_blob')=0
   AND json_extract(evidence.value,'$.binder_scope')=0
   AND EXISTS(SELECT 1 FROM source_rust_module_scopes AS scope
     WHERE scope.blob_id=route.blob_id AND scope.resolution_scope=route.binder_scope))
 )
 -- Exclude only the self-dependency proved to be this exact invocation's own
 -- unopened expansion output when the named import already proved a route (so
 -- an unproven named import like `use std::take;` keeps its open boundary even
 -- when the current invocation also opened the module). Use SQLite `IS` so a
 -- NULL `$.inventory` never turns `NOT (...)` into NULL.
 AND NOT (
  route.has_any_route=1
  AND route.blob_id=route.producer_blob_id
  AND json_extract(evidence.value,'$.boundary') IS 'workspace_local'
  AND json_extract(evidence.value,'$.inventory.reason') IS 'UnsupportedMacroGeneratedModule'
  AND json_extract(evidence.value,'$.inventory.unit_key') IS hex(route.unit_key)
  AND json_extract(evidence.value,'$.inventory.member_blob') IS route.producer_blob_id
  AND json_extract(evidence.value,'$.inventory.invocation_occurrence') IS NOT NULL
  AND EXISTS(SELECT 1 FROM source_rust_macro_invocations AS current_invocation
    WHERE current_invocation.blob_id=route.blob_id
     AND current_invocation.occurrence_id=json_extract(evidence.value,'$.inventory.invocation_occurrence')
     AND current_invocation.start_byte=?2
     AND current_invocation.macro_name=?3)
 )
ORDER BY local_extent, is_glob, rel_path, declaration_id
"#;
/// Shared SQL join fragment enforcing that a Rust import-boundary token is a
/// named (`'named'`) import rather than a glob (`'star'`) import shared across
/// unrelated demands in the same scope (#15447).
macro_rules! named_import_token_join {
    ($blob:literal, $key:literal) => {
        concat!(
            "CROSS JOIN resolution_semantic_catalog AS token_catalog\n",
            "  ON token_catalog.blob_id=",
            $blob,
            " AND token_catalog.local_key=",
            $key,
            "\n AND token_catalog.import_route_kind='named'\n",
        )
    };
}
pub(super) use named_import_token_join;

// Only a named import token (`import_route_kind = 'named'`) may claim a
// sibling named import's external path; a glob (`'star'`) token is shared
// across every unresolved demand in the scope and must never steal sibling
// named imports (#15447).
pub(super) const BOUNDARY_IMPORT_NAMES: &str = concat!(
    r#"
SELECT DISTINCT json((SELECT json_group_array(segment ORDER BY ordinal) FROM source_rust_import_module_segments
  WHERE blob_id=import.blob_id AND import_ordinal=import.ordinal)), import.imported_name, import.local_start IS NOT NULL,
 mount.persisted_relative_path, import.ordinal, import.native_scope, placement.module_path, import.bound_name
FROM temp.selected_resolution_mounts AS mount
"#,
    named_import_token_join!("mount.blob_id", "?2"),
    r#"CROSS JOIN resolution_paths AS binding
  ON binding.blob_id=mount.blob_id AND binding.end_node=-1
 AND binding.start_node<>-1 AND binding.end_open_tail=1
 AND json_extract(binding.end_fixed_key,'$[#-2][0]')=?2
CROSS JOIN resolution_identities AS identity
  ON identity.id=binding.root_terminal
CROSS JOIN resolution_node_catalog AS scope
  ON scope.blob_id=binding.blob_id AND scope.local_key=binding.start_node
CROSS JOIN source_rust_import_targets AS import
  ON import.blob_id=scope.blob_id AND import.native_scope=scope.source_scope
 AND import.bound_name=identity.spelling AND import.is_glob=0
 AND import.is_extern_crate=0
CROSS JOIN main.resolution_unit_summary_members AS member
  ON (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal)=mount.blob_id AND member.rel_path=mount.persisted_relative_path
CROSS JOIN selected_rust_unit_summary_route_owners AS owner
  ON owner.summary_id=member.summary_id AND owner.workspace_id=mount.workspace_id
 AND owner.generation=mount.generation
JOIN temp.rust_unit_summary_placements AS placement
  ON placement.summary_id=member.summary_id
 AND placement.member_ordinal=member.member_ordinal
CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=member.summary_id AND gap.gap_kind='external_dependency'
 AND gap.subject=placement.module_path || '::' || import.bound_name
CROSS JOIN json_each(gap.detail, '$.evidence') AS evidence
  ON evidence.value ->> 'import_ordinal'=import.ordinal
WHERE mount.mount_ordinal=?1 AND import.imported_name IS NOT NULL
"#,
);
pub(super) const CFG: &str = "SELECT json(contexts.cfg_atoms), contexts.target_kind
 FROM selected_rust_unit_summaries AS units
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS contexts
  ON contexts.summary_id=units.summary_id
 WHERE units.unit_key=?1";
/// The edition of the crate whose unit compiles a selected member file, when
/// the crate keeps an implicit standard prelude (`std` or `core`). A file
/// compiled by units of different editions, by no selected unit, or under
/// `#![no_implicit_prelude]` / `#![no_core]` (`prelude = 'none'`) has no
/// single standard-prelude edition.
pub(super) const CRATE_EDITION_BY_PATH: &str = "SELECT DISTINCT contexts.edition, contexts.prelude
 FROM main.resolution_unit_summary_members AS members
 CROSS JOIN selected_rust_unit_summaries AS units ON units.summary_id=members.summary_id
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS contexts
  ON contexts.summary_id=units.summary_id
 WHERE members.rel_path=?1";

/// The active glob imports of the file's selected members that could supply a
/// different `IntoIterator` or `Iterator`: an unresolved glob (no recorded
/// route), a non-workspace (dependency) glob, a glob whose target unit is not
/// selected or whose target module (or transitive glob target) has an open
/// export inventory, and a glob of a workspace module exporting either name in
/// the type namespace. An active intra-crate glob targeting a complete module
/// that does not export `IntoIterator` or `Iterator` (such as
/// `pub use super::x::*;`) stays silent even when another module in the crate
/// has a crate-wide inventory gap.
pub(super) const ARRAY_INTO_ITER_GLOB_HAZARD: &str = "WITH RECURSIVE file_globs(
 summary_id, member_ordinal, route_summary_id, dependency_ordinal,
 target_unit_key, target_module_path
) AS (
 SELECT members.summary_id, members.member_ordinal,
        route.summary_id, route.dependency_ordinal,
        route.target_unit_key, route.target_module_path
 FROM selected_rust_unit_summaries AS units
 CROSS JOIN main.resolution_unit_summary_members AS members
  ON members.summary_id=units.summary_id AND members.rel_path=?1
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS ctx
  ON ctx.summary_id=units.summary_id
 CROSS JOIN temp.selected_unit_member_blobs AS member_blob
  ON member_blob.summary_id=members.summary_id
 AND member_blob.member_ordinal=members.member_ordinal
 CROSS JOIN source_rust_import_targets AS glob
  ON glob.blob_id=member_blob.blob_id
 AND glob.is_glob=1
 AND cr_cfg(glob.cfg_condition, json(ctx.cfg_atoms))<>0
 LEFT JOIN main.rust_resolution_unit_summary_glob_imports AS route
  ON route.summary_id=members.summary_id
 AND route.member_ordinal=members.member_ordinal
 AND route.source_import_id=glob.source_import_id
 AND route.route_ordinal=glob.ordinal
 AND route.binder_scope=glob.native_scope
), glob_targets(summary_id, unit_key, module_path) AS (
 SELECT target.summary_id, fg.target_unit_key, fg.target_module_path
 FROM file_globs AS fg
 LEFT JOIN selected_rust_unit_summaries AS target ON target.unit_key=fg.target_unit_key
 WHERE fg.route_summary_id IS NOT NULL AND fg.dependency_ordinal IS NULL
 UNION
 SELECT next_target.summary_id, next_glob.target_unit_key, next_glob.target_module_path
 FROM glob_targets AS cur
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS next_glob
  ON next_glob.summary_id=cur.summary_id
 AND next_glob.module_path=cur.module_path
 AND next_glob.binder_scope=0
 LEFT JOIN selected_rust_unit_summaries AS next_target
  ON next_target.unit_key=next_glob.target_unit_key
 WHERE cur.summary_id IS NOT NULL
)
SELECT 1 FROM file_globs
 WHERE route_summary_id IS NULL OR dependency_ordinal IS NOT NULL
UNION ALL
SELECT 1 FROM glob_targets AS gt
 WHERE gt.summary_id IS NULL
    OR EXISTS (SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gap
               WHERE gap.summary_id=gt.summary_id
                 AND (gap.subject=gt.module_path
                      OR gap.subject=gt.module_path || '::IntoIterator'
                      OR gap.subject=gt.module_path || '::Iterator')
                 AND gap.gap_kind IN (
                       'open_export_inventory',
                       'unknown_activation',
                       'unresolved_visibility',
                       'unplaced_module',
                       'duplicate_placement'
                     ))
    OR EXISTS (SELECT 1 FROM main.rust_resolution_unit_summary_exports_surface AS exports
               WHERE exports.summary_id=gt.summary_id
                 AND exports.module_path=gt.module_path
                 AND exports.namespace='type'
                 AND exports.name IN ('IntoIterator','Iterator'))
LIMIT 1";

/// Whether a selected compiling unit's crate root or any ancestor module file
/// along the file's placement chain carries an inner attribute that can disable
/// or shadow the implicit standard prelude. `contexts.prelude` records
/// `no_core`/`no_std`/`no_implicit_prelude` at the crate root, not a `cfg_attr`
/// that expands to one or an inner attribute in an ancestor `mod.rs`.
pub(super) const CRATE_ROOT_PRELUDE_HAZARD: &str = "SELECT 1
 FROM selected_rust_unit_summaries AS units
 CROSS JOIN main.resolution_unit_summary_members AS members
  ON members.summary_id=units.summary_id AND members.rel_path=?1
 CROSS JOIN main.resolution_unit_summary_placements AS file_placement
  ON file_placement.summary_id=units.summary_id
 AND file_placement.member_ordinal=members.member_ordinal
 CROSS JOIN main.resolution_unit_summary_placements AS ancestor_placement
  ON ancestor_placement.summary_id=units.summary_id
 AND (ancestor_placement.container_path=''
      OR ancestor_placement.container_path=file_placement.container_path
      OR substr(file_placement.container_path, 1, length(ancestor_placement.container_path) + 2)
         = ancestor_placement.container_path || '::')
 CROSS JOIN temp.selected_unit_member_blobs AS ancestor_member
  ON ancestor_member.summary_id=ancestor_placement.summary_id
 AND ancestor_member.member_ordinal=ancestor_placement.member_ordinal
 CROSS JOIN source_rust_inner_attributes AS attribute ON attribute.blob_id=ancestor_member.blob_id
 WHERE attribute.name IN ('no_implicit_prelude','no_core','cfg_attr')
 LIMIT 1";

/// The edition of the crate whose array `[..].into_iter()` is the standard
/// library's by-value implementation for `relative_path`. `None` when any
/// compiling unit is pre-2021, disables the implicit prelude, or when a glob in
/// the file could supply a different `IntoIterator`/`Iterator`.
pub(super) fn array_into_iter_edition_for_path(
    conn: &rusqlite::Connection,
    relative_path: &str,
) -> Result<Option<brokk_bifrost_resolution::language_support::RustCrateEdition>> {
    let Some(edition) = crate_edition_for_path(conn, relative_path)? else {
        return Ok(None);
    };
    if !edition.array_literal_into_iter_is_by_value() {
        return Ok(None);
    }
    if conn
        .prepare_cached(CRATE_ROOT_PRELUDE_HAZARD)?
        .exists([relative_path])?
    {
        return Ok(None);
    }
    if conn
        .prepare_cached(ARRAY_INTO_ITER_GLOB_HAZARD)?
        .exists([relative_path])?
    {
        return Ok(None);
    }
    Ok(Some(edition))
}

pub(crate) const REFERENCE_SPELLING_AND_START: &str = "SELECT mount.blob_id,
 COALESCE(
   (SELECT ident.spelling
    FROM resolution_qualified_routes AS route
    JOIN resolution_identities AS ident ON ident.id = route.lookup
    WHERE route.blob_id = site.blob_id AND route.reference = site.site
    LIMIT 1),
   (SELECT ident.spelling
    FROM resolution_reference_lookup_identities AS lookup
    JOIN resolution_identities AS ident ON ident.id = lookup.identity_id
    WHERE lookup.blob_id = site.blob_id AND lookup.semantic_key = site.site),
   (SELECT ident.spelling
    FROM resolution_paths AS path
    JOIN resolution_identities AS ident ON ident.id = path.end_lead_identity
    WHERE path.blob_id = site.blob_id
      AND path.start_node = site.site
      AND path.end_lead_identity IS NOT NULL
    LIMIT 1)
 ),
 site.start_byte
 FROM temp.selected_resolution_mounts AS mount
 JOIN resolution_sites AS site
   ON site.blob_id = mount.blob_id AND site.site = ?2
 WHERE mount.mount_ordinal = ?1";

/// Whether a block-local trait declared in an enclosing lexical scope of the
/// adapter call site (`?1` = blob, `?2` = method spelling, `?3` = start_byte)
/// declares a method with spelling `?2`.
pub(crate) const LOCAL_WORKSPACE_TRAIT_METHOD_IN_SCOPE: &str = "SELECT 1
FROM resolution_member_owner_properties AS prop
JOIN resolution_rust_declaration_authorities AS auth
  ON auth.blob_id = prop.blob_id AND auth.semantic_key = prop.owner_definition_semantic_key
JOIN source_rust_declaration_properties AS decl
  ON decl.blob_id = prop.blob_id
 AND decl.declaration_id = auth.declaration
 AND decl.declaration_kind = 3
 AND decl.nearest_declaration_boundary = 1
JOIN source_declarations AS src
  ON src.blob_id = prop.blob_id
 AND src.declaration_id = auth.declaration
WHERE prop.blob_id = ?1
  AND prop.member_kind = 'method'
  AND prop.member_name = ?2
  AND NOT EXISTS (
    SELECT 1
    FROM source_rust_item_contexts AS enclosing
    WHERE enclosing.blob_id = src.blob_id
      AND enclosing.owner_declaration_id IS NOT src.declaration_id
      AND enclosing.start_byte <= src.start_byte
      AND enclosing.end_byte >= src.end_byte
      AND NOT (enclosing.start_byte <= ?3 AND enclosing.end_byte >= ?3)
  )
LIMIT 1";

/// Whether any workspace trait structurally in scope in module (`?1` =
/// summary_id, `?2` = module_path) at (`?3` = blob_id, `?4` = start_byte) — via
/// same-module declaration/re-export, explicit named import (module-level or
/// enclosing block-local), resolved workspace glob import (including transitive
/// glob re-exports), or a workspace prelude crate — declares a method with
/// spelling `?5`. Anonymous (`as _`) trait imports are resolved to their exact
/// target module separately by `has_visible_anonymous_workspace_trait_method`.
pub(crate) const MODULE_WORKSPACE_TRAIT_METHOD_IN_SCOPE: &str = "WITH RECURSIVE glob_modules(
 summary_id, module_path, is_same_crate
) AS (
 SELECT target.summary_id, glob.target_module_path,
        CASE WHEN target.summary_id = ?1 THEN 1 ELSE 0 END
 FROM main.rust_resolution_unit_summary_glob_imports AS glob
 CROSS JOIN temp.selected_unit_member_blobs AS member_blob
   ON member_blob.summary_id = glob.summary_id
  AND member_blob.member_ordinal = glob.member_ordinal
 CROSS JOIN source_rust_import_targets AS placed
   ON placed.blob_id = member_blob.blob_id
  AND placed.source_import_id = glob.source_import_id
  AND placed.native_scope = glob.binder_scope
 CROSS JOIN selected_rust_unit_summaries AS target
   ON target.unit_key = glob.target_unit_key
 WHERE glob.summary_id = ?1
   AND glob.module_path = ?2
   AND (placed.local_start IS NULL
        OR (placed.blob_id = ?3 AND placed.local_start <= ?4 AND ?4 < placed.local_end))
 UNION
 SELECT next_target.summary_id, next_glob.target_module_path,
        CASE WHEN next_target.summary_id = ?1 THEN 1 ELSE 0 END
 FROM glob_modules AS cur
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS next_glob
   ON next_glob.summary_id = cur.summary_id
  AND next_glob.module_path = cur.module_path
  AND next_glob.binder_scope = 0
 CROSS JOIN selected_rust_unit_summaries AS next_target
   ON next_target.unit_key = next_glob.target_unit_key
), visible_exports(
 summary_id, module_path, name, identity_id, origin,
 declaration_member_ordinal, declaration_site_surface_ordinal,
 target_unit_key, target_module_path, target_name
) AS (
 SELECT e.summary_id, e.module_path, e.name, e.identity_id, e.origin,
        e.declaration_member_ordinal, e.declaration_site_surface_ordinal,
        e.target_unit_key, e.target_module_path, e.target_name
 FROM main.rust_resolution_unit_summary_exports_surface AS e
 WHERE e.summary_id = ?1
   AND e.module_path = ?2
   AND e.namespace = 'type'
 UNION
 SELECT e.summary_id, e.module_path, e.name, e.identity_id, e.origin,
        e.declaration_member_ordinal, e.declaration_site_surface_ordinal,
        e.target_unit_key, e.target_module_path, e.target_name
 FROM main.rust_resolution_unit_summary_import_routes AS route
 CROSS JOIN temp.selected_unit_member_blobs AS member_blob
   ON member_blob.summary_id = route.summary_id
  AND member_blob.member_ordinal = route.member_ordinal
 CROSS JOIN source_rust_import_targets AS placed
   ON placed.blob_id = member_blob.blob_id
  AND placed.source_import_id = route.import_id
  AND placed.native_scope = route.binder_scope
 CROSS JOIN selected_rust_unit_summaries AS target
   ON target.unit_key = route.target_unit_key
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS e
   ON e.summary_id = target.summary_id
  AND e.module_path = route.target_module_path
  AND e.namespace = 'type'
  AND e.name = route.target_name
 WHERE route.summary_id = ?1
   AND route.module_path = ?2
   AND route.namespace = 'type'
   AND (placed.local_start IS NULL
        OR (placed.blob_id = ?3 AND placed.local_start <= ?4 AND ?4 < placed.local_end))
 UNION
 SELECT e.summary_id, e.module_path, e.name, e.identity_id, e.origin,
        e.declaration_member_ordinal, e.declaration_site_surface_ordinal,
        e.target_unit_key, e.target_module_path, e.target_name
 FROM glob_modules AS gm
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS e
   ON e.summary_id = gm.summary_id
  AND e.module_path = gm.module_path
  AND e.namespace = 'type'
  AND (e.visibility = 'public'
       OR (gm.is_same_crate = 1
           AND (e.visibility IN ('crate', 'restricted')
                OR ?2 LIKE gm.module_path || '::%')))
 UNION
 SELECT e.summary_id, e.module_path, e.name, e.identity_id, e.origin,
        e.declaration_member_ordinal, e.declaration_site_surface_ordinal,
        e.target_unit_key, e.target_module_path, e.target_name
 FROM main.rust_resolution_unit_summary_contexts AS ctx
 CROSS JOIN main.rust_resolution_unit_summary_dependencies AS dep
   ON dep.summary_id = ctx.summary_id
  AND dep.assigned_key IS NOT NULL
  AND dep.extern_name = ctx.prelude
 CROSS JOIN selected_rust_unit_summaries AS target
   ON target.unit_key = dep.assigned_key
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS e
   ON e.summary_id = target.summary_id
  AND e.module_path IN (
        'crate::prelude::v1',
        'crate::prelude::rust_2015',
        'crate::prelude::rust_2018',
        'crate::prelude::rust_2021',
        'crate::prelude::rust_2024'
      )
  AND e.namespace = 'type'
  AND e.visibility = 'public'
 WHERE ctx.summary_id = ?1
   AND ctx.prelude IN ('std', 'core')
 UNION
 SELECT next_e.summary_id, next_e.module_path, next_e.name, next_e.identity_id,
        next_e.origin, next_e.declaration_member_ordinal,
        next_e.declaration_site_surface_ordinal, next_e.target_unit_key,
        next_e.target_module_path, next_e.target_name
 FROM visible_exports AS cur
 CROSS JOIN selected_rust_unit_summaries AS next_target
   ON next_target.unit_key = cur.target_unit_key
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS next_e
   ON next_e.summary_id = next_target.summary_id
  AND next_e.module_path = cur.target_module_path
  AND next_e.namespace = 'type'
  AND next_e.name = cur.target_name
 WHERE cur.origin <> 'declaration'
   AND cur.target_unit_key IS NOT NULL
   AND cur.target_module_path IS NOT NULL
   AND cur.target_name IS NOT NULL
)
SELECT 1
FROM visible_exports AS v
CROSS JOIN temp.selected_rust_unit_members AS decl_member
  ON decl_member.summary_id = v.summary_id
 AND decl_member.member_ordinal = v.declaration_member_ordinal
CROSS JOIN temp.surface_dense AS dense
  ON dense.blob_id = decl_member.blob_id
 AND dense.id_space = 0
 AND dense.surface_ordinal = v.declaration_site_surface_ordinal
CROSS JOIN resolution_member_owner_properties AS prop
  ON prop.blob_id = decl_member.blob_id
 AND prop.owner_definition_semantic_key = dense.dense_id
 AND prop.member_kind = 'method'
 AND prop.member_name = ?5
CROSS JOIN resolution_rust_declaration_authorities AS auth
  ON auth.blob_id = decl_member.blob_id
 AND auth.semantic_key = dense.dense_id
CROSS JOIN source_rust_declaration_properties AS decl
  ON decl.blob_id = decl_member.blob_id
 AND decl.declaration_id = auth.declaration
 AND decl.declaration_kind = 3
WHERE v.origin = 'declaration'
LIMIT 1";

/// Active anonymous trait imports (`use path::Trait as _;`) in module
/// (`?1` = summary_id, `?2` = module_path) or enclosing local block
/// (`?3` = blob_id, `?4` = start_byte).
pub(crate) const ACTIVE_ANONYMOUS_IMPORTS: &str =
    "SELECT DISTINCT imp.module_path, imp.imported_name, imp.leading_absolute, cr_cfg(imp.cfg_condition, json(ctx.cfg_atoms))
FROM main.resolution_unit_summary_placements AS placement
CROSS JOIN main.rust_resolution_unit_summary_contexts AS ctx
  ON ctx.summary_id = placement.summary_id
CROSS JOIN temp.selected_unit_member_blobs AS member_blob
  ON member_blob.summary_id = placement.summary_id
 AND member_blob.member_ordinal = placement.member_ordinal
CROSS JOIN temp.surface_dense AS scope_dense
  ON scope_dense.blob_id = member_blob.blob_id
 AND scope_dense.id_space = 7
 AND scope_dense.surface_ordinal = placement.scope_surface_ordinal
CROSS JOIN source_rust_module_scopes AS scope
  ON scope.blob_id = member_blob.blob_id
 AND scope.ordinal = scope_dense.dense_id
CROSS JOIN source_rust_import_targets AS imp
  ON imp.blob_id = member_blob.blob_id
 AND imp.native_scope = scope.resolution_scope
 AND imp.is_glob = 0
 AND imp.is_extern_crate = 0
 AND (imp.bound_name IS NULL OR imp.bound_name = '_')
 AND imp.imported_name IS NOT NULL
 AND imp.local_start IS NULL
 AND cr_cfg(imp.cfg_condition, json(ctx.cfg_atoms)) <> 0
WHERE placement.summary_id = ?1
  AND (CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END) = ?2
  AND placement.scope_surface_ordinal IS NOT NULL
UNION
SELECT DISTINCT imp.module_path, imp.imported_name, imp.leading_absolute, cr_cfg(imp.cfg_condition, json(ctx.cfg_atoms))
FROM main.rust_resolution_unit_summary_contexts AS ctx
CROSS JOIN temp.selected_unit_member_blobs AS member_blob
  ON member_blob.summary_id = ctx.summary_id
 AND member_blob.blob_id = ?3
CROSS JOIN source_rust_import_targets AS imp
  ON imp.blob_id = member_blob.blob_id
 AND imp.is_glob = 0
 AND imp.is_extern_crate = 0
 AND (imp.bound_name IS NULL OR imp.bound_name = '_')
 AND imp.imported_name IS NOT NULL
 AND imp.local_start IS NOT NULL
 AND imp.local_start <= ?4
 AND ?4 < imp.local_end
 AND cr_cfg(imp.cfg_condition, json(ctx.cfg_atoms)) <> 0
WHERE ctx.summary_id = ?1";

/// Whether the type export (`?3`) of module (`?1` = summary_id, `?2` =
/// module_path) — following re-exports and module-level glob re-exports —
/// reaches a workspace trait declaring method `?4`.
pub(crate) const EXPLICIT_EXPORT_HAS_TRAIT_METHOD: &str = "WITH RECURSIVE target_modules(
 summary_id, module_path
) AS (
 SELECT ?1, ?2
 UNION
 SELECT next_target.summary_id, next_glob.target_module_path
 FROM target_modules AS cur
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS next_glob
   ON next_glob.summary_id = cur.summary_id
  AND next_glob.module_path = cur.module_path
  AND next_glob.binder_scope = 0
 CROSS JOIN selected_rust_unit_summaries AS next_target
   ON next_target.unit_key = next_glob.target_unit_key
), visible_exports(
 summary_id, module_path, name, origin,
 declaration_member_ordinal, declaration_site_surface_ordinal,
 target_unit_key, target_module_path, target_name
) AS (
 SELECT e.summary_id, e.module_path, e.name, e.origin,
        e.declaration_member_ordinal, e.declaration_site_surface_ordinal,
        e.target_unit_key, e.target_module_path, e.target_name
 FROM target_modules AS tm
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS e
   ON e.summary_id = tm.summary_id
  AND e.module_path = tm.module_path
  AND e.namespace = 'type'
  AND e.name = ?3
 UNION
 SELECT next_e.summary_id, next_e.module_path, next_e.name, next_e.origin,
        next_e.declaration_member_ordinal, next_e.declaration_site_surface_ordinal,
        next_e.target_unit_key, next_e.target_module_path, next_e.target_name
 FROM visible_exports AS cur
 CROSS JOIN selected_rust_unit_summaries AS next_target
   ON next_target.unit_key = cur.target_unit_key
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS next_e
   ON next_e.summary_id = next_target.summary_id
  AND next_e.module_path = cur.target_module_path
  AND next_e.namespace = 'type'
  AND next_e.name = cur.target_name
 WHERE cur.origin <> 'declaration'
   AND cur.target_unit_key IS NOT NULL
   AND cur.target_module_path IS NOT NULL
   AND cur.target_name IS NOT NULL
)
SELECT 1
FROM visible_exports AS v
CROSS JOIN temp.selected_rust_unit_members AS decl_member
  ON decl_member.summary_id = v.summary_id
 AND decl_member.member_ordinal = v.declaration_member_ordinal
CROSS JOIN temp.surface_dense AS dense
  ON dense.blob_id = decl_member.blob_id
 AND dense.id_space = 0
 AND dense.surface_ordinal = v.declaration_site_surface_ordinal
CROSS JOIN resolution_member_owner_properties AS prop
  ON prop.blob_id = decl_member.blob_id
 AND prop.owner_definition_semantic_key = dense.dense_id
 AND prop.member_kind = 'method'
 AND prop.member_name = ?4
CROSS JOIN resolution_rust_declaration_authorities AS auth
  ON auth.blob_id = decl_member.blob_id
 AND auth.semantic_key = dense.dense_id
CROSS JOIN source_rust_declaration_properties AS decl
  ON decl.blob_id = decl_member.blob_id
 AND decl.declaration_id = auth.declaration
 AND decl.declaration_kind = 3
WHERE v.origin = 'declaration'
LIMIT 1";

/// Whether module (`?1` = summary_id, `?2` = module_path) or any of its
/// transitive glob re-export targets has a module-level open-inventory gap.
pub(crate) const MODULE_HAS_OPEN_INVENTORY_GAP: &str = "WITH RECURSIVE target_modules(
 summary_id, module_path
) AS (
 SELECT ?1, ?2
 UNION
 SELECT next_target.summary_id, next_glob.target_module_path
 FROM target_modules AS cur
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS next_glob
   ON next_glob.summary_id = cur.summary_id
  AND next_glob.module_path = cur.module_path
  AND next_glob.binder_scope = 0
 LEFT JOIN selected_rust_unit_summaries AS next_target
   ON next_target.unit_key = next_glob.target_unit_key
 WHERE cur.summary_id IS NOT NULL
)
SELECT 1
FROM target_modules AS tm
WHERE tm.summary_id IS NULL
   OR EXISTS (
     SELECT 1
     FROM main.rust_resolution_unit_summary_gaps AS gap
     WHERE gap.summary_id = tm.summary_id
       AND gap.subject = tm.module_path
       AND gap.gap_kind IN (
             'open_export_inventory',
             'unknown_activation',
             'unresolved_visibility',
             'unplaced_module',
             'duplicate_placement'
           )
   )
LIMIT 1";

/// Whether an unresolved or incomplete workspace glob import is active in
/// module (`?1` = summary_id, `?2` = module_path) at (`?3` = blob_id, `?4` =
/// start_byte). Unindexed external-dependency globs belong to the Option A
/// external-dependency boundary (#16855) and are excluded here. Completeness
/// is checked per target module (and its transitive glob closure), not by the
/// crate-wide `inventory_complete` flag.
const UNRESOLVED_WORKSPACE_GLOB_IN_SCOPE: &str = "WITH RECURSIVE active_globs(
 summary_id, member_ordinal, source_import_id, ordinal, native_scope, module_path
) AS (
 SELECT placement.summary_id, placement.member_ordinal,
        glob.source_import_id, glob.ordinal, glob.native_scope, glob.module_path
 FROM main.resolution_unit_summary_placements AS placement
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS ctx
   ON ctx.summary_id = placement.summary_id
 CROSS JOIN temp.selected_unit_member_blobs AS member_blob
   ON member_blob.summary_id = placement.summary_id
  AND member_blob.member_ordinal = placement.member_ordinal
 CROSS JOIN temp.surface_dense AS scope_dense
   ON scope_dense.blob_id = member_blob.blob_id
  AND scope_dense.id_space = 7
  AND scope_dense.surface_ordinal = placement.scope_surface_ordinal
 CROSS JOIN source_rust_module_scopes AS scope
   ON scope.blob_id = member_blob.blob_id
  AND scope.ordinal = scope_dense.dense_id
 CROSS JOIN source_rust_import_targets AS glob
   ON glob.blob_id = member_blob.blob_id
  AND glob.native_scope = scope.resolution_scope
  AND glob.is_glob = 1
  AND glob.local_start IS NULL
  AND cr_cfg(glob.cfg_condition, json(ctx.cfg_atoms)) <> 0
 WHERE placement.summary_id = ?1
   AND (CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END) = ?2
   AND placement.scope_surface_ordinal IS NOT NULL
 UNION
 SELECT member_blob.summary_id, member_blob.member_ordinal,
        glob.source_import_id, glob.ordinal, glob.native_scope, glob.module_path
 FROM main.rust_resolution_unit_summary_contexts AS ctx
 CROSS JOIN temp.selected_unit_member_blobs AS member_blob
   ON member_blob.summary_id = ctx.summary_id
  AND member_blob.blob_id = ?3
 CROSS JOIN source_rust_import_targets AS glob
   ON glob.blob_id = member_blob.blob_id
  AND glob.is_glob = 1
  AND glob.local_start IS NOT NULL
  AND glob.local_start <= ?4
  AND ?4 < glob.local_end
  AND cr_cfg(glob.cfg_condition, json(ctx.cfg_atoms)) <> 0
 WHERE ctx.summary_id = ?1
), glob_targets(summary_id, unit_key, module_path) AS (
 SELECT target.summary_id, route.target_unit_key, route.target_module_path
 FROM active_globs AS glob
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS route
   ON route.summary_id = glob.summary_id
  AND route.member_ordinal = glob.member_ordinal
  AND route.source_import_id = glob.source_import_id
  AND route.route_ordinal = glob.ordinal
  AND route.binder_scope = glob.native_scope
 LEFT JOIN selected_rust_unit_summaries AS target
   ON target.unit_key = route.target_unit_key
 UNION
 SELECT next_target.summary_id, next_glob.target_unit_key, next_glob.target_module_path
 FROM glob_targets AS cur
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS next_glob
   ON next_glob.summary_id = cur.summary_id
  AND next_glob.module_path = cur.module_path
  AND next_glob.binder_scope = 0
 LEFT JOIN selected_rust_unit_summaries AS next_target
   ON next_target.unit_key = next_glob.target_unit_key
 WHERE cur.summary_id IS NOT NULL
)
SELECT 1
FROM active_globs AS glob
LEFT JOIN main.rust_resolution_unit_summary_glob_imports AS route
  ON route.summary_id = glob.summary_id
 AND route.member_ordinal = glob.member_ordinal
 AND route.source_import_id = glob.source_import_id
 AND route.route_ordinal = glob.ordinal
 AND route.binder_scope = glob.native_scope
WHERE route.summary_id IS NULL
  AND substr(
        CASE WHEN glob.module_path LIKE '::%' THEN substr(glob.module_path, 3) ELSE glob.module_path END,
        1,
        instr(
          (CASE WHEN glob.module_path LIKE '::%' THEN substr(glob.module_path, 3) ELSE glob.module_path END) || '::',
          '::'
        ) - 1
      ) NOT IN ('std', 'core', 'alloc', 'proc_macro', 'test')
  AND NOT EXISTS (
    SELECT 1
    FROM main.rust_resolution_unit_summary_dependencies AS dep
    WHERE dep.summary_id = glob.summary_id
      AND dep.assigned_key IS NULL
      AND dep.extern_name = substr(
            CASE WHEN glob.module_path LIKE '::%' THEN substr(glob.module_path, 3) ELSE glob.module_path END,
            1,
            instr(
              (CASE WHEN glob.module_path LIKE '::%' THEN substr(glob.module_path, 3) ELSE glob.module_path END) || '::',
              '::'
            ) - 1
          )
  )
UNION ALL
SELECT 1
FROM glob_targets AS gt
WHERE gt.summary_id IS NULL
   OR EXISTS (
     SELECT 1
     FROM main.rust_resolution_unit_summary_gaps AS gap
     WHERE gap.summary_id = gt.summary_id
       AND gap.subject = gt.module_path
       AND gap.gap_kind IN (
             'open_export_inventory',
             'unknown_activation',
             'unresolved_visibility',
             'unplaced_module',
             'duplicate_placement'
           )
   )
LIMIT 1";

/// Resolve one module path segment (`?3`) inside module (`?1` = summary_id,
/// `?2` = module_path), following `pub use` module re-exports, module-level
/// glob re-exports, and direct submodule placements.
pub(crate) const STEP_MODULE_SEGMENT: &str = "WITH RECURSIVE target_modules(
 summary_id, module_path
) AS (
 SELECT ?1, ?2
 UNION
 SELECT next_target.summary_id, next_glob.target_module_path
 FROM target_modules AS cur
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS next_glob
   ON next_glob.summary_id = cur.summary_id
  AND next_glob.module_path = cur.module_path
  AND next_glob.binder_scope = 0
 CROSS JOIN selected_rust_unit_summaries AS next_target
   ON next_target.unit_key = next_glob.target_unit_key
), reexports(
 summary_id, module_path, name, origin,
 target_unit_key, target_module_path, target_name
) AS (
 SELECT e.summary_id, e.module_path, e.name, e.origin,
        e.target_unit_key, e.target_module_path, e.target_name
 FROM target_modules AS tm
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS e
   ON e.summary_id = tm.summary_id
  AND e.module_path = tm.module_path
  AND e.namespace = 'type'
  AND e.name = ?3
 UNION
 SELECT next_e.summary_id, next_e.module_path, next_e.name, next_e.origin,
        next_e.target_unit_key, next_e.target_module_path, next_e.target_name
 FROM reexports AS cur
 CROSS JOIN selected_rust_unit_summaries AS next_target
   ON next_target.unit_key = cur.target_unit_key
 CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS next_e
   ON next_e.summary_id = next_target.summary_id
  AND next_e.module_path = cur.target_module_path
  AND next_e.namespace = 'type'
  AND next_e.name = cur.target_name
 WHERE cur.origin <> 'declaration'
   AND cur.target_unit_key IS NOT NULL
   AND cur.target_module_path IS NOT NULL
   AND cur.target_name IS NOT NULL
)
SELECT DISTINCT r.summary_id, r.module_path || '::' || r.name
FROM reexports AS r
WHERE r.origin = 'declaration'
UNION
SELECT DISTINCT target.summary_id,
       CASE WHEN r.target_name = '' THEN r.target_module_path
            ELSE r.target_module_path || '::' || r.target_name END
FROM reexports AS r
CROSS JOIN selected_rust_unit_summaries AS target
  ON target.unit_key = r.target_unit_key
WHERE r.origin <> 'declaration'
  AND r.target_unit_key IS NOT NULL
  AND r.target_module_path IS NOT NULL
  AND r.target_name IS NOT NULL
  AND NOT EXISTS (
    SELECT 1
    FROM main.rust_resolution_unit_summary_exports_surface AS next_e
    WHERE next_e.summary_id = target.summary_id
      AND next_e.module_path = r.target_module_path
      AND next_e.namespace = 'type'
      AND next_e.name = r.target_name
  )
UNION
SELECT DISTINCT p.summary_id, p.container_path
FROM main.resolution_unit_summary_placements AS p
WHERE p.summary_id = ?1
  AND p.container_path = ?2 || '::' || ?3
LIMIT 8";

pub(crate) const RIVAL_DEPENDENCY_SQL: &str = r#"SELECT assigned_key
             FROM main.rust_resolution_unit_summary_dependencies
             WHERE summary_id = ?1 AND extern_name = ?2
             LIMIT 1"#;
pub(crate) const RIVAL_SELECTED_SUMMARY_SQL: &str = r#"SELECT summary_id
                 FROM selected_rust_unit_summaries
                 WHERE unit_key = ?1
                 LIMIT 1"#;
pub(crate) const RIVAL_MODULE_ALIAS_SQL: &str = r#"SELECT target.summary_id, route.target_module_path, route.target_name
                 FROM main.rust_resolution_unit_summary_import_routes AS route
                 CROSS JOIN temp.selected_unit_member_blobs AS member_blob
                   ON member_blob.summary_id = route.summary_id
                  AND member_blob.member_ordinal = route.member_ordinal
                 CROSS JOIN source_rust_import_targets AS placed
                   ON placed.blob_id = member_blob.blob_id
                  AND placed.source_import_id = route.import_id
                  AND placed.native_scope = route.binder_scope
                 CROSS JOIN selected_rust_unit_summaries AS target
                   ON target.unit_key = route.target_unit_key
                 WHERE route.summary_id = ?1
                   AND route.module_path = ?2
                   AND route.namespace = 'type'
                   AND route.bound_name = ?3
                   AND (placed.local_start IS NULL
                        OR (placed.blob_id = ?4 AND placed.local_start <= ?5 AND ?5 < placed.local_end))
                 LIMIT 1"#;
pub(crate) const RIVAL_CRATE_NAME_SQL: &str = r#"SELECT crate_name
             FROM main.rust_resolution_unit_summary_contexts
             WHERE summary_id = ?1"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnonymousImportActivation {
    Active,
    Open,
}

trait AnonymousRivalReads {
    /// The legacy Boolean can finish at the first open scope; diagnostics
    /// continue looking for a structural same-name hint.
    fn open_scope(&self) -> std::ops::ControlFlow<()> {
        std::ops::ControlFlow::Continue(())
    }
    fn imports(
        &self,
        summary: i64,
        module: &str,
        blob: i64,
        start: i64,
    ) -> Result<Vec<(String, String, i64, i64)>>;
    fn activation(&self, value: i64) -> Result<AnonymousImportActivation>;
    fn gap(&self, summary: i64, module: &str) -> Result<bool>;
    fn step(&self, summary: i64, module: &str, name: &str) -> Result<Vec<(i64, String)>>;
    fn dependency(&self, summary: i64, name: &str) -> Result<Option<Option<Vec<u8>>>>;
    fn selected_summary(&self, unit_key: Vec<u8>) -> Result<Option<i64>>;
    fn alias(
        &self,
        summary: i64,
        module: &str,
        name: &str,
        blob: i64,
        start: i64,
    ) -> Result<Option<(i64, String, String)>>;
    fn crate_name(&self, summary: i64) -> Result<Option<String>>;
    fn trait_method(&self, summary: i64, module: &str, member: &str, name: &str) -> Result<bool>;
}

struct RawAnonymousRivalReads<'a>(&'a rusqlite::Connection);
impl AnonymousRivalReads for RawAnonymousRivalReads<'_> {
    fn open_scope(&self) -> std::ops::ControlFlow<()> {
        std::ops::ControlFlow::Break(())
    }
    fn imports(
        &self,
        summary: i64,
        module: &str,
        blob: i64,
        start: i64,
    ) -> Result<Vec<(String, String, i64, i64)>> {
        Ok(self
            .0
            .prepare_cached(ACTIVE_ANONYMOUS_IMPORTS)?
            .query_map(params![summary, module, blob, start], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }
    fn activation(&self, value: i64) -> Result<AnonymousImportActivation> {
        // Preserve the legacy Boolean's existing treatment of undecided cfg.
        match value {
            -1 | 1 => Ok(AnonymousImportActivation::Active),
            _ => Err(StoreError::corrupt(format!(
                "invalid anonymous import activation {value}"
            ))),
        }
    }
    fn gap(&self, summary: i64, module: &str) -> Result<bool> {
        Ok(self
            .0
            .prepare_cached(MODULE_HAS_OPEN_INVENTORY_GAP)?
            .exists(params![summary, module])?)
    }
    fn step(&self, summary: i64, module: &str, name: &str) -> Result<Vec<(i64, String)>> {
        Ok(self
            .0
            .prepare_cached(STEP_MODULE_SEGMENT)?
            .query_map(params![summary, module, name], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }
    fn dependency(&self, summary: i64, name: &str) -> Result<Option<Option<Vec<u8>>>> {
        Ok(self
            .0
            .prepare_cached(RIVAL_DEPENDENCY_SQL)?
            .query_row(params![summary, name], |row| row.get(0))
            .optional()?)
    }
    fn selected_summary(&self, key: Vec<u8>) -> Result<Option<i64>> {
        Ok(self
            .0
            .prepare_cached(RIVAL_SELECTED_SUMMARY_SQL)?
            .query_row([key], |row| row.get(0))
            .optional()?)
    }
    fn alias(
        &self,
        summary: i64,
        module: &str,
        name: &str,
        blob: i64,
        start: i64,
    ) -> Result<Option<(i64, String, String)>> {
        Ok(self
            .0
            .prepare_cached(RIVAL_MODULE_ALIAS_SQL)?
            .query_row(params![summary, module, name, blob, start], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?)
    }
    fn crate_name(&self, summary: i64) -> Result<Option<String>> {
        Ok(self
            .0
            .prepare_cached(RIVAL_CRATE_NAME_SQL)?
            .query_row([summary], |row| row.get(0))
            .optional()?)
    }
    fn trait_method(&self, summary: i64, module: &str, member: &str, name: &str) -> Result<bool> {
        Ok(self
            .0
            .prepare_cached(EXPLICIT_EXPORT_HAS_TRAIT_METHOD)?
            .exists(params![summary, module, member, name])?)
    }
}

struct SelectedAnonymousRivalReads<'a, 'b> {
    read: &'a super::super::selected_read::SelectedRead<'b>,
    key: super::super::selected_read::queries::rust::RustTraitRivalKey,
}
impl AnonymousRivalReads for SelectedAnonymousRivalReads<'_, '_> {
    fn imports(
        &self,
        summary: i64,
        module: &str,
        blob: i64,
        start: i64,
    ) -> Result<Vec<(String, String, i64, i64)>> {
        let mut key = self.key.clone();
        key.summary = summary;
        key.module = module.into();
        key.blob = blob;
        key.start = start;
        self.read
            .selection::<super::super::selected_read::queries::rust::RivalAnonymousImports>(&key)
    }
    fn activation(&self, value: i64) -> Result<AnonymousImportActivation> {
        // An undecided import leaves the diagnostic scope open.
        match value {
            1 => Ok(AnonymousImportActivation::Active),
            -1 => Ok(AnonymousImportActivation::Open),
            _ => Err(StoreError::corrupt(format!(
                "invalid anonymous import activation {value}"
            ))),
        }
    }
    fn gap(&self, summary: i64, module: &str) -> Result<bool> {
        let mut key = self.key.clone();
        key.summary = summary;
        key.module = module.into();
        self.read
            .selection::<super::super::selected_read::queries::rust::RivalOpenGap>(&key)
    }
    fn step(&self, summary: i64, module: &str, name: &str) -> Result<Vec<(i64, String)>> {
        let mut key = self.key.clone();
        key.summary = summary;
        key.module = module.into();
        key.name = name.into();
        self.read
            .selection::<super::super::selected_read::queries::rust::RivalStepModule>(&key)
    }
    fn dependency(&self, summary: i64, name: &str) -> Result<Option<Option<Vec<u8>>>> {
        let mut key = self.key.clone();
        key.summary = summary;
        key.name = name.into();
        self.read
            .selection::<super::super::selected_read::queries::rust::RivalDependency>(&key)
    }
    fn selected_summary(&self, unit_key: Vec<u8>) -> Result<Option<i64>> {
        let mut key = self.key.clone();
        key.unit_key = unit_key;
        self.read
            .selection::<super::super::selected_read::queries::rust::RivalSelectedSummary>(&key)
    }
    fn alias(
        &self,
        summary: i64,
        module: &str,
        name: &str,
        blob: i64,
        start: i64,
    ) -> Result<Option<(i64, String, String)>> {
        let mut key = self.key.clone();
        key.summary = summary;
        key.module = module.into();
        key.name = name.into();
        key.blob = blob;
        key.start = start;
        self.read
            .selection::<super::super::selected_read::queries::rust::RivalModuleAlias>(&key)
    }
    fn crate_name(&self, summary: i64) -> Result<Option<String>> {
        let mut key = self.key.clone();
        key.summary = summary;
        self.read
            .selection::<super::super::selected_read::queries::rust::RivalCrateName>(&key)
    }
    fn trait_method(&self, summary: i64, module: &str, member: &str, name: &str) -> Result<bool> {
        let mut key = self.key.clone();
        key.summary = summary;
        key.module = module.into();
        key.member = member.into();
        key.name = name.into();
        self.read
            .selection::<super::super::selected_read::queries::rust::RivalTraitMethod>(&key)
    }
}

enum AnonymousImportTarget {
    ExternalUnindexed,
    Workspace {
        targets: Vec<(i64, String)>,
        open: bool,
    },
    UnresolvedWorkspace,
}

fn walk_module_segments(
    reads: &impl AnonymousRivalReads,
    initial: (i64, String),
    segments: &[&str],
) -> Result<AnonymousImportTarget> {
    let mut frontier = vec![initial];
    let mut open = false;
    for &seg in segments {
        let mut next = Vec::new();
        for (summary, module) in &frontier {
            if reads.gap(*summary, module)? {
                if reads.open_scope().is_break() {
                    return Ok(AnonymousImportTarget::UnresolvedWorkspace);
                }
                open = true;
            }
            let stepped = reads.step(*summary, module, seg)?;
            for target in stepped {
                if !next.contains(&target) {
                    next.push(target);
                }
            }
        }
        if next.is_empty() {
            return Ok(AnonymousImportTarget::UnresolvedWorkspace);
        }
        frontier = next;
    }
    Ok(AnonymousImportTarget::Workspace {
        targets: frontier,
        open,
    })
}

fn resolve_anonymous_import_target(
    reads: &impl AnonymousRivalReads,
    summary_id: i64,
    current_module_path: &str,
    raw_module_path: &str,
    leading_absolute: i64,
    blob_id: i64,
    start_byte: i64,
) -> Result<AnonymousImportTarget> {
    let trimmed = raw_module_path
        .strip_prefix("::")
        .unwrap_or(raw_module_path);
    if trimmed.is_empty() {
        return Ok(AnonymousImportTarget::Workspace {
            targets: vec![(summary_id, "crate".to_string())],
            open: false,
        });
    }
    let segments: Vec<&str> = trimmed.split("::").filter(|s| !s.is_empty()).collect();
    let Some(&first) = segments.first() else {
        return Ok(AnonymousImportTarget::UnresolvedWorkspace);
    };
    if first == "crate" {
        return walk_module_segments(reads, (summary_id, "crate".to_string()), &segments[1..]);
    }
    if first == "self" {
        return walk_module_segments(
            reads,
            (summary_id, current_module_path.to_string()),
            &segments[1..],
        );
    }
    if first == "super" {
        let mut base: Vec<&str> = current_module_path.split("::").collect();
        let mut idx = 0;
        while idx < segments.len() && segments[idx] == "super" {
            if base.len() <= 1 {
                return Ok(AnonymousImportTarget::UnresolvedWorkspace);
            }
            base.pop();
            idx += 1;
        }
        return walk_module_segments(reads, (summary_id, base.join("::")), &segments[idx..]);
    }
    if matches!(first, "std" | "core" | "alloc" | "proc_macro" | "test") {
        return Ok(AnonymousImportTarget::ExternalUnindexed);
    }
    if let Some(assigned_key) = reads.dependency(summary_id, first)? {
        let Some(unit_key) = assigned_key else {
            return Ok(AnonymousImportTarget::ExternalUnindexed);
        };
        let Some(target_summary_id) = reads.selected_summary(unit_key)? else {
            return Ok(AnonymousImportTarget::UnresolvedWorkspace);
        };
        return walk_module_segments(
            reads,
            (target_summary_id, "crate".to_string()),
            &segments[1..],
        );
    }
    if leading_absolute == 0
        && let Some((target_summary_id, target_module_path, target_name)) =
            reads.alias(summary_id, current_module_path, first, blob_id, start_byte)?
    {
        let mut tail = Vec::with_capacity(segments.len());
        tail.push(target_name.as_str());
        tail.extend_from_slice(&segments[1..]);
        return walk_module_segments(reads, (target_summary_id, target_module_path), &tail);
    }
    if reads.crate_name(summary_id)?.as_deref() == Some(first) {
        return walk_module_segments(reads, (summary_id, "crate".to_string()), &segments[1..]);
    }
    if leading_absolute == 0 {
        return walk_module_segments(
            reads,
            (summary_id, current_module_path.to_string()),
            &segments,
        );
    }
    Ok(AnonymousImportTarget::UnresolvedWorkspace)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnonymousTraitMethod {
    Found,
    Open,
    None,
}

fn anonymous_workspace_trait_method(
    reads: &impl AnonymousRivalReads,
    summary_id: i64,
    current_module_path: &str,
    blob_id: i64,
    start_byte: i64,
    method_name: &str,
) -> Result<AnonymousTraitMethod> {
    let mut any_open = false;
    for (raw_module_path, imported_name, leading_absolute, activation) in
        reads.imports(summary_id, current_module_path, blob_id, start_byte)?
    {
        if reads.activation(activation)? == AnonymousImportActivation::Open {
            if reads.open_scope().is_break() {
                return Ok(AnonymousTraitMethod::Open);
            }
            any_open = true;
            continue;
        }
        match resolve_anonymous_import_target(
            reads,
            summary_id,
            current_module_path,
            &raw_module_path,
            leading_absolute,
            blob_id,
            start_byte,
        )? {
            AnonymousImportTarget::ExternalUnindexed => {}
            AnonymousImportTarget::UnresolvedWorkspace => {
                if reads.open_scope().is_break() {
                    return Ok(AnonymousTraitMethod::Open);
                }
                any_open = true;
            }
            AnonymousImportTarget::Workspace { targets, open } => {
                if open && reads.open_scope().is_break() {
                    return Ok(AnonymousTraitMethod::Open);
                }
                any_open |= open;
                for (target_summary_id, target_module_path) in targets {
                    if reads.trait_method(
                        target_summary_id,
                        &target_module_path,
                        &imported_name,
                        method_name,
                    )? {
                        return Ok(AnonymousTraitMethod::Found);
                    }
                    if reads.gap(target_summary_id, &target_module_path)? {
                        if reads.open_scope().is_break() {
                            return Ok(AnonymousTraitMethod::Open);
                        }
                        any_open = true;
                    }
                }
            }
        }
    }
    Ok(if any_open {
        AnonymousTraitMethod::Open
    } else {
        AnonymousTraitMethod::None
    })
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "629ba8bb51db: an open anonymous import hid a later proved same-name trait method"
)]
fn anonymous_trait_census_finds_later_method_after_open_import() {
    struct Reads {
        missing_first: bool,
        stop_early: bool,
        checked_later: std::cell::Cell<bool>,
    }
    impl AnonymousRivalReads for Reads {
        fn open_scope(&self) -> std::ops::ControlFlow<()> {
            if self.stop_early {
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            }
        }
        fn imports(
            &self,
            _: i64,
            _: &str,
            _: i64,
            _: i64,
        ) -> Result<Vec<(String, String, i64, i64)>> {
            Ok(vec![
                (
                    if self.missing_first {
                        "crate::missing"
                    } else {
                        "crate::open"
                    }
                    .into(),
                    "First".into(),
                    0,
                    1,
                ),
                ("crate::ready".into(), "Later".into(), 0, 1),
            ])
        }
        fn activation(&self, value: i64) -> Result<AnonymousImportActivation> {
            assert_eq!(value, 1);
            Ok(AnonymousImportActivation::Active)
        }
        fn gap(&self, _: i64, module: &str) -> Result<bool> {
            Ok(module == "crate::open")
        }
        fn step(&self, summary: i64, _: &str, name: &str) -> Result<Vec<(i64, String)>> {
            if name == "ready" {
                self.checked_later.set(true);
            }
            Ok(if name == "missing" {
                Vec::new()
            } else {
                vec![(summary, format!("crate::{name}"))]
            })
        }
        fn dependency(&self, _: i64, _: &str) -> Result<Option<Option<Vec<u8>>>> {
            unreachable!()
        }
        fn selected_summary(&self, _: Vec<u8>) -> Result<Option<i64>> {
            unreachable!()
        }
        fn alias(
            &self,
            _: i64,
            _: &str,
            _: &str,
            _: i64,
            _: i64,
        ) -> Result<Option<(i64, String, String)>> {
            unreachable!()
        }
        fn crate_name(&self, _: i64) -> Result<Option<String>> {
            unreachable!()
        }
        fn trait_method(&self, _: i64, _: &str, member: &str, _: &str) -> Result<bool> {
            if member == "Later" {
                self.checked_later.set(true);
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }
    for missing_first in [true, false] {
        let reads = Reads {
            missing_first,
            stop_early: false,
            checked_later: std::cell::Cell::new(false),
        };
        assert!(matches!(
            anonymous_workspace_trait_method(&reads, 1, "crate", 2, 3, "method").unwrap(),
            AnonymousTraitMethod::Found
        ));
        assert!(
            reads.checked_later.get(),
            "an open earlier import must not stop the positive census"
        );
        let legacy = Reads {
            missing_first,
            stop_early: true,
            checked_later: std::cell::Cell::new(false),
        };
        assert!(matches!(
            anonymous_workspace_trait_method(&legacy, 1, "crate", 2, 3, "method").unwrap(),
            AnonymousTraitMethod::Open
        ));
        assert!(
            !legacy.checked_later.get(),
            "the legacy Boolean must stop as soon as the scope is open"
        );
    }
}

fn has_visible_anonymous_workspace_trait_method(
    conn: &rusqlite::Connection,
    summary_id: i64,
    current_module_path: &str,
    blob_id: i64,
    start_byte: i64,
    method_name: &str,
) -> Result<bool> {
    Ok(anonymous_workspace_trait_method(
        &RawAnonymousRivalReads(conn),
        summary_id,
        current_module_path,
        blob_id,
        start_byte,
        method_name,
    )? != AnonymousTraitMethod::None)
}

/// Find a structural same-name hint, without proving cfg, scope or applicability.
pub(super) fn workspace_trait_same_name_hint_at(
    read: &super::super::selected_read::SelectedRead<'_>,
    mut key: super::super::selected_read::queries::rust::RustTraitRivalKey,
) -> Result<bool> {
    use super::super::selected_read::queries::rust::{
        RivalLocal, RivalModule, RivalPlacements, RivalReference,
    };
    let Some((blob, Some(name), Some(start))) = read.selection::<RivalReference>(&key)? else {
        return Ok(false);
    };
    key.blob = blob;
    key.name = name;
    key.start = start;
    for (summary, container) in read.selection::<RivalPlacements>(&key)? {
        key.summary = summary;
        if read.selection::<RivalLocal>(&key)? {
            return Ok(true);
        }
        key.module = if container.is_empty() {
            "crate".into()
        } else {
            container
        };
        if read.selection::<RivalModule>(&key)? {
            return Ok(true);
        }
        let reads = SelectedAnonymousRivalReads {
            read,
            key: key.clone(),
        };
        if anonymous_workspace_trait_method(&reads, summary, &key.module, blob, start, &key.name)?
            == AnonymousTraitMethod::Found
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether any workspace trait structurally in scope at the adapter member
/// reference (`mount_ordinal`, `site_key`) declares a method with
/// the reference's spelling, or an unresolved/incomplete workspace glob is
/// active in that scope.
pub(super) fn has_visible_workspace_trait_method_at(
    conn: &rusqlite::Connection,
    mount_ordinal: u32,
    site_key: u32,
) -> Result<bool> {
    let Some((blob_id, method_name, start_byte)) = conn
        .prepare_cached(REFERENCE_SPELLING_AND_START)?
        .query_row(params![mount_ordinal, i64::from(site_key)], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })
        .optional()?
    else {
        return Ok(true);
    };
    let (Some(method_name), Some(start_byte)) = (method_name, start_byte) else {
        return Ok(true);
    };
    if conn
        .prepare_cached(LOCAL_WORKSPACE_TRAIT_METHOD_IN_SCOPE)?
        .exists(params![blob_id, method_name, start_byte])?
    {
        return Ok(true);
    }
    let modules = conn
        .prepare_cached(super::rust_crate_rows::REFERENCE_MODULE_PLACEMENTS)?
        .query_map(params![mount_ordinal, i64::from(site_key)], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if modules.is_empty() {
        return Ok(true);
    }
    for (summary_id, container_path) in modules {
        let module_path = if container_path.is_empty() {
            "crate"
        } else {
            container_path.as_str()
        };
        if conn
            .prepare_cached(MODULE_WORKSPACE_TRAIT_METHOD_IN_SCOPE)?
            .exists(params![
                summary_id,
                module_path,
                blob_id,
                start_byte,
                method_name
            ])?
        {
            return Ok(true);
        }
        if has_visible_anonymous_workspace_trait_method(
            conn,
            summary_id,
            module_path,
            blob_id,
            start_byte,
            &method_name,
        )? {
            return Ok(true);
        }
        if conn
            .prepare_cached(UNRESOLVED_WORKSPACE_GLOB_IN_SCOPE)?
            .exists(params![summary_id, module_path, blob_id, start_byte])?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The one crate edition that governs `relative_path`, from the crate context
/// the Rust operation derives. `None` when the selection holds no single
/// edition for the file or any compiling unit disables the implicit prelude.
pub(super) fn crate_edition_for_path(
    conn: &rusqlite::Connection,
    relative_path: &str,
) -> Result<Option<brokk_bifrost_resolution::language_support::RustCrateEdition>> {
    let mut statement = conn.prepare_cached(CRATE_EDITION_BY_PATH)?;
    let mut rows = statement.query([relative_path])?;
    let mut edition = None;
    while let Some(row) = rows.next()? {
        let label: String = row.get(0)?;
        let prelude: String = row.get(1)?;
        if prelude == "none" {
            return Ok(None);
        }
        let parsed = match label.as_str() {
            "2015" => brokk_bifrost_resolution::language_support::RustCrateEdition::E2015,
            "2018" => brokk_bifrost_resolution::language_support::RustCrateEdition::E2018,
            "2021" => brokk_bifrost_resolution::language_support::RustCrateEdition::E2021,
            "2024" => brokk_bifrost_resolution::language_support::RustCrateEdition::E2024,
            _ => return Ok(None),
        };
        match edition {
            None => edition = Some(parsed),
            Some(existing) if existing == parsed => {}
            Some(_) => return Ok(None),
        }
    }
    Ok(edition)
}

pub(super) const CRATE: &str =
    "SELECT summary_id FROM selected_rust_unit_summaries WHERE unit_key = ?1";
pub(super) const CRATE_KEYS: &str =
    "SELECT unit_key FROM selected_rust_unit_summaries ORDER BY unit_key";
pub(super) const CRATE_MEMBER_FILES: &str = "SELECT members.rel_path
 FROM selected_rust_unit_summaries AS units
 CROSS JOIN main.resolution_unit_summary_members AS members
  ON members.summary_id=units.summary_id
 WHERE units.unit_key=?1 ORDER BY members.member_ordinal";
/// The crates whose forward scope can bind into crate `?1`: every crate with
/// `?1` in its dependency closure, `?1` itself included, and every detached
/// crate, whose scope is never narrowed. The closure seek is keyed by the
/// root and the target's summary, so it costs one index probe per selected
/// crate.
pub(super) const CRATES_REACHING: &str = "SELECT root.unit_key
 FROM selected_rust_unit_summaries AS target
 CROSS JOIN selected_rust_unit_summaries AS root
 CROSS JOIN selected_rust_unit_closure AS closure
  ON closure.root_unit_key=root.unit_key AND closure.summary_id=target.summary_id
 WHERE target.unit_key=?1
UNION
SELECT units.unit_key
 FROM selected_rust_unit_summaries AS units
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS contexts
  ON contexts.summary_id=units.summary_id
 WHERE contexts.target_kind='detached'";
pub(super) const FILE_CRATES: &str = "SELECT units.unit_key, manifest.rel_path, contexts.target_kind, contexts.crate_name,
 EXISTS(SELECT 1 FROM selected_rust_unit_summaries build
 JOIN main.rust_resolution_unit_summary_contexts build_context ON build_context.summary_id=build.summary_id
 WHERE build.manifest_file_version_id=units.manifest_file_version_id AND build_context.target_kind='build')
 FROM main.resolution_unit_summary_members AS members
 CROSS JOIN selected_rust_unit_summaries AS units
  ON units.summary_id=members.summary_id
 JOIN main.rust_resolution_unit_summary_contexts contexts ON contexts.summary_id=units.summary_id
 LEFT JOIN main.workspace_file_versions manifest ON manifest.file_version_id=units.manifest_file_version_id
 WHERE (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=members.summary_id AND attachment.member_ordinal=members.member_ordinal)=?1 AND members.rel_path=?2
 -- A persisted membership compiles the file only while one of its placements
 -- survives the selected module graph.
 AND (NOT EXISTS (SELECT 1 FROM main.resolution_unit_summary_placements AS persisted
                  WHERE persisted.summary_id=members.summary_id AND persisted.member_ordinal=members.member_ordinal)
      OR EXISTS (SELECT 1 FROM main.resolution_unit_summary_placements AS persisted
                 WHERE persisted.summary_id=members.summary_id AND persisted.member_ordinal=members.member_ordinal
                   AND NOT EXISTS (SELECT 1 FROM temp.selected_rust_unplaced_placements AS unplaced
                                   WHERE unplaced.summary_id=persisted.summary_id
                                     AND unplaced.container_path=persisted.container_path
                                     AND unplaced.member_ordinal=persisted.member_ordinal)))
 ORDER BY units.unit_key";
/// Enumerate a crate and its workspace dependency crates from live summaries.
/// Each placement supplies a scope translated in its selected source file.
/// The handle is the exact selected summary.
pub(super) const MODULES: &str =
    "SELECT units.summary_id, placement.module_path, placement.blob_id, placement.rel_path,
 scopes.resolution_scope, contexts.edition,
 mount.mount_ordinal, mount.blob_id,
 (contexts.target_kind='detached' AND EXISTS(
   SELECT 1 FROM selected_rust_unit_summaries AS cargo
   JOIN main.rust_resolution_unit_summary_contexts AS cargo_context
     ON cargo_context.summary_id=cargo.summary_id
   WHERE cargo.workspace_id=graph.workspace_id
     AND cargo.generation=graph.generation AND cargo_context.target_kind<>'detached')),
 mount.semantic_language
FROM selected_rust_unit_summaries AS root
CROSS JOIN selected_rust_unit_closure AS graph ON graph.root_unit_key=root.unit_key
CROSS JOIN selected_rust_unit_summaries AS units ON units.summary_id=graph.summary_id
CROSS JOIN main.rust_resolution_unit_summary_contexts AS contexts
  ON contexts.summary_id=graph.summary_id
CROSS JOIN temp.selected_rust_summary_placements AS placement
  ON placement.summary_id=graph.summary_id
CROSS JOIN source_rust_module_scopes AS scopes
  ON scopes.blob_id=placement.blob_id AND scopes.ordinal=placement.scope_ordinal
LEFT JOIN temp.selected_resolution_mounts AS mount
  ON mount.storage_language='rust' AND mount.persisted_relative_path=placement.rel_path
WHERE root.summary_id=?1 AND scopes.resolution_scope IS NOT NULL
ORDER BY units.unit_key, placement.module_path, placement.rel_path,
         scopes.resolution_scope, placement.member_ordinal";
pub(super) const MODULE_PLACEMENTS: &str = "SELECT summary_id, container_path, placement_blob
     FROM selected_rust_container_placements
     WHERE placement_blob=?1 AND container_path=?2";
// Unchanged imports retain their exact indexed binder lookup. When the
// inventory proved a name-only change, the selected blob owns both names;
// the persisted row supplies only the already-proved module/crate route.
pub(super) const NAMED: &str =
    "SELECT route.target_unit_key, route.target_module_path, route.target_name
 FROM selected_rust_unit_summaries AS unit
 -- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=unit.summary_id AND member.blob_id=?3
 CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route
  ON route.summary_id=unit.summary_id AND route.member_ordinal=member.member_ordinal
 WHERE ?7=?3 AND unit.summary_id=?1 AND route.module_path=?2
  AND route.binder_scope=?4 AND route.bound_name=?5 AND route.namespace=?6
 UNION ALL
 SELECT route.target_unit_key, route.target_module_path, selected.imported_name
 FROM selected_rust_unit_summaries AS unit
 -- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=unit.summary_id AND member.blob_id=?3
 CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route
  ON route.summary_id=unit.summary_id AND route.member_ordinal=member.member_ordinal
 CROSS JOIN source_rust_import_targets AS selected
  ON selected.blob_id=?7 AND selected.ordinal=route.route_ordinal
 WHERE ?7<>?3 AND unit.summary_id=?1 AND route.module_path=?2
  AND route.binder_scope=?4 AND route.namespace=?6 AND selected.bound_name=?5";
// The name a single-segment `use` spells at its root. `use serde as s;` and
// `use serde::{self as s};` state no module segment, so the import's target
// name is the root itself and an alias renames only the binding. The import
// fact carries both, which is what makes the root recoverable when the route
// is empty.
pub(super) const IMPORT_ROOT_NAME: &str = "SELECT source.imported_name
 FROM source_rust_import_targets AS source
 WHERE source.blob_id=?1 AND source.native_scope=?2 AND source.bound_name=?3
  AND source.is_glob=0 AND source.is_extern_crate=0 AND source.imported_name IS NOT NULL
  AND NOT EXISTS(SELECT 1 FROM source_rust_import_module_segments AS segment
                 WHERE segment.blob_id=source.blob_id
                   AND segment.import_ordinal=source.ordinal)";
pub(super) const GLOBS: &str = "SELECT route.target_unit_key, route.target_module_path,
 json((SELECT json_group_array(segment ORDER BY ordinal) FROM source_rust_import_module_segments
  WHERE blob_id=member.blob_id AND import_ordinal=route.route_ordinal))
 FROM selected_rust_unit_summaries AS unit
 -- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=unit.summary_id AND member.blob_id=?3
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS route
  ON route.summary_id=unit.summary_id AND route.member_ordinal=member.member_ordinal
 WHERE unit.summary_id=?1 AND route.module_path=?2 AND route.binder_scope=?4";
/// Whether an active explicit named import in the same owner shadows a glob
/// demand in namespace `?6` for name `?7`.
///
/// Matches `cr_binding_import_releases_namespace`: an active `extern crate` or
/// grouped `self` import (`use dep::{self as Alias};`) shadows only `type`; an
/// active ordinary `use` shadows `?6` if it binds `?6`, binds no namespace at
/// all (unresolved explicit import shadows globs in all namespaces), or -- for
/// an indexed glob (`?8=1`) with no name-only overlay rename -- did not admit
/// any `glob` binding alternative in `?6` (for example while its own target
/// inventory in `?6` is still open). For module-scope globs (`?5=1`), checks
/// every member placed in the module so `include!()` files do not split
/// shadowing, and reads `bound_name` from each member's selected blob (or `?9`
/// for local scopes) so a name-only overlay rename does not shadow the old
/// alias.
pub(super) const GLOB_SHADOWED_BY_EXPLICIT_IMPORT: &str =
    "WITH explicit_imports(member_ordinal, import_id, route_ordinal, is_extern_crate, imported_name, renamed_overlay) AS (
 SELECT member.member_ordinal, named.source_import_id, named.ordinal, named.is_extern_crate,
        named.imported_name,
        CASE WHEN CASE WHEN member.blob_id=?3 THEN ?9 ELSE COALESCE(
         (SELECT mount.blob_id FROM temp.selected_resolution_mounts AS mount
          WHERE mount.storage_language='rust'
           AND mount.persisted_relative_path=member.rel_path),
         member.blob_id
        ) END<>member.blob_id THEN 1 ELSE 0 END
 FROM temp.rust_unit_summary_placements AS placement
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
 CROSS JOIN source_rust_module_scopes AS scope
  ON scope.blob_id=member.blob_id AND scope.ordinal=placement.scope_ordinal
 CROSS JOIN source_rust_import_targets AS named
  ON named.blob_id=member.blob_id AND named.native_scope=scope.resolution_scope
 AND named.is_glob=0
 CROSS JOIN source_rust_import_targets AS selected
  ON selected.blob_id=CASE WHEN member.blob_id=?3 THEN ?9 ELSE COALESCE(
   (SELECT mount.blob_id FROM temp.selected_resolution_mounts AS mount
    WHERE mount.storage_language='rust'
     AND mount.persisted_relative_path=member.rel_path),
   member.blob_id
  ) END
 AND selected.ordinal=named.ordinal AND selected.is_glob=0 AND selected.bound_name=?7
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS ctx
  ON ctx.summary_id=placement.summary_id
 WHERE ?5=1 AND placement.summary_id=?1 AND placement.module_path=?2
  AND placement.scope_ordinal IS NOT NULL AND scope.resolution_scope IS NOT NULL
  AND cr_cfg(named.cfg_condition, json(ctx.cfg_atoms))=1
 UNION ALL
 SELECT member.member_ordinal, named.source_import_id, named.ordinal, named.is_extern_crate,
        named.imported_name, CASE WHEN ?9<>?3 THEN 1 ELSE 0 END
 FROM main.resolution_unit_summary_members AS member
 CROSS JOIN source_rust_import_targets AS named
  ON named.blob_id=member.blob_id AND named.native_scope=?4 AND named.is_glob=0
 CROSS JOIN source_rust_import_targets AS selected
  ON selected.blob_id=?9 AND selected.ordinal=named.ordinal AND selected.is_glob=0
 AND selected.bound_name=?7
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS ctx
  ON ctx.summary_id=member.summary_id
 WHERE ?5=0 AND member.summary_id=?1 AND member.blob_id=?3
  AND cr_cfg(named.cfg_condition, json(ctx.cfg_atoms))=1
), glob_admitted(admitted) AS (
 SELECT CASE WHEN ?5=1 THEN EXISTS(
  SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS owner
   INDEXED BY rust_summary_module_owner
  CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS alt
   INDEXED BY rust_summary_alternatives_owner
   ON alt.summary_id=owner.summary_id AND alt.owner_handle=owner.owner_handle
  WHERE owner.summary_id=?1 AND owner.module_path=?2 AND owner.kind='module'
   AND alt.namespace=?6 AND alt.name=?7 AND alt.origin='glob'
 ) ELSE EXISTS(
  SELECT 1 FROM main.resolution_unit_summary_members AS member
  CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
   INDEXED BY rust_summary_local_owner
   ON owner.summary_id=member.summary_id AND owner.module_path=?2
  AND owner.member_ordinal=member.member_ordinal AND owner.native_scope=?4
  AND owner.kind='local'
  CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS alt
   INDEXED BY rust_summary_alternatives_owner
   ON alt.summary_id=owner.summary_id AND alt.owner_handle=owner.owner_handle
  WHERE member.summary_id=?1 AND member.blob_id=?3
   AND alt.namespace=?6 AND alt.name=?7 AND alt.origin='glob'
 ) END
)
SELECT EXISTS(
 SELECT 1 FROM explicit_imports AS named
 WHERE ((named.is_extern_crate=1 OR named.imported_name='self') AND ?6='type')
  OR (named.is_extern_crate=0 AND COALESCE(named.imported_name, '')<>'self' AND (
   EXISTS(
    SELECT 1 FROM main.rust_resolution_unit_summary_import_routes AS same_ns
     INDEXED BY rust_resolution_unit_summary_import_routes_site
    WHERE same_ns.summary_id=?1 AND same_ns.member_ordinal=named.member_ordinal
     AND same_ns.import_id=named.import_id AND same_ns.route_ordinal=named.route_ordinal
     AND same_ns.module_path=?2 AND same_ns.namespace=?6
   )
   OR NOT EXISTS(
    SELECT 1 FROM main.rust_resolution_unit_summary_import_routes AS other_ns
     INDEXED BY rust_resolution_unit_summary_import_routes_site
    WHERE other_ns.summary_id=?1 AND other_ns.member_ordinal=named.member_ordinal
     AND other_ns.import_id=named.import_id AND other_ns.route_ordinal=named.route_ordinal
     AND other_ns.module_path=?2 AND other_ns.namespace<>?6
   )
   OR (?8=1 AND named.renamed_overlay=0 AND NOT (SELECT admitted FROM glob_admitted))
  ))
)";
pub(super) const SCOPES: &str = include_str!("rust_crate_point_scopes.sql");
/// The validity rule of one target unit, for the key `keys.unit_key`, at the
/// requester `owner`'s revision. It restates `selected_rust_unit_summaries`
/// (revisioned_workspace_views.sql) for one key, so a point query can seek each
/// target by primary key. The view is DDL and keeps its own copy: change the two
/// together. Both composed queries (`DEPENDENCY`, `REFERENCE_NAMES_WORKSPACE_CRATE`)
/// use this block, and each binds `target` and `target_context` from it.
///
/// `derivation_identity_param` is the caller's placeholder for
/// [`rust_unit_summary_derivation_identity`], bound at the call site so the
/// reader tracks a version bump instead of repeating the literal.
pub(super) fn target_unit_joins(derivation_identity_param: &str) -> String {
    format!(
        "CROSS JOIN main.resolution_unit_summary_versions AS target_version
 ON target_version.workspace_id=owner.workspace_id AND target_version.lang=owner.lang
AND target_version.generation=owner.generation AND target_version.unit_key=keys.unit_key
AND target_version.valid_from<=owner.revision
AND (target_version.valid_until IS NULL OR owner.revision<target_version.valid_until)
CROSS JOIN main.resolution_unit_summaries AS target_summary
 ON target_summary.summary_id=target_version.summary_id
AND target_summary.publication_state='complete' AND target_summary.derivation_identity={derivation_identity_param}
CROSS JOIN main.resolution_producer_epochs AS epoch
 ON epoch.lang=target_version.lang AND epoch.producer_epoch=target_summary.producer_epoch
CROSS JOIN main.rust_resolution_unit_summary_contexts AS target_context
 ON target_context.summary_id=target_summary.summary_id
CROSS JOIN main.rust_resolution_unit_summary_versions AS target
 ON target.workspace_id=target_version.workspace_id AND target.lang=target_version.lang
AND target.generation=target_version.generation AND target.unit_key=target_version.unit_key
AND target.valid_from=target_version.valid_from AND {integrity}",
        integrity = super::super::rust_crates::derivation::selected_publication_rows_sql!(@integrity
            "target", "target_version", "target_summary", "keys.unit_key"
        )
    )
}

/// The point dependency query: the owner's dependency keys under an extern name,
/// then each target's summary. The owner and key CTEs live in
/// rust_crate_point_dependency.sql.
/// Seek the dependency row by owner and key, then subtract admitted keys as a
/// set so SQLite need not build automatic indexes on either key set.
#[doc(hidden)]
pub static DEPENDENCY: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "{}, admitted AS MATERIALIZED (
         SELECT keys.unit_key,target.summary_id FROM owner CROSS JOIN dependency_keys AS keys
         {}
         ), unavailable AS (
         SELECT keys.unit_key FROM owner CROSS JOIN dependency_keys AS keys
         CROSS JOIN main.resolution_unit_summary_dependencies AS dependency
          ON dependency.summary_id=owner.summary_id AND dependency.dependency_unit_key=keys.unit_key
         WHERE dependency.boundary='workspace'
         EXCEPT SELECT unit_key FROM admitted
         ) SELECT summary_id,NULL FROM admitted
         UNION ALL
         SELECT NULL,unit_key FROM unavailable",
        include_str!("rust_crate_point_dependency.sql"),
        target_unit_joins("?3")
    )
});

/// Outcome of point dependency admission for one `(owner, extern_name)` pair.
pub(super) struct SelectedDependencySummaries {
    pub(super) targets: Vec<i64>,
    pub(super) unavailable_local: Vec<Vec<u8>>,
}

/// Admission returns every indexed target and every unavailable local key.
/// A dropped or legitimately unavailable publication cannot turn a local
/// workspace dependency into an external import, including when another target
/// under the same spelling was admitted. This is the existing point query, with
/// no extra integrity query on intact requests.
pub(super) fn selected_dependency_summaries(
    conn: &rusqlite::Connection,
    owner: i64,
    name: &str,
) -> Result<SelectedDependencySummaries> {
    let mut statement = conn.prepare_cached(DEPENDENCY.as_str())?;
    let mut rows = statement.query(params![
        owner,
        name,
        super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
    ])?;
    let mut targets = Vec::new();
    let mut unavailable_local = Vec::new();
    while let Some(row) = rows.next()? {
        match (
            row.get::<_, Option<i64>>(0)?,
            row.get::<_, Option<Vec<u8>>>(1)?,
        ) {
            (Some(summary), None) => targets.push(summary),
            (None, Some(key)) => unavailable_local.push(key),
            other => unreachable!(
                "dependency admission returns one target or unavailable local key: {other:?}"
            ),
        }
    }
    Ok(SelectedDependencySummaries {
        targets,
        unavailable_local,
    })
}

/// A local workspace dependency has no admissible selected publication (either
/// legitimately unavailable, such as an escaping target root, or a damaged
/// crosswalk/publication). Keep the route incomplete and never treat it as an
/// external import boundary.
pub(super) fn unavailable_local_dependency(
    identities: &SelectedContextIdentities,
    name: &str,
    keys: &[Vec<u8>],
) -> ResolutionCompletion {
    let mut units: Vec<String> = keys
        .iter()
        .map(|key| key.iter().map(|b| format!("{b:02x}")).collect())
        .collect();
    units.sort_unstable();
    units.dedup();
    let evidence = serde_json::json!({
        "evidence": [{
            "reason": "UnavailableLocalDependency",
            "name": name,
            "units": units,
        }]
    })
    .to_string();
    let mut digest = CanonicalHasher::new(b"bifrost-rust-unavailable-local-dependency:v1");
    digest.field("evidence", evidence.as_bytes());
    ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
        identities.named_unaudited_semantic(
            digest.finish(),
            brokk_bifrost_store_api::resolution::FrozenLabel::ResolutionInputUnavailable,
            &evidence,
        ),
    )])
}

pub(super) const PARENT: &str = "SELECT CASE container.parent_container_path WHEN '' THEN 'crate' ELSE container.parent_container_path END
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.resolution_unit_summary_containers AS container
  ON container.summary_id=unit.summary_id AND container.container_path=?2
 AND container.container_path<>''
 CROSS JOIN main.rust_resolution_unit_summary_container_attributes AS attributes
  ON attributes.summary_id=container.summary_id AND attributes.container_path=container.container_path
 AND attributes.kind='module'
 CROSS JOIN main.resolution_unit_summary_placements AS placement
  ON placement.summary_id=container.summary_id AND placement.container_path=container.container_path
 WHERE unit.summary_id=?1
 LIMIT 1";

pub(super) fn macro_gated_unmounted_file_details(
    conn: &rusqlite::Connection,
    relative_path: &str,
) -> Result<Vec<String>> {
    conn.prepare_cached(MACRO_GATED_UNMOUNTED_FILE)?
        .query_map([relative_path], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub(super) fn inactive_cfg_unmounted_file_details(
    conn: &rusqlite::Connection,
    relative_path: &str,
) -> Result<Vec<String>> {
    conn.prepare_cached(INACTIVE_CFG_UNMOUNTED_FILE)?
        .query_map([relative_path], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub(super) fn macro_gated_route_boundary(
    conn: &rusqlite::Connection,
    coordinates: &std::cell::RefCell<super::rust_reason_identity::BlobCoordinates>,
    identities: &SelectedContextIdentities,
    details: &[String],
) -> Result<ResolutionCompletion> {
    let reasons = details
        .iter()
        .map(|detail| {
            let mut digest = CanonicalHasher::new(b"bifrost-rust-unsupported-macro-route:v1");
            digest.field(
                "evidence",
                normalize_reason_detail_for_identity(conn, coordinates, detail)?.as_bytes(),
            );
            Ok(ResolutionIncompleteReason::UnsupportedSemantic(
                identities.named_unaudited_semantic(
                    digest.finish(),
                    brokk_bifrost_store_api::resolution::FrozenLabel::UnsupportedMacroGeneratedModule,
                    detail,
                ),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ResolutionCompletion::incomplete(reasons))
}

/// The summary of a route target's unit, or `None` when this selection holds
/// no summary for that unit. The caller decides what the absence means.
pub(super) fn selected_crate_summary(
    conn: &rusqlite::Connection,
    unit_key: &[u8],
) -> Result<Option<i64>> {
    conn.prepare_cached(CRATE)?
        .query_row([unit_key], |row| row.get(0))
        .optional()
        .map_err(Into::into)
}

/// A route target whose unit has no selected summary. A replaced blob
/// withdraws every summary that lists it until a reconcile derives the unit
/// again (`WITHDRAW_VERSIONS_OF_REPLACED_BLOB_SQL`), so this selection cannot
/// answer through that target. The route is an open boundary, not an absent
/// name, so it stays incomplete.
pub(super) fn unselected_target_boundary(
    identities: &SelectedContextIdentities,
    unit_key: &[u8],
) -> ResolutionCompletion {
    let mut digest = CanonicalHasher::new(b"bifrost-rust-unselected-route-target:v1");
    digest.field("unit_key", unit_key);
    ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
        identities.named_semantic(
            digest.finish(),
            "UnselectedRustRouteTarget",
            crate::analyzer::resolution::ReasonDeterminism::Request {
                cause: "the unit has no selected summary until a reconcile derives it again",
            },
            &format!("{unit_key:?}"),
        ),
    )])
}

pub(super) fn inactive_cfg_route_boundary(
    identities: &SelectedContextIdentities,
    details: &[String],
) -> ResolutionCompletion {
    ResolutionCompletion::incomplete(details.iter().map(|detail| {
        let mut digest = CanonicalHasher::new(b"bifrost-rust-inactive-cfg-route:v1");
        digest.field("evidence", detail.as_bytes());
        ResolutionIncompleteReason::UnsupportedSemantic(identities.named_unaudited_semantic(
            digest.finish(),
            brokk_bifrost_store_api::resolution::FrozenLabel::InactiveCfgPlacement,
            detail,
        ))
    }))
}

pub(super) fn generated_item_surface_boundary(
    ready: &ReadySelectedResolution<'_, '_>,
    targets: &[SemanticId],
) -> Result<ResolutionCompletion> {
    let identities = &ready.context_identities;
    let origin = crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface,
        ),
    );
    let mut details = Vec::new();
    for semantic in targets {
        let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
            continue;
        };
        if persisted_gap_frontier(ready, ordinal, key)?.map(|(origin, _)| origin) != Some(origin) {
            continue;
        }
        // Preserve the internal reason key and multiplicity. Only the
        // evidence registered for public presentation uses the projection.
        let internal_key = serde_json::json!({"evidence": [{
            "reason": "GeneratedItemSurface", "semantic": semantic.to_string(),
        }]})
        .to_string();
        // Keep source provenance private until the shared public renderer
        // can consult the call scan's admitted selected-OID source view.
        let mut evidence = serde_json::json!({
            "reason": "GeneratedItemSurface",
            "semantic": "GeneratedItemSurface",
        });
        if let Some((ordinal, site)) =
            super::native_units::selected_public_diagnostic_site_key(ready, *semantic)?
        {
            let mount = ready
                .inventory
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
            evidence["member_blob"] = serde_json::json!(mount.blob_id());
            evidence["rel_path"] = serde_json::json!(mount.persisted_relative_path());
            evidence["declaration_site"] = serde_json::json!(site);
        }
        details.push((
            internal_key,
            serde_json::json!({"evidence": [evidence]}).to_string(),
        ));
    }
    details.sort_unstable();
    details.dedup();
    if details.is_empty() {
        return Ok(ResolutionCompletion::Complete);
    }
    Ok(ResolutionCompletion::incomplete(details.iter().map(
        |(internal_key, detail)| {
            let mut digest = CanonicalHasher::new(b"bifrost-rust-generated-item-surface:v1");
            digest.field("evidence", internal_key.as_bytes());
            ResolutionIncompleteReason::UnsupportedSemantic(identities.named_unaudited_semantic(
                digest.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::GeneratedItemSurface,
                detail,
            ))
        },
    )))
}

/// The source declaration whose persisted attribute facts leave its generated
/// surface open. This covers a same-file qualified prefix whose route has no
/// semantic target to pass to `generated_item_surface_boundary`.
pub(super) fn generated_surface_prefix_boundary(
    conn: &rusqlite::Connection,
    coordinates: &std::cell::RefCell<super::rust_reason_identity::BlobCoordinates>,
    identities: &SelectedContextIdentities,
    modules: &[Module],
    prefix_mount: Option<u32>,
    spelling: Option<&str>,
    route: &[ResolutionLookupSemanticRecipe],
) -> Result<ResolutionCompletion> {
    let Some(spelling) = spelling else {
        return Ok(ResolutionCompletion::Complete);
    };
    let mut detail = if let Some(prefix_mount) = prefix_mount {
        conn.prepare_cached(GENERATED_SURFACE_PREFIX)?
            .query_row(rusqlite::params![prefix_mount, spelling], |row| {
                row.get::<_, String>(0)
            })
            .optional()?
    } else {
        None
    };
    if detail.is_none()
        && let Some(prefix_mount) = prefix_mount
    {
        detail = conn
            .prepare_cached(GENERATED_SURFACE_MODULE_PREFIX)?
            .query_row(rusqlite::params![prefix_mount, spelling], |row| {
                row.get::<_, String>(0)
            })
            .optional()?;
    }
    if detail.is_none()
        && let Some(prefix_mount) = prefix_mount
    {
        detail = conn
            .prepare_cached(GENERATED_SURFACE_MODULE_DECLARATION_PREFIX)?
            .query_row(rusqlite::params![prefix_mount, spelling], |row| {
                row.get::<_, String>(0)
            })
            .optional()?;
    }
    if detail.is_none() {
        for name in std::iter::once(spelling).chain(route.iter().map(|segment| segment.spelling()))
        {
            if is_module_anchor(name) {
                continue;
            }
            if let Some(prefix_mount) = prefix_mount {
                detail = conn
                    .prepare_cached(GENERATED_SURFACE_MODULE_PREFIX)?
                    .query_row(rusqlite::params![prefix_mount, name], |row| {
                        row.get::<_, String>(0)
                    })
                    .optional()?;
            }
            if detail.is_none()
                && let Some(prefix_mount) = prefix_mount
            {
                detail = conn
                    .prepare_cached(GENERATED_SURFACE_MODULE_DECLARATION_PREFIX)?
                    .query_row(rusqlite::params![prefix_mount, name], |row| {
                        row.get::<_, String>(0)
                    })
                    .optional()?;
            }
            if detail.is_none() {
                for module in modules {
                    detail = conn
                        .prepare_cached(GENERATED_SURFACE_SOURCE_MODULE_PREFIX)?
                        .query_row(
                            rusqlite::params![module.blob, name, module.rel_path],
                            |row| row.get::<_, String>(0),
                        )
                        .optional()?;
                    if detail.is_some() {
                        break;
                    }
                }
            }
            if detail.is_some() {
                break;
            }
        }
    }
    let Some(detail) = detail else {
        return Ok(ResolutionCompletion::Complete);
    };
    let mut digest = CanonicalHasher::new(b"bifrost-rust-generated-item-surface:v1");
    digest.field(
        "evidence",
        normalize_reason_detail_for_identity(conn, coordinates, &detail)?.as_bytes(),
    );
    Ok(ResolutionCompletion::incomplete([
        ResolutionIncompleteReason::UnsupportedSemantic(identities.named_unaudited_semantic(
            digest.finish(),
            brokk_bifrost_store_api::resolution::FrozenLabel::GeneratedItemSurface,
            &detail,
        )),
    ]))
}
/// The selected import targets for a module prefix. The selected blob supplies
/// the bound name; the persisted import row supplies its already-proved route.
pub(super) const IMPORT_MODULE_PREFIX_STARTS: &str = concat!(
    "WITH binding(target_crate_key, target_module_path, target_name) AS (",
    " SELECT imports.target_unit_key, imports.target_module_path, imports.target_name",
    " FROM selected_rust_unit_summaries AS unit CROSS JOIN main.resolution_unit_summary_members AS member ON member.summary_id=unit.summary_id AND member.blob_id=?3 CROSS JOIN main.rust_resolution_unit_summary_import_routes AS imports ON imports.summary_id=unit.summary_id AND imports.member_ordinal=member.member_ordinal",
    " WHERE ?7=?3 AND unit.summary_id=?1 AND imports.module_path=?2",
    " AND imports.binder_scope=?4 AND imports.bound_name=?5 AND imports.namespace=?6",
    " UNION ALL",
    " SELECT imports.target_unit_key, imports.target_module_path, selected.imported_name",
    " FROM selected_rust_unit_summaries AS unit CROSS JOIN main.resolution_unit_summary_members AS member ON member.summary_id=unit.summary_id AND member.blob_id=?3 CROSS JOIN main.rust_resolution_unit_summary_import_routes AS imports ON imports.summary_id=unit.summary_id AND imports.member_ordinal=member.member_ordinal",
    " CROSS JOIN source_rust_import_targets AS selected",
    " ON selected.blob_id=?7 AND selected.ordinal=imports.route_ordinal",
    " WHERE ?7<>?3 AND unit.summary_id=?1 AND imports.module_path=?2",
    " AND imports.binder_scope=?4 AND imports.namespace=?6 AND selected.bound_name=?5",
    ")",
    " SELECT DISTINCT target.summary_id, binding.target_module_path, binding.target_name",
    " FROM binding",
    " CROSS JOIN selected_rust_unit_summaries AS target ON target.unit_key=binding.target_crate_key"
);

const MACRO_GATED_UNMOUNTED_FILE: &str = "WITH RECURSIVE ancestors(path) AS (
 SELECT ?1
 UNION ALL SELECT cr_parent(path) FROM ancestors WHERE path NOT IN ('', '.')
)
SELECT DISTINCT json_object('evidence', json_array(json_object(
 'reason', 'UnsupportedMacroGeneratedModule',
 'member_blob', route.blob_id,
 'invocation_occurrence', gate.invocation_occurrence_id,
 'macro', invocation.macro_name,
 'replay_covered', json('false'),
 'route_subject', gap.subject)))
FROM ancestors
CROSS JOIN selected_rust_unit_summaries AS selected
CROSS JOIN temp.rust_unit_summary_placements AS parent ON parent.summary_id=selected.summary_id
CROSS JOIN main.resolution_unit_summary_members AS member ON member.summary_id=parent.summary_id AND member.member_ordinal=parent.member_ordinal
CROSS JOIN source_rust_module_routes AS route ON route.blob_id=member.blob_id
CROSS JOIN source_rust_module_declarations AS declaration
 ON declaration.blob_id=route.blob_id AND declaration.declaration_id=route.declaration_id
CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap ON gap.summary_id=parent.summary_id
 AND gap.gap_kind='unknown_activation'
 AND gap.subject=parent.module_path || '::' || declaration.module_name
 AND EXISTS(SELECT 1 FROM json_each(CASE WHEN json_type(gap.detail,'$.evidence') IS 'array' AND json_array_length(gap.detail,'$.evidence')>0
  THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
  WHERE CASE WHEN evidence.type IS 'object' THEN json_extract(evidence.value,'$.binder_scope') IS NULL ELSE 1 END)
CROSS JOIN source_rust_module_route_gates AS gate
 ON gate.blob_id=route.blob_id AND gate.route_ordinal=route.ordinal
CROSS JOIN source_rust_macro_invocations AS invocation
 ON invocation.blob_id=gate.blob_id AND invocation.occurrence_id=gate.invocation_occurrence_id
WHERE ancestors.path=cr_join(cr_parent(member.rel_path), declaration.module_name)";

// Placement gaps carry top-level path and activation keys (unlike export-derived gaps).
// This projects diagnostic evidence, one entry per inactive route of the path. Whether a
// file is compiled is decided once, by `file_activity` (rust_file_activity.sql); the first
// inactive route of each chain is the only one with a gap row, so a descendant of an inactive
// module has no evidence here.
const INACTIVE_CFG_UNMOUNTED_FILE: &str =
    "SELECT DISTINCT json_object('evidence', json_array(json_object(
 'reason', 'InactiveCfgPlacement',
 'rel_path', json_extract(gap.detail, '$.path'),
 'route_subject', gap.subject,
 'activation', json_extract(gap.detail, '$.activation'))))
FROM selected_rust_unit_summaries AS selected
CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap ON gap.summary_id=selected.summary_id
WHERE gap.gap_kind='inactive_placement'
 AND json_extract(gap.detail, '$.path')=?1
 AND json_extract(gap.detail, '$.activation')=0
ORDER BY gap.subject";

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const MACRO_GATED_UNMOUNTED_FILE_SQL_FOR_TEST: &str = MACRO_GATED_UNMOUNTED_FILE;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const INACTIVE_CFG_UNMOUNTED_FILE_SQL_FOR_TEST: &str = INACTIVE_CFG_UNMOUNTED_FILE;
/// Source gap conditions from module-level derive helpers (origin ?1),
/// built-in derives (origin ?3), and proven inactive macro inputs or
/// file-backed modules (origin ?4 for modules). A NULL name is a cfg proof.
///
/// `?2` is a JSON array of `[mount_ordinal, reason]` pairs. Concrete reasons
/// seek the gap PK. A null reason enumerates candidates from the mount's
/// partial frontier indexes or the gap PK prefix for modules. Each pair
/// contributes independently, including repeated and mixed pairs.
pub(in crate::analyzer::store) const ACTIVE_PLACED_MODULES: &str =
    include_str!("rust_active_placed_modules.sql");
pub(in crate::analyzer::store) const PLACEMENT_TERMINAL_NODE: &str =
    "SELECT requested.value->>0, requested.value->>1, node.local_key
     FROM json_each(?1) AS requested
     CROSS JOIN main.resolution_node_catalog AS node
       ON node.blob_id=requested.value->>2 AND node.identity_digest=unhex(requested.value->>3)
     ORDER BY requested.key";

pub(in crate::analyzer::store) const DERIVE_HELPER_CONDITIONS: &str = "WITH mount_ctx(mount_ordinal, summary_id, cfg_atoms) AS MATERIALIZED (
 -- The selected memberships of each whole-mount (NULL reason) pair and their
 -- cfg atoms, computed once per statement. The macro-input arm below tests
 -- them for every input row of the mount; a correlated subquery per input row
 -- re-scanned every selected summary (#16147). Keep the
 -- selected.summary_id + 0 seek into the member path index (#15437). Only
 -- mounts with a qualifying input row build memberships, as the correlated
 -- form did, so a batch of many mounts pays for the few that need them. A NULL
 -- cfg_atoms is a membership without a context.
 SELECT DISTINCT mount.mount_ordinal, selected.summary_id, json(context.cfg_atoms)
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN selected_workspace_file_versions AS file
  ON file.lang='rust' AND file.rel_path=mount.persisted_relative_path
 CROSS JOIN main.blobs AS blob
  ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
  AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
  AND blob.id=mount.blob_id
 CROSS JOIN selected_rust_unit_summaries AS selected
 CROSS JOIN main.resolution_unit_summary_members AS member
  INDEXED BY resolution_unit_summary_members_path
  ON member.rel_path=file.rel_path AND member.summary_id=(selected.summary_id + 0)
 CROSS JOIN temp.selected_unit_member_blobs AS attachment
  ON attachment.summary_id=+selected.summary_id
  AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
 LEFT JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=selected.summary_id
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NULL
  AND EXISTS (
   SELECT 1 FROM main.source_rust_macro_inputs AS input
    INDEXED BY source_rust_macro_inputs_conditional_frontier
   CROSS JOIN main.resolution_gap_reasons AS gap
    INDEXED BY resolution_gap_reasons_site
    ON gap.blob_id=input.blob_id AND gap.site=input.native_gap_site
   WHERE input.blob_id=mount.blob_id AND input.cfg_condition<>'always'
    AND input.native_gap_site IS NOT NULL))
SELECT mount.mount_ordinal, gap.reason,
 helper.value, placement.summary_id, placement.container_path
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN main.resolution_gap_reasons AS gap NOT INDEXED
  ON gap.blob_id=mount.blob_id AND gap.reason=reached.value->>1 AND gap.origin=?1
 CROSS JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=gap.blob_id AND bridge.source_site=gap.site
 CROSS JOIN main.source_rust_declaration_properties AS property
  ON property.blob_id=bridge.blob_id AND property.declaration_id=bridge.declaration_id
 AND property.derive_helper_attributes IS NOT NULL
 CROSS JOIN resolution_rust_declaration_authorities AS authority
  ON authority.blob_id=bridge.blob_id AND authority.semantic_key=bridge.source_site
 CROSS JOIN selected_rust_container_placements AS placement
  ON placement.mount_ordinal=mount.mount_ordinal
  AND placement.module_declaration IS authority.module_declaration
 CROSS JOIN json_each(property.derive_helper_attributes) AS helper
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NOT NULL AND property.nearest_declaration_boundary=0
 UNION ALL
SELECT mount.mount_ordinal, gap.reason,
 helper.value, placement.summary_id, placement.container_path
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN source_rust_declaration_properties AS property
  INDEXED BY source_rust_declaration_properties_derive_helpers
  ON property.blob_id=mount.blob_id AND property.derive_helper_attributes IS NOT NULL
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=property.blob_id AND bridge.declaration_id=property.declaration_id
 CROSS JOIN resolution_gap_reasons AS gap
  ON gap.blob_id=bridge.blob_id AND gap.site=bridge.source_site AND gap.origin=?1
 CROSS JOIN resolution_rust_declaration_authorities AS authority
  ON authority.blob_id=bridge.blob_id AND authority.semantic_key=bridge.source_site
 CROSS JOIN selected_rust_container_placements AS placement
  ON placement.mount_ordinal=mount.mount_ordinal
  AND placement.module_declaration IS authority.module_declaration
 CROSS JOIN json_each(property.derive_helper_attributes) AS helper
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NULL AND property.nearest_declaration_boundary=0
 UNION ALL
 -- A macro input in a proven-inactive source placement cannot add names or
 -- members. A NULL helper denotes this direct cfg proof, not a helper lookup.
 SELECT mount.mount_ordinal, gap.reason, NULL, 0, ''
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN main.resolution_gap_reasons AS gap NOT INDEXED
  ON gap.blob_id=mount.blob_id AND gap.reason=reached.value->>1
 CROSS JOIN main.source_rust_macro_inputs AS input
  INDEXED BY source_rust_macro_inputs_conditional_frontier
  ON input.blob_id=gap.blob_id AND input.native_gap_site=gap.site
 AND input.cfg_condition<>'always' AND input.native_gap_site IS NOT NULL
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NOT NULL
  AND CASE WHEN gap.reason=reached.value->>1 THEN EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN selected_rust_unit_summaries AS selected
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path AND member.summary_id=(selected.summary_id + 0)
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=+selected.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=input.blob_id)
  AND NOT EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN selected_rust_unit_summaries AS selected
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path AND member.summary_id=(selected.summary_id + 0)
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=+selected.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   LEFT JOIN main.rust_resolution_unit_summary_contexts AS context
    ON context.summary_id=selected.summary_id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=input.blob_id
    AND CASE WHEN context.summary_id IS NULL THEN -1
             ELSE cr_cfg(input.cfg_condition,json(context.cfg_atoms)) END<>0) END
 UNION ALL
 SELECT mount.mount_ordinal, gap.reason, NULL, 0, ''
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN main.source_rust_macro_inputs AS input
  INDEXED BY source_rust_macro_inputs_conditional_frontier
  ON input.blob_id=mount.blob_id AND input.cfg_condition<>'always'
  AND input.native_gap_site IS NOT NULL
 CROSS JOIN main.resolution_gap_reasons AS gap
  INDEXED BY resolution_gap_reasons_site
  ON gap.blob_id=input.blob_id AND gap.site=input.native_gap_site
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NULL
  AND EXISTS (SELECT 1 FROM mount_ctx AS x WHERE x.mount_ordinal=mount.mount_ordinal)
  AND NOT EXISTS (
   SELECT 1 FROM mount_ctx AS x WHERE x.mount_ordinal=mount.mount_ordinal
    AND CASE WHEN x.cfg_atoms IS NULL THEN -1
             ELSE cr_cfg(input.cfg_condition,x.cfg_atoms) END<>0)
 UNION ALL
 -- A file-backed module with an inactive cfg cannot place another file.
 -- Only the declaration's placement reason is eligible: malformed modules
 -- have a separate synthetic site with no declaration bridge. Require a
 -- selected membership and a false predicate in every membership; a missing
 -- context is unknown and must retain the boundary.
 -- The summary records configuration OIDs and the summary digest as UnitRead
 -- inputs (rust_unit_summaries::read_rows and context_publication). Selection
 -- fingerprints bind the revision and blob/producer identities. Inventory Drop
 -- clears request stage producers through CLEAR_REQUEST_SQL, including their
 -- closed reasons; retained macro frontiers also check selection/routing/scope
 -- digests before reuse. This proof never survives a changed selection.
 SELECT mount.mount_ordinal, gap.reason, NULL, 0, ''
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN main.resolution_gap_reasons AS gap NOT INDEXED
  ON gap.blob_id=mount.blob_id AND gap.origin=?4
  AND gap.reason=reached.value->>1
 CROSS JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=gap.blob_id AND bridge.source_site=gap.site
 CROSS JOIN main.source_rust_declaration_properties AS property
  ON property.blob_id=bridge.blob_id AND property.declaration_id=bridge.declaration_id
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NOT NULL
  AND CASE WHEN property.declaration_kind=5 THEN EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN selected_rust_unit_summaries AS selected
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path AND member.summary_id=(selected.summary_id + 0)
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=+selected.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=gap.blob_id)
  AND NOT EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN selected_rust_unit_summaries AS selected
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path AND member.summary_id=(selected.summary_id + 0)
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=+selected.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   LEFT JOIN main.rust_resolution_unit_summary_contexts AS context
    ON context.summary_id=selected.summary_id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=gap.blob_id
    AND CASE WHEN context.summary_id IS NULL THEN -1
             ELSE cr_cfg(property.cfg_condition,json(context.cfg_atoms)) END<>0) END
 UNION ALL
 SELECT mount.mount_ordinal, gap.reason, NULL, 0, ''
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 -- NOT INDEXED still permits a covering index on a WITHOUT ROWID table.
 CROSS JOIN main.resolution_gap_reasons AS gap
  INDEXED BY sqlite_autoindex_resolution_gap_reasons_1
  ON gap.blob_id=mount.blob_id AND gap.origin=?4
 CROSS JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=gap.blob_id AND bridge.source_site=gap.site
 CROSS JOIN main.source_rust_declaration_properties AS property
  ON property.blob_id=bridge.blob_id AND property.declaration_id=bridge.declaration_id
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NULL
  AND CASE WHEN property.declaration_kind=5 THEN EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN selected_rust_unit_summaries AS selected
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path AND member.summary_id=(selected.summary_id + 0)
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=+selected.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=gap.blob_id)
  AND NOT EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN selected_rust_unit_summaries AS selected
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path AND member.summary_id=(selected.summary_id + 0)
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=+selected.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   LEFT JOIN main.rust_resolution_unit_summary_contexts AS context
    ON context.summary_id=selected.summary_id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=gap.blob_id
    AND CASE WHEN context.summary_id IS NULL THEN -1
             ELSE cr_cfg(property.cfg_condition,json(context.cfg_atoms)) END<>0) END
 UNION ALL
 -- A declaration whose only generated surface is built-in derives keeps that
 -- surface gap (origin ?3) on its declaration site. Each derive name closes
 -- it like a helper name: absent from macro lookup, it is the prelude's
 -- built-in derive, which adds one impl of a reviewed trait and no name
 -- (#11325).
 SELECT mount.mount_ordinal, gap.reason,
 derive.value, placement.summary_id, placement.container_path
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN main.resolution_gap_reasons AS gap NOT INDEXED
  ON gap.blob_id=mount.blob_id AND gap.reason=reached.value->>1 AND gap.origin=?3
 CROSS JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=gap.blob_id AND bridge.source_site=gap.site
 CROSS JOIN main.source_rust_declaration_properties AS property
  ON property.blob_id=bridge.blob_id AND property.declaration_id=bridge.declaration_id
 AND property.builtin_derives IS NOT NULL
 CROSS JOIN resolution_rust_declaration_authorities AS authority
  ON authority.blob_id=bridge.blob_id AND authority.semantic_key=bridge.source_site
 CROSS JOIN selected_rust_container_placements AS placement
  ON placement.mount_ordinal=mount.mount_ordinal
  AND placement.module_declaration IS authority.module_declaration
 CROSS JOIN json_each(property.builtin_derives) AS derive
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NOT NULL AND property.nearest_declaration_boundary=0
 UNION ALL
 SELECT mount.mount_ordinal, gap.reason,
 derive.value, placement.summary_id, placement.container_path
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN source_rust_declaration_properties AS property
  INDEXED BY source_rust_declaration_properties_builtin_derives
  ON property.blob_id=mount.blob_id AND property.builtin_derives IS NOT NULL
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=property.blob_id AND bridge.declaration_id=property.declaration_id
 CROSS JOIN resolution_gap_reasons AS gap
  ON gap.blob_id=bridge.blob_id AND gap.site=bridge.source_site AND gap.origin=?3
 CROSS JOIN resolution_rust_declaration_authorities AS authority
  ON authority.blob_id=bridge.blob_id AND authority.semantic_key=bridge.source_site
 CROSS JOIN selected_rust_container_placements AS placement
  ON placement.mount_ordinal=mount.mount_ordinal
  AND placement.module_declaration IS authority.module_declaration
 CROSS JOIN json_each(property.builtin_derives) AS derive
 WHERE mount.storage_language='rust' AND reached.value->>1 IS NULL AND property.nearest_declaration_boundary=0
 ORDER BY 1, 2, 3, 4, 5";
pub(super) const EXTERNAL_BINDING: &str = concat!(
    include_str!("rust_crate_point_targets.sql"),
    include_str!("rust_crate_point_external.sql")
);
/// Whether a route step spells one of Rust's module anchors.
///
/// `crate`, `self` and `super` are keywords, so no declaration can carry one
/// of these spellings and a demand that does is always an anchor occurrence.
pub(super) fn is_module_anchor(spelling: &str) -> bool {
    matches!(spelling, "crate" | "self" | "super")
}

pub(super) const CONTAINER_DECLARATION: &str = "SELECT CASE parent.container_path WHEN '' THEN 'crate' ELSE parent.container_path END, declaration.module_name
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.resolution_unit_summary_placements AS child
  ON child.summary_id=unit.summary_id AND child.container_path=CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END
 CROSS JOIN main.resolution_unit_summary_containers AS container
  ON container.summary_id=child.summary_id AND container.container_path=child.container_path
 CROSS JOIN main.resolution_unit_summary_placements AS parent
  ON parent.summary_id=child.summary_id AND parent.container_path=container.parent_container_path
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=parent.summary_id AND member.member_ordinal=parent.member_ordinal
 CROSS JOIN source_rust_module_inventory AS declaration
  ON declaration.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal)
 AND declaration.parent_scope_ordinal=(SELECT dense.dense_id FROM temp.surface_dense AS dense WHERE dense.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal) AND dense.id_space=7 AND dense.surface_ordinal=parent.scope_surface_ordinal)
 WHERE unit.summary_id=?1
  AND CASE parent.container_path WHEN '' THEN 'crate' ELSE parent.container_path END || '::' || declaration.module_name=?2";
pub(super) const DEFINITION_MODULE: &str = "SELECT selected.summary_id, modules.module_path
 FROM source_native_declaration_bridges AS bridge
 CROSS JOIN source_declaration_units AS mapping
  ON mapping.blob_id=bridge.blob_id AND mapping.declaration_id=bridge.declaration_id
 CROSS JOIN code_units AS unit ON unit.blob_id=mapping.blob_id AND unit.unit_key=mapping.unit_key
 CROSS JOIN selected_rust_unit_summaries AS selected ON selected.summary_id=?3
 CROSS JOIN main.rust_unit_summary_containers AS modules
  ON modules.summary_id=selected.summary_id
 AND modules.module_path=?4 || '::' || unit.identifier
 WHERE bridge.blob_id=?1 AND bridge.source_site=?2";
/// The module a `mod` item names when the crate declared the item for a
/// cross-file passthrough invocation: `DEFINITION_MODULE` for a
/// `rust_crate_macro_items` row. `?1`/`?2` are the item's blob and declaration
/// replay's declaration, `?3`/`?4` the module that holds it, `?5` its name.
pub(super) const MACRO_ITEM_MODULE: &str = "SELECT unit.summary_id, modules.module_path
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=unit.summary_id AND (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal)=?1
 CROSS JOIN main.rust_resolution_unit_summary_generated_names AS item
  ON item.summary_id=unit.summary_id AND item.member_ordinal=member.member_ordinal
 CROSS JOIN main.rust_unit_summary_containers AS modules
  ON modules.summary_id=unit.summary_id
 AND modules.module_path=item.module_path || '::' || item.name
 WHERE unit.summary_id=?3 AND item.module_path=?4 AND item.namespace='type' AND item.name=?5
  AND item.declaration_id=?2 AND item.module_item=1";
/// The byte range of the name declaration replay recorded for one of its
/// declarations, in the host file's coordinates, and whether it declares a
/// module: `?1` is the blob, `?2` the declaration. A crate-declared macro
/// item's capsule definition is staged at exactly this range, except a
/// module's: a capsule mints no declaration for a `mod` in a token tree,
/// because the module route facts own it (`lower_macro_fragment`), so a module
/// item has no definition to stage.
pub(super) const MACRO_ITEM_NAME_RANGE: &str = "SELECT declaration.name_start_byte,
  declaration.name_end_byte, properties.declaration_kind IN (4, 5)
 FROM source_declarations AS declaration
 CROSS JOIN source_rust_declaration_properties AS properties
  ON properties.blob_id=declaration.blob_id AND properties.declaration_id=declaration.declaration_id
 WHERE declaration.blob_id=?1 AND declaration.declaration_id=?2";
/// The container of the module an item macro declares, as a crate row, in
/// module `?2` of summary `?1` under the name `?3` (`rust_crate_macro_items`,
/// `module_item`). A bare path prefix is looked up in its own module, and such
/// a module has no lexical binder there, so a prefix that names one starts its
/// route here.
pub(super) const NAMED_MACRO_MODULE: &str = "SELECT unit.summary_id, modules.module_path
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_generated_names AS item
  ON item.summary_id=unit.summary_id
 CROSS JOIN main.rust_unit_summary_containers AS modules
  ON modules.summary_id=unit.summary_id
 AND modules.module_path=item.module_path || '::' || item.name
 WHERE unit.summary_id=?1 AND item.module_path=?2
  AND item.namespace='type' AND item.name=?3 AND item.module_item=1";
/// Whether any selected crate declared an item for a cross-file passthrough
/// invocation. A request with none has no host to stage.
pub(super) const MACRO_ITEMS_PRESENT: &str = "SELECT 1
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_generated_names AS item
  ON item.summary_id=unit.summary_id
 LIMIT 1";
/// The files whose capsules define the crate-declared items
/// (`rust_crate_macro_items`) that the selected file `?1` spells: a name one of
/// its references looks up, or one of its routes (a `use` or a qualified
/// path) ends with. A request stages these before it resolves references in
/// `?1`, so the export lookup can reach the item's definition; a renamed
/// import in the file still spells the item's own name in its route.
pub(super) const MACRO_ITEM_HOSTS: &str = "WITH mount AS (
  SELECT blob_id FROM temp.selected_resolution_mounts
  WHERE storage_language='rust' AND persisted_relative_path=?1
), names(name) AS (
  SELECT identity.spelling FROM mount
  CROSS JOIN resolution_reference_lookup_identities AS reference ON reference.blob_id=mount.blob_id
  CROSS JOIN resolution_identities AS identity ON identity.id=reference.identity_id
  WHERE identity.spelling IS NOT NULL
  UNION
  SELECT segment.terminal_spelling FROM mount
  CROSS JOIN resolution_root_route_segments AS segment ON segment.blob_id=mount.blob_id
  WHERE segment.terminal_spelling IS NOT NULL
)
SELECT DISTINCT member.rel_path
 FROM names
 CROSS JOIN main.rust_resolution_unit_summary_generated_names AS item
  INDEXED BY rust_resolution_unit_summary_generated_names_name
  ON item.name=names.name
 CROSS JOIN selected_rust_unit_summaries AS unit ON unit.summary_id=item.summary_id
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=item.summary_id AND member.member_ordinal=item.member_ordinal";
// Point readers consume the published own-binding authority, with request-time projections.
#[doc(hidden)]
pub const PUBLISHED_EXPORT: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_macro_prelude.sql"),
    include_str!("rust_crate_published_targets.sql"),
    include_str!("rust_crate_point_export.sql"),
    " ORDER BY 1,2,3,4,5,6"
);
/// Qualified paths, named imports and globs consume this module's own
/// bindings. Crate-root fallback and macro-use are invocation-prelude rules;
/// visibility and declaration projection still use the shared publication SQL.
pub(super) const PUBLISHED_MODULE_EXPORT: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    ", targets(summary_id,module_path,name,followed) AS (
      SELECT ?1,?2,?4,0
      UNION
      SELECT unit.summary_id,alternative.target_module_path,alternative.target_name,1
      FROM published_alternatives alternative
      JOIN rust_resolution_unit_summary_binding_owners owner
        ON owner.summary_id=alternative.summary_id AND owner.owner_handle=alternative.owner_handle
       AND owner.module_path=?2
      JOIN selected_rust_unit_summaries unit ON unit.unit_key=alternative.target_unit_key
    )\n",
    include_str!("rust_crate_point_export.sql"),
    " ORDER BY 1,2,3,4,5,6"
);
/// Bare macro lookup consults this module's bindings and the macro-use prelude;
/// a crate-root export alone is not a textual binder in another module.
// Presence and endpoint readers share this exact scope projection.
// The literal macro keeps both SQL compositions as compile-time constants.
macro_rules! invocation_macro_targets {
    () => {
        r#"-- Bare invocations see their own module and the selected macro-use prelude.
-- A root re-export is not an additional child-module binding.
, targets(summary_id,module_path,name,followed) AS (
 SELECT ?1,?2,?4,0
 UNION
 SELECT endpoint.summary_id,alternative.target_module_path,alternative.target_name,1
 FROM published_alternatives alternative
 JOIN published_owners owner
   ON owner.summary_id=alternative.summary_id AND owner.owner_handle=alternative.owner_handle
  AND owner.module_path=?2
 LEFT JOIN selected_rust_unit_summaries endpoint ON endpoint.unit_key=alternative.target_unit_key
 UNION
 SELECT endpoint.summary_id,alternative.target_module_path,alternative.target_name,1
 FROM macro_prelude_owners AS provider
 CROSS JOIN rust_resolution_unit_summary_binding_alternatives AS alternative
  INDEXED BY rust_summary_alternatives_owner
  ON alternative.summary_id=provider.summary_id AND alternative.owner_handle=provider.owner_handle
  AND alternative.namespace='macro' AND alternative.name=?4 AND alternative.visibility='public'
 LEFT JOIN selected_rust_unit_summaries endpoint ON endpoint.unit_key=alternative.target_unit_key
)
"#
    };
}
pub(super) const INVOCATION_MACRO_BINDING: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_macro_prelude.sql"),
    invocation_macro_targets!(),
    "SELECT 1 FROM targets WHERE followed=1"
);
/// The endpoint projection uses exactly the same binding scope as presence.
pub(super) const INVOCATION_MACRO_EXPORT: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_macro_prelude.sql"),
    invocation_macro_targets!(),
    include_str!("rust_crate_point_export.sql"),
    " ORDER BY 1,2,3,4,5,6"
);
/// Own-module completeness for a published macro name (`?1=summary_id`,
/// `?2=module_path`, `?3=name`). An explicit complete binding certificate
/// overrides an open module owner, while an open glob or unclosed binding
/// returns false even when another branch supplied a known endpoint (#14620).
macro_rules! own_binding_complete_sql {
    ($namespace:literal) => {
        concat!(
            "SELECT COALESCE(certificate.complete, owner.closed)
 FROM selected_rust_unit_summaries unit
 JOIN main.rust_resolution_unit_summary_binding_owners owner
   INDEXED BY rust_summary_module_owner
   ON owner.summary_id=unit.summary_id AND owner.kind='module' AND owner.module_path=?2
 LEFT JOIN main.rust_resolution_unit_summary_binding_names certificate
   ON certificate.summary_id=owner.summary_id AND certificate.owner_handle=owner.owner_handle
  AND certificate.namespace=",
            $namespace,
            " AND certificate.name=?3
 WHERE unit.summary_id=?1"
        )
    };
}
pub(super) const PUBLISHED_MACRO_OWN_BINDING_COMPLETE: &str = own_binding_complete_sql!("'macro'");
/// Whether one module provably binds no name in one namespace
/// (`?1=summary_id`, `?2=module_path`, `?3=name`, `?4=namespace`). This is the
/// absence counterpart of the completeness helper above: the module owner or
/// its per-name certificate must be closed, and no binding alternative may
/// name it. `PUBLISHED_MACRO_OWN_BINDING_COMPLETE` alone cannot answer this,
/// because a name that resolves to a known binding is also complete. A glob
/// proof asks about type, value and macro bindings so no glob can supply a
/// name in another namespace.
pub(super) const PUBLISHED_OWN_BINDING_ABSENT: &str =
    "SELECT COALESCE(certificate.complete, owner.closed)=1
   AND NOT EXISTS (
     SELECT 1 FROM main.rust_resolution_unit_summary_binding_alternatives AS alternative
       INDEXED BY rust_summary_alternatives_owner
       WHERE alternative.summary_id=owner.summary_id
         AND alternative.owner_handle=owner.owner_handle
         AND alternative.namespace=?4 AND alternative.name=?3)
 FROM selected_rust_unit_summaries unit
 JOIN main.rust_resolution_unit_summary_binding_owners owner
   INDEXED BY rust_summary_module_owner
   ON owner.summary_id=unit.summary_id AND owner.kind='module' AND owner.module_path=?2
 LEFT JOIN main.rust_resolution_unit_summary_binding_names certificate
   ON certificate.summary_id=owner.summary_id AND certificate.owner_handle=owner.owner_handle
  AND certificate.namespace=?4 AND certificate.name=?3
 WHERE unit.summary_id=?1";
/// Block-local completeness for a named macro import (`?1=summary_id`,
/// `?2=module_path`, `?3=persisted_blob_id`, `?4=native_scope`, `?5=bound_name`).
/// Returns NULL when no matching local owner exists, 0 when any matching owner
/// is open for `?5`, and 1 only when every matching local owner certifies `?5`
/// complete (#14620).
pub(super) const PUBLISHED_MACRO_LOCAL_BINDING_COMPLETE: &str =
    "SELECT MIN(COALESCE(certificate.complete, owner.closed))
 FROM selected_rust_unit_summaries unit
 CROSS JOIN main.resolution_unit_summary_members member
   ON member.summary_id=unit.summary_id AND member.blob_id=?3
 CROSS JOIN main.rust_resolution_unit_summary_binding_owners owner
   INDEXED BY rust_summary_local_owner
   ON owner.summary_id=unit.summary_id AND owner.kind='local'
  AND owner.module_path=?2 AND owner.member_ordinal=member.member_ordinal
  AND owner.native_scope=?4
 LEFT JOIN main.rust_resolution_unit_summary_binding_names certificate
   ON certificate.summary_id=owner.summary_id AND certificate.owner_handle=owner.owner_handle
  AND certificate.namespace='macro' AND certificate.name=?5
 WHERE unit.summary_id=?1";
/// Whether every matching block-local owner is closed and every macro blocker
/// on `?5` comes strictly from the already-resolved indexed `std`/`core`/`alloc`
/// import path `?6` (`?1=summary_id`, `?2=module_path`, `?3=persisted_blob_id`,
/// `?4=native_scope`, `?5=bound_name`, `?6=import_path_json`). Used only when
/// `PUBLISHED_MACRO_LOCAL_BINDING_COMPLETE` is false solely because an indexed
/// `std`/`core`/`alloc` dependency prefix triggered `SOURCE_OPEN_SQL` (#15491).
pub(super) const PUBLISHED_MACRO_LOCAL_OWNER_UNBLOCKED: &str =
    "WITH matching_gap_evidence AS (
   SELECT evidence.value AS item
   FROM main.rust_resolution_unit_summary_gaps AS gap
   CROSS JOIN json_each(
     CASE WHEN json_type(gap.detail, '$.evidence') = 'array'
          THEN json_extract(gap.detail, '$.evidence')
          ELSE json_array(json(gap.detail)) END
   ) AS evidence
   WHERE gap.summary_id=?1
     AND gap.subject=?2 || '::' || ?5
     AND gap.gap_kind='open_export_inventory'
     AND json_extract(evidence.value, '$.member_blob')=?3
     AND json_extract(evidence.value, '$.binder_scope')=?4
     AND COALESCE(json_extract(evidence.value, '$.namespace'), 'macro')='macro'
 )
 SELECT MIN(owner.closed = 1 AND NOT EXISTS(
   SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers AS blocker
   WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
     AND blocker.namespace='macro' AND blocker.name IN ('', ?5)
     AND NOT (blocker.name=?5 AND blocker.reason='OpenBoundary' AND blocker.boundary='external_declared_unindexed')
 ) AND EXISTS(SELECT 1 FROM matching_gap_evidence)
   AND NOT EXISTS(
   SELECT 1 FROM matching_gap_evidence AS ev
   WHERE COALESCE(json_extract(ev.item, '$.reason'), '') <> 'OpenBoundary'
      OR COALESCE(json_extract(ev.item, '$.boundary'), '') <> 'external_declared_unindexed'
      OR json_type(ev.item, '$.import_paths') <> 'array'
      OR json_array_length(ev.item, '$.import_paths') = 0
      OR EXISTS(
        SELECT 1 FROM json_each(ev.item, '$.import_paths') AS import_path
        WHERE json(import_path.value) <> json(?6)
      )
 ))
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.resolution_unit_summary_members AS member
   ON member.summary_id=unit.summary_id AND member.blob_id=?3
 CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
   INDEXED BY rust_summary_local_owner
   ON owner.summary_id=unit.summary_id AND owner.kind='local'
  AND owner.module_path=?2 AND owner.member_ordinal=member.member_ordinal
  AND owner.native_scope=?4
 WHERE unit.summary_id=?1";
/// Completeness of the crate-root `#[macro_use] extern crate` prelude for one
/// macro name (`?1=summary_id`, `?2=name`). Any active or cfg-unknown
/// macro-use dependency that is unindexed, unplaced at its crate root, or open
/// for that macro name prevents certifying a bare invocation endpoint (#14620).
pub(super) const PUBLISHED_MACRO_PRELUDE_COMPLETE: &str = "SELECT NOT EXISTS(
 SELECT 1
 FROM selected_rust_unit_summaries AS requester
 CROSS JOIN temp.rust_unit_summary_placements AS placement
   ON placement.summary_id=requester.summary_id AND placement.module_path='crate'
 CROSS JOIN temp.selected_unit_member_blobs AS member
   ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
 CROSS JOIN source_rust_module_scopes AS scope
   ON scope.blob_id=member.blob_id AND scope.ordinal=placement.scope_ordinal
 CROSS JOIN source_rust_import_targets AS imported
   ON imported.blob_id=member.blob_id AND imported.native_scope=scope.resolution_scope
  AND imported.is_extern_crate=1 AND imported.is_macro_use=1
  AND imported.local_start IS NULL AND COALESCE(imported.owner_module,'')=''
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
   ON context.summary_id=requester.summary_id
 LEFT JOIN main.rust_unit_summary_dependency_names AS extern_name
   ON extern_name.summary_id=requester.summary_id AND extern_name.extern_name=imported.imported_name
 LEFT JOIN main.resolution_unit_summary_dependencies AS dependency
   ON dependency.summary_id=extern_name.summary_id
  AND dependency.dependency_ordinal=extern_name.dependency_ordinal
 LEFT JOIN selected_rust_unit_summaries AS provider
   ON provider.unit_key=dependency.dependency_unit_key
 LEFT JOIN main.rust_resolution_unit_summary_binding_owners AS provider_owner
   INDEXED BY rust_summary_module_owner
   ON provider_owner.summary_id=provider.summary_id
  AND provider_owner.kind='module' AND provider_owner.module_path='crate'
 LEFT JOIN main.rust_resolution_unit_summary_binding_names AS provider_certificate
   ON provider_certificate.summary_id=provider_owner.summary_id
  AND provider_certificate.owner_handle=provider_owner.owner_handle
  AND provider_certificate.namespace='macro' AND provider_certificate.name=?2
 WHERE requester.summary_id=?1
   AND cr_cfg(imported.cfg_condition, json(context.cfg_atoms)) IS NOT 0
   AND (
     cr_cfg(imported.cfg_condition, json(context.cfg_atoms)) IS NOT 1
     OR provider.summary_id IS NULL
     OR COALESCE(provider_certificate.complete, provider_owner.closed, 0)=0
     OR EXISTS(
       SELECT 1 FROM temp.selected_rust_unplaced_gaps AS gap
       WHERE gap.summary_id=provider.summary_id
         AND gap.subject='crate'
         AND gap.gap_kind='unplaced_module'
     )
   )
)";
pub(super) const PUBLISHED_ROOT_REEXPORT: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_macro_prelude.sql"),
    include_str!("rust_crate_published_targets.sql"),
    "SELECT DISTINCT summary_id FROM targets WHERE module_path='crate' AND name='self' ORDER BY 1"
);
macro_rules! published_module_prefix_routes {
    () => {
        concat!(
            include_str!("rust_crate_published_bindings.sql"),
            include_str!("rust_crate_published_macro_prelude.sql"),
            include_str!("rust_crate_published_targets.sql"),
            // The module containers of the selected unit's summary (written one to one from the
            // summary containers). A summary outside the current selection has no summary here,
            // the same currency guard the published binding rows apply.
            ", module_routes AS (
             SELECT DISTINCT targets.summary_id,
             CASE WHEN targets.name='self' THEN targets.module_path
             ELSE targets.module_path || '::' || targets.name END AS container_path
             FROM targets
             CROSS JOIN selected_rust_unit_summaries AS target_unit ON target_unit.summary_id=targets.summary_id
             CROSS JOIN rust_resolution_unit_summary_container_attributes AS container
               ON container.summary_id=target_unit.summary_id
              AND container.kind='module'
              AND container.module_path=CASE WHEN targets.name='self' THEN targets.module_path
              ELSE targets.module_path || '::' || targets.name END
             )\n"
        )
    };
}
pub(super) const PUBLISHED_MODULE_PREFIX_ROUTE: &str = concat!(
    published_module_prefix_routes!(),
    "SELECT * FROM module_routes ORDER BY 1,2"
);
// Keep an explicit certificate row even when there is no module continuation.
pub(super) const CERTIFIED_MACRO_MODULE_PREFIX_ROUTE: &str = concat!(
    published_module_prefix_routes!(),
    ", binding_certificate AS (
     SELECT COALESCE(MIN(COALESCE(name.complete, owner.closed)),0) AS complete,
            MAX(CASE WHEN COALESCE(name.complete, owner.closed)=0 THEN EXISTS(
               SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers blocker
               WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
               AND blocker.namespace=?3 AND blocker.name IN ('',?4)
               AND blocker.reason='OpenBoundary' AND blocker.boundary='external_declared_unindexed'
            ) ELSE 0 END) AS external_glob_open
     FROM published_owners owner
     LEFT JOIN main.rust_resolution_unit_summary_binding_names name
       ON name.summary_id=owner.summary_id AND name.owner_handle=owner.owner_handle
       AND name.namespace=?3 AND name.name=?4
     )
     SELECT route.summary_id, route.container_path, certificate.complete,
            COALESCE(certificate.external_glob_open,0)
     FROM binding_certificate certificate
     LEFT JOIN module_routes route ON certificate.complete=1
     ORDER BY 1,2"
);
/// Enclosing `kind='local'` binding owners for one block-local import
/// (`?1=summary_id`, `?2=module_path`, `?3=persisted_blob_id`, `?4=native_scope`),
/// ordered strictly innermost-to-outermost before module scope (#15491).
pub(super) const LOCAL_OWNER_CHAIN: &str = "WITH RECURSIVE owners(summary_id, owner_handle, parent_owner_handle, kind, native_scope, depth) AS (
 SELECT owner.summary_id, owner.owner_handle, owner.parent_owner_handle, owner.kind, owner.native_scope, 0
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.resolution_unit_summary_members AS member
   ON member.summary_id=unit.summary_id AND member.blob_id=?3
 CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
   INDEXED BY rust_summary_local_owner
   ON owner.summary_id=unit.summary_id AND owner.kind='local'
  AND owner.module_path=?2 AND owner.member_ordinal=member.member_ordinal
  AND owner.native_scope=?4
 WHERE unit.summary_id=?1
 UNION ALL
 SELECT parent.summary_id, parent.owner_handle, parent.parent_owner_handle, parent.kind, parent.native_scope, child.depth + 1
 FROM owners AS child
 CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS parent
   ON parent.summary_id=child.summary_id
  AND parent.owner_handle=child.parent_owner_handle
 WHERE child.kind='local' AND parent.kind='local'
)
SELECT owner_handle, native_scope
FROM owners
WHERE kind='local' AND native_scope IS NOT NULL
ORDER BY depth, owner_handle";
/// Certified `type`-namespace module starts for one block-local binding owner
/// (`?1=summary_id`, `?2=owner_handle`, `?3=name`, `?4=requester_module`).
/// Reports whether the owner binds `name` in the `type` namespace at all so a
/// non-module type item shadows outer scopes while a value-only item (`fn f()`)
/// does not (#15491).
pub(super) const CERTIFIED_LOCAL_MACRO_MODULE_PREFIX_ROUTE: &str = "WITH published_owner AS (
 SELECT unit.summary_id, owner.owner_handle, owner.module_path, owner.closed
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
   ON owner.summary_id=unit.summary_id AND owner.owner_handle=?2
 WHERE unit.summary_id=?1 AND owner.kind='local'
), published_alternatives AS (
 SELECT alternative.*
 FROM published_owner AS owner
 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS alternative
   INDEXED BY rust_summary_alternatives_owner
   ON alternative.summary_id=owner.summary_id AND alternative.owner_handle=owner.owner_handle
 WHERE alternative.namespace='type' AND alternative.name=?3
   AND (alternative.visibility='public'
        OR alternative.visibility='crate'
        OR (alternative.visibility='private'
            AND (?4=owner.module_path OR substr(?4,1,length(owner.module_path)+2)=owner.module_path || '::'))
        OR (alternative.visibility='restricted'
            AND (?4=alternative.restricted_module_path
                 OR substr(?4,1,length(alternative.restricted_module_path)+2)=alternative.restricted_module_path || '::')))
), module_routes AS (
 SELECT DISTINCT target_unit.summary_id,
        CASE WHEN alternative.target_name='self' THEN alternative.target_module_path
             ELSE alternative.target_module_path || '::' || alternative.target_name END AS container_path
 FROM published_alternatives AS alternative
 CROSS JOIN selected_rust_unit_summaries AS target_unit
   ON target_unit.unit_key=alternative.target_unit_key
 CROSS JOIN main.rust_resolution_unit_summary_container_attributes AS container
   ON container.summary_id=target_unit.summary_id
  AND container.kind='module'
  AND container.module_path=CASE WHEN alternative.target_name='self' THEN alternative.target_module_path
                                 ELSE alternative.target_module_path || '::' || alternative.target_name END
), binding_certificate AS (
 SELECT COALESCE(MIN(COALESCE(name.complete, owner.closed)), 0) AS complete,
        MAX(CASE WHEN COALESCE(name.complete, owner.closed)=0 THEN EXISTS(
          SELECT 1 FROM main.rust_resolution_unit_summary_binding_blockers AS blocker
          WHERE blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
            AND blocker.namespace='type' AND blocker.name IN ('', ?3)
            AND blocker.reason='OpenBoundary' AND blocker.boundary='external_declared_unindexed'
        ) ELSE 0 END) AS external_glob_open,
        EXISTS(SELECT 1 FROM published_alternatives) AS has_any_type_binding
 FROM published_owner AS owner
 LEFT JOIN main.rust_resolution_unit_summary_binding_names AS name
   ON name.summary_id=owner.summary_id AND name.owner_handle=owner.owner_handle
  AND name.namespace='type' AND name.name=?3
)
SELECT route.summary_id, route.container_path, certificate.complete,
       COALESCE(certificate.external_glob_open, 0), certificate.has_any_type_binding
FROM binding_certificate AS certificate
LEFT JOIN module_routes AS route ON certificate.complete=1
ORDER BY 1, 2";
/// Local-scope lookup for a block-local glob import in one Cargo placement
/// (`?1=summary_id`, `?2=module_path`, `?3=rel_path`, `?4=declaration_start_byte`,
/// `?5=segments_json`) (#15491).
pub(super) const LOCAL_GLOB_IMPORT_SCOPES: &str =
    "SELECT DISTINCT mount.blob_id, placement.placement_blob, imported.native_scope
 FROM temp.selected_resolution_mounts AS mount
 JOIN selected_rust_container_placements AS placement
   ON placement.mount_ordinal=mount.mount_ordinal
  AND placement.summary_id=?1
  AND placement.container_path=?2
 JOIN source_rust_import_targets AS imported
   ON imported.blob_id=mount.blob_id
  AND imported.is_glob=1
  AND imported.local_start IS NOT NULL
 JOIN source_imports AS source
   ON source.blob_id=imported.blob_id
  AND source.import_id=imported.source_import_id
 WHERE mount.storage_language='rust'
   AND mount.persisted_relative_path=?3
   AND source.declaration_start_byte=?4
   AND json((SELECT json_group_array(segment ORDER BY ordinal)
             FROM source_import_segments
             WHERE blob_id=source.blob_id AND import_id=source.import_id))=json(?5)";
#[doc(hidden)]
pub const PUBLISHED_OPEN_INVENTORY: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_macro_prelude.sql"),
    include_str!("rust_crate_published_targets.sql"),
    include_str!("rust_crate_uncovered_root_imports.sql"),
    include_str!("rust_crate_published_inventory_blockers.sql"),
    include_str!("rust_crate_published_inventory.sql"),
    "UNION ALL\n",
    // The unplaced-glob-source arm. Its two halves surround the predicate that
    // says the lookup is scoped, which makes an explicit module binding stop
    // the glob walk only for a module-scope lookup. This reads published
    // module owners only: its `?5` and `?6` are the requester, and it has no
    // scoped form.
    include_str!("rust_crate_point_unplaced_glob_sources_head.sql"),
    include_str!("rust_crate_unplaced_glob_predicate_head.sql"),
    " 0\n OR ",
    include_str!("rust_crate_unplaced_glob_predicate_tail.sql"),
    include_str!("rust_crate_point_unplaced_glob_sources_tail.sql"),
    "\n) SELECT DISTINCT details.*,NULL,NULL FROM details
 UNION ALL SELECT NULL,mismatch,NULL FROM blocker_count_mismatches
 UNION ALL SELECT NULL,NULL,",
    include_str!("rust_crate_stale_foreign_blocker_row.sql"),
    "
 FROM stale_foreign_blockers
 ORDER BY 1,2,3"
);
pub(in crate::analyzer::store) const PUBLISHED_OPEN_INVENTORY_WITH_CONSULTED_UNITS: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_macro_prelude.sql"),
    include_str!("rust_crate_published_targets.sql"),
    include_str!("rust_crate_uncovered_root_imports.sql"),
    include_str!("rust_crate_published_inventory_blockers.sql"),
    include_str!("rust_crate_unplaced_glob_walk_head.sql"),
    include_str!("rust_crate_unplaced_glob_predicate_head.sql"),
    " 0\n OR ",
    include_str!("rust_crate_unplaced_glob_predicate_tail.sql"),
    include_str!("rust_crate_unplaced_glob_walk_edges_head.sql"),
    include_str!("rust_crate_unplaced_glob_predicate_head.sql"),
    " 0\n OR ",
    include_str!("rust_crate_unplaced_glob_predicate_tail.sql"),
    include_str!("rust_crate_published_consulted_units.sql"),
    include_str!("rust_crate_published_inventory.sql"),
    "UNION ALL
 SELECT DISTINCT json(gap.detail) FROM unplaced_glob_walk AS walk
 CROSS JOIN temp.selected_rust_unplaced_gaps AS gap
  ON gap.summary_id=walk.summary_id AND gap.subject=walk.module_path
) SELECT DISTINCT details.*,NULL,NULL,NULL FROM details
 UNION ALL SELECT NULL,mismatch,NULL,NULL FROM blocker_count_mismatches
 UNION ALL SELECT NULL,NULL,",
    include_str!("rust_crate_stale_foreign_blocker_row.sql"),
    ",NULL FROM stale_foreign_blockers
 UNION ALL SELECT NULL,NULL,NULL,unit_key FROM consulted_units
 ORDER BY 1,2,3,4"
);
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const PUBLISHED_MACRO_PRELUDE: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_macro_prelude.sql"),
    "SELECT summary_id,owner_handle FROM macro_prelude_owners ORDER BY 1,2"
);
pub(super) const PUBLISHED_BINDING_EXACT: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_exact.sql")
);
const PUBLISHED_BINDING_EXACT_WITH_UNITS: &str = concat!(
    include_str!("rust_crate_published_bindings.sql"),
    include_str!("rust_crate_published_exact_with_units.sql")
);
/// A listed certificate, its completeness, and the accessible endpoints. An
/// endpoint keeps a NULL summary when its target unit is not selected.
pub(super) type PublishedBindingExact = (bool, Vec<(Option<i64>, String, String)>);

pub(super) fn published_binding_exact(
    conn: &rusqlite::Connection,
    crate_summary: i64,
    path: &str,
    namespace: &str,
    name: &str,
    requester_crate_summary: i64,
    requester_path: &str,
) -> Result<Option<PublishedBindingExact>> {
    let mut answer: Option<PublishedBindingExact> = None;
    for row in conn.prepare_cached(PUBLISHED_BINDING_EXACT)?.query_map(
        params![
            crate_summary,
            path,
            namespace,
            name,
            requester_crate_summary,
            requester_path
        ],
        |row| {
            Ok((
                row.get::<_, bool>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        },
    )? {
        let (complete, crate_summary, path, name) = row?;
        let (certificate_complete, endpoints) =
            answer.get_or_insert_with(|| (complete, Vec::new()));
        debug_assert_eq!(*certificate_complete, complete);
        if let Some(path) = path {
            endpoints.push((
                crate_summary,
                path,
                name.expect("an endpoint has a target name"),
            ));
        }
    }
    Ok(answer)
}

/// Publication routes describe the predecessor module. The overlay owner
/// supplies the exact changed-module set; its current imports/reexports are
/// not certified by those persisted rows. Live continuation is #14476.
pub(super) const MACRO_PUBLICATION_MODULE_CHANGED: &str = "SELECT 1
 FROM selected_rust_unit_summaries unit
 JOIN temp.selected_resolution_transient_placements changed
   ON changed.summary_id=unit.summary_id
  AND changed.container_path=CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END
 WHERE unit.summary_id=?1
 UNION ALL
 SELECT 1 FROM selected_rust_unit_summaries unit
 JOIN temp.selected_rust_unplaced_gaps gap ON gap.summary_id=unit.summary_id
 WHERE unit.summary_id=?1 AND gap.subject=?2 AND gap.gap_kind='unplaced_module'
 LIMIT 1";

/// Read connection plus the selection's bounded cache of transient
/// `(base_blob_id, new_blob_id)` macro publication surface equality verdicts
/// and the invoking file's persisted relative path (only the caller's own
/// body-only overlay may certify unchanged publication surface).
#[derive(Clone, Copy)]
pub(super) struct MacroPublicationRead<'a> {
    pub(super) conn: &'a rusqlite::Connection,
    pub(super) selection:
        &'a super::super::resolution_selection::SelectedResolutionMountInventory<'a>,
    pub(super) surface_equality: &'a std::cell::RefCell<HashMap<(i64, i64), bool>>,
    pub(super) caller_path: &'a str,
}

pub(super) fn macro_publication_module_is_current(
    read: MacroPublicationRead<'_>,
    crate_summary: i64,
    module: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<bool> {
    let _snapshot = read.selection.source_fact_read_lease()?;
    const MACRO_SURFACE_CACHE_CAP: usize = 256;
    if !charge(1) {
        return Ok(false);
    }
    let conn = read.conn;
    if !conn
        .prepare_cached(MACRO_PUBLICATION_MODULE_CHANGED)?
        .exists(params![crate_summary, module])?
    {
        return Ok(true);
    }
    // An unplaced module gap invalidates persisted publication rows outright.
    if !charge(1)
        || conn
            .prepare_cached(
                "SELECT 1 FROM selected_rust_unit_summaries unit
                 JOIN temp.selected_rust_unplaced_gaps gap ON gap.summary_id=unit.summary_id
                 WHERE unit.summary_id=?1 AND gap.subject=?2 AND gap.gap_kind='unplaced_module'
                 LIMIT 1",
            )?
            .exists(params![crate_summary, module])?
    {
        return Ok(false);
    }
    if !charge(1) {
        return Ok(false);
    }
    let transient = conn
        .prepare_cached(
            "SELECT DISTINCT member.blob_id, mount.blob_id, base_blob.blob_oid, mount.blob_oid, mount.persisted_relative_path
             FROM selected_rust_unit_summaries unit
             JOIN temp.selected_resolution_transient_placements changed
               ON changed.summary_id=unit.summary_id
              AND changed.container_path=CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END
             JOIN temp.selected_unit_member_blobs member
               ON member.summary_id=changed.summary_id
              AND member.member_ordinal=changed.member_ordinal
             JOIN blobs base_blob ON base_blob.id=member.blob_id
             JOIN temp.selected_resolution_mounts mount
               ON mount.mount_ordinal=changed.mount_ordinal
             WHERE unit.summary_id=?1",
        )?
        .query_map(params![crate_summary, module], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if transient.is_empty() {
        return Ok(false);
    }
    for (base_blob_id, new_blob_id, base_oid, new_oid, rel_path) in transient {
        if base_blob_id == new_blob_id {
            continue;
        }
        // Only the invoking file's own body-only overlay may reuse persisted
        // publication rows; any edited sibling, imported, or dependency file
        // invalidates publication currency fail-closed.
        if rel_path != read.caller_path {
            return Ok(false);
        }
        if let Some(equal) = read
            .surface_equality
            .borrow()
            .get(&(base_blob_id, new_blob_id))
            .copied()
        {
            if !equal {
                return Ok(false);
            }
            continue;
        }
        let Some(equal) = blob_macro_publication_surface_equal(
            conn,
            base_blob_id,
            new_blob_id,
            &base_oid,
            &new_oid,
            charge,
        )?
        else {
            return Ok(false);
        };
        let mut cache = read.surface_equality.borrow_mut();
        if cache.len() < MACRO_SURFACE_CACHE_CAP {
            cache.insert((base_blob_id, new_blob_id), equal);
        }
        if !equal {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A body-only overlay preserves a module's persisted macro publication surface
/// when both blobs are syntactically valid, carry neither macro definitions nor
/// item-position/attribute macro expansions, and agree on every module, route,
/// include, inner-attribute, import (including spans and block-local imports),
/// and item declaration property across all scopes.
///
/// Returns `Ok(None)` when the work budget interrupts the check (so callers do
/// not cache a truncated verdict). Never hydrates identifier occurrences.
fn blob_macro_publication_surface_equal(
    conn: &rusqlite::Connection,
    base_blob_id: i64,
    new_blob_id: i64,
    base_oid: &str,
    new_oid: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<Option<bool>> {
    let snapshot = super::super::begin_source_read_snapshot(conn)?;
    if !charge(1) {
        return Ok(None);
    }
    // These child rows are meaningful only in the binary's structural format.
    // Both proofs and every dependent read use this connection's pinned snapshot.
    let identity =
        brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(Language::Rust);
    let base_admitted = super::super::rust_fact_format_admission_sql("?1", "?3", "?4");
    let new_admitted = super::super::rust_fact_format_admission_sql("?2", "?3", "?4");
    // A building manifest can carry the current format before its rows are
    // complete, and a withdrawn blob keeps its sealed manifest after
    // blob_meta.is_complete is cleared, so admission also requires both
    // publications to be sealed and still available.
    let admission = format!(
        "SELECT {base_admitted} AND {new_admitted}
           AND EXISTS(SELECT 1 FROM source_fact_manifests WHERE blob_id=?1 AND publication_state='complete')
           AND EXISTS(SELECT 1 FROM source_fact_manifests WHERE blob_id=?2 AND publication_state='complete')
           AND EXISTS(SELECT 1 FROM blob_meta WHERE blob_id=?1 AND is_complete=1)
           AND EXISTS(SELECT 1 FROM blob_meta WHERE blob_id=?2 AND is_complete=1)"
    );
    let admitted: bool = conn.prepare_cached(&admission)?.query_row(
        params![
            base_blob_id,
            new_blob_id,
            identity.facts_version,
            identity.witness.as_ref().map(|w| w.as_slice())
        ],
        |row| row.get(0),
    )?;
    if !admitted {
        // This path is cold. Preserve the old incomplete-publication verdict,
        // but never confuse a valid foreign format with corrupt or missing data.
        let mut missing = None;
        let mut incomplete = false;
        let mut stmt = conn.prepare_cached(
            "SELECT manifest.publication_state, manifest.facts_version,
                    manifest.structural_format_identity,
                    EXISTS(SELECT 1 FROM blob_meta WHERE blob_id=?1 AND is_complete=1)
               FROM source_fact_manifests AS manifest WHERE manifest.blob_id=?1",
        )?;
        for blob_id in [base_blob_id, new_blob_id] {
            let mut rows = stmt.query([blob_id])?;
            if let Some(row) = rows.next()? {
                let state: String = row.get(0)?;
                let version: i64 = row.get(1)?;
                let witness: Option<Vec<u8>> = row.get(2)?;
                let available: bool = row.get(3)?;
                match super::super::source_facts::require_expected_source_format(
                    version,
                    witness.as_deref(),
                    identity,
                ) {
                    Err(error) if error.is_corrupt() => return Err(error),
                    Err(error) if state == "complete" => missing = Some(error),
                    _ => {}
                }
                if state != "complete" || !available {
                    incomplete = true;
                }
            } else {
                incomplete = true;
            }
        }
        if let Some(error) = missing {
            return Err(error);
        }
        if incomplete {
            return Ok(Some(false));
        }
        return Err(StoreError::corrupt(
            "Rust macro surface format admission disagrees with its manifest",
        ));
    }
    let ready: bool = conn
        .prepare_cached(
            "SELECT
               EXISTS(SELECT 1 FROM source_rust_module_manifests WHERE blob_id=?1)
               AND EXISTS(SELECT 1 FROM source_rust_module_manifests WHERE blob_id=?2)
               AND EXISTS(SELECT 1 FROM source_rust_item_manifests WHERE blob_id=?1)
               AND EXISTS(SELECT 1 FROM source_rust_item_manifests WHERE blob_id=?2)
               AND NOT EXISTS(
                 SELECT 1 FROM source_rust_item_contexts ctx
                 JOIN source_rust_item_syntax syn
                   ON syn.blob_id=ctx.blob_id AND syn.occurrence_id=ctx.occurrence_id
                 WHERE ctx.blob_id IN (?1, ?2) AND ctx.provenance=0 AND syn.has_error=1
               )
               AND NOT EXISTS(SELECT 1 FROM source_rust_macro_definitions WHERE blob_id IN (?1, ?2))
               AND NOT EXISTS(SELECT 1 FROM source_rust_item_macro_expansions WHERE blob_id IN (?1, ?2) AND source_position IN (0, 1))
               AND NOT EXISTS(SELECT 1 FROM source_rust_item_contexts WHERE blob_id IN (?1, ?2) AND json_array_length(expanding_attribute_starts) > 0)",
        )?
        .query_row(params![base_blob_id, new_blob_id], |row| row.get(0))?;
    if !ready {
        return Ok(Some(false));
    }
    let (Ok(base_oid), Ok(new_oid)) = (git2::Oid::from_str(base_oid), git2::Oid::from_str(new_oid))
    else {
        return Ok(Some(false));
    };
    let mut inner_attrs = Vec::with_capacity(2);
    let mut imports = Vec::with_capacity(2);
    let mut decls = Vec::with_capacity(2);
    let mut exports = Vec::with_capacity(2);
    let mut import_targets = Vec::with_capacity(2);
    let mut import_segments = Vec::with_capacity(2);
    let mut modules = Vec::with_capacity(2);
    let mut walk_facts = Vec::with_capacity(2);
    for (blob_id, oid) in [(base_blob_id, base_oid), (new_blob_id, new_oid)] {
        if !charge(8) {
            return Ok(None);
        }
        let attrs = conn
            .prepare_cached(
                "SELECT ordinal, name, arguments
                 FROM source_rust_inner_attributes
                 WHERE blob_id=?1
                 ORDER BY ordinal",
            )?
            .query_map([blob_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        inner_attrs.push(attrs);

        let src_imports = conn
            .prepare_cached(
                "SELECT import_id, statement, is_wildcard, is_global, is_macro_use,
                        identifier, alias, path_kind, has_structured_path,
                        declaration_start_byte, declaration_end_byte,
                        target_start_byte, target_end_byte,
                        alias_start_byte, alias_end_byte
                 FROM source_imports
                 WHERE blob_id=?1
                 ORDER BY import_id",
            )?
            .query_map([blob_id], |row| {
                Ok((
                    (
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, i64>(8)?,
                    ),
                    (
                        row.get::<_, i64>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, Option<i64>>(11)?,
                        row.get::<_, Option<i64>>(12)?,
                        row.get::<_, Option<i64>>(13)?,
                        row.get::<_, Option<i64>>(14)?,
                    ),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        imports.push(src_imports);

        let decl_rows = conn
            .prepare_cached(
                "SELECT d.declaration_id, d.lexical_kind, d.lexical_identifier,
                        p.visibility, p.cfg_condition, p.constructor_non_exhaustive,
                        p.declaration_kind, p.macro_exported, p.trait_impl_member,
                        p.has_impl_or_trait_ancestor, p.nearest_declaration_boundary,
                        p.generated_surface, json(p.derive_helper_attributes),
                        json(p.builtin_derives),
                        cu.kind, cu.short_name, cu.identifier, cu.content_qualifier,
                        cu.exact_fqn, cu.normalized_fqn, cu.is_type_alias, cu.in_test_region
                 FROM source_declarations d
                 LEFT JOIN source_rust_declaration_properties p
                   ON p.blob_id=d.blob_id AND p.declaration_id=d.declaration_id
                 LEFT JOIN source_declaration_units du
                   ON du.blob_id=d.blob_id AND du.declaration_id=d.declaration_id
                 LEFT JOIN code_units cu
                   ON cu.blob_id=du.blob_id AND cu.unit_key=du.unit_key
                 WHERE d.blob_id=?1
                   AND (d.lexical_kind IS NULL OR d.lexical_kind='block_local_item')
                 ORDER BY d.declaration_id, du.unit_key",
            )?
            .query_map([blob_id], |row| {
                Ok((
                    (
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                        row.get::<_, Option<i64>>(8)?,
                        row.get::<_, Option<i64>>(9)?,
                        row.get::<_, Option<i64>>(10)?,
                        row.get::<_, Option<i64>>(11)?,
                    ),
                    (
                        row.get::<_, Option<String>>(12)?,
                        row.get::<_, Option<String>>(13)?,
                        row.get::<_, Option<i64>>(14)?,
                        row.get::<_, Option<String>>(15)?,
                        row.get::<_, Option<String>>(16)?,
                        row.get::<_, Option<String>>(17)?,
                        row.get::<_, Option<String>>(18)?,
                        row.get::<_, Option<String>>(19)?,
                        row.get::<_, Option<i64>>(20)?,
                        row.get::<_, Option<i64>>(21)?,
                    ),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        decls.push(decl_rows);

        let export_rows = conn
            .prepare_cached(
                "SELECT ordinal, exported_name, source_path, imported_name, is_glob, source_import_id
                 FROM source_rust_exports
                 WHERE blob_id=?1
                 ORDER BY ordinal",
            )?
            .query_map([blob_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        exports.push(export_rows);

        let target_rows = conn
            .prepare_cached(
                "SELECT ordinal, module_path, bound_name, imported_name, is_glob,
                        leading_absolute, visibility, owner_module, owner_start,
                        CASE WHEN owner_module='' AND local_start IS NULL THEN 0 ELSE owner_end END,
                        local_start, local_end, cfg_condition, is_extern_crate, is_macro_use,
                        declaration_occurrence_id, target_occurrence_id, alias_occurrence_id,
                        source_import_id, native_scope
                 FROM source_rust_import_targets
                 WHERE blob_id=?1
                 ORDER BY ordinal",
            )?
            .query_map([blob_id], |row| {
                Ok((
                    (
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                    ),
                    (
                        row.get::<_, Option<i64>>(10)?,
                        row.get::<_, Option<i64>>(11)?,
                        row.get::<_, String>(12)?,
                        row.get::<_, i64>(13)?,
                        row.get::<_, i64>(14)?,
                        row.get::<_, Option<i64>>(15)?,
                        row.get::<_, Option<i64>>(16)?,
                        row.get::<_, Option<i64>>(17)?,
                        row.get::<_, Option<i64>>(18)?,
                        row.get::<_, Option<i64>>(19)?,
                    ),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        import_targets.push(target_rows);

        let seg_rows = conn
            .prepare_cached(
                "SELECT import_ordinal, ordinal, segment
                 FROM source_rust_import_module_segments
                 WHERE blob_id=?1
                 ORDER BY import_ordinal, ordinal",
            )?
            .query_map([blob_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        import_segments.push(seg_rows);

        let mut mod_rows = conn
            .prepare_cached(
                "SELECT ordinal, module_name, is_inline, start_byte, end_byte, cfg_condition
                 FROM rust_modules
                 WHERE blob_id=?1
                 ORDER BY ordinal",
            )?
            .query_map([blob_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let Some(root_module) = mod_rows.first_mut() else {
            return Ok(Some(false));
        };
        if !root_module.1.is_empty() {
            return Ok(Some(false));
        }
        root_module.4 = 0;
        modules.push(mod_rows);

        let mut stopped = false;
        let Some(mut fact) = super::super::read_rust_module_walk_facts_with_progress(
            conn,
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
            &mut |count| {
                if !charge(count) {
                    stopped = true;
                }
                Ok(())
            },
        )?
        else {
            return Ok(None);
        };
        if stopped {
            return Ok(None);
        }
        let Some(root) = fact.module_routes.scopes.first_mut() else {
            return Ok(Some(false));
        };
        root.body_end = 0;
        walk_facts.push((fact.module_routes, fact.include_edges));
    }
    if let Some(snapshot) = snapshot {
        snapshot.commit()?;
    }
    Ok(Some(
        inner_attrs[0] == inner_attrs[1]
            && imports[0] == imports[1]
            && decls[0] == decls[1]
            && exports[0] == exports[1]
            && import_targets[0] == import_targets[1]
            && import_segments[0] == import_segments[1]
            && modules[0] == modules[1]
            && walk_facts[0] == walk_facts[1],
    ))
}

/// Replay only the producer-recorded publication inputs of the requested
/// binding. Canonical endpoints have already been resolved. These edges keep
/// intermediate aliases and block scopes that a flattened endpoint omits.
/// A visited key bounds cycles without changing their admitted endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct MacroImportLocalScope {
    pub(super) blob: i64,
    pub(super) persisted_blob: i64,
    pub(super) scope: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum MacroPublicationOwner {
    Module,
    Import {
        blob: i64,
        persisted_blob: i64,
        scope: i64,
        is_local: bool,
    },
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct PublicationInputKey {
    crate_summary: i64,
    module: String,
    blob: i64,
    persisted_blob: i64,
    scope: i64,
    is_local: bool,
    name: String,
    namespace: String,
}

enum CurrencyCheck<'a> {
    /// Top-level prefix walk: run iterative currency validation before reading
    /// certified publication rows so stale summaries always fail as `Unresolved`.
    ValidateNow,
    /// Inside `macro_publication_inputs_are_current`: push onto the active
    /// heap worklist instead of recursing back into currency validation, so
    /// arbitrarily long acyclic alias chains stay O(1) in Rust stack depth (#15491).
    Enqueue(&'a mut Vec<PublicationInputKey>),
}

fn check_or_enqueue_publication_input(
    read: MacroPublicationRead<'_>,
    key: PublicationInputKey,
    currency: &mut CurrencyCheck<'_>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<bool> {
    match currency {
        CurrencyCheck::ValidateNow => macro_publication_inputs_are_current(
            read,
            key.crate_summary,
            &key.module,
            if key.scope > 0 && key.blob > 0 {
                MacroPublicationOwner::Import {
                    blob: key.blob,
                    persisted_blob: key.persisted_blob,
                    scope: key.scope,
                    is_local: key.is_local,
                }
            } else {
                MacroPublicationOwner::Module
            },
            &key.name,
            &key.namespace,
            charge,
        ),
        CurrencyCheck::Enqueue(pending) => {
            pending.push(key);
            Ok(true)
        }
    }
}

pub(super) fn macro_publication_inputs_are_current(
    read: MacroPublicationRead<'_>,
    crate_summary: i64,
    module: &str,
    source_owner: MacroPublicationOwner,
    name: &str,
    namespace: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<bool> {
    let conn = read.conn;
    let (blob, persisted_blob, scope, is_local) = match source_owner {
        MacroPublicationOwner::Module => (0, 0, 0, false),
        MacroPublicationOwner::Import {
            blob,
            persisted_blob,
            scope,
            is_local,
        } => (blob, persisted_blob, scope, is_local),
    };
    let mut visited = BTreeSet::new();
    let mut pending = vec![PublicationInputKey {
        crate_summary,
        module: module.to_owned(),
        blob,
        persisted_blob,
        scope,
        is_local,
        name: name.to_owned(),
        namespace: namespace.to_owned(),
    }];
    while let Some(binding) = pending.pop() {
        if !visited.insert(binding.clone()) {
            continue;
        }
        let PublicationInputKey {
            crate_summary,
            module,
            blob,
            persisted_blob,
            scope,
            is_local,
            name,
            namespace,
        } = binding;
        if !macro_publication_module_is_current(read, crate_summary, &module, charge)? || !charge(1)
        {
            return Ok(false);
        }
        let inputs = conn
            .prepare_cached(super::super::rust_unit_summaries::BINDING_PUBLICATION_INPUTS_SQL)?
            .query_map(
                params![
                    crate_summary,
                    module,
                    persisted_blob,
                    scope,
                    name,
                    namespace
                ],
                |row| {
                    Ok((
                        row.get::<_, Option<i64>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (provider_summary, module, provider_persisted_blob, provider_scope, name, namespace) in
            inputs
        {
            let Some(provider_summary) = provider_summary else {
                return Ok(false);
            };
            pending.push(PublicationInputKey {
                crate_summary: provider_summary,
                module,
                blob: provider_persisted_blob,
                persisted_blob: provider_persisted_blob,
                scope: provider_scope,
                is_local: provider_scope > 0,
                name,
                namespace,
            });
        }
        // Block-local named imports are not materialized in effective_bindings;
        // trace their structured source import segments so intermediate aliases
        // and cross-crate re-exports in block scopes still validate currency.
        if scope > 0 && blob > 0 {
            if !charge(1) {
                return Ok(false);
            }
            let local_imports = conn
                .prepare_cached(
                    "SELECT source.is_global,
                            json((SELECT json_group_array(segment.segment ORDER BY segment.ordinal)
                                  FROM source_import_segments AS segment
                                  WHERE segment.blob_id = source.blob_id
                                    AND segment.import_id = source.import_id)),
                            cr_cfg(imported.cfg_condition, json(context.cfg_atoms)) = -1
                     FROM source_rust_import_targets AS imported
                     JOIN main.rust_resolution_unit_summary_contexts AS context
                       ON context.summary_id = ?4
                     JOIN source_imports AS source
                       ON source.blob_id = imported.blob_id
                      AND source.import_id = imported.source_import_id
                     WHERE imported.blob_id = ?1
                       AND imported.native_scope = ?2
                       AND imported.bound_name = ?3
                       AND imported.is_glob = 0
                       AND imported.is_extern_crate = 0
                       AND cr_cfg(imported.cfg_condition, json(context.cfg_atoms)) <> 0",
                )?
                .query_map(params![blob, scope, name, crate_summary], |row| {
                    Ok((
                        row.get::<_, bool>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, bool>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if !local_imports.is_empty() {
                if local_imports
                    .iter()
                    .any(|(_, _, unknown_activation)| *unknown_activation)
                {
                    return Ok(false);
                }
                if !charge(1) {
                    return Ok(false);
                }
                let local_owners = conn
                    .prepare_cached(LOCAL_OWNER_CHAIN)?
                    .query_map(
                        params![crate_summary, module, persisted_blob, scope],
                        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                if is_local && local_owners.is_empty() {
                    return Ok(false);
                }
                let local_scopes: Vec<i64> =
                    local_owners.iter().map(|(_, native)| *native).collect();
                let local_scope = (!local_owners.is_empty()).then_some(MacroImportLocalScope {
                    blob,
                    persisted_blob,
                    scope,
                });
                let mut edition: Option<String> = None;
                for (is_global, segments_json, _) in local_imports {
                    let segments: Vec<String> = serde_json::from_str(&segments_json)
                        .map_err(|error| StoreError::corrupt(error.to_string()))?;
                    if segments.is_empty() {
                        continue;
                    }
                    if segments.len() == 1 && !is_global {
                        let source_name = &segments[0];
                        for &enclosing_scope in &local_scopes {
                            pending.push(PublicationInputKey {
                                crate_summary,
                                module: module.clone(),
                                blob,
                                persisted_blob,
                                scope: enclosing_scope,
                                is_local: true,
                                name: source_name.clone(),
                                namespace: namespace.clone(),
                            });
                        }
                        pending.push(PublicationInputKey {
                            crate_summary,
                            module: module.clone(),
                            blob: 0,
                            persisted_blob: 0,
                            scope: 0,
                            is_local: false,
                            name: source_name.clone(),
                            namespace: namespace.clone(),
                        });
                    } else if segments.len() >= 2 {
                        let prefix_segments = &segments[..segments.len() - 1];
                        let leaf = &segments[segments.len() - 1];
                        let edition = match &edition {
                            Some(ed) => ed.as_str(),
                            None => {
                                if !charge(1) {
                                    return Ok(false);
                                }
                                let ed: String = conn
                                    .prepare_cached(TOPOLOGY_PRELUDE)?
                                    .query_row([crate_summary], |row| row.get(0))?;
                                edition.insert(ed).as_str()
                            }
                        };
                        let prefix_refs = prefix_segments
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>();
                        let starts = match macro_import_module_starts_with_currency(
                            read,
                            crate_summary,
                            &module,
                            &prefix_refs,
                            is_global,
                            local_scope,
                            edition,
                            &mut CurrencyCheck::Enqueue(&mut pending),
                            charge,
                        )? {
                            Ok(starts) => starts,
                            Err(_) => return Ok(false),
                        };
                        for (target_summary, target_module) in starts {
                            pending.push(PublicationInputKey {
                                crate_summary: target_summary,
                                module: target_module,
                                blob: 0,
                                persisted_blob: 0,
                                scope: 0,
                                is_local: false,
                                name: leaf.clone(),
                                namespace: namespace.clone(),
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(true)
}

/// An import can leave a qualifier unbound only after the selected binding
/// owner proves absence in the type namespace through every enclosing owner.
/// Value witnesses are checked at their actual declaration, so constructors
/// (which also inhabit the type namespace) cannot pass as functions.
const IMPORT_TYPE_NAMESPACE_ABSENT: &str = "WITH RECURSIVE selected AS (
 SELECT summary_id FROM selected_rust_unit_summaries WHERE summary_id=?1
), local AS (
 SELECT owner.* FROM selected
 JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
 JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
 WHERE owner.kind='local' AND owner.module_path=?2 AND member.blob_id=?3 AND owner.native_scope=?4
), initial AS (
 SELECT summary_id,owner_handle,parent_owner_handle,closed FROM local
 UNION
 SELECT owner.summary_id,owner.owner_handle,owner.parent_owner_handle,owner.closed FROM selected
 JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
 WHERE owner.kind='module' AND owner.module_path=?2 AND NOT EXISTS(SELECT 1 FROM local)
), owners(summary_id,owner_handle,parent_owner_handle,closed) AS (
 SELECT * FROM initial
 UNION
 SELECT parent.summary_id,parent.owner_handle,parent.parent_owner_handle,parent.closed
 FROM owners child JOIN rust_resolution_unit_summary_binding_owners parent
   ON parent.summary_id=child.summary_id AND parent.owner_handle=child.parent_owner_handle
)
SELECT EXISTS(SELECT 1 FROM initial owner
 JOIN rust_resolution_unit_summary_binding_names value
   ON value.summary_id=owner.summary_id AND value.owner_handle=owner.owner_handle
  AND value.namespace='value' AND value.name=?5 AND value.complete=1)
 AND NOT EXISTS(
 SELECT 1 FROM owners owner
 LEFT JOIN rust_resolution_unit_summary_binding_names name
   ON name.summary_id=owner.summary_id AND name.owner_handle=owner.owner_handle
  AND name.namespace='type' AND name.name=?5
 WHERE COALESCE(name.complete,owner.closed)<>1 OR EXISTS(
 SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives alternative
 WHERE alternative.summary_id=owner.summary_id AND alternative.owner_handle=owner.owner_handle
   AND alternative.namespace='type' AND alternative.name=?5))";

#[allow(clippy::too_many_arguments)]
pub(super) fn imported_binding_is_value_only(
    read: MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    blob: i64,
    persisted_blob: i64,
    scope: u32,
    is_local: bool,
    name: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<Option<bool>> {
    let conn = read.conn;
    if !macro_publication_inputs_are_current(
        read,
        topology,
        module,
        MacroPublicationOwner::Import {
            blob,
            persisted_blob,
            scope: i64::from(scope),
            is_local,
        },
        name,
        "value",
        charge,
    )? {
        return Ok(None);
    }
    if !charge(1) {
        return Ok(None);
    }
    if !conn
        .prepare_cached(IMPORT_TYPE_NAMESPACE_ABSENT)?
        .query_row(
            params![topology, module, persisted_blob, scope, name],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Ok(Some(false));
    }
    if !charge(1) {
        return Ok(None);
    }
    let routes = conn
        .prepare_cached(IMPORT_MODULE_PREFIX_STARTS)?
        .query_map(
            params![topology, module, persisted_blob, scope, name, "value", blob],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    let Some((target, path, member)) = routes.iter().next().filter(|_| routes.len() == 1) else {
        return Ok(Some(false));
    };
    if !macro_publication_module_is_current(read, *target, path, charge)? || !charge(1) {
        return Ok(None);
    }
    let endpoints = conn
        .prepare_cached(PUBLISHED_EXPORT)?
        .query_map(
            params![target, path, "value", member, topology, module],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<u32>>(1)?,
                    row.get::<_, Option<u32>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let [(blob, site, declaration, None)] = endpoints.as_slice() else {
        return Ok(Some(false));
    };
    if !charge(1) {
        return Ok(None);
    }
    let kinds=conn.prepare_cached(
        "SELECT DISTINCT property.declaration_kind FROM source_rust_declaration_properties property
         WHERE property.blob_id=?1 AND (property.declaration_id=?3 OR EXISTS(
         SELECT 1 FROM source_native_declaration_bridges bridge WHERE bridge.blob_id=property.blob_id
          AND bridge.declaration_id=property.declaration_id AND bridge.source_site=?2))"
    )?.query_map(params![blob,site,declaration],|row|row.get::<_,i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    use brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind;
    let [kind] = kinds.as_slice() else {
        return Ok(Some(false));
    };
    Ok(Some(matches!(
        super::super::source_facts::decode_rust_declaration_kind(*kind)?,
        RustDeclarationKind::Function
            | RustDeclarationKind::FunctionSignature
            | RustDeclarationKind::Const
            | RustDeclarationKind::Static
    )))
}

/// Module and crate-root continuations admitted for one binding and requester.
pub(super) fn published_module_starts(
    conn: &rusqlite::Connection,
    crate_summary: i64,
    path: &str,
    name: &str,
    requester_crate_summary: i64,
    requester_path: &str,
) -> Result<Vec<(i64, String)>> {
    Ok(conn
        .prepare_cached(PUBLISHED_MODULE_PREFIX_ROUTE)?
        .query_map(
            params![
                crate_summary,
                path,
                "type",
                name,
                requester_crate_summary,
                requester_path
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}
type MacroModuleWalk<T> = std::result::Result<T, StandardMacroIdentityUnknown>;
type MacroModuleStarts = Vec<(i64, String)>;

/// A positive module route does not establish that its other inputs are closed.
fn certified_macro_module_starts(
    conn: &rusqlite::Connection,
    topology: i64,
    path: &str,
    name: &str,
    requester_topology: i64,
    requester_path: &str,
) -> Result<MacroModuleWalk<Vec<(i64, String)>>> {
    let mut statement = conn.prepare_cached(CERTIFIED_MACRO_MODULE_PREFIX_ROUTE)?;
    let mut rows = statement.query(params![
        topology,
        path,
        "type",
        name,
        requester_topology,
        requester_path
    ])?;
    let first = rows
        .next()?
        .expect("module prefix includes a certificate row");
    if !first.get::<_, bool>(2)? {
        return Ok(Err(if first.get::<_, bool>(3)? {
            StandardMacroIdentityUnknown::ExternalGlobInventoryUnavailable
        } else {
            StandardMacroIdentityUnknown::Unresolved
        }));
    }
    let Some(topology) = first.get(0)? else {
        return Ok(Ok(Vec::new()));
    };
    let mut routes = BTreeSet::from([(topology, first.get::<_, String>(1)?)]);
    while let Some(row) = rows.next()? {
        routes.insert((row.get(0)?, row.get(1)?));
    }
    // Type-namespace qualifiers must identify one module before looking up
    // their member. Equal macro endpoints cannot resolve competing modules.
    if routes.len() > 1 {
        return Ok(Err(StandardMacroIdentityUnknown::Ambiguous));
    }
    Ok(Ok(routes.into_iter().collect()))
}

/// Resolve `name` in the `type` namespace across enclosing `kind='local'`
/// binding owners strictly innermost-to-outermost. Returns:
/// - `Ok(Some(starts))` when a local owner binds `name` in the `type` namespace
///   (non-empty for module target(s); empty for a non-module `type` shadow such
///   as `struct f;`, stopping outer-scope fallback);
/// - `Ok(None)` only when every enclosing local owner proves `name` absent;
/// - `Err(reason)` when the starting local owner is missing, budget stops, an
///   enclosing local owner is incomplete for `name`, or module targets are
///   ambiguous (#15491).
#[allow(clippy::too_many_arguments)]
fn certified_local_macro_module_starts_with_currency(
    read: MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    local_scope: MacroImportLocalScope,
    name: &str,
    currency: &mut CurrencyCheck<'_>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<Option<MacroModuleStarts>>> {
    let conn = read.conn;
    if !charge(1) {
        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
    }
    let local_owners = conn
        .prepare_cached(LOCAL_OWNER_CHAIN)?
        .query_map(
            params![
                topology,
                module,
                local_scope.persisted_blob,
                local_scope.scope
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if local_owners.is_empty() {
        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
    }
    for (owner_handle, native_scope) in local_owners {
        if !check_or_enqueue_publication_input(
            read,
            PublicationInputKey {
                crate_summary: topology,
                module: module.to_owned(),
                blob: local_scope.blob,
                persisted_blob: local_scope.persisted_blob,
                scope: native_scope,
                is_local: true,
                name: name.to_owned(),
                namespace: "type".to_owned(),
            },
            currency,
            charge,
        )? {
            return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
        }
        if !charge(1) {
            return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
        }
        let mut statement = conn.prepare_cached(CERTIFIED_LOCAL_MACRO_MODULE_PREFIX_ROUTE)?;
        let mut rows = statement.query(params![topology, owner_handle, name, module])?;
        let first = rows
            .next()?
            .expect("local module prefix includes a certificate row");
        if !first.get::<_, bool>(2)? {
            return Ok(Err(if first.get::<_, bool>(3)? {
                StandardMacroIdentityUnknown::ExternalGlobInventoryUnavailable
            } else {
                StandardMacroIdentityUnknown::Unresolved
            }));
        }
        let has_any_type_binding = first.get::<_, bool>(4)?;
        let mut routes = BTreeSet::new();
        if let Some(target_topology) = first.get::<_, Option<i64>>(0)? {
            routes.insert((target_topology, first.get::<_, String>(1)?));
        }
        while let Some(row) = rows.next()? {
            if let Some(target_topology) = row.get::<_, Option<i64>>(0)? {
                routes.insert((target_topology, row.get::<_, String>(1)?));
            }
        }
        if routes.len() > 1 {
            return Ok(Err(StandardMacroIdentityUnknown::Ambiguous));
        }
        if !routes.is_empty() {
            return Ok(Ok(Some(routes.into_iter().collect())));
        }
        if has_any_type_binding {
            // A non-module `type`-namespace binding (e.g. `struct f;`) shadows
            // outer module bindings and extern crate names without resolving to
            // a module continuation.
            return Ok(Ok(Some(Vec::new())));
        }
    }
    Ok(Ok(None))
}

/// Follow the structured module prefix of a `use` import through its lexical
/// scope (block-local `type` binders first when `local_scope` is present under
/// Rust 2018+ non-absolute, non-keyword prefixes, falling back to module scope
/// and the Cargo extern prelude only after every enclosing local owner proves
/// the first segment absent) (#15491).
#[allow(clippy::too_many_arguments)]
pub(super) fn macro_import_module_starts(
    read: MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    segments: &[&str],
    absolute: bool,
    local_scope: Option<MacroImportLocalScope>,
    edition: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<Vec<(i64, String)>>> {
    macro_import_module_starts_with_currency(
        read,
        topology,
        module,
        segments,
        absolute,
        local_scope,
        edition,
        &mut CurrencyCheck::ValidateNow,
        charge,
    )
}

#[allow(clippy::too_many_arguments)]
fn macro_import_module_starts_with_currency(
    read: MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    segments: &[&str],
    absolute: bool,
    local_scope: Option<MacroImportLocalScope>,
    edition: &str,
    currency: &mut CurrencyCheck<'_>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<Vec<(i64, String)>>> {
    let Some((first, rest)) = segments.split_first() else {
        return Ok(Ok(Vec::new()));
    };
    if let Some(local_scope) = local_scope
        && !absolute
        && edition != "2015"
        && !matches!(*first, "crate" | "self" | "super")
    {
        match certified_local_macro_module_starts_with_currency(
            read,
            topology,
            module,
            local_scope,
            first,
            currency,
            charge,
        )? {
            Ok(Some(starts)) => {
                return continue_macro_module_starts_with_currency(
                    read,
                    starts.into_iter().collect(),
                    rest,
                    topology,
                    module,
                    currency,
                    charge,
                );
            }
            Ok(None) => {}
            Err(reason) => return Ok(Err(reason)),
        }
    }
    macro_invocation_module_starts_with_currency(
        read, topology, module, segments, absolute, edition, currency, charge,
    )
}

/// Follow the structured module prefix of an invocation through selected
/// crate/module bindings. Each segment consumes one finite route step; the
/// request's work admission precedes every reached statement.
pub(super) fn macro_invocation_module_starts(
    read: MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    segments: &[&str],
    absolute: bool,
    edition: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<Vec<(i64, String)>>> {
    macro_invocation_module_starts_with_currency(
        read,
        topology,
        module,
        segments,
        absolute,
        edition,
        &mut CurrencyCheck::ValidateNow,
        charge,
    )
}

#[allow(clippy::too_many_arguments)]
fn macro_invocation_module_starts_with_currency(
    read: MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    segments: &[&str],
    absolute: bool,
    edition: &str,
    currency: &mut CurrencyCheck<'_>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<Vec<(i64, String)>>> {
    let conn = read.conn;
    let Some((first, rest)) = segments.split_first() else {
        return Ok(Ok(Vec::new()));
    };
    let mut starts = BTreeSet::new();
    match *first {
        "crate" => {
            starts.insert((topology, "crate".to_owned()));
        }
        "self" => {
            starts.insert((topology, module.to_owned()));
        }
        "super" => {
            if !charge(1) {
                return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
            }
            if let Some(parent) = conn
                .prepare_cached(PARENT)?
                .query_row(params![topology, module], |row| row.get::<_, String>(0))
                .optional()?
            {
                starts.insert((topology, parent));
            }
        }
        name => {
            if !(absolute && edition != "2015") {
                if !check_or_enqueue_publication_input(
                    read,
                    PublicationInputKey {
                        crate_summary: topology,
                        module: if absolute { "crate" } else { module }.to_owned(),
                        blob: 0,
                        persisted_blob: 0,
                        scope: 0,
                        is_local: false,
                        name: name.to_owned(),
                        namespace: "type".to_owned(),
                    },
                    currency,
                    charge,
                )? {
                    return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                }
                if !charge(1) {
                    return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                }
                match certified_macro_module_starts(
                    conn,
                    topology,
                    if absolute { "crate" } else { module },
                    name,
                    topology,
                    module,
                )? {
                    Ok(routes) => starts.extend(routes),
                    Err(reason) => return Ok(Err(reason)),
                }
            }
            if starts.is_empty() {
                if !charge(1) {
                    return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                }
                let dep_rows = conn
                    .prepare_cached(DEPENDENCY.as_str())?
                    .query_map(
                        params![
                            topology,
                            name,
                            super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                        ],
                        |row| row.get::<_, Option<i64>>(0),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for dep in dep_rows {
                    let Some(dep) = dep else {
                        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                    };
                    starts.insert((dep, "crate".to_owned()));
                }
            }
        }
    }
    continue_macro_module_starts_with_currency(
        read, starts, rest, topology, module, currency, charge,
    )
}

/// Validate currency of every publication module in `pending` (and, for globs,
/// their transitive module-scope glob inputs) and report whether every reached
/// glob input is selected and closed.
///
/// With `name`, the walk also follows the named publication inputs of that
/// name (re-exports in the type, value and macro namespaces, including their
/// glob alternatives) from each reached module, renaming through each hop.
/// Persisted macro routes and alternatives record only the providers that
/// currently bind the name as a macro; a provider whose edit would give the
/// name a macro binding is reached only through these inputs and the module's
/// globs. An unselected provider is reported as not closed, never skipped.
/// The walk is iterative; `visited` ends glob and re-export cycles.
pub(super) fn macro_publication_targets_are_current(
    read: MacroPublicationRead<'_>,
    pending: Vec<(i64, String)>,
    glob: bool,
    name: Option<&str>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<bool>> {
    macro_publication_targets_with_closure_policy(read, pending, glob, name, None, charge)
}

fn macro_publication_targets_with_closure_policy(
    read: MacroPublicationRead<'_>,
    pending: Vec<(i64, String)>,
    glob: bool,
    name: Option<&str>,
    open_owner_policy: Option<&str>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<bool>> {
    let conn = read.conn;
    // Currency is required even beside an existing positive endpoint. Only
    // negative authority requires every input to be selected and closed.
    let mut closed = !glob || !pending.is_empty();
    let mut pending = pending
        .into_iter()
        .map(|(target, path)| (target, path, name.map(str::to_owned)))
        .collect::<Vec<_>>();
    let mut visited = BTreeSet::new();
    while let Some((target, path, name)) = pending.pop() {
        if !visited.insert((target, path.clone(), name.clone())) {
            continue;
        }
        if !macro_publication_module_is_current(read, target, &path, charge)? {
            return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
        }
        if let Some(name) = &name {
            for namespace in ["type", "value", "macro"] {
                if !charge(1) {
                    return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                }
                let inputs = conn
                    .prepare_cached(
                        super::super::rust_unit_summaries::BINDING_PUBLICATION_INPUTS_SQL,
                    )?
                    .query_map(params![target, path, 0, 0, name, namespace], |row| {
                        Ok((
                            row.get::<_, Option<i64>>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(4)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for (provider, module, provider_name) in inputs {
                    let Some(provider) = provider else {
                        closed = false;
                        continue;
                    };
                    pending.push((provider, module, Some(provider_name)));
                }
            }
        }
        if glob {
            if !charge(1) {
                return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
            }
            let owner_closed: Option<bool> = conn
                .prepare_cached(
                    "SELECT owner.closed FROM selected_rust_unit_summaries unit
                 JOIN main.rust_resolution_unit_summary_binding_owners owner USING(summary_id)
                 WHERE unit.summary_id=?1 AND owner.kind='module' AND owner.module_path=?2",
                )?
                .query_row(params![target, path], |row| row.get(0))
                .optional()?;
            let owner_closed = if owner_closed == Some(false) {
                if let Some(sql) = open_owner_policy {
                    if !charge(1) {
                        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                    }
                    conn.prepare_cached(sql)?
                        .query_row(params![target, path], |row| row.get(0))?
                } else {
                    false
                }
            } else {
                owner_closed == Some(true)
            };
            closed &= owner_closed;
            if !charge(1) {
                return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
            }
            // These are the producer's published module-glob inputs, not a
            // request-time import resolver or a Cargo dependency traversal.
            let inputs = conn.prepare_cached(
                "SELECT DISTINCT provider.summary_id,glob.target_module_path,glob.source_import_id,glob.route_ordinal,glob.member_ordinal
                 FROM selected_rust_unit_summaries owner
                 JOIN main.rust_resolution_unit_summary_glob_imports glob
                   ON glob.summary_id=owner.summary_id AND glob.module_path=?2 AND glob.binder_scope=0
                 LEFT JOIN selected_rust_unit_summaries provider ON provider.unit_key=glob.target_unit_key
                 WHERE owner.summary_id=?1 ORDER BY 1,2"
            )?.query_map(params![target,path], |row|Ok((row.get::<_,Option<i64>>(0)?,row.get::<_,String>(1)?,row.get::<_,i64>(2)?,row.get::<_,i64>(3)?,row.get::<_,i64>(4)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (provider, provider_path, source_import, ordinal, member_ordinal) in inputs {
                let Some(provider) = provider else {
                    if open_owner_policy.is_some() {
                        if !charge(1) {
                            return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                        }
                        // `source_import_id` and `route_ordinal` are blob-local,
                        // so the member identity is part of the pair. A missing
                        // member means the evidence was read from another
                        // member of the same module and cannot certify this
                        // glob: compare it here so a dropped member condition
                        // fails closed, and assert the pair in debug builds.
                        let matched_member: Option<i64> =
                            conn.prepare_cached(PRELUDE_UNSELECTED_GLOB)?.query_row(
                                params![target, path, source_import, ordinal, member_ordinal],
                                |row| row.get(0),
                            )?;
                        debug_assert!(
                            matched_member.is_none_or(|matched| matched == member_ordinal),
                            "external glob evidence for member {matched_member:?} paired with input member {member_ordinal}"
                        );
                        closed &= matched_member == Some(member_ordinal);
                    } else {
                        closed = false;
                    }
                    continue;
                };
                pending.push((provider, provider_path, name.clone()));
            }
        }
    }
    Ok(Ok(closed))
}

/// Validate the publication modules reached by a written import before using
/// its flattened predecessor endpoint. The path is parser-produced syntax.
#[allow(clippy::too_many_arguments)]
pub(super) fn macro_import_publications_are_current(
    read: MacroPublicationRead<'_>,
    crate_summary: i64,
    module: &str,
    segments: &[&str],
    import: &brokk_bifrost_rust::imports::RustProjectedImport,
    local_scope: Option<MacroImportLocalScope>,
    edition: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<bool>> {
    let pending = match macro_import_module_starts(
        read,
        crate_summary,
        module,
        segments,
        import.import.info.is_global,
        local_scope,
        edition,
        charge,
    )? {
        Ok(pending) => pending,
        Err(reason) => return Ok(Err(reason)),
    };
    // A glob target's publication inputs are module-scope reexports even
    // when the caller's glob binder is block-local. Named prefixes do not
    // acquire these whole-input obligations.
    let glob = import.import.binding_name().is_glob();
    macro_publication_targets_are_current(read, pending, glob, None, charge)
}

pub(super) const PRELUDE_LOCAL_EXTERNAL_GLOB: &str =
    include_str!("rust_crate_prelude_local_external_glob.sql");

const PRELUDE_OPEN_OWNER: &str = concat!(
    include_str!("rust_crate_prelude_external_globs.sql"),
    include_str!("rust_crate_prelude_open_owner.sql"),
);
const PRELUDE_DIRECT_GLOB: &str = concat!(
    include_str!("rust_crate_prelude_external_globs.sql"),
    include_str!("rust_crate_prelude_direct_glob.sql"),
);
const PRELUDE_UNSELECTED_GLOB: &str = concat!(
    include_str!("rust_crate_prelude_external_globs.sql"),
    "SELECT (SELECT member_ordinal FROM external_globs
             WHERE source_import_id=?3 AND ordinal=?4 AND member_ordinal=?5)",
);

/// Check glob closure under the valid-code standard-prelude macro rule.
#[allow(clippy::too_many_arguments)]
pub(super) fn prelude_macro_import_publications_are_current(
    read: MacroPublicationRead<'_>,
    crate_summary: i64,
    module: &str,
    segments: &[&str],
    import: &brokk_bifrost_rust::imports::RustProjectedImport,
    edition: &str,
    direct_globs: &mut Option<BTreeSet<(String, usize)>>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<bool>> {
    let pending = match macro_import_module_starts(
        read,
        crate_summary,
        module,
        segments,
        import.import.info.is_global,
        None,
        edition,
        charge,
    )? {
        Ok(pending) => pending,
        Err(reason) => return Ok(Err(reason)),
    };
    if pending.is_empty() {
        let Some((root, path)) = segments.first().zip(import.import.info.path.as_ref()) else {
            return Ok(Ok(false));
        };
        if !charge(1) {
            return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
        }
        // E0659 makes a different glob-imported macro ambiguous with the std prelude, so valid code preserves identity (#16450).
        if direct_globs.is_none() {
            let rows = read
                .conn
                .prepare_cached(PRELUDE_DIRECT_GLOB)?
                .query_map(params![crate_summary, module], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            *direct_globs = Some(rows);
        }
        let closed = direct_globs
            .as_ref()
            .unwrap()
            .contains(&(root.to_string(), path.declaration_start_byte));
        return Ok(Ok(closed));
    }
    macro_publication_targets_with_closure_policy(
        read,
        pending,
        true,
        None,
        Some(PRELUDE_OPEN_OWNER),
        charge,
    )
}

/// Continue a proven lexical root through the same selected publication walk,
/// retaining the original caller's visibility authority.
pub(super) fn continue_macro_module_starts(
    read: MacroPublicationRead<'_>,
    starts: BTreeSet<(i64, String)>,
    segments: &[&str],
    topology: i64,
    module: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<Vec<(i64, String)>>> {
    continue_macro_module_starts_with_currency(
        read,
        starts,
        segments,
        topology,
        module,
        &mut CurrencyCheck::ValidateNow,
        charge,
    )
}

#[allow(clippy::too_many_arguments)]
fn continue_macro_module_starts_with_currency(
    read: MacroPublicationRead<'_>,
    mut starts: BTreeSet<(i64, String)>,
    segments: &[&str],
    topology: i64,
    module: &str,
    currency: &mut CurrencyCheck<'_>,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<Vec<(i64, String)>>> {
    let conn = read.conn;
    if starts.len() > 1 {
        return Ok(Err(StandardMacroIdentityUnknown::Ambiguous));
    }
    for segment in segments {
        let mut next = BTreeSet::new();
        for (target, path) in starts {
            if !charge(1) {
                return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
            }
            if *segment == "super" {
                if let Some(parent) = conn
                    .prepare_cached(PARENT)?
                    .query_row(params![target, path], |row| row.get::<_, String>(0))
                    .optional()?
                {
                    next.insert((target, parent));
                }
            } else {
                if !check_or_enqueue_publication_input(
                    read,
                    PublicationInputKey {
                        crate_summary: target,
                        module: path.clone(),
                        blob: 0,
                        persisted_blob: 0,
                        scope: 0,
                        is_local: false,
                        name: (*segment).to_owned(),
                        namespace: "type".to_owned(),
                    },
                    currency,
                    charge,
                )? {
                    return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                }
                match certified_macro_module_starts(conn, target, &path, segment, topology, module)?
                {
                    Ok(routes) => next.extend(routes),
                    Err(reason) => return Ok(Err(reason)),
                }
            }
        }
        if next.len() > 1 {
            return Ok(Err(StandardMacroIdentityUnknown::Ambiguous));
        }
        starts = next;
    }
    Ok(Ok(starts.into_iter().collect()))
}

/// Whether a module, or a module its glob imports reach, holds a gap on one
/// name: a declaration or import whose cfg activation is unknown, a module that
/// is unplaced or duplicated, an unresolved visibility, or an open inventory
/// for the name. `?1` and `?2` are the glob target's summary and module path,
/// `?3` the name; the gap kinds are the ones the producer ties to a name.
/// Every glob import of a module counts, private or public: following more
/// globs only refuses more. A closure unit that is not selected cannot be
/// read, which also counts as a gap. Block and function scoped globs never
/// re-export, so only module scope (`binder_scope=0`) is followed. A
/// `UNION` key bounds the recursion; no Rust recursion or depth limit is used.
pub(super) const GLOB_CLOSURE_NAME_GAP: &str = "WITH RECURSIVE closure(unit_key,module_path) AS (
 SELECT unit.unit_key,?2 FROM selected_rust_unit_summaries unit WHERE unit.summary_id=?1
 UNION
 SELECT glob.target_unit_key,glob.target_module_path
 FROM closure CROSS JOIN selected_rust_unit_summaries unit ON unit.unit_key=closure.unit_key
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports glob ON glob.summary_id=unit.summary_id
 AND glob.module_path=closure.module_path AND glob.binder_scope=0
)
SELECT 1 FROM closure LEFT JOIN selected_rust_unit_summaries unit ON unit.unit_key=closure.unit_key
 WHERE unit.summary_id IS NULL
UNION ALL
SELECT 1 FROM closure CROSS JOIN selected_rust_unit_summaries unit ON unit.unit_key=closure.unit_key
 CROSS JOIN main.rust_resolution_unit_summary_gaps gap ON gap.summary_id=unit.summary_id
 AND gap.subject=closure.module_path || '::' || ?3
 AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement','unresolved_visibility','open_export_inventory')";
pub(in crate::analyzer::store) const GLOB_CLOSURE_NAME_GAP_WITH_UNITS: &str = "WITH RECURSIVE closure(unit_key,module_path) AS (
 SELECT unit.unit_key,?2 FROM selected_rust_unit_summaries unit WHERE unit.summary_id=?1
 UNION
 SELECT glob.target_unit_key,glob.target_module_path
 FROM closure CROSS JOIN selected_rust_unit_summaries unit ON unit.unit_key=closure.unit_key
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports glob ON glob.summary_id=unit.summary_id
 AND glob.module_path=closure.module_path AND glob.binder_scope=0
)
SELECT 0 AS row_kind,unit_key FROM closure
UNION SELECT 1,NULL WHERE EXISTS(
 SELECT 1 FROM closure LEFT JOIN selected_rust_unit_summaries unit ON unit.unit_key=closure.unit_key
 WHERE unit.summary_id IS NULL
) OR EXISTS(
 SELECT 1 FROM closure CROSS JOIN selected_rust_unit_summaries unit ON unit.unit_key=closure.unit_key
 CROSS JOIN main.rust_resolution_unit_summary_gaps gap ON gap.summary_id=unit.summary_id
 AND gap.subject=closure.module_path || '::' || ?3
 AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement','unresolved_visibility','open_export_inventory')
 AND EXISTS(
  SELECT 1 FROM json_each(CASE WHEN json_type(gap.detail,'$.evidence') IS 'array' AND json_array_length(gap.detail,'$.evidence')>0
   THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
  WHERE CASE WHEN evidence.type IS 'object' THEN
   json_extract(evidence.value,'$.binder_scope') IS NULL
   OR (json_extract(evidence.value,'$.member_blob')=0 AND json_extract(evidence.value,'$.binder_scope')=0) ELSE 1 END
 )
 AND NOT (gap.gap_kind='unknown_activation'
          AND json_type(gap.detail,'$.evidence') IS 'array'
          AND COALESCE(json_array_length(gap.detail,'$.evidence'),0)>0
          AND EXISTS(SELECT 1 FROM json_each(gap.detail,'$.evidence') ev
                     WHERE CASE WHEN ev.type IS 'object'
                                THEN json_extract(ev.value,'$.binder_scope') IS NULL
                                     OR (json_extract(ev.value,'$.member_blob') IS 0
                                         AND json_extract(ev.value,'$.binder_scope') IS 0)
                                ELSE 1 END)
          AND NOT EXISTS(SELECT 1 FROM json_each(gap.detail,'$.evidence') ev
                         WHERE NOT (CASE WHEN ev.type IS 'object'
                                         THEN NOT (json_extract(ev.value,'$.member_blob') IS 0
                                                   AND json_extract(ev.value,'$.binder_scope') IS 0)
                                              AND (json_extract(ev.value,'$.binder_scope') IS NOT NULL
                                                   OR (json_extract(ev.value,'$.subject_level') IS 'module'
                                                       AND json_extract(ev.value,'$.declaration_id') IS NOT NULL))
                                         ELSE 0 END)))
) ORDER BY 1,2";
pub(super) const BINDING_TARGET_TOPOLOGY: &str = "SELECT summary_id
 FROM selected_rust_unit_summaries WHERE unit_key=unhex(?1)";
pub(super) const BINDING_INVENTORY: &str = concat!(
    "SELECT json_object('evidence',json_group_array(json(evidence.value) ORDER BY evidence.key))
 FROM selected_rust_unit_summaries unit CROSS JOIN main.rust_resolution_unit_summary_gaps gap
 ON gap.summary_id=unit.summary_id AND gap.gap_kind='open_export_inventory' AND gap.subject=?2 || '::' || ?4
 CROSS JOIN json_each(gap.detail,'$.evidence') evidence
 WHERE unit.summary_id=?1 AND json_extract(evidence.value,'$.member_blob')=?5
 AND json_extract(evidence.value,'$.binder_scope')=?6
 AND json_extract(evidence.value,'$.reason') IN ('InconsistentPrecedence','CyclicExpansion','OpenBoundary','UnsupportedImportTarget','UnsupportedGlobConflictVisibility')
 AND (?3='' OR json_extract(evidence.value,'$.namespace') IS NULL OR json_extract(evidence.value,'$.namespace')=?3)
 GROUP BY gap.summary_id,gap.subject
 UNION ALL
 SELECT json(gap.detail) FROM selected_rust_unit_summaries unit
 CROSS JOIN main.rust_resolution_unit_summary_gaps gap ON gap.summary_id=unit.summary_id
 AND gap.subject=?2 AND gap.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
 WHERE unit.summary_id=?1 AND EXISTS(
 SELECT 1 FROM main.rust_resolution_unit_summary_gaps scoped
 CROSS JOIN json_each(scoped.detail,'$.evidence') evidence
 WHERE scoped.summary_id=unit.summary_id AND scoped.gap_kind='open_export_inventory' AND scoped.subject=?2 || '::' || ?4
 AND json_extract(evidence.value,'$.member_blob')=?5 AND json_extract(evidence.value,'$.binder_scope')=?6
 AND (?3='' OR json_extract(evidence.value,'$.namespace')=?3) AND json_extract(evidence.value,'$.reason')='OpenBoundary'
 AND json_extract(evidence.value,'$.boundary')='workspace_local')",
    "\n UNION ALL\n",
    // Scoped blockers also cover names never demanded during derivation. Keep
    // this arm independent of the legacy gap rows (P1 surface-reader port).
    "SELECT json_object('evidence',json_group_array(json_object(
 'reason',blocker.reason,'boundary',blocker.boundary,'namespace',blocker.namespace,
 'member_blob',?5,'binder_scope',?6,'evidence_kind',blocker.evidence_kind,
 'import_ordinal',blocker.evidence_import_ordinal,
 'import_context',json((SELECT json_array(
 json(CASE WHEN leading_absolute=1 THEN 'true' ELSE 'false' END),cfg_condition)
 FROM source_rust_import_targets
 WHERE blob_id=?5 AND ordinal=blocker.evidence_import_ordinal)),
 'import_path',json((SELECT json_group_array(segment) FROM (
 SELECT segment FROM source_rust_import_module_segments
 WHERE blob_id=?5 AND import_ordinal=blocker.evidence_import_ordinal ORDER BY ordinal))))))
 FROM selected_rust_unit_summaries unit
 CROSS JOIN main.resolution_unit_summary_members member
 ON member.summary_id=unit.summary_id AND member.blob_id=?5
 CROSS JOIN main.rust_resolution_unit_summary_binding_owners owner INDEXED BY rust_summary_local_owner
 ON owner.summary_id=unit.summary_id AND owner.module_path=?2
 AND owner.member_ordinal=member.member_ordinal AND owner.native_scope=?6 AND owner.kind='local'
 CROSS JOIN main.rust_resolution_unit_summary_binding_blockers blocker
 ON blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
 AND blocker.namespace IN ('type','value','macro') AND blocker.name IN ('',?4)
 WHERE unit.summary_id=?1 AND ?5<>0 AND (?3='' OR blocker.namespace=?3)
 AND blocker.reason='UnsupportedImportTarget'
 AND blocker.evidence_kind='import' AND blocker.evidence_form='local'
 AND blocker.evidence_member_ordinal=member.member_ordinal
 AND (blocker.name<>'' OR NOT EXISTS(
 SELECT 1 FROM main.rust_resolution_unit_summary_binding_names certificate
 WHERE certificate.summary_id=owner.summary_id AND certificate.owner_handle=owner.owner_handle
 AND certificate.namespace=blocker.namespace AND certificate.name=?4 AND certificate.complete=1))
 GROUP BY owner.summary_id,owner.owner_handle",
    "\n UNION ALL\n",
    // The unplaced-glob-source arm: a lookup with a block or function binder
    // scope (`?5` member blob or `?6` binder scope nonzero) never stops the
    // walk on the enclosing module's explicit binding.
    include_str!("rust_crate_point_unplaced_glob_sources_head.sql"),
    include_str!("rust_crate_unplaced_glob_predicate_head.sql"),
    " (?5<>0 OR ?6<>0)\n OR ",
    include_str!("rust_crate_unplaced_glob_predicate_tail.sql"),
    include_str!("rust_crate_point_unplaced_glob_sources_tail.sql")
);
pub(super) const UNKNOWN_IMPORT_INVENTORY: &str = "SELECT json_object('evidence',json_group_array(json(evidence.value) ORDER BY evidence.key))
 FROM selected_rust_unit_summaries AS unit
 -- Drive separate primary-key seeks for the module and binding subjects.
 CROSS JOIN (SELECT 0 AS binding UNION ALL SELECT 1) AS subject_kind
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=unit.summary_id AND gap.gap_kind IN ('unknown_activation','open_export_inventory')
  AND gap.subject=CASE subject_kind.binding WHEN 0 THEN ?2 ELSE ?2 || '::' || ?3 END
 CROSS JOIN json_each(gap.detail,'$.evidence') AS evidence
 WHERE unit.summary_id=?1
 AND (gap.gap_kind='unknown_activation' AND json_extract(evidence.value,'$.import_ordinal') IS NOT NULL
 AND ((?5=0 AND ?6=0 AND json_extract(evidence.value,'$.binder_scope') IS NULL) OR (json_extract(evidence.value,'$.member_blob')=?5 AND json_extract(evidence.value,'$.binder_scope')=?6))
 AND (json_extract(evidence.value,'$.namespace') IS NULL OR json_extract(evidence.value,'$.namespace')=?4)
 OR (json_extract(evidence.value,'$.member_blob')=?5
 AND json_extract(evidence.value,'$.binder_scope')=?6
 AND json_extract(evidence.value,'$.reason') IN ('InconsistentPrecedence','CyclicExpansion','OpenBoundary','UnsupportedImportTarget','UnsupportedGlobConflictVisibility')
 AND (json_extract(evidence.value,'$.namespace') IS NULL OR json_extract(evidence.value,'$.namespace')=?4)))
 GROUP BY gap.summary_id,gap.gap_kind,gap.subject";
/// Fast covering-index presence check for `unresolved_import` / `unresolved_reexport`
/// gaps in one selected Rust crate summary (#14999).
pub(super) const SUMMARY_HAS_UNRESOLVED_IMPORT_GAPS: &str = "SELECT 1
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=unit.summary_id
 AND gap.gap_kind IN ('unresolved_import','unresolved_reexport')
 WHERE unit.summary_id=?1
 LIMIT 1";
/// Scoped `unresolved_import` / `unresolved_reexport` gaps consulted by one
/// `(summary, module, blob, binder_scope, namespace, name, access_mode, allowed_visibilities)` lookup (#14999).
///
/// `?8` (`access_mode`): `0` = same-crate module/descendant or local scope (all visibilities),
/// `1` = same-crate sibling module (filtered by exact Rust visibility domain via `?9`),
/// `2` = cross-crate dependency (`visibility = 'public'`).
/// `?9` (`allowed_visibilities`): JSON array of `source_rust_import_targets.visibility` spellings
/// whose visibility domain covers the requester module when `?8 = 1` (including Rust 2015
/// crate-root-relative `in <ancestor>` paths; unresolvable restrictions already emit
/// `unresolved_visibility` gaps).
///
/// Arm 1: unresolved named import/re-export of `?3` in the consulted scope (`module_path::name`).
/// Arm 2: conflicting lexical-scope bindings of `?3` in the consulted scope (`module_path::name:ns`).
/// Arm 3: active unresolved glob import/re-export in the consulted scope (`module_path` or `module_path::*`),
///        discharged when an explicit non-glob binding of `?3` in the same scope and namespace shadows it.
pub(super) const CONSULTED_UNRESOLVED_IMPORT_GAPS: &str = "SELECT gap.subject, evidence.value
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=unit.summary_id
 AND gap.gap_kind IN ('unresolved_import','unresolved_reexport')
 AND gap.subject=?2 || '::' || ?3
 CROSS JOIN json_each(gap.detail, '$.evidence') AS evidence
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS ctx
  ON ctx.summary_id=unit.summary_id
 WHERE unit.summary_id=?1
   AND json_type(evidence.value,'$.import_ordinal') IS 'integer'
   AND (
     (?7=1 AND EXISTS(
       SELECT 1 FROM temp.rust_unit_summary_placements AS placement
       CROSS JOIN main.resolution_unit_summary_members AS member
        ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
       CROSS JOIN source_rust_module_scopes AS scope
        ON scope.blob_id=member.blob_id AND scope.ordinal=placement.scope_ordinal
       CROSS JOIN source_rust_import_targets AS imported
        ON imported.blob_id=member.blob_id
       AND imported.ordinal=CAST(evidence.value->>'import_ordinal' AS INTEGER)
       AND imported.native_scope=scope.resolution_scope
       AND imported.is_glob=0
       AND imported.bound_name=?3
       LEFT JOIN source_import_segments AS head_seg
        ON head_seg.blob_id=imported.blob_id
       AND head_seg.import_id=imported.source_import_id
       AND head_seg.ordinal=0
       WHERE placement.summary_id=unit.summary_id AND placement.module_path=?2
         AND placement.scope_ordinal IS NOT NULL AND scope.resolution_scope IS NOT NULL
         AND (?8=0
              OR (?8=2 AND imported.visibility='public')
              OR (?8=1 AND imported.visibility IN (SELECT value FROM json_each(?9))))
         AND cr_cfg(imported.cfg_condition, json(ctx.cfg_atoms))=1
         AND (
           json_type(evidence.value,'$.target_crate') IS 'text'
           OR COALESCE(head_seg.segment, imported.imported_name) IN ('crate','self','super')
           OR COALESCE(head_seg.segment, imported.imported_name)=ctx.crate_name
           OR EXISTS(
             SELECT 1 FROM main.rust_resolution_unit_summary_dependencies AS dep
             WHERE dep.summary_id=unit.summary_id
               AND dep.extern_name=COALESCE(head_seg.segment, imported.imported_name)
               AND dep.assigned_key IS NOT NULL
           )
           OR (
             imported.is_extern_crate=0
             AND NOT (ctx.edition<>'2015' AND imported.leading_absolute=1)
             AND (
               EXISTS(
                 SELECT 1 FROM main.rust_resolution_unit_summary_container_attributes AS container
                 WHERE container.summary_id=unit.summary_id
                   AND container.module_path IN (
                     ?2 || '::' || COALESCE(head_seg.segment, imported.imported_name),
                     CASE WHEN ctx.edition='2015'
                       THEN 'crate::' || COALESCE(head_seg.segment, imported.imported_name)
                       ELSE ?2 || '::' || COALESCE(head_seg.segment, imported.imported_name)
                     END
                   )
               )
               OR EXISTS(
                 SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS head_owner
                   INDEXED BY rust_summary_module_owner
                 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS head_alt
                   INDEXED BY rust_summary_alternatives_owner
                  ON head_alt.summary_id=head_owner.summary_id
                 AND head_alt.owner_handle=head_owner.owner_handle
                 WHERE head_owner.summary_id=unit.summary_id
                   AND head_owner.module_path IN (?2, CASE WHEN ctx.edition='2015' THEN 'crate' ELSE ?2 END)
                   AND head_owner.kind='module'
                   AND head_alt.namespace='type'
                   AND head_alt.name=COALESCE(head_seg.segment, imported.imported_name)
               )
               OR EXISTS(
                 SELECT 1 FROM temp.rust_unit_summary_placements AS alias_p
                 CROSS JOIN main.resolution_unit_summary_members AS alias_m
                  ON alias_m.summary_id=alias_p.summary_id AND alias_m.member_ordinal=alias_p.member_ordinal
                 CROSS JOIN source_rust_module_scopes AS alias_s
                  ON alias_s.blob_id=alias_m.blob_id AND alias_s.ordinal=alias_p.scope_ordinal
                 CROSS JOIN source_rust_import_targets AS alias_imp
                  ON alias_imp.blob_id=alias_m.blob_id
                 AND alias_imp.native_scope=alias_s.resolution_scope
                 AND alias_imp.is_glob=0
                 AND alias_imp.bound_name=COALESCE(head_seg.segment, imported.imported_name)
                 LEFT JOIN source_import_segments AS alias_head
                  ON alias_head.blob_id=alias_imp.blob_id
                 AND alias_head.import_id=alias_imp.source_import_id
                 AND alias_head.ordinal=0
                 WHERE alias_p.summary_id=unit.summary_id
                   AND alias_p.module_path IN (?2, CASE WHEN ctx.edition='2015' THEN 'crate' ELSE ?2 END)
                   AND alias_p.scope_ordinal IS NOT NULL
                   AND alias_s.resolution_scope IS NOT NULL
                   AND cr_cfg(alias_imp.cfg_condition, json(ctx.cfg_atoms))=1
                   AND NOT (alias_imp.blob_id=imported.blob_id AND alias_imp.ordinal=imported.ordinal)
                   AND (
                     COALESCE(alias_head.segment, alias_imp.imported_name) NOT IN ('std','core','alloc')
                     OR EXISTS(
                       SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS comp_owner
                         INDEXED BY rust_summary_module_owner
                       CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS comp_alt
                         INDEXED BY rust_summary_alternatives_owner
                        ON comp_alt.summary_id=comp_owner.summary_id
                       AND comp_alt.owner_handle=comp_owner.owner_handle
                       WHERE comp_owner.summary_id=unit.summary_id
                         AND comp_owner.module_path=?2
                         AND comp_owner.kind='module'
                         AND (?4='' OR comp_alt.namespace=?4)
                         AND comp_alt.name=?3
                     )
                   )
               )
             )
           )
         )
         AND NOT EXISTS(
           SELECT 1 FROM main.rust_resolution_unit_summary_import_routes AS route
           WHERE route.summary_id=unit.summary_id
             AND route.member_ordinal=member.member_ordinal
             AND route.import_id=imported.source_import_id
             AND route.route_ordinal=imported.ordinal
             AND route.module_path=?2
         )
         AND NOT EXISTS(
           SELECT 1 FROM temp.selected_rust_root_route_coverage AS coverage
           CROSS JOIN main.rust_placement_root_route_selections AS selection
  ON selection.workspace_id=coverage.workspace_id AND selection.lang='rust'
 AND selection.generation=coverage.generation AND selection.unit_key=unit.unit_key
 AND selection.rel_path=member.rel_path AND selection.summary_id=unit.summary_id AND selection.blob_id=member.blob_id
 AND selection.valid_from<=coverage.revision
 AND (selection.valid_until IS NULL OR coverage.revision<selection.valid_until)
           CROSS JOIN main.rust_placement_root_route_seals AS seal
             ON seal.summary_id=unit.summary_id
            AND seal.rel_path=member.rel_path
            AND seal.blob_id=member.blob_id
            AND seal.authority_digest=selection.product_digest
            AND seal.derivation_identity=coverage.derivation_identity
           CROSS JOIN temp.selected_resolution_mounts AS mount
             INDEXED BY selected_resolution_mounts_blob_ordinal
             ON mount.blob_id=member.blob_id
            AND mount.storage_language='rust'
            AND mount.persisted_relative_path=member.rel_path
           CROSS JOIN main.resolution_rust_reference_contexts AS reference
             ON reference.blob_id=imported.blob_id
            AND reference.source_occurrence=imported.target_occurrence_id
           CROSS JOIN main.resolution_semantic_sites AS bridge
             ON bridge.blob_id=reference.blob_id
            AND bridge.source_site=reference.source_site
            AND bridge.semantic_key=reference.semantic_key
           CROSS JOIN main.rust_placement_root_routes AS route
             INDEXED BY rust_placement_root_routes_point
             ON route.summary_id=seal.summary_id
            AND route.rel_path=seal.rel_path
            AND route.blob_id=seal.blob_id
            AND route.authority_digest=seal.authority_digest
            AND route.member_ordinal=member.member_ordinal
            AND route.reference_source_site=bridge.source_site
            AND route.module_path=?2
           CROSS JOIN temp.selected_rust_unit_summaries AS dependency
             ON dependency.unit_key=route.target_unit_key
           WHERE (
             -- Branch 1: PUBLISHED_OPEN_INVENTORY already emits the macro/open boundary for this
             -- exact import (the exact condition `rust_crate_point_targets.sql:149,185` follows).
             gap.gap_kind='unresolved_import' AND ?8=0
           ) OR NOT EXISTS(
             -- Branch 2: route precedence is decided across every candidate endpoint of this
             -- rooted import: no candidate endpoint may target an unselected unit, an unclosed
             -- module without a decided `InconsistentPrecedence`/`CyclicExpansion` blocker, or a
             -- module with any other blocker for this name or module-wide (`''`).
             SELECT 1
             FROM main.rust_placement_root_routes AS cand
               INDEXED BY rust_placement_root_routes_point
             WHERE cand.summary_id=seal.summary_id
               AND cand.rel_path=seal.rel_path
               AND cand.blob_id=seal.blob_id
               AND cand.authority_digest=seal.authority_digest
               AND cand.member_ordinal=member.member_ordinal
               AND cand.reference_source_site=bridge.source_site
               AND cand.module_path=?2
               AND NOT EXISTS(
                 SELECT 1
                 FROM temp.selected_rust_unit_summaries AS dep_unit
                 CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS dep_owner
                   INDEXED BY rust_summary_module_owner
                  ON dep_owner.summary_id=dep_unit.summary_id
                 AND dep_owner.module_path=cand.target_module_path
                 AND dep_owner.kind='module'
                 WHERE dep_unit.unit_key=cand.target_unit_key
                   AND NOT EXISTS(
                     SELECT 1
                     FROM main.rust_resolution_unit_summary_binding_blockers AS dep_blocker
                     WHERE dep_blocker.summary_id=dep_owner.summary_id
                       AND dep_blocker.owner_handle=dep_owner.owner_handle
                       AND (?4='' OR dep_blocker.namespace=?4)
                       AND dep_blocker.name IN ('', cand.target_name)
                       AND dep_blocker.reason NOT IN ('InconsistentPrecedence', 'CyclicExpansion')
                   )
                   AND (
                     dep_owner.closed=1
                     OR EXISTS(
                       SELECT 1
                       FROM main.rust_resolution_unit_summary_binding_blockers AS prec_blocker
                       WHERE prec_blocker.summary_id=dep_owner.summary_id
                         AND prec_blocker.owner_handle=dep_owner.owner_handle
                         AND (?4='' OR prec_blocker.namespace=?4)
                         AND prec_blocker.name IN ('', cand.target_name)
                         AND prec_blocker.reason IN ('InconsistentPrecedence', 'CyclicExpansion')
                     )
                   )
               )
           )
         )
     ))
     OR (?7=0 AND EXISTS(
       SELECT 1 FROM main.resolution_unit_summary_members AS member
         INDEXED BY resolution_unit_summary_members_blob
       CROSS JOIN source_rust_import_targets AS imported
        ON imported.blob_id=member.blob_id
       AND imported.ordinal=CAST(evidence.value->>'import_ordinal' AS INTEGER)
       AND imported.native_scope=?6
       AND imported.is_glob=0
       AND imported.bound_name=?3
       LEFT JOIN source_import_segments AS head_seg
        ON head_seg.blob_id=imported.blob_id
       AND head_seg.import_id=imported.source_import_id
       AND head_seg.ordinal=0
       WHERE member.summary_id=unit.summary_id AND member.blob_id=?5
         AND cr_cfg(imported.cfg_condition, json(ctx.cfg_atoms))=1
         AND (
           json_type(evidence.value,'$.target_crate') IS 'text'
           OR COALESCE(head_seg.segment, imported.imported_name) IN ('crate','self','super')
           OR COALESCE(head_seg.segment, imported.imported_name)=ctx.crate_name
           OR EXISTS(
             SELECT 1 FROM main.rust_resolution_unit_summary_dependencies AS dep
             WHERE dep.summary_id=unit.summary_id
               AND dep.extern_name=COALESCE(head_seg.segment, imported.imported_name)
               AND dep.assigned_key IS NOT NULL
           )
           OR (
             imported.is_extern_crate=0
             AND NOT (ctx.edition<>'2015' AND imported.leading_absolute=1)
             AND (
               EXISTS(
                 SELECT 1 FROM main.rust_resolution_unit_summary_container_attributes AS container
                 WHERE container.summary_id=unit.summary_id
                   AND container.module_path IN (
                     ?2 || '::' || COALESCE(head_seg.segment, imported.imported_name),
                     CASE WHEN ctx.edition='2015'
                       THEN 'crate::' || COALESCE(head_seg.segment, imported.imported_name)
                       ELSE ?2 || '::' || COALESCE(head_seg.segment, imported.imported_name)
                     END
                   )
               )
               OR EXISTS(
                 SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS head_owner
                   INDEXED BY rust_summary_module_owner
                 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS head_alt
                   INDEXED BY rust_summary_alternatives_owner
                  ON head_alt.summary_id=head_owner.summary_id
                 AND head_alt.owner_handle=head_owner.owner_handle
                 WHERE head_owner.summary_id=unit.summary_id
                   AND head_owner.module_path IN (?2, CASE WHEN ctx.edition='2015' THEN 'crate' ELSE ?2 END)
                   AND head_owner.kind='module'
                   AND head_alt.namespace='type'
                   AND head_alt.name=COALESCE(head_seg.segment, imported.imported_name)
               )
               OR EXISTS(
                 WITH RECURSIVE local_chain(owner_handle, parent_owner_handle) AS (
                   SELECT o.owner_handle, o.parent_owner_handle
                   FROM main.rust_resolution_unit_summary_binding_owners AS o
                     INDEXED BY rust_summary_local_owner
                   WHERE o.summary_id=unit.summary_id
                     AND o.module_path=?2
                     AND o.kind='local'
                     AND o.member_ordinal=member.member_ordinal
                     AND o.native_scope=?6
                   UNION
                   SELECT p.owner_handle, p.parent_owner_handle
                   FROM local_chain AS c
                   JOIN main.rust_resolution_unit_summary_binding_owners AS p
                     ON p.summary_id=unit.summary_id AND p.owner_handle=c.parent_owner_handle
                   WHERE c.parent_owner_handle IS NOT NULL
                 )
                 SELECT 1 FROM local_chain AS lc
                 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS head_alt
                   INDEXED BY rust_summary_alternatives_owner
                  ON head_alt.summary_id=unit.summary_id
                 AND head_alt.owner_handle=lc.owner_handle
                 WHERE head_alt.namespace='type'
                   AND head_alt.name=COALESCE(head_seg.segment, imported.imported_name)
               )
               OR EXISTS(
                 SELECT 1 FROM temp.rust_unit_summary_placements AS alias_p
                 CROSS JOIN main.resolution_unit_summary_members AS alias_m
                  ON alias_m.summary_id=alias_p.summary_id AND alias_m.member_ordinal=alias_p.member_ordinal
                 CROSS JOIN source_rust_module_scopes AS alias_s
                  ON alias_s.blob_id=alias_m.blob_id AND alias_s.ordinal=alias_p.scope_ordinal
                 CROSS JOIN source_rust_import_targets AS alias_imp
                  ON alias_imp.blob_id=alias_m.blob_id
                 AND alias_imp.native_scope=alias_s.resolution_scope
                 AND alias_imp.is_glob=0
                 AND alias_imp.bound_name=COALESCE(head_seg.segment, imported.imported_name)
                 LEFT JOIN source_import_segments AS alias_head
                  ON alias_head.blob_id=alias_imp.blob_id
                 AND alias_head.import_id=alias_imp.source_import_id
                 AND alias_head.ordinal=0
                 WHERE alias_p.summary_id=unit.summary_id
                   AND alias_p.module_path IN (?2, CASE WHEN ctx.edition='2015' THEN 'crate' ELSE ?2 END)
                   AND alias_p.scope_ordinal IS NOT NULL
                   AND alias_s.resolution_scope IS NOT NULL
                   AND cr_cfg(alias_imp.cfg_condition, json(ctx.cfg_atoms))=1
                   AND NOT (alias_imp.blob_id=imported.blob_id AND alias_imp.ordinal=imported.ordinal)
                   AND (
                     COALESCE(alias_head.segment, alias_imp.imported_name) NOT IN ('std','core','alloc')
                     OR EXISTS(
                       SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS comp_owner
                         INDEXED BY rust_summary_local_owner
                       CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS comp_alt
                         INDEXED BY rust_summary_alternatives_owner
                        ON comp_alt.summary_id=comp_owner.summary_id
                       AND comp_alt.owner_handle=comp_owner.owner_handle
                       WHERE comp_owner.summary_id=unit.summary_id
                         AND comp_owner.module_path=?2
                         AND comp_owner.kind='local'
                         AND comp_owner.member_ordinal=member.member_ordinal
                         AND comp_owner.native_scope=?6
                         AND (?4='' OR comp_alt.namespace=?4)
                         AND comp_alt.name=?3
                     )
                   )
               )
               OR EXISTS(
                 SELECT 1 FROM source_rust_import_targets AS alias_imp
                 LEFT JOIN source_import_segments AS alias_head
                  ON alias_head.blob_id=alias_imp.blob_id
                 AND alias_head.import_id=alias_imp.source_import_id
                 AND alias_head.ordinal=0
                 WHERE alias_imp.blob_id=imported.blob_id
                   AND alias_imp.is_glob=0
                   AND alias_imp.bound_name=COALESCE(head_seg.segment, imported.imported_name)
                   AND alias_imp.local_start IS NOT NULL
                   AND imported.local_start IS NOT NULL
                   AND alias_imp.local_start<=imported.local_start
                   AND alias_imp.local_end>=imported.local_end
                   AND COALESCE(alias_imp.owner_module,'')=COALESCE(imported.owner_module,'')
                   AND cr_cfg(alias_imp.cfg_condition, json(ctx.cfg_atoms))=1
                   AND alias_imp.ordinal<>imported.ordinal
                   AND (
                     COALESCE(alias_head.segment, alias_imp.imported_name) NOT IN ('std','core','alloc')
                     OR EXISTS(
                       SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS comp_owner
                         INDEXED BY rust_summary_local_owner
                       CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS comp_alt
                         INDEXED BY rust_summary_alternatives_owner
                        ON comp_alt.summary_id=comp_owner.summary_id
                       AND comp_alt.owner_handle=comp_owner.owner_handle
                       WHERE comp_owner.summary_id=unit.summary_id
                         AND comp_owner.module_path=?2
                         AND comp_owner.kind='local'
                         AND comp_owner.member_ordinal=member.member_ordinal
                         AND comp_owner.native_scope=?6
                         AND (?4='' OR comp_alt.namespace=?4)
                         AND comp_alt.name=?3
                     )
                   )
               )
             )
           )
         )
         AND NOT EXISTS(
           SELECT 1 FROM main.rust_resolution_unit_summary_import_routes AS route
           WHERE route.summary_id=unit.summary_id
             AND route.member_ordinal=member.member_ordinal
             AND route.import_id=imported.source_import_id
             AND route.route_ordinal=imported.ordinal
             AND route.module_path=?2
         )
     ))
   )
 UNION ALL
 SELECT gap.subject, evidence.value
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=unit.summary_id
 AND gap.gap_kind='unresolved_import'
 AND gap.subject IN (?2 || '::' || ?3 || ':type', ?2 || '::' || ?3 || ':value', ?2 || '::' || ?3 || ':macro')
 CROSS JOIN json_each(gap.detail, '$.evidence') AS evidence
 WHERE unit.summary_id=?1
   AND (?4='' OR gap.subject=?2 || '::' || ?3 || ':' || ?4)
   AND (
     (?7=1 AND EXISTS(
       SELECT 1 FROM temp.rust_unit_summary_placements AS placement
       CROSS JOIN main.resolution_unit_summary_members AS member
        ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
       CROSS JOIN source_rust_module_scopes AS scope
        ON scope.blob_id=member.blob_id AND scope.ordinal=placement.scope_ordinal
       CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route1
         INDEXED BY rust_resolution_unit_summary_import_routes_module_scope
        ON route1.summary_id=unit.summary_id
       AND route1.module_path=?2
       AND route1.member_ordinal=member.member_ordinal
       AND route1.binder_scope=scope.resolution_scope
       AND route1.namespace=CASE
             WHEN gap.subject LIKE '%:type' THEN 'type'
             WHEN gap.subject LIKE '%:value' THEN 'value'
             ELSE 'macro'
           END
       AND route1.bound_name=?3
       CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route2
         INDEXED BY rust_resolution_unit_summary_import_routes_module_scope
        ON route2.summary_id=route1.summary_id
       AND route2.module_path=route1.module_path
       AND route2.member_ordinal=route1.member_ordinal
       AND route2.binder_scope=route1.binder_scope
       AND route2.namespace=route1.namespace
       AND route2.bound_name=route1.bound_name
       AND (route2.target_unit_key<>route1.target_unit_key
            OR route2.target_module_path<>route1.target_module_path
            OR route2.target_name<>route1.target_name)
       CROSS JOIN source_rust_import_targets AS imp1
        ON imp1.blob_id=member.blob_id AND imp1.ordinal=route1.route_ordinal
       CROSS JOIN source_rust_import_targets AS imp2
        ON imp2.blob_id=member.blob_id AND imp2.ordinal=route2.route_ordinal
       WHERE placement.summary_id=unit.summary_id AND placement.module_path=?2
         AND placement.scope_ordinal IS NOT NULL AND scope.resolution_scope IS NOT NULL
         AND (?8=0
              OR (?8=2 AND (imp1.visibility='public' OR imp2.visibility='public'))
              OR (?8=1 AND (
                imp1.visibility IN (SELECT value FROM json_each(?9))
                OR imp2.visibility IN (SELECT value FROM json_each(?9))
              )))
     ))
     OR (?7=0 AND EXISTS(
       SELECT 1 FROM main.resolution_unit_summary_members AS member
         INDEXED BY resolution_unit_summary_members_blob
       CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route1
         INDEXED BY rust_resolution_unit_summary_import_routes_module_scope
        ON route1.summary_id=unit.summary_id
       AND route1.module_path=?2
       AND route1.member_ordinal=member.member_ordinal
       AND route1.binder_scope=?6
       AND route1.namespace=CASE
             WHEN gap.subject LIKE '%:type' THEN 'type'
             WHEN gap.subject LIKE '%:value' THEN 'value'
             ELSE 'macro'
           END
       AND route1.bound_name=?3
       CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route2
         INDEXED BY rust_resolution_unit_summary_import_routes_module_scope
        ON route2.summary_id=route1.summary_id
       AND route2.module_path=route1.module_path
       AND route2.member_ordinal=route1.member_ordinal
       AND route2.binder_scope=route1.binder_scope
       AND route2.namespace=route1.namespace
       AND route2.bound_name=route1.bound_name
       AND (route2.target_unit_key<>route1.target_unit_key
            OR route2.target_module_path<>route1.target_module_path
            OR route2.target_name<>route1.target_name)
       WHERE member.summary_id=unit.summary_id AND member.blob_id=?5
     ))
   )
 UNION ALL
 SELECT gap.subject, evidence.value
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=unit.summary_id
 AND gap.gap_kind IN ('unresolved_import','unresolved_reexport')
 AND gap.subject IN (?2, ?2 || '::*')
 CROSS JOIN json_each(gap.detail, '$.evidence') AS evidence
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS ctx
  ON ctx.summary_id=unit.summary_id
 WHERE unit.summary_id=?1
   AND json_type(evidence.value,'$.import_ordinal') IS 'integer'
   AND (
     (?7=1 AND EXISTS(
       SELECT 1 FROM temp.rust_unit_summary_placements AS placement
       CROSS JOIN main.resolution_unit_summary_members AS member
        ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
       CROSS JOIN source_rust_module_scopes AS scope
        ON scope.blob_id=member.blob_id AND scope.ordinal=placement.scope_ordinal
       CROSS JOIN source_rust_import_targets AS glob
        ON glob.blob_id=member.blob_id
       AND glob.ordinal=CAST(evidence.value->>'import_ordinal' AS INTEGER)
       AND glob.native_scope=scope.resolution_scope
       AND glob.is_glob=1
       LEFT JOIN source_import_segments AS head_seg
        ON head_seg.blob_id=glob.blob_id
       AND head_seg.import_id=glob.source_import_id
       AND head_seg.ordinal=0
       WHERE placement.summary_id=unit.summary_id AND placement.module_path=?2
         AND placement.scope_ordinal IS NOT NULL AND scope.resolution_scope IS NOT NULL
         AND (?8=0
              OR (?8=2 AND glob.visibility='public')
              OR (?8=1 AND glob.visibility IN (SELECT value FROM json_each(?9))))
         AND cr_cfg(glob.cfg_condition, json(ctx.cfg_atoms))=1
         AND (
           json_type(evidence.value,'$.target_crate') IS 'text'
           OR COALESCE(head_seg.segment, glob.imported_name) IN ('crate','self','super')
           OR COALESCE(head_seg.segment, glob.imported_name)=ctx.crate_name
           OR EXISTS(
             SELECT 1 FROM main.rust_resolution_unit_summary_dependencies AS dep
             WHERE dep.summary_id=unit.summary_id
               AND dep.extern_name=COALESCE(head_seg.segment, glob.imported_name)
               AND dep.assigned_key IS NOT NULL
           )
           OR (
             NOT (ctx.edition<>'2015' AND glob.leading_absolute=1)
             AND (
               EXISTS(
                 SELECT 1 FROM main.rust_resolution_unit_summary_container_attributes AS container
                 WHERE container.summary_id=unit.summary_id
                   AND container.module_path IN (
                     ?2 || '::' || COALESCE(head_seg.segment, glob.imported_name),
                     CASE WHEN ctx.edition='2015'
                       THEN 'crate::' || COALESCE(head_seg.segment, glob.imported_name)
                       ELSE ?2 || '::' || COALESCE(head_seg.segment, glob.imported_name)
                     END
                   )
               )
               OR EXISTS(
                 SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS head_owner
                   INDEXED BY rust_summary_module_owner
                 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS head_alt
                   INDEXED BY rust_summary_alternatives_owner
                  ON head_alt.summary_id=head_owner.summary_id
                 AND head_alt.owner_handle=head_owner.owner_handle
                 WHERE head_owner.summary_id=unit.summary_id
                   AND head_owner.module_path IN (?2, CASE WHEN ctx.edition='2015' THEN 'crate' ELSE ?2 END)
                   AND head_owner.kind='module'
                   AND head_alt.namespace='type'
                   AND head_alt.name=COALESCE(head_seg.segment, glob.imported_name)
               )
               OR EXISTS(
                 SELECT 1 FROM temp.rust_unit_summary_placements AS alias_p
                 CROSS JOIN main.resolution_unit_summary_members AS alias_m
                  ON alias_m.summary_id=alias_p.summary_id AND alias_m.member_ordinal=alias_p.member_ordinal
                 CROSS JOIN source_rust_module_scopes AS alias_s
                  ON alias_s.blob_id=alias_m.blob_id AND alias_s.ordinal=alias_p.scope_ordinal
                 CROSS JOIN source_rust_import_targets AS alias_imp
                  ON alias_imp.blob_id=alias_m.blob_id
                 AND alias_imp.native_scope=alias_s.resolution_scope
                 AND alias_imp.is_glob=0
                 AND alias_imp.bound_name=COALESCE(head_seg.segment, glob.imported_name)
                 WHERE alias_p.summary_id=unit.summary_id
                   AND alias_p.module_path IN (?2, CASE WHEN ctx.edition='2015' THEN 'crate' ELSE ?2 END)
                   AND alias_p.scope_ordinal IS NOT NULL
                   AND alias_s.resolution_scope IS NOT NULL
                   AND cr_cfg(alias_imp.cfg_condition, json(ctx.cfg_atoms))=1
                   AND NOT (alias_imp.blob_id=glob.blob_id AND alias_imp.ordinal=glob.ordinal)
               )
             )
           )
         )
         AND NOT EXISTS(
           SELECT 1 FROM main.rust_resolution_unit_summary_glob_imports AS resolved_glob
           WHERE resolved_glob.summary_id=unit.summary_id
             AND resolved_glob.member_ordinal=member.member_ordinal
             AND resolved_glob.module_path=?2
             AND resolved_glob.source_import_id=glob.source_import_id
             AND resolved_glob.route_ordinal=glob.ordinal
         )
     ) AND NOT EXISTS(
       SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS owner
         INDEXED BY rust_summary_module_owner
       CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS explicit
         INDEXED BY rust_summary_alternatives_owner
        ON explicit.summary_id=owner.summary_id AND explicit.owner_handle=owner.owner_handle
       WHERE owner.summary_id=unit.summary_id AND owner.module_path=?2
         AND owner.kind='module'
         AND (?4='' OR explicit.namespace=?4)
         AND explicit.name=?3
         AND explicit.origin<>'glob'
     ))
     OR (?7=0 AND EXISTS(
       SELECT 1 FROM main.resolution_unit_summary_members AS member
         INDEXED BY resolution_unit_summary_members_blob
       CROSS JOIN source_rust_import_targets AS glob
        ON glob.blob_id=member.blob_id
       AND glob.ordinal=CAST(evidence.value->>'import_ordinal' AS INTEGER)
       AND glob.native_scope=?6
       AND glob.is_glob=1
       LEFT JOIN source_import_segments AS head_seg
        ON head_seg.blob_id=glob.blob_id
       AND head_seg.import_id=glob.source_import_id
       AND head_seg.ordinal=0
       WHERE member.summary_id=unit.summary_id AND member.blob_id=?5
         AND cr_cfg(glob.cfg_condition, json(ctx.cfg_atoms))=1
         AND (
           json_type(evidence.value,'$.target_crate') IS 'text'
           OR COALESCE(head_seg.segment, glob.imported_name) IN ('crate','self','super')
           OR COALESCE(head_seg.segment, glob.imported_name)=ctx.crate_name
           OR EXISTS(
             SELECT 1 FROM main.rust_resolution_unit_summary_dependencies AS dep
             WHERE dep.summary_id=unit.summary_id
               AND dep.extern_name=COALESCE(head_seg.segment, glob.imported_name)
               AND dep.assigned_key IS NOT NULL
           )
           OR (
             NOT (ctx.edition<>'2015' AND glob.leading_absolute=1)
             AND (
               EXISTS(
                 SELECT 1 FROM main.rust_resolution_unit_summary_container_attributes AS container
                 WHERE container.summary_id=unit.summary_id
                   AND container.module_path IN (
                     ?2 || '::' || COALESCE(head_seg.segment, glob.imported_name),
                     CASE WHEN ctx.edition='2015'
                       THEN 'crate::' || COALESCE(head_seg.segment, glob.imported_name)
                       ELSE ?2 || '::' || COALESCE(head_seg.segment, glob.imported_name)
                     END
                   )
               )
               OR EXISTS(
                 SELECT 1 FROM main.rust_resolution_unit_summary_binding_owners AS head_owner
                   INDEXED BY rust_summary_module_owner
                 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS head_alt
                   INDEXED BY rust_summary_alternatives_owner
                  ON head_alt.summary_id=head_owner.summary_id
                 AND head_alt.owner_handle=head_owner.owner_handle
                 WHERE head_owner.summary_id=unit.summary_id
                   AND head_owner.module_path IN (?2, CASE WHEN ctx.edition='2015' THEN 'crate' ELSE ?2 END)
                   AND head_owner.kind='module'
                   AND head_alt.namespace='type'
                   AND head_alt.name=COALESCE(head_seg.segment, glob.imported_name)
               )
               OR EXISTS(
                 WITH RECURSIVE local_chain(owner_handle, parent_owner_handle) AS (
                   SELECT o.owner_handle, o.parent_owner_handle
                   FROM main.rust_resolution_unit_summary_binding_owners AS o
                     INDEXED BY rust_summary_local_owner
                   WHERE o.summary_id=unit.summary_id
                     AND o.module_path=?2
                     AND o.kind='local'
                     AND o.member_ordinal=member.member_ordinal
                     AND o.native_scope=?6
                   UNION
                   SELECT p.owner_handle, p.parent_owner_handle
                   FROM local_chain AS c
                   JOIN main.rust_resolution_unit_summary_binding_owners AS p
                     ON p.summary_id=unit.summary_id AND p.owner_handle=c.parent_owner_handle
                   WHERE c.parent_owner_handle IS NOT NULL
                 )
                 SELECT 1 FROM local_chain AS lc
                 CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS head_alt
                   INDEXED BY rust_summary_alternatives_owner
                  ON head_alt.summary_id=unit.summary_id
                 AND head_alt.owner_handle=lc.owner_handle
                 WHERE head_alt.namespace='type'
                   AND head_alt.name=COALESCE(head_seg.segment, glob.imported_name)
               )
               OR EXISTS(
                 SELECT 1 FROM temp.rust_unit_summary_placements AS alias_p
                 CROSS JOIN main.resolution_unit_summary_members AS alias_m
                  ON alias_m.summary_id=alias_p.summary_id AND alias_m.member_ordinal=alias_p.member_ordinal
                 CROSS JOIN source_rust_module_scopes AS alias_s
                  ON alias_s.blob_id=alias_m.blob_id AND alias_s.ordinal=alias_p.scope_ordinal
                 CROSS JOIN source_rust_import_targets AS alias_imp
                  ON alias_imp.blob_id=alias_m.blob_id
                 AND alias_imp.native_scope=alias_s.resolution_scope
                 AND alias_imp.is_glob=0
                 AND alias_imp.bound_name=COALESCE(head_seg.segment, glob.imported_name)
                 WHERE alias_p.summary_id=unit.summary_id
                   AND alias_p.module_path IN (?2, CASE WHEN ctx.edition='2015' THEN 'crate' ELSE ?2 END)
                   AND alias_p.scope_ordinal IS NOT NULL
                   AND alias_s.resolution_scope IS NOT NULL
                   AND cr_cfg(alias_imp.cfg_condition, json(ctx.cfg_atoms))=1
                   AND NOT (alias_imp.blob_id=glob.blob_id AND alias_imp.ordinal=glob.ordinal)
               )
               OR EXISTS(
                 SELECT 1 FROM source_rust_import_targets AS alias_imp
                 WHERE alias_imp.blob_id=glob.blob_id
                   AND alias_imp.is_glob=0
                   AND alias_imp.bound_name=COALESCE(head_seg.segment, glob.imported_name)
                   AND alias_imp.local_start IS NOT NULL
                   AND glob.local_start IS NOT NULL
                   AND alias_imp.local_start<=glob.local_start
                   AND alias_imp.local_end>=glob.local_end
                   AND COALESCE(alias_imp.owner_module,'')=COALESCE(glob.owner_module,'')
                   AND cr_cfg(alias_imp.cfg_condition, json(ctx.cfg_atoms))=1
                   AND alias_imp.ordinal<>glob.ordinal
               )
             )
           )
         )
         AND NOT EXISTS(
           SELECT 1 FROM main.rust_resolution_unit_summary_glob_imports AS resolved_glob
           WHERE resolved_glob.summary_id=unit.summary_id
             AND resolved_glob.member_ordinal=member.member_ordinal
             AND resolved_glob.module_path=?2
             AND resolved_glob.source_import_id=glob.source_import_id
             AND resolved_glob.route_ordinal=glob.ordinal
         )
     ) AND NOT EXISTS(
       SELECT 1 FROM main.resolution_unit_summary_members AS member
         INDEXED BY resolution_unit_summary_members_blob
       CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
         INDEXED BY rust_summary_local_owner
        ON owner.summary_id=member.summary_id AND owner.module_path=?2
       AND owner.kind='local' AND owner.member_ordinal=member.member_ordinal
       AND owner.native_scope=?6
       CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS explicit
         INDEXED BY rust_summary_alternatives_owner
        ON explicit.summary_id=owner.summary_id AND explicit.owner_handle=owner.owner_handle
       WHERE member.summary_id=unit.summary_id AND member.blob_id=?5
         AND (?4='' OR explicit.namespace=?4)
         AND explicit.name=?3
         AND explicit.origin<>'glob'
     ))
   )";
#[doc(hidden)]
pub const UNINDEXED_SCOPE: &str = concat!(
    include_str!("rust_crate_point_targets.sql"),
    include_str!("rust_crate_uncovered_root_imports.sql"),
    include_str!("rust_crate_point_unindexed_scope.sql"),
    " UNION ",
    include_str!("rust_crate_point_unindexed_macro_use.sql"),
);
pub(super) const UNINDEXED_MACRO_USE_SCOPE: &str = concat!(
    include_str!("rust_crate_point_targets.sql"),
    include_str!("rust_crate_uncovered_root_imports.sql"),
    include_str!("rust_crate_point_unindexed_macro_use.sql"),
);
pub(super) const OPEN_ROUTE: &str = "SELECT CASE WHEN gap.gap_kind='unknown_activation' THEN
 (SELECT json_object('evidence',json_group_array(CASE WHEN evidence.type IN ('object','array') THEN json(evidence.value)
   WHEN evidence.type IN ('true','false','null') THEN json(evidence.type) ELSE evidence.value END))
  FROM json_each(CASE WHEN json_type(gap.detail,'$.evidence') IS 'array' AND json_array_length(gap.detail,'$.evidence')>0
   THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
  WHERE CASE WHEN evidence.type IS 'object' THEN
   json_extract(evidence.value,'$.binder_scope') IS NULL
   OR (json_extract(evidence.value,'$.member_blob') IS 0 AND json_extract(evidence.value,'$.binder_scope') IS 0) ELSE 1 END)
 ELSE json(gap.detail) END
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=unit.summary_id
 WHERE unit.summary_id=?1
  AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement')
  AND gap.subject=?2 || '::' || ?3

  AND (gap.gap_kind<>'unknown_activation' OR EXISTS(
   SELECT 1 FROM json_each(CASE WHEN json_type(gap.detail,'$.evidence') IS 'array' AND json_array_length(gap.detail,'$.evidence')>0
   THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
   WHERE CASE WHEN evidence.type IS 'object' THEN
   json_extract(evidence.value,'$.binder_scope') IS NULL
   OR (json_extract(evidence.value,'$.member_blob') IS 0 AND json_extract(evidence.value,'$.binder_scope') IS 0) ELSE 1 END))
  AND NOT (gap.gap_kind='unknown_activation'
           AND json_type(gap.detail,'$.evidence') IS 'array'
           AND COALESCE(json_array_length(gap.detail,'$.evidence'),0)>0
           AND NOT EXISTS(SELECT 1 FROM json_each(gap.detail,'$.evidence') ev
                          WHERE NOT (CASE WHEN ev.type IS 'object'
                                          THEN NOT (json_extract(ev.value,'$.member_blob') IS 0
                                                    AND json_extract(ev.value,'$.binder_scope') IS 0)
                                               AND (json_extract(ev.value,'$.binder_scope') IS NOT NULL
                                                    OR (json_extract(ev.value,'$.subject_level') IS 'module'
                                                        AND json_extract(ev.value,'$.declaration_id') IS NOT NULL))
                                          ELSE 0 END)))
 UNION ALL
 -- The modules this selection unplaced or added, and the modules whose
 -- inventory an added edge opened. A name looked up inside such a module is
 -- open too: a bare `foo::bar` reaches the added `foo` by its declaration
 -- in the requesting file, so the walk starts in the container `foo` and
 -- dead-ends on `bar`, never on `foo` as a child of its parent.
 SELECT json(gap.detail)
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN temp.selected_rust_unplaced_gaps AS gap
  ON gap.summary_id=unit.summary_id
 WHERE unit.summary_id=?1 AND gap.subject IN (?2 || '::' || ?3, ?2)";
pub(in crate::analyzer::store) const GAP_DETAILS: &str =
    include_str!("rust_crate_point_gap_details.sql");
pub(super) const IMPORT_INVENTORY: &str = "SELECT json_array(imports.native_scope, imports.bound_name, imports.imported_name, imports.is_glob, imports.leading_absolute, imports.is_extern_crate, imports.is_macro_use, imports.macro_use_scope, json(imports.macro_use_names), imports.visibility, imports.cfg_condition, imports.owner_module, imports.local_start IS NOT NULL, json((SELECT json_group_array(segment ORDER BY ordinal) FROM source_rust_import_module_segments WHERE blob_id=imports.blob_id AND import_ordinal=imports.ordinal))) FROM source_rust_import_targets AS imports WHERE imports.blob_id=?1 ORDER BY imports.ordinal";
pub(super) const OVERLAY_IMPORT_TARGETS: &str = r#"SELECT DISTINCT target.summary_id, route.target_module_path, route.namespace,
 owner.summary_id, route.module_path
 -- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 FROM main.resolution_unit_summary_members AS member
 CROSS JOIN selected_rust_unit_summaries AS owner ON owner.summary_id=member.summary_id
 CROSS JOIN source_rust_import_targets AS source
  ON source.blob_id=member.blob_id AND source.ordinal=?2
 CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route
  ON route.summary_id=owner.summary_id
 AND route.member_ordinal=member.member_ordinal
 AND route.import_id=source.source_import_id
 AND route.route_ordinal=source.ordinal
 CROSS JOIN selected_rust_unit_summaries AS target
  ON target.unit_key=route.target_unit_key
 WHERE member.blob_id=?1"#;
// The placement builder resolves include literals relative to the host file.
// Keep every textual-macro reader on that same normalized target identity.
macro_rules! included_target_matches_edge {
    () => {
        "included_member.rel_path=cr_join(cr_parent(host_member.rel_path), edge.relative_path)"
    };
}
pub(in crate::analyzer::store) const MACRO_HOST_FILES: &str = concat!(
    r#"SELECT DISTINCT host_member.rel_path
 FROM temp.selected_resolution_mounts AS included_mount
 CROSS JOIN main.resolution_unit_summary_members AS included_member
  ON (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=included_member.summary_id AND attachment.member_ordinal=included_member.member_ordinal)=included_mount.blob_id
 AND included_member.rel_path=included_mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=included_member.summary_id
 CROSS JOIN temp.rust_unit_summary_placements AS included
  ON included.summary_id=unit.summary_id
 AND included.member_ordinal=included_member.member_ordinal
 AND included.source_kind='include'
 CROSS JOIN temp.rust_unit_summary_placements AS host
  ON host.summary_id=included.summary_id AND host.module_path=included.module_path
 CROSS JOIN main.resolution_unit_summary_members AS host_member
  ON host_member.summary_id=host.summary_id AND host_member.member_ordinal=host.member_ordinal
 CROSS JOIN rust_include_edges AS edge ON edge.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=host_member.summary_id AND attachment.member_ordinal=host_member.member_ordinal)
  AND "#,
    included_target_matches_edge!(),
    r#"
 WHERE included_mount.storage_language='rust'
  AND included_mount.persisted_relative_path=?1"#
);
/// Every file above the files in the JSON array `?1` in the textual-macro
/// climb, with the byte at which each one brings the file below it in:
/// `(child, parent, position, has_root_placement)`. A root placement contributes
/// a missing-parent witness alongside any inherited textual definitions.
///
/// The summary-owned placements keep each edge within one live crate version.
/// The selected mount and member blob index seek each requested path; parent
/// placements are then reached by the child's indexed module path. Source
/// module routes and include edges continue to supply the structured source
/// coordinates used by the walk.
#[doc(hidden)]
pub const MACRO_WALK_ANCESTRY: &str = concat!(
    r#"WITH RECURSIVE climb(summary_id, child, parent, position, origin_file) AS (
 SELECT NULL, NULL, requested.value, NULL, requested.value FROM json_each(?1) AS requested
 UNION
 SELECT unit.summary_id, climb.parent, parent_member.rel_path, route.declaration_start, climb.origin_file
 FROM climb
 CROSS JOIN temp.selected_resolution_mounts AS child_mount
  ON child_mount.storage_language='rust'
 AND child_mount.persisted_relative_path=climb.parent
 CROSS JOIN main.resolution_unit_summary_members AS child_member
  ON (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=child_member.summary_id AND attachment.member_ordinal=child_member.member_ordinal)=child_mount.blob_id
 AND child_member.rel_path=child_mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=child_member.summary_id
 AND (climb.summary_id IS NULL OR climb.summary_id=unit.summary_id)
 CROSS JOIN temp.rust_unit_summary_placements AS child
  ON child.summary_id=unit.summary_id
 AND child.member_ordinal=child_member.member_ordinal
 AND child.source_kind='declared'
 CROSS JOIN main.resolution_unit_summary_placements AS parent
  ON parent.summary_id=child.summary_id
 AND parent.container_path=CASE child.parent_module_path WHEN 'crate' THEN '' ELSE child.parent_module_path END
 CROSS JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS parent_attributes
  ON parent_attributes.summary_id=parent.summary_id AND parent_attributes.container_path=parent.container_path
 AND parent_attributes.member_ordinal=parent.member_ordinal
 AND parent_attributes.source_kind='declared'
 CROSS JOIN main.resolution_unit_summary_members AS parent_member
  ON parent_member.summary_id=parent.summary_id
 AND parent_member.member_ordinal=parent.member_ordinal
 CROSS JOIN rust_module_routes AS route
  ON route.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=parent_member.summary_id AND attachment.member_ordinal=parent_member.member_ordinal)
 AND child.module_path=CASE parent.container_path WHEN '' THEN 'crate' ELSE parent.container_path END || '::' || route.module_name
 UNION
 SELECT unit.summary_id, climb.parent, host_member.rel_path, edge.include_start, climb.origin_file
 FROM climb
 CROSS JOIN temp.selected_resolution_mounts AS included_mount
  ON included_mount.storage_language='rust'
 AND included_mount.persisted_relative_path=climb.parent
 CROSS JOIN main.resolution_unit_summary_members AS included_member
  ON (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=included_member.summary_id AND attachment.member_ordinal=included_member.member_ordinal)=included_mount.blob_id
 AND included_member.rel_path=included_mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=included_member.summary_id
 AND (climb.summary_id IS NULL OR climb.summary_id=unit.summary_id)
 CROSS JOIN temp.rust_unit_summary_placements AS included
  ON included.summary_id=unit.summary_id
 AND included.member_ordinal=included_member.member_ordinal
 AND included.source_kind='include'
 CROSS JOIN temp.rust_unit_summary_placements AS host
  ON host.summary_id=included.summary_id AND host.module_path=included.module_path
 CROSS JOIN main.resolution_unit_summary_members AS host_member
  ON host_member.summary_id=host.summary_id AND host_member.member_ordinal=host.member_ordinal
 CROSS JOIN rust_include_edges AS edge ON edge.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=host_member.summary_id AND attachment.member_ordinal=host_member.member_ordinal)
  AND "#,
    included_target_matches_edge!(),
    r#"
) SELECT child, parent, position, EXISTS (
 SELECT 1
 FROM temp.selected_resolution_mounts AS root_mount
 CROSS JOIN main.resolution_unit_summary_members AS root_member
  ON (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment
      WHERE attachment.summary_id=root_member.summary_id
        AND attachment.member_ordinal=root_member.member_ordinal)=root_mount.blob_id
 AND root_member.rel_path=root_mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS root_unit
  ON root_unit.summary_id=root_member.summary_id
 CROSS JOIN temp.rust_unit_summary_placements AS root_placement
  ON root_placement.summary_id=root_unit.summary_id
 AND root_placement.member_ordinal=root_member.member_ordinal
 CROSS JOIN main.resolution_unit_summary_members AS origin_member INDEXED BY resolution_unit_summary_members_path
  ON origin_member.rel_path=climb.origin_file AND origin_member.summary_id=root_unit.summary_id
 CROSS JOIN temp.selected_resolution_mounts AS origin_mount
  ON origin_mount.storage_language='rust'
 AND origin_mount.persisted_relative_path=origin_member.rel_path
 AND origin_mount.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment
                          WHERE attachment.summary_id=origin_member.summary_id
                            AND attachment.member_ordinal=origin_member.member_ordinal)
 WHERE root_mount.storage_language='rust'
   AND root_mount.persisted_relative_path=climb.child
   AND root_placement.source_kind='declared'
   AND root_placement.module_path='crate'
) AS has_root_placement, origin_file
FROM climb WHERE child IS NOT NULL"#
);
/// The child module `?2` declared by source module `?3` in file `?1`.
/// The selected declaration identity distinguishes inline siblings. A known
/// parent with no child retains a NULL witness; an unknown parent has no rows.
/// The attributes' foreign key guarantees their placement and container rows.
/// Joining the multi-table placement view on this nullable side would instead
/// materialize every summary's placements before seeking this parent's children.
pub(in crate::analyzer::store) const MACRO_WALK_CHILD_MODULE_FILES: &str = r#"SELECT DISTINCT child_member.rel_path,
 CASE WHEN ?4 THEN
   EXISTS (SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gap
           CROSS JOIN json_each(gap.detail, '$.evidence') AS evidence
           WHERE gap.summary_id=child.summary_id AND gap.gap_kind='open_export_inventory'
             AND gap.subject=child.container_path
             AND CASE WHEN evidence.type='object' THEN evidence.value ->> 'reason' END='UnsupportedMacroGeneratedModule')
   OR EXISTS (SELECT 1 FROM main.source_rust_macro_inputs AS input
              CROSS JOIN main.source_rust_item_macro_expansions AS expansion
                ON expansion.blob_id=input.blob_id
               AND expansion.invocation_occurrence_id=input.invocation_occurrence_id
              WHERE input.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment
                                   WHERE attachment.summary_id=child_member.summary_id
                                     AND attachment.member_ordinal=child_member.member_ordinal)
                AND input.blob_id<>child_member.blob_id
                AND input.native_gap_site IS NOT NULL AND expansion.source_position IN (0,1))
 ELSE 0 END AS opaque
 FROM temp.selected_resolution_mounts AS mount
 CROSS JOIN selected_rust_container_placements AS parent
  ON parent.mount_ordinal=mount.mount_ordinal AND parent.module_declaration IS ?3
 LEFT JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS child
  ON child.summary_id=parent.summary_id
 AND child.container_path=parent.container_path || '::' || ?2
 AND child.source_kind='declared'
 AND NOT EXISTS (SELECT 1 FROM temp.selected_rust_unplaced_placements AS unplaced
                 WHERE unplaced.summary_id=child.summary_id
                   AND unplaced.container_path=child.container_path
                   AND unplaced.member_ordinal=child.member_ordinal)
 LEFT JOIN main.resolution_unit_summary_members AS child_member
  ON child_member.summary_id=child.summary_id AND child_member.member_ordinal=child.member_ordinal
 WHERE mount.storage_language='rust' AND mount.persisted_relative_path=?1"#;
/// The file `?1` includes under the relative path `?2`.
/// Read by the same walk and by the overlay's include-splice component walk.
pub(in crate::analyzer::store) const MACRO_INCLUDED_FILE: &str = concat!(
    r#"SELECT DISTINCT included_member.rel_path
 FROM temp.selected_resolution_mounts AS host_mount
 CROSS JOIN main.resolution_unit_summary_members AS host_member
  ON (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=host_member.summary_id AND attachment.member_ordinal=host_member.member_ordinal)=host_mount.blob_id
 AND host_member.rel_path=host_mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=host_member.summary_id
 CROSS JOIN temp.rust_unit_summary_placements AS host
  ON host.summary_id=unit.summary_id AND host.member_ordinal=host_member.member_ordinal
 CROSS JOIN rust_include_edges AS edge ON edge.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=host_member.summary_id AND attachment.member_ordinal=host_member.member_ordinal)
 AND edge.relative_path=?2
 CROSS JOIN temp.rust_unit_summary_placements AS included
  ON included.summary_id=host.summary_id AND included.module_path=host.module_path
 AND included.source_kind='include'
 CROSS JOIN main.resolution_unit_summary_members AS included_member
  ON included_member.summary_id=included.summary_id
 AND included_member.member_ordinal=included.member_ordinal
 WHERE host_mount.storage_language='rust'
  AND host_mount.persisted_relative_path=?1
  AND "#,
    included_target_matches_edge!()
);
/// Every byte at which `?1` includes a file the selection carries.
#[doc(hidden)]
pub const MACRO_INCLUDE_STARTS: &str = concat!(
    r#"SELECT DISTINCT edge.include_start, included_member.rel_path, (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=included_member.summary_id AND attachment.member_ordinal=included_member.member_ordinal)
 FROM temp.selected_resolution_mounts AS host_mount
 CROSS JOIN main.resolution_unit_summary_members AS host_member
  ON (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=host_member.summary_id AND attachment.member_ordinal=host_member.member_ordinal)=host_mount.blob_id
 AND host_member.rel_path=host_mount.persisted_relative_path
 CROSS JOIN selected_rust_unit_summaries AS unit
  ON unit.summary_id=host_member.summary_id
 CROSS JOIN temp.rust_unit_summary_placements AS host
  ON host.summary_id=unit.summary_id AND host.member_ordinal=host_member.member_ordinal
 CROSS JOIN rust_include_edges AS edge ON edge.blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=host_member.summary_id AND attachment.member_ordinal=host_member.member_ordinal)
 CROSS JOIN temp.rust_unit_summary_placements AS included
  ON included.summary_id=host.summary_id AND included.module_path=host.module_path
 AND included.source_kind='include'
 CROSS JOIN main.resolution_unit_summary_members AS included_member
  ON included_member.summary_id=included.summary_id
 AND included_member.member_ordinal=included.member_ordinal
 AND "#,
    included_target_matches_edge!(),
    r#"
 WHERE host_mount.storage_language='rust'
  AND host_mount.persisted_relative_path=?1"#
);
pub(super) const GAPS: &str = "SELECT gap.gap_kind, gap.subject, json(gap.detail)
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=unit.summary_id
 WHERE unit.summary_id=?1";
/// How many of the requested crate keys are a synthetic `detached` summary.
///
/// A file Cargo never described still gets a crate row, a summary of its own
/// holding only that file, so its dependency closure is that file. That is not
/// a scope, it is the absence of one, and narrowing to it would hide every
/// answer the lexical route finds in a workspace with no manifest. A request
/// that names such a crate binds into the whole selection, as it did before
/// this scope existed.
#[doc(hidden)]
pub const DETACHED_SCOPE_CRATES: &str = "SELECT COUNT(*) FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=unit.summary_id
 WHERE context.target_kind='detached' AND unit.unit_key IN (SELECT unhex(value) FROM json_each(?1))";
/// The mounts of the crates in the transitive dependency closure of the
/// requested crate keys.
///
/// The closure is per selected unit, never per package: a crate key names one
/// Cargo target, the summary dependency rows carry that target's own
/// `dependency_kind` rows (`cargo_route_available_to_target` decides them at
/// derivation), so a test target reaches its dev-dependencies and the library
/// target of the same package does not. `UNION`, not `UNION ALL`, terminates
/// the walk on the dev-dependency cycle Cargo allows, where A dev-depends on B
/// and B depends on A.
///
/// The statement drives from the live summary closure to its member files to the
/// selection's `UNIQUE(storage_language, persisted_relative_path)` index, so
/// it costs one primary-key range per summary and one index seek per member
/// file rather than a pass over the selection or Rust summary sources.
#[doc(hidden)]
pub const CLOSURE_SCOPE_MOUNTS: &str =
    super::super::resolution_selection::RUST_CLOSURE_SCOPE_MOUNTS;

/// One narrowed request scope, restored when it is dropped.
///
/// `narrow_forward_scope_to_crates` returns it and
/// `with_rust_forward_crate_scope` holds it across the request, so the restore
/// is a `Drop` and happens on an unwind as well as on a return. That matters
/// because the selection's temp tables are materialized once and reused by
/// every later request on the same inventory: a scope relation that still said
/// one crate's closure after a panic would answer every later reverse request
/// wrongly, missing usages in the crates that depend on the definition's.
/// `Drop` cannot return the error, so the reset asserts; a store that cannot
/// restore its own scope has no correct answer left to give.
///
/// The guard borrows the inventory and owns nothing, so holding it across the
/// request costs nothing.
pub(super) struct ForwardCrateScope<'inventory, 'store> {
    inventory: &'inventory SelectedResolutionMountInventory<'store>,
}

impl Drop for ForwardCrateScope<'_, '_> {
    fn drop(&mut self) {
        self.inventory
            .reset_scope_mounts()
            .expect("a forward request restores the whole selection as its scope");
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static CONTEXT_BRIDGE_PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Start counting the bridges the contexts built on this thread carry.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_rust_context_bridge_peak_for_test() {
    CONTEXT_BRIDGE_PEAK.with(|peak| peak.set(0));
}

/// The largest root-bridge count any one crate context built on this thread
/// has carried since the last reset.
///
/// A graph build's context retention is this number: the context is what the
/// build holds while it resolves, and its bridges are what it is made of.
/// Merging every crate's bridges into one context made this the workspace's
/// bridge inventory; walking one crate at a time makes it the largest single
/// crate's.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_context_bridge_peak_for_test() -> usize {
    CONTEXT_BRIDGE_PEAK.with(std::cell::Cell::get)
}

#[doc(hidden)]
#[derive(Clone)]
pub struct Module {
    pub(super) crate_summary: i64,
    pub(super) path: String,
    pub(super) blob: i64,
    /// The file this module's container source places, as the crate rows
    /// spell it.
    pub(super) rel_path: String,
    pub(super) selected_blob: i64,
    pub(super) fragment: BindingFragmentId,
    pub(super) scope: ResolutionScopeId,
    pub(super) edition: String,
    /// This module's file is in the workspace and in no Cargo target of it.
    ///
    /// The derivation gives such a file its own synthetic `detached` summary
    /// whose `crate` root holds only that file, so the file still has a crate
    /// row and still answers `crate::`-rooted routes -- from a crate Cargo
    /// never described. The second half of the test is deliberate: when the
    /// workspace declares no Cargo target at all, one detached summary per
    /// file is the model, not a gap, and the lexical route carries that
    /// workspace. It is a file left out of a build that exists that nothing
    /// can answer for.
    pub(super) unmounted: bool,
    /// The module summary is a requested root or a selected Cargo dependency
    /// of one of those roots.
    pub(super) requested: bool,
    pub(super) overlay_completion: ResolutionCompletion,
}

impl Module {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        crate_summary: i64,
        path: String,
        blob: i64,
        rel_path: String,
        selected_blob: i64,
        fragment: BindingFragmentId,
        scope: ResolutionScopeId,
        edition: String,
        unmounted: bool,
        requested: bool,
        overlay_completion: ResolutionCompletion,
    ) -> Self {
        Self {
            crate_summary,
            path,
            blob,
            rel_path,
            selected_blob,
            fragment,
            scope,
            edition,
            unmounted,
            requested,
            overlay_completion,
        }
    }
}

impl SelectedResolutionOperation<'_, '_> {
    /// Resolve the lookup recipes for one page of root-half semantics, taking
    /// a transient overlay's own recipe first. Returns false on cancellation.
    /// Append the bridges to one crate-declared macro item
    /// (`rust_crate_macro_items`) and return what the request could not
    /// bridge, or `None` when cancelled.
    ///
    /// The item's only definition is the invoking file's request-scoped
    /// capsule, staged where declaration replay recorded the item's name
    /// (`MACRO_ITEM_NAME_RANGE`). The capsule's paths from the module root to
    /// that definition are its export halves, found the way the point route
    /// finds a persisted export's: by the reverse candidate paths that end at
    /// the definition. A request that did not stage the invoking file finds no
    /// definition and returns `unstaged_macro_item`'s incompleteness, because
    /// the item's module inventory is closed and an empty answer would read as
    /// an absence.
    #[allow(clippy::too_many_arguments)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn append_macro_item_bridges(
        &self,
        reader: &SelectedResolutionLexicalSource<'_, '_>,
        out: &mut Vec<SelectedRootBridgeDescriptor>,
        mount: SelectedResolutionMountOrdinal,
        blob: i64,
        declaration: i64,
        import_half: &SelectedRootPathHalf,
        prefix: Option<SemanticId>,
        route: &[ResolutionLookupSemanticRecipe],
        demand: &ResolutionLookupSemanticRecipe,
        continuation: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<Option<ResolutionCompletion>> {
        use crate::analyzer::resolution::{
            BatchCandidateRequest, BatchResolutionFragmentSource, EndpointSignature, StackPattern,
            classify_selected_root_path_half,
        };
        let (start, end, module) = self
            .ready
            .inventory
            .connection()
            .prepare_cached(MACRO_ITEM_NAME_RANGE)?
            .query_row(params![blob, declaration], |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, usize>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })?;
        let Some(staged) = reader.stage_definitions_at_range(mount, start, end, cancellation)?
        else {
            return Ok(None);
        };
        if staged.is_empty() {
            return Ok(Some(unstaged_macro_item(
                self.ready.inventory.connection(),
                self.ready.inventory.rust_reason_coordinates(),
                &self.ready.context_identities,
                self.mount_table()
                    .mount_by_ordinal(mount)?
                    .persisted_relative_path(),
                declaration,
                module,
            )?));
        }
        let mut halves = Vec::new();
        let mut completions = Vec::new();
        for (_, node) in staged {
            let endpoint =
                EndpointSignature::new(node, StackPattern::closed([]), StackPattern::closed([]));
            reader.visit_reverse_candidate_match_pages(
                &[BatchCandidateRequest::new(0, endpoint)],
                cancellation,
                &mut |page| {
                    let ids = page.iter().map(|row| row.candidate()).collect::<Vec<_>>();
                    for (id, path) in reader.hydrate_candidate_paths(&ids, cancellation)? {
                        let Some(half) =
                            classify_selected_root_path_half(reader, id, &path, cancellation)?
                        else {
                            continue;
                        };
                        let SelectedRootPathHalf::Export {
                            incomplete_reasons, ..
                        } = &half
                        else {
                            continue;
                        };
                        completions.push(if incomplete_reasons.is_empty() {
                            ResolutionCompletion::Complete
                        } else {
                            ResolutionCompletion::incomplete(incomplete_reasons.iter().copied())
                        });
                        completions.push(path.completion().clone());
                        halves.push(half);
                    }
                    Ok(!cancellation.is_cancelled())
                },
            )?;
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(closed) = reader.close_completions(&completions, cancellation)? else {
            return Ok(None);
        };
        let mut closed = closed.into_iter();
        let mut requests = Vec::with_capacity(halves.len());
        for half in &mut halves {
            let SelectedRootPathHalf::Export {
                identity,
                demand,
                incomplete_reasons,
                ..
            } = half
            else {
                unreachable!("the macro item read collects export halves");
            };
            let export = closed.next().expect("export completion");
            let path = closed.next().expect("path completion");
            *incomplete_reasons = match export.combine(&path) {
                ResolutionCompletion::Complete => Box::new([]),
                ResolutionCompletion::Incomplete(reasons) => reasons.iter().copied().collect(),
            };
            requests.push(SelectedLookupRecipeRequest {
                fragment: identity.fragment(),
                semantic: *demand,
            });
        }
        assert!(closed.next().is_none());
        let mut recipes = HashMap::default();
        if !self.fill_root_lookup_recipes(reader, requests, &mut recipes, cancellation)? {
            return Ok(None);
        }
        let names = self.ready.shared_names();
        let assembly = assemble_root_bridges(
            &self.ready,
            halves.iter().map(|export_half| RootBridgePair {
                import_half,
                export_half,
                extra: (),
            }),
            &RustRootBridgeRules {
                names: &names,
                recipes: &recipes,
                prefix,
                route,
                demand,
                continuation,
            },
            cancellation,
        )?;
        let Some(assembly) = assembly else {
            return Ok(None);
        };
        out.extend(assembly);
        Ok(Some(ResolutionCompletion::Complete))
    }

    fn fill_root_lookup_recipes(
        &self,
        source: &SelectedResolutionLexicalSource<'_, '_>,
        mut requests: Vec<SelectedLookupRecipeRequest>,
        recipes: &mut HashMap<(BindingFragmentId, SemanticId), ResolutionLookupSemanticRecipe>,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let mut seen = HashSet::default();
        requests.retain(|request| seen.insert((request.fragment, request.semantic)));
        requests.retain(|request| {
            let key = (request.fragment, request.semantic);
            if recipes.contains_key(&key) {
                return false;
            }
            true
        });
        let Some(rows) = self.read_context_recipes(source, &requests, cancellation, |_| {})? else {
            return Ok(false);
        };
        for (request, recipe) in requests.iter().zip(rows) {
            let Some(recipe) = recipe else {
                return Err(StoreError::corrupt(format!(
                    "required Rust root lookup recipe is missing: {request:?}"
                )));
            };
            recipes.insert((request.fragment, request.semantic), recipe);
        }
        Ok(true)
    }

    /// Selected membership uses exactly the same FILE_CRATES filter as resolution.
    pub fn rust_file_configuration_targets(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<RustFileConfigurationTargets> {
        self.ready
            .inventory
            .rust_file_compilation_targets(caller, cancellation)
            .map(|(_, targets)| targets)
    }

    #[doc(hidden)]
    pub fn rust_crate_keys_for_file(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Vec<[u8; 32]>> {
        Ok(self.rust_file_crates_and_mount(caller, cancellation)?.0)
    }

    /// The crates that compile `caller`, and the mount the selection holds for
    /// it.
    ///
    /// Both questions are keyed on the same path and the selection indexes it,
    /// so `FILE_BLOB_AND_MOUNT` answers them in one statement and the caller
    /// that wants the mount does not pay a second read for it.
    // Keep the joined crate keys and optional selected mount in one query result.
    #[allow(clippy::type_complexity)]
    fn rust_file_crates_and_mount(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<(
        Vec<[u8; 32]>,
        Option<(SelectedResolutionMountOrdinal, Language)>,
        Vec<RustConfigurationTarget>,
    )> {
        file_crates_and_mount(&self.ready.inventory, caller, cancellation, &mut |_| Ok(()))
    }

    /// One file's Rust context, with the crates that compile it.
    ///
    /// The caller needs both: the context answers the file's references, and
    /// the crate keys are what it installs the forward scope from before the
    /// blueprint is built. They come out of the same `FILE_CRATES` read this
    /// build already makes, so the caller does not pay a second pair of
    /// statements to learn its own crates.
    #[doc(hidden)]
    pub fn rust_context_for_file(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustFileContextOutcome> {
        self.rust_context_for_files(std::iter::once(caller), cancellation)
    }

    /// Run one forward Rust request with the mounts it may bind into narrowed
    /// to the dependency closure of the crates it is made on behalf of.
    ///
    /// A reference written in crate A resolves to a declaration in A or in A's
    /// transitive dependency closure; nothing in a crate that depends on A, and
    /// nothing in a crate unrelated to A, can answer it. Coherence keeps a
    /// trait implementation in the trait's crate or the implementing type's
    /// crate, and both are in closure for a receiver typed in A, so a
    /// type-qualified member read stays inside it too.
    ///
    /// The scope belongs to the request, not to each statement: every
    /// membership read that turns a name into a set of blobs joins
    /// `temp.selected_resolution_scope_mounts`, so narrowing that one relation
    /// narrows all of them at once and no read can name a mount outside it.
    /// Lane ER measured what this removes: staging `tract-data`, a crate with
    /// no workspace dependency at all, batch 0 made 1,836 interior productions
    /// of which 1,758 (95.8 percent, 36.1 of 38.2 weighed GiB) were blobs in
    /// crates that depend on `tract-data`.
    ///
    /// Nothing is narrowed when the request names no crate, or when it names a
    /// `detached` one. The reverse routes never call this, so a usage in a
    /// dependent crate is still found: the scope they read is the whole
    /// selection, which is what the table holds until this narrows it.
    ///
    /// The restore is a guard's `Drop`, so it also happens on an unwind. This
    /// project asserts instead of branching, so a panic inside `run` is a
    /// designed outcome, and the selection's temp tables are materialized once
    /// and reused by every later request on the same inventory: a narrowed
    /// scope that survived a panic would make the next reverse request miss
    /// usages in crates that depend on the definition's, which is a wrong
    /// answer rather than a slow one.
    ///
    /// `frame` runs after that narrowing and before `run`. Analyzer code under
    /// the scope must hold this operation's read frame
    /// (`RustAnalyzer::operation_read_frame`, in `rust/mod.rs`). The frame is
    /// entered only after narrowing because it stamps the route recipe for the
    /// narrowed scope (`stamp_declared_rust_route_recipe`). A caller that
    /// deliberately runs without a frame passes `|_| Ok(())` and says why at
    /// the call. The scope guard is declared first so the frame drops before
    /// the scope is restored, including on unwind.
    #[doc(hidden)]
    pub fn with_rust_forward_crate_scope<T, Frame>(
        &self,
        crate_keys: &[[u8; 32]],
        cancellation: &CancellationToken,
        frame: impl FnOnce(&Self) -> Result<Frame>,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        // Declared after the scope guard, so it drops first.
        let _scope = self
            .ready
            .narrow_forward_scope_to_crates(crate_keys, cancellation)?;
        let _frame = frame(self)?;
        run()
    }
}

impl<'store> ReadySelectedResolution<'store, '_> {
    /// Install one crate stage's memos on this request; see
    /// [`SelectedResolutionOperation::crate_stage_memos`]. The guard must drop
    /// before [`Self::finish`], whose revalidation of the whole selection is
    /// what lets the stage trust a publication it has already checked.
    pub(super) fn crate_stage_memos(&self) -> Result<super::rust_crate_rows::CrateStageMemos<'_>> {
        self.rust_forward_build_view().crate_stage_memos()
    }

    /// Replace the request scope with the closure of `crate_keys`, or leave it
    /// alone and answer `None` when these crates do not bound anything.
    ///
    /// The guard is handed to the caller rather than wrapped around a closure
    /// because the two point routes install it where the graph stage does:
    /// after the context has been validated and before the blueprint is
    /// collected, at which point the operation has already been destructured
    /// into its mounts and this retained half.
    pub(super) fn narrow_forward_scope_to_crates(
        &self,
        crate_keys: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Result<Option<ForwardCrateScope<'_, 'store>>> {
        self.rust_forward_build_view()
            .narrow_forward_scope_to_crates(crate_keys, cancellation)
    }
}

impl SelectedResolutionOperation<'_, '_> {
    /// The distinct crates that compile `files`, in crate-key order.
    ///
    /// This is the order a graph build walks its scopes in, and the vector is
    /// one entry per crate the request touches, not one per file.
    #[doc(hidden)]
    pub fn rust_crate_keys_for_files<'path>(
        &self,
        files: impl IntoIterator<Item = &'path Path>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<[u8; 32]>> {
        let mut keys = BTreeSet::new();
        for file in files {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            keys.extend(self.rust_crate_keys_for_file(file, cancellation)?);
        }
        Ok(keys.into_iter().collect())
    }

    /// The `callers` whose graph stage can bind a reference into a crate that
    /// compiles one of `targets`, in `callers` order.
    ///
    /// A graph stage binds only inside its crate's dependency closure: that is
    /// the scope [`Self::with_rust_forward_crate_scope`] installs. A caller
    /// none of whose crates has a target's crate in its closure therefore
    /// stages no edge into a target, whatever its references spell. A caller
    /// no selected crate compiles is staged unnarrowed, as is one in a
    /// detached crate, so both are kept; a target no selected crate compiles
    /// bounds nothing, so it keeps every caller.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_callers_reaching(
        &self,
        callers: &[ProjectFile],
        targets: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<Vec<ProjectFile>> {
        let mut target_keys = BTreeSet::new();
        for target in targets {
            let keys = self.rust_crate_keys_for_file(target.rel_path(), cancellation)?;
            if keys.is_empty() {
                return Ok(callers.to_vec());
            }
            target_keys.extend(keys);
        }
        let mut reaching = HashSet::default();
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(CRATES_REACHING)?;
        for key in target_keys {
            for row in statement.query_map([key.as_slice()], |row| row.get::<_, Vec<u8>>(0))? {
                let key: [u8; 32] = row?.try_into().expect("crate-key schema constraint");
                reaching.insert(key);
            }
        }
        let mut kept = Vec::new();
        for caller in callers {
            let keys = self.rust_crate_keys_for_file(caller.rel_path(), cancellation)?;
            if keys.is_empty() || keys.iter().any(|key| reaching.contains(key)) {
                kept.push(caller.clone());
            }
        }
        Ok(kept)
    }

    fn rust_context_for_files<'path>(
        &self,
        callers: impl IntoIterator<Item = &'path Path>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustFileContextOutcome> {
        let mut keys = BTreeSet::new();
        let mut sources = Vec::new();
        let mounts = self.mount_table();
        for caller in callers {
            let (crates, persisted, _) = self.rust_file_crates_and_mount(caller, cancellation)?;
            keys.extend(crates);
            let path = selected_path_key(caller);
            sources.extend(mounts.mount_for_joined_path(persisted, "rust", &path));
        }
        let crate_keys = keys.into_iter().collect::<Vec<_>>();
        Ok(
            match self.rust_context_for_crate_keys(crate_keys.clone(), &sources, cancellation)? {
                SelectedRustContextOutcome::Ready(context) => {
                    SelectedRustFileContextOutcome::Ready {
                        context: Box::new(context),
                        crate_keys,
                    }
                }
                SelectedRustContextOutcome::Cancelled => SelectedRustFileContextOutcome::Cancelled,
            },
        )
    }

    /// One context over every selected crate, sized by the whole workspace's
    /// bridge inventory.
    ///
    /// No production route builds this. A root-less `usage_graph` used to,
    /// and that is the retention RV-2 recorded: the set it produced was the
    /// workspace's, and the graph build held it from the first unit to the
    /// last. The graph route now walks one crate at a time through
    /// [`Self::rust_crate_keys_for_files`] and
    /// [`Self::rust_context_for_crate_files`], so the only callers left are
    /// fixtures with a handful of files that want the whole selection in one
    /// context.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn rust_context_for_all_crates(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustContextOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedRustContextOutcome::Cancelled);
        }
        let keys = self.rust_selected_crate_keys(cancellation)?;
        let sources = self
            .ready
            .recorded_read()
            .mounts_for_language(Language::Rust)?;
        let sources = sources
            .iter()
            .map(|mount| operation_mount_record(mount))
            .collect::<Vec<_>>();
        self.rust_context_for_crate_keys(keys, &sources, cancellation)
    }

    /// Every selected crate key, in crate-key order.
    #[cfg(any(test, feature = "test-support"))]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn rust_selected_crate_keys(&self, cancellation: &CancellationToken) -> Result<Vec<[u8; 32]>> {
        if cancellation.is_cancelled() {
            return Ok(Vec::new());
        }
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(CRATE_KEYS)?;
        statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .map(|row| Ok(row?.try_into().expect("crate-key schema constraint")))
            .collect()
    }

    /// The workspace-relative paths of the files `crate_key` compiles.
    ///
    /// A file compiled into more than one Cargo target appears under each of
    /// its crates, which is what lets a graph build resolve it once per crate
    /// and let the edge rows deduplicate by endpoint.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_crate_member_paths(
        &self,
        crate_key: [u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>> {
        if cancellation.is_cancelled() {
            return Ok(Vec::new());
        }
        let connection = self.ready.inventory.connection();
        let mut statement = connection.prepare_cached(CRATE_MEMBER_FILES)?;
        let rows = statement
            .query_map([crate_key.as_slice()], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
        Ok(rows.into_iter().collect())
    }

    /// The context that answers the references of `files` under `keys`.
    ///
    /// `keys` is the crate a graph build is currently walking, or empty for
    /// the requested files no selected crate compiles: those own no crate
    /// module, so no crate context can compile a bridge out of them, and an
    /// empty crate set reads their access exactly as the whole-workspace set
    /// did.
    #[doc(hidden)]
    pub fn rust_context_for_crate_files(
        &self,
        keys: Vec<[u8; 32]>,
        files: &HashSet<ProjectFile>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustContextOutcome> {
        // A graph build calls this once per crate with that crate's share of
        // the requested files. Seeking each requested file is one probe per
        // file; filtering the selection was one pass over every selected file
        // per crate, and allocated a ProjectFile for each.
        let mounts = self.mount_table();
        let mut sources = Vec::with_capacity(files.len());
        for file in files {
            sources.extend(mounts.mount_for_path("rust", &selected_path_key(file.rel_path()))?);
        }
        self.rust_context_for_crate_keys(keys, &sources, cancellation)
    }

    /// `sources` names the files this context answers references for. Their
    /// root halves are the only ones that can compile a bridge out, so they
    /// are the only import and reference halves read.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn rust_context_for_crate_keys(
        &self,
        keys: Vec<[u8; 32]>,
        sources: &[SelectedResolutionOperationMount],
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustContextOutcome> {
        let _memos = super::rust_crate_rows::CrateBuildMemos::install(
            &self.ready.crate_rows,
            &self.ready.inventory,
        );
        let mut bridges = Vec::new();
        let mut completion = ResolutionCompletion::Complete;
        // One table for every crate's context and for the merged one. A
        // bridge's path and tail are numbers this table minted, and
        // `compile_bridge` mints them again from the same digests, so a
        // per-crate table would renumber the bridges this loop merges. The
        // request owns it, which is also what makes a reason minted while a
        // crate's rows are read agree with the context built from them.
        let identities = self.ready.context_identities.clone();
        if let Some(snapshot) = self
            .ready
            .inventory
            .languages()?
            .iter()
            .find(|language| language.snapshot_id().lang == "rust")
            .map(|language| language.snapshot_id())
        {
            for source in sources {
                for (unit, state) in super::super::rust_unit_summaries::rust_file_unit_availability(
                    self.ready.inventory.connection(),
                    &snapshot,
                    &source.persisted_relative_path,
                )? {
                    state.require_published_or_stale(&unit)?;
                    match state {
                        super::super::rust_unit_summaries::RustUnitAvailability::IntentionallyUnavailable { cause, evidence } => {
                            let text = format!("target_root_unavailable: unit {unit:02x?}: {cause:?}");
                            let mut identity=CanonicalHasher::new(b"rust-target-root-unavailable:v1");
                            identity.value(&unit);
                            identity.value(&evidence);
                            let reason = identities.named_unaudited_semantic(identity.finish(),brokk_bifrost_store_api::resolution::FrozenLabel::RustTargetRootUnavailable,&text);
                            completion = completion.combine(&ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(reason)]));
                        }
                        // A stale unit (derivation or reconcile pending) can be an
                        // unavailable target whose state this head has not decided,
                        // so the context cannot be complete.
                        super::super::rust_unit_summaries::RustUnitAvailability::Stale => {
                            let text = format!("rust_unit_stale: unit {unit:02x?}");
                            let mut identity = CanonicalHasher::new(b"rust-unit-stale:v1");
                            identity.value(&unit);
                            let reason = identities.named_unaudited_semantic(identity.finish(), brokk_bifrost_store_api::resolution::FrozenLabel::RustUnitStale, &text);
                            completion = completion.combine(&ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(reason)]));
                        }
                        super::super::rust_unit_summaries::RustUnitAvailability::Unknown => {
                            let text = format!("target_root_unavailable: unit {unit:02x?}: unknown roster");
                            let mut identity = CanonicalHasher::new(b"rust-unit-unknown-roster:v1");
                            identity.value(&unit);
                            let reason = identities.named_unaudited_semantic(identity.finish(), brokk_bifrost_store_api::resolution::FrozenLabel::RustTargetRootUnavailable, &text);
                            completion = completion.combine(&ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(reason)]));
                        }
                        super::super::rust_unit_summaries::RustUnitAvailability::Published { .. } | super::super::rust_unit_summaries::RustUnitAvailability::Unpublished => {}
                    }
                }
            }
        }

        for key in &keys {
            let SelectedRustContextOutcome::Ready(context) =
                self.rust_crate_context(identities.clone(), *key, sources, cancellation)?
            else {
                return Ok(SelectedRustContextOutcome::Cancelled);
            };
            let SelectedResolutionContextValidationOutcome::Ready(context) = context
                .validate_exact_mounts(
                    self.mount_table().mount_count(),
                    &selected_mount_lookup(self.mount_table()),
                    cancellation,
                )?
            else {
                return Ok(SelectedRustContextOutcome::Cancelled);
            };
            let (additional, evidence, access, _owned, _identities, packages, imports, boundaries) =
                context.into_parts();
            assert!(
                packages.is_empty() && imports.is_empty() && boundaries.is_empty(),
                "Rust crate context does not produce package bridges"
            );
            drop(access);
            bridges.extend(additional);
            // Every `UnsupportedSemantic` this crate context carries is already
            // attached to the bridge or dead-end descriptor that owns it: the
            // route that could not answer pushed the same reason into that
            // descriptor's evidence (`rust_crate_rows::crate_route`, the
            // dead-end arms below), and `bridges` above carries those
            // descriptors out of this loop unchanged. Combining the reason a
            // second time across every selected crate broadcast one crate's
            // demand failure into unrelated routes, which is what commit
            // `ae3d6ac3c` removed. The filter is that discharge and not a
            // deletion of route-level doubt; a reason kind with no descriptor
            // to carry it -- an `OpenBoundary`, or the unmounted-file reason --
            // is kept, because nothing else records it.
            let evidence = match evidence {
                ResolutionCompletion::Complete => ResolutionCompletion::Complete,
                ResolutionCompletion::Incomplete(reasons) => reasons
                    .without_reasons(
                        reasons
                            .iter()
                            .filter(|reason| {
                                matches!(reason, ResolutionIncompleteReason::UnsupportedSemantic(_))
                            })
                            .copied(),
                    )
                    .map_or(
                        ResolutionCompletion::Complete,
                        ResolutionCompletion::Incomplete,
                    ),
            };
            completion = completion.combine(&evidence);
        }
        #[cfg(any(test, feature = "test-support"))]
        CONTEXT_BRIDGE_PEAK.with(|peak| peak.set(peak.get().max(bridges.len())));
        let context = self.crate_context_from_bridges(identities, bridges, &completion)?;
        Ok(SelectedRustContextOutcome::Ready(
            context.with_declaration_access_source(self.crate_set_access_policy(keys)?),
        ))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn rust_crate_context(
        &self,
        identities: SelectedContextIdentities,
        crate_key: [u8; 32],
        sources: &[SelectedResolutionOperationMount],
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustContextOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedRustContextOutcome::Cancelled);
        }
        let conn = self.ready.inventory.connection();
        let mounts = self.mount_table();
        // Every scope-head comparison below asks the blob that owns the node,
        // because a node id is that blob's catalog position now.
        let persisted = self.ready.lexical_source();
        let crate_summary: i64 = conn
            .prepare_cached(CRATE)?
            .query_row([crate_key.as_slice()], |row| row.get(0))?;
        let mut modules = Vec::new();
        let mut module_mounts = Vec::new();
        let mut statement = conn.prepare_cached(MODULES)?;
        // The module rows carry their own mount: the selection indexes the
        // path they name, so SQLite joins it here instead of Rust asking one
        // question per module, once per crate.
        let rows = statement.query_map([crate_summary], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, u32>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<u32>>(6)?,
                row.get::<_, Option<i64>>(7)?,
                row.get::<_, bool>(8)?,
                row.get::<_, Option<String>>(9)?,
            ))
        })?;
        for row in rows {
            if cancellation.is_cancelled() {
                return Ok(SelectedRustContextOutcome::Cancelled);
            }
            let (
                crate_summary,
                path,
                blob,
                rel_path,
                scope,
                edition,
                ordinal,
                selected_blob,
                unmounted,
                semantic,
            ) = row?;
            if let Some(mount) = mounts.mount_for_joined_path(
                selected_mount_columns(ordinal, semantic)?,
                "rust",
                &rel_path,
            ) {
                let fragment = mount.fragment();
                module_mounts.push(mount);
                modules.push(Module {
                    crate_summary,
                    path,
                    blob,
                    rel_path: rel_path.clone(),
                    selected_blob: selected_blob.expect("selected module has a published blob"),
                    fragment,
                    scope: ResolutionScopeId::new(scope),
                    edition,
                    unmounted,
                    requested: true,
                    overlay_completion: (super::rust_crate_rows::RustCrateRows {
                        ready: &self.ready,
                    })
                    .crate_overlay_import_completion(
                        blob,
                        &rel_path,
                        selected_blob,
                        cancellation,
                    )?,
                });
            }
        }
        drop(statement);
        // Only a module this crate or one of its dependencies mounts can own
        // an export a bridge lands on, and only a requested source file can
        // own an import or reference a bridge leaves from. Nothing else in the
        // workspace's root inventory is probed.
        let scope = super::RustRootHalfScope::new(sources.iter(), module_mounts.iter());
        let Some((halves, source_completion)) =
            self.rust_root_halves(&scope, cancellation, None)?
        else {
            return Ok(SelectedRustContextOutcome::Cancelled);
        };
        let source = self.ready.lexical_source();
        let Some(authorities) =
            self.rust_declaration_authorities_for_exports(&source, &halves, cancellation, None)?
        else {
            return Ok(SelectedRustContextOutcome::Cancelled);
        };
        // An export endpoint is addressed by its declaring mount and site. The
        // linear scan this replaces charged every target the whole half
        // inventory, which is where `usage_graph` spent 21 minutes.
        let mut exports_by_site: BTreeMap<(BindingFragmentId, ResolutionSiteId), Vec<usize>> =
            BTreeMap::new();
        for (index, half) in halves.iter().enumerate() {
            if let SelectedRootPathHalf::Export {
                identity,
                definition,
                ..
            } = half
                && let Some(authority) = authorities.get(definition)
            {
                exports_by_site
                    .entry((identity.fragment(), authority.source_site))
                    .or_default()
                    .push(index);
            }
        }
        let mut requests = Vec::new();
        for half in &halves {
            match half {
                SelectedRootPathHalf::Import {
                    identity,
                    route,
                    demand,
                    ..
                }
                | SelectedRootPathHalf::Reference {
                    identity,
                    route,
                    demand,
                    ..
                } => {
                    for semantic in route.iter().chain(std::iter::once(demand)) {
                        requests.push(SelectedLookupRecipeRequest {
                            fragment: identity.fragment(),
                            semantic: *semantic,
                        });
                    }
                }
                SelectedRootPathHalf::Export {
                    identity, demand, ..
                } => requests.push(SelectedLookupRecipeRequest {
                    fragment: identity.fragment(),
                    semantic: *demand,
                }),
            }
        }
        let mut recipes = HashMap::default();
        if !self.fill_root_lookup_recipes(&source, requests, &mut recipes, cancellation)? {
            return Ok(SelectedRustContextOutcome::Cancelled);
        }
        let Some(scope_ordinals) = persisted.node_scope_ordinals(
            halves
                .iter()
                .filter_map(|half| match half {
                    SelectedRootPathHalf::Import {
                        source_scope_head, ..
                    }
                    | SelectedRootPathHalf::Reference {
                        source_scope_head, ..
                    } => Some(*source_scope_head),
                    SelectedRootPathHalf::Export { .. } => None,
                })
                .chain(halves.iter().filter_map(|half| match half {
                    SelectedRootPathHalf::Reference {
                        lexical_scope_head: Some(scope_head),
                        ..
                    } => Some(*scope_head),
                    _ => None,
                })),
            cancellation,
        )?
        else {
            return Ok(SelectedRustContextOutcome::Cancelled);
        };
        let mut descriptors = Vec::new();
        for half in &halves {
            if cancellation.is_cancelled() {
                return Ok(SelectedRustContextOutcome::Cancelled);
            }
            let (
                identity,
                scope,
                token,
                demand,
                route,
                anchor,
                anchor_semantic,
                is_import,
                is_wildcard_precedence,
            ) = match half {
                SelectedRootPathHalf::Import {
                    identity,
                    source_scope_head,
                    token,
                    demand,
                    route,
                    anchor,
                    anchor_semantic,
                    precedence,
                    ..
                } => (
                    *identity,
                    *source_scope_head,
                    *token,
                    *demand,
                    route,
                    *anchor,
                    *anchor_semantic,
                    true,
                    precedence.first().is_some_and(|step| {
                        step.tier == brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier::WildcardImport
                    }),
                ),
                SelectedRootPathHalf::Reference {
                    identity,
                    source_scope_head,
                    token,
                    demand,
                    route,
                    anchor,
                    anchor_semantic,
                    prefix_reference: None,
                    ..
                } => (
                    *identity,
                    *source_scope_head,
                    *token,
                    *demand,
                    route,
                    *anchor,
                    *anchor_semantic,
                    false,
                    false,
                ),
                _ => continue,
            };
            let Some(demand) = recipes.get(&(identity.fragment(), demand)).cloned() else {
                continue;
            };
            let route = route
                .iter()
                .map(|semantic| {
                    recipes
                        .get(&(identity.fragment(), *semantic))
                        .cloned()
                        .expect("source route recipe")
                })
                .collect::<Vec<_>>();
            // One source half is one site, and the dead end it answers with
            // is identified by that site's tokens, route and demand. The
            // module placement that failed to answer is not part of that
            // identity, so a file this crate's dependency closure compiles
            // more than once -- a module of this crate and of a crate it
            // depends on -- used to publish one dead-end derivation per
            // placement for a single candidate path. The placements disagree
            // by construction, because only one of them has the dependency
            // that binds the route head, so the two derivations carried
            // different completions and the selected context rejected them.
            // The half's evidence is combined across its placements and
            // answered once, which is what the point route already does in
            // `rust_demand/rows.rs`.
            let mut half_completion = ResolutionCompletion::Complete;
            let mut route_reached_a_target = false;
            let mut unblocked_import_placement = false;
            let mut enabled_extern_placement = false;
            let mut answered_placements = 0_usize;
            let half_before = descriptors.len();
            for module in modules
                .iter()
                .filter(|module| module.fragment == identity.fragment())
            {
                let mut unsupported_local_import_target = false;
                if !is_import
                    && !persisted.node_is_scope_head_in(
                        &scope_ordinals,
                        scope,
                        module.fragment,
                        module.scope,
                    )
                {
                    continue;
                }
                let mut targets = Vec::new();
                let mut route_completion = module.overlay_completion.clone();
                if is_import {
                    match (super::rust_crate_rows::RustCrateRows { ready: &self.ready })
                        .resolve_import_half_targets(
                            module,
                            token,
                            is_wildcard_precedence,
                            &demand,
                            &route,
                            anchor,
                            |raw| {
                                persisted.node_is_scope_head_in(
                                    &scope_ordinals,
                                    scope,
                                    module.fragment,
                                    raw,
                                )
                            },
                            &mut targets,
                            &mut route_completion,
                            None,
                            None,
                            cancellation,
                        )? {
                        Some(result) => {
                            if !result.active {
                                continue;
                            }
                            unsupported_local_import_target = result.unsupported_local_target;
                        }
                        None => return Ok(SelectedRustContextOutcome::Cancelled),
                    }
                } else if persisted.node_is_scope_head_in(
                    &scope_ordinals,
                    scope,
                    module.fragment,
                    module.scope,
                ) {
                    for (id, path) in (super::rust_crate_rows::RustCrateRows { ready: &self.ready })
                        .crate_route(
                            module,
                            module.crate_summary,
                            module.path.clone(),
                            &route,
                            demand.spelling(),
                            anchor,
                            &mut route_completion,
                            cancellation,
                        )?
                    {
                        targets.push((id, path, demand.spelling().to_owned()));
                    }
                }
                let mut binding_targets = None;
                // The import's own binding evidence. Every target the import
                // reaches depends on it, so each bridge carries it, as each
                // point-route candidate depends on its placement's completion
                // (`demand_closure.rs`). Reading evidence only at the target
                // let a canonical terminal behind a sibling glob with an open
                // macro inventory look complete (#6102).
                let mut import_completion = ResolutionCompletion::Complete;
                if is_import
                    && let Some((fragment, owner_scope)) =
                        scope_ordinals.get(&scope).copied().flatten()
                    && fragment == module.fragment
                {
                    let rows = super::rust_crate_rows::RustCrateRows { ready: &self.ready };
                    let inventory = if owner_scope == module.scope {
                        rows.crate_import_inventory(module, &demand)?
                    } else {
                        rows.crate_owner_import_inventory(
                            module,
                            &demand,
                            module.selected_blob,
                            owner_scope.get(),
                        )?
                    };
                    route_completion = route_completion.combine(&inventory.completion);
                    import_completion = inventory.completion;
                    binding_targets = inventory.targets;
                }
                // The import's published routes already name its canonical
                // targets. Walking the spelled route as well reached the same
                // export a second time, through a different module, with that
                // module's evidence. The point route walks only an import its
                // routes did not answer (`rust_demand/rows.rs`, `module_starts`).
                if is_import
                    && targets.is_empty()
                    && !unsupported_local_import_target
                    && matches!(module.overlay_completion, ResolutionCompletion::Complete)
                    && persisted.node_is_scope_head_in(
                        &scope_ordinals,
                        scope,
                        module.fragment,
                        module.scope,
                    )
                {
                    for (id, path) in (super::rust_crate_rows::RustCrateRows { ready: &self.ready })
                        .crate_route(
                            module,
                            module.crate_summary,
                            module.path.clone(),
                            &route,
                            demand.spelling(),
                            anchor,
                            &mut route_completion,
                            cancellation,
                        )?
                    {
                        targets.push((id, path, demand.spelling().to_owned()));
                    }
                }
                if let Some(canonical) = binding_targets {
                    targets = canonical;
                }
                // An anchor names the module its own route step reached, so
                // its target is that module's declaration rather than an
                // export inside it.
                if is_module_anchor(demand.spelling()) {
                    targets = (super::rust_crate_rows::RustCrateRows { ready: &self.ready })
                        .anchor_declaration_targets(targets)?;
                }
                targets.sort_unstable();
                let placement_reached_target = !targets.is_empty();
                route_reached_a_target |= placement_reached_target;
                if !placement_reached_target
                    && !unsupported_local_import_target
                    && anchor != ResolutionRootImportAnchor::Absolute
                    && let Some(head) = route
                        .first()
                        .filter(|head| !is_module_anchor(head.spelling()))
                {
                    use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude;
                    match super::rust_demand::rows::relative_extern_prelude(
                        &self.ready,
                        module,
                        head.spelling(),
                    )? {
                        RustImplicitPrelude::Enabled => enabled_extern_placement = true,
                        RustImplicitPrelude::Unknown => {
                            route_completion =
                                route_completion.combine(&ResolutionCompletion::incomplete([
                                    ResolutionIncompleteReason::UnsupportedSemantic(token),
                                ]));
                        }
                        RustImplicitPrelude::Disabled => {}
                    }
                }
                let before = descriptors.len();
                for (target_crate_summary, path, name) in targets {
                    let rows = super::rust_crate_rows::RustCrateRows { ready: &self.ready };
                    let binding_inventory = rows.crate_binding_inventory(
                        module,
                        target_crate_summary,
                        &path,
                        namespace(demand.namespace()),
                        &name,
                    )?;
                    let exports = rows.crate_exports_from_inventory(
                        module,
                        target_crate_summary,
                        &path,
                        namespace(demand.namespace()),
                        &name,
                        &binding_inventory,
                    )?;
                    let binding_completion = module
                        .overlay_completion
                        .combine(&import_completion)
                        .combine(&binding_inventory.completion)
                        .combine(&rows.unplaced_exports_completion(&exports)?);
                    // The point route's rule (`rust_demand/rows.rs`): behind
                    // an open inventory, a name the walk finds as an import
                    // that leaves the workspace is the boundary, and the open
                    // inventory does not reopen a found name.
                    let mut inventory = rows.crate_inventory_completion(
                        module,
                        target_crate_summary,
                        &path,
                        namespace(demand.namespace()),
                        &name,
                    )?;
                    if exports.is_empty() {
                        let bindings = rows.crate_external_bindings(
                            module,
                            target_crate_summary,
                            &path,
                            demand.namespace(),
                            &name,
                        )?;
                        if !bindings.is_empty() {
                            inventory = ResolutionCompletion::incomplete(bindings.into_iter().map(|semantic|
                                ResolutionIncompleteReason::OpenBoundary {
                                    semantic,
                                    status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                                 provenance: None,}
                            ));
                        }
                    }
                    route_completion = route_completion.combine(&inventory);
                    if exports.is_empty() {
                        // No export bridge carries the binding's own evidence.
                        // An unproven route publishes no export, but its gap
                        // still says the name cannot read as a decided
                        // absence; the point route keeps the same inventory
                        // evidence (`rust_demand/rows.rs`).
                        route_completion = route_completion
                            .combine(&binding_completion)
                            .combine(&rows.unmounted_keyword_root_completion(module, &route)?);
                    }
                    for RustCrateExport {
                        blob,
                        declaration,
                        crate_summary: export_crate_summary,
                        module_path: export_module_path,
                        mount,
                        ..
                    } in exports
                    {
                        let site = match declaration {
                            RustCrateDeclaration::Site(site) => site,
                            RustCrateDeclaration::MacroItem(declaration) => {
                                let Some(unstaged) = self.append_macro_item_bridges(
                                    &source,
                                    &mut descriptors,
                                    mount,
                                    blob,
                                    declaration,
                                    half,
                                    None,
                                    &route,
                                    &demand,
                                    &binding_completion,
                                    cancellation,
                                )?
                                else {
                                    return Ok(SelectedRustContextOutcome::Cancelled);
                                };
                                route_completion = route_completion.combine(&unstaged);
                                continue;
                            }
                        };
                        let Some(lowered) = append_export_bridges(
                            &mut descriptors,
                            &self.ready,
                            half,
                            &modules,
                            &halves,
                            &exports_by_site,
                            &recipes,
                            None,
                            &route,
                            &demand,
                            mounts.mount_by_ordinal(mount)?.fragment(),
                            site,
                            export_crate_summary,
                            &export_module_path,
                            &binding_completion,
                            cancellation,
                        )?
                        else {
                            return Ok(SelectedRustContextOutcome::Cancelled);
                        };
                        if !lowered {
                            route_completion =
                                route_completion.combine(&unlowered_export_declaration(
                                    &self.ready.context_identities,
                                    blob,
                                    mounts.mount_by_ordinal(mount)?.persisted_relative_path(),
                                    site,
                                ));
                        }
                    }
                }
                answered_placements += 1;
                unblocked_import_placement |= !unsupported_local_import_target;
                if descriptors.len() == before {
                    half_completion = half_completion.combine(&route_completion);
                }
            }
            // A half whose file this crate's closure places nowhere was never
            // asked, and an unasked question has no answer to publish. The
            // per-placement arm this replaces could not reach that state.
            if answered_placements > 0 && descriptors.len() == half_before {
                // A path whose first segment names no module this workspace
                // compiles has left the workspace, and that is a boundary, not
                // a decided negative. The reason answers a question about the
                // route head and the workspace, not about one module
                // placement: a file compiled into this crate and into a crate
                // it depends on asks it once per placement, and only the
                // placement whose summary declares the dependency can bind
                // the root. Claiming the boundary per placement said a
                // workspace crate left the workspace. The question is the
                // half's, so the answer is too. The point route's copy of this
                // guard says the same thing (`rust_demand/rows.rs`), and the
                // two must not drift, because this route's completions reach
                // `forward_completeness` and so the dead-code and scan
                // surfaces, not only navigation.
                if (anchor == ResolutionRootImportAnchor::Absolute || enabled_extern_placement)
                    && !route_reached_a_target
                    && unblocked_import_placement
                    && route
                        .first()
                        .is_some_and(|segment| !is_module_anchor(segment.spelling()))
                {
                    half_completion =
                        half_completion.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::OpenBoundary {
                                semantic: token,
                                status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                             provenance: None,},
                        ]));
                }
                if !matches!(half_completion, ResolutionCompletion::Complete) {
                    descriptors.push(deadend(
                        identity.fragment(),
                        token,
                        anchor,
                        anchor_semantic,
                        None,
                        &route,
                        &demand,
                        half_completion,
                    ));
                }
            }
        }
        let mut completion = source_completion;
        let mut owned_reasons = Vec::new();
        for row in conn
            .prepare_cached(GAPS)?
            .query_map([crate_summary], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    crate::analyzer::store::stored_json_column::<_, String>(row, 2),
                ))
            })?
        {
            let (kind, subject, detail) = row?;
            let detail = detail?;
            if matches!(
                kind.as_str(),
                "inactive_placement"
                    | "unplaced_module"
                    | "external_dependency"
                    | "dev_dependency_cycle_edge_dropped"
                    | "unresolved_import"
                    | "unresolved_reexport"
                    | "unresolved_visibility"
            ) {
                continue;
            }
            if kind == "open_export_inventory" {
                let parsed: serde_json::Value = serde_json::from_str(&detail)
                    .map_err(|error| StoreError::corrupt(error.to_string()))?;
                if !parsed.is_object() {
                    return Err(StoreError::corrupt("crate gap evidence must be an object"));
                }
                super::super::rust_crates::derivation::gap_evidence(&parsed)?;
                if parsed["evidence"].as_array().is_some_and(|items| {
                    items.iter().all(|item| {
                        matches!(
                            item["reason"].as_str(),
                            Some(
                                "InconsistentPrecedence"
                                    | "CyclicExpansion"
                                    | "OpenBoundary"
                                    | "UnsupportedImportTarget"
                                    | "UnsupportedGlobConflictVisibility"
                            )
                        )
                    })
                }) {
                    // Binding-relation reasons belong to the requested owner,
                    // namespace and name; inventory lookup attaches them there.
                    continue;
                }
            }
            let reason = crate_gap_reason_memoized(
                conn,
                self.ready.inventory.rust_reason_coordinates(),
                &identities,
                &crate_key,
                &kind,
                &subject,
                &detail,
            )?;
            completion = completion.combine(&ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(reason),
            ]));
            owned_reasons.push(reason);
        }
        let mut context = self.crate_context_from_bridges(identities, descriptors, &completion)?;
        for reason in owned_reasons {
            context = context.with_context_owned_inventory_reason(reason);
        }
        context =
            context.with_declaration_access_source(self.crate_access_policy(vec![crate_key])?);
        let Some(prefixes) =
            self.resolve_rust_prefixes_preliminary(context.clone(), &halves, cancellation)?
        else {
            return Ok(SelectedRustContextOutcome::Cancelled);
        };
        let mut prefix_names = HashMap::default();
        let absent_prefixes = prefixes
            .iter()
            .filter_map(|(reference, resolution)| {
                resolution.targets.is_empty().then_some(*reference)
            })
            .collect::<Vec<_>>();
        for page in absent_prefixes.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
            prefix_names.extend(
                self.ready
                    .rust_prefix_spellings(&source, page, cancellation)?,
            );
        }
        let mut additions = Vec::new();
        for half in &halves {
            let SelectedRootPathHalf::Reference {
                identity,
                source_scope_head,
                lexical_scope_head,
                prefix_reference: Some(prefix),
                token,
                demand,
                route,
                anchor,
                anchor_semantic,
                ..
            } = half
            else {
                continue;
            };
            let Some((_, resolved)) = prefixes.iter().find(|(reference, _)| reference == prefix)
            else {
                continue;
            };
            let Some(demand) = recipes.get(&(identity.fragment(), *demand)).cloned() else {
                continue;
            };
            let route = route
                .iter()
                .map(|semantic| {
                    recipes
                        .get(&(identity.fragment(), *semantic))
                        .cloned()
                        .expect("prefix route recipe")
                })
                .collect::<Vec<_>>();
            let prefix_import_scope = resolve_prefix_source_scope(
                &scope_ordinals,
                identity.fragment(),
                *lexical_scope_head,
                *source_scope_head,
            );
            let before = additions.len();
            // A crate-declared macro item this request did not stage: the
            // name exists and binds nothing here, which the dead end names.
            let mut unstaged_items = ResolutionCompletion::Complete;
            let mut module_targets = BTreeSet::new();
            let mut known_targets = BTreeSet::new();
            let mut known_prefix = false;
            // The filter asks the blob that owns the node, which is a read,
            // so it is taken before the loop rather than inside a closure that
            // cannot carry the error.
            let mut scoped_modules = Vec::new();
            for module in modules
                .iter()
                .filter(|module| module.fragment == identity.fragment())
            {
                if persisted.node_is_scope_head_in(
                    &scope_ordinals,
                    *source_scope_head,
                    module.fragment,
                    module.scope,
                ) {
                    scoped_modules.push(module);
                }
            }
            let prefix_kind = route_prefix_kind(
                &self.ready,
                prefix_names.get(prefix).map(String::as_str),
                &resolved.targets,
                &resolved.completion,
            )?;
            for module in scoped_modules {
                if resolved.targets.is_empty()
                    || *anchor == ResolutionRootImportAnchor::Absolute
                    || !prefix_kind.is_type()
                {
                    let mut continuation = resolved.completion.combine(&module.overlay_completion);
                    let mut starts = Vec::new();
                    if *anchor == ResolutionRootImportAnchor::Absolute {
                        starts.push((module.crate_summary, module.path.clone()));
                    } else if let Some(name) = prefix_names.get(prefix) {
                        // The native half consumes its positioned prefix before
                        // exposing the remaining route. A prefix that is not a
                        // type can name a module through a dependency or a
                        // named import, so consult its selected route here.
                        let dependency =
                            selected_dependency_summaries(conn, module.crate_summary, name)?;
                        for summary in dependency.targets {
                            starts.push((summary, "crate".to_owned()));
                        }
                        if !dependency.unavailable_local.is_empty() {
                            continuation = continuation.combine(&unavailable_local_dependency(
                                &self.ready.context_identities,
                                name,
                                &dependency.unavailable_local,
                            ));
                        }
                        starts.extend(published_module_starts(
                            conn,
                            module.crate_summary,
                            &module.path,
                            name,
                            module.crate_summary,
                            &module.path,
                        )?);
                        let mut import_scopes = vec![
                            prefix_import_scope.unwrap_or(module.scope).get(),
                            module.scope.get(),
                        ];
                        import_scopes.sort_unstable();
                        import_scopes.dedup();
                        for import_scope in import_scopes {
                            let bindings = conn
                                .prepare_cached(IMPORT_MODULE_PREFIX_STARTS)?
                                .query_map(
                                    params![
                                        module.crate_summary,
                                        module.path,
                                        module.blob,
                                        import_scope,
                                        name,
                                        "type",
                                        module.selected_blob
                                    ],
                                    |row| {
                                        Ok((
                                            row.get::<_, i64>(0)?,
                                            row.get::<_, String>(1)?,
                                            row.get::<_, String>(2)?,
                                        ))
                                    },
                                )?
                                .collect::<rusqlite::Result<Vec<_>>>()?;
                            for (crate_summary, path, target_name) in bindings {
                                starts.extend(published_module_starts(
                                    conn,
                                    crate_summary,
                                    &path,
                                    &target_name,
                                    module.crate_summary,
                                    &module.path,
                                )?);
                            }
                        }
                        // A module an item macro declares in this module has no
                        // lexical binder; the crate row places it. The point
                        // route's copy is in `rust_demand/rows.rs`.
                        for row in conn
                            .prepare_cached(NAMED_MACRO_MODULE)?
                            .query_map(params![module.crate_summary, module.path, name], |row| {
                                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                            })?
                        {
                            starts.push(row?);
                        }
                        if starts.is_empty() {
                            let mut details = Vec::new();
                            if module.unmounted {
                                details.extend(macro_gated_unmounted_file_details(
                                    conn,
                                    &module.rel_path,
                                )?);
                            }
                            if !details.is_empty() {
                                known_prefix = true;
                                continuation = continuation.combine(&macro_gated_route_boundary(
                                    conn,
                                    self.ready.inventory.rust_reason_coordinates(),
                                    &self.ready.context_identities,
                                    &details,
                                )?);
                            } else if module.unmounted {
                                let details =
                                    inactive_cfg_unmounted_file_details(conn, &module.rel_path)?;
                                if !details.is_empty() {
                                    known_prefix = true;
                                    continuation =
                                        continuation.combine(&inactive_cfg_route_boundary(
                                            &self.ready.context_identities,
                                            &details,
                                        ));
                                }
                            }
                        }
                    }
                    known_prefix |= !starts.is_empty();
                    let mut targets = Vec::new();
                    for (id, path) in starts {
                        targets.extend(
                            (super::rust_crate_rows::RustCrateRows { ready: &self.ready })
                                .crate_route(
                                    module,
                                    id,
                                    path,
                                    &route,
                                    demand.spelling(),
                                    *anchor,
                                    &mut continuation,
                                    cancellation,
                                )?,
                        );
                    }
                    for (id, path) in targets {
                        let rows = super::rust_crate_rows::RustCrateRows { ready: &self.ready };
                        let exports = rows.crate_exports(
                            module,
                            id,
                            &path,
                            namespace(demand.namespace()),
                            demand.spelling(),
                        )?;
                        let continuation =
                            continuation.combine(&rows.unplaced_exports_completion(&exports)?);
                        for RustCrateExport {
                            blob,
                            declaration,
                            crate_summary: export_crate_summary,
                            module_path: export_module_path,
                            mount,
                            ..
                        } in exports
                        {
                            let site = match declaration {
                                RustCrateDeclaration::Site(site) => site,
                                RustCrateDeclaration::MacroItem(declaration) => {
                                    let Some(unstaged) = self.append_macro_item_bridges(
                                        &source,
                                        &mut additions,
                                        mount,
                                        blob,
                                        declaration,
                                        half,
                                        Some(*prefix),
                                        &route,
                                        &demand,
                                        &continuation,
                                        cancellation,
                                    )?
                                    else {
                                        return Ok(SelectedRustContextOutcome::Cancelled);
                                    };
                                    unstaged_items = unstaged_items.combine(&unstaged);
                                    continue;
                                }
                            };
                            let Some(lowered) = append_export_bridges(
                                &mut additions,
                                &self.ready,
                                half,
                                &modules,
                                &halves,
                                &exports_by_site,
                                &recipes,
                                Some(*prefix),
                                &route,
                                &demand,
                                mounts.mount_by_ordinal(mount)?.fragment(),
                                site,
                                export_crate_summary,
                                &export_module_path,
                                &continuation,
                                cancellation,
                            )?
                            else {
                                return Ok(SelectedRustContextOutcome::Cancelled);
                            };
                            if !lowered {
                                unstaged_items =
                                    unstaged_items.combine(&unlowered_export_declaration(
                                        &self.ready.context_identities,
                                        blob,
                                        mounts.mount_by_ordinal(mount)?.persisted_relative_path(),
                                        site,
                                    ));
                            }
                        }
                    }
                }
                if *anchor == ResolutionRootImportAnchor::Absolute {
                    continue;
                }
                // An export site is reached once per exported name: several
                // names can share one declaration, and each owns its bridge.
                for (&(target_fragment, source_site), exported) in &exports_by_site {
                    let definition = mounted_site_semantic(target_fragment, source_site);
                    if !resolved.targets.contains(&definition) {
                        continue;
                    }
                    known_targets.insert(definition);
                    // The impl-to-trait join, once per subject declaration.
                    // It depends on neither the exported name nor the module
                    // the declaration is placed in, and a file that declares
                    // inline modules contributes one `Module` per module over
                    // one blob, so both loops below would ask it the same
                    // question several times. The point route's copy is in
                    // `rust_demand/rows.rs`; both ask the same shared read, on
                    // the same condition, and the two must not drift.
                    if route.is_empty() {
                        let mut asked = BTreeSet::new();
                        for target_module in modules
                            .iter()
                            .filter(|module| module.fragment == target_fragment)
                        {
                            if !asked.insert(target_module.blob) {
                                continue;
                            }
                            additions.extend(
                                (super::rust_crate_rows::RustCrateRows { ready: &self.ready })
                                    .crate_trait_member_bridges(
                                        &mounts,
                                        module,
                                        identity.fragment(),
                                        *token,
                                        *anchor,
                                        *anchor_semantic,
                                        *prefix,
                                        &demand,
                                        target_module.blob,
                                        source_site.get(),
                                        &target_module.rel_path,
                                        &resolved.completion.combine(&module.overlay_completion),
                                        cancellation,
                                    )?,
                            );
                        }
                    }
                    for _ in exported {
                        for target_module in modules
                            .iter()
                            .filter(|module| module.fragment == target_fragment)
                        {
                            let key = (
                                target_module.selected_blob,
                                source_site.get(),
                                target_module.crate_summary,
                                target_module.path.clone(),
                            );
                            let cached = super::rust_crate_rows::crate_memo(&self.ready.crate_rows)
                                .and_then(|memo| memo.definition_modules.get(&key).cloned());
                            let module_rows = if let Some(rows) = cached {
                                rows
                            } else {
                                let rows = conn
                                    .prepare_cached(DEFINITION_MODULE)?
                                    .query_map(params![key.0, key.1, key.2, key.3], |row| {
                                        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                                    })?
                                    .collect::<rusqlite::Result<Vec<_>>>()?;
                                if !cancellation.is_cancelled()
                                    && let Some(mut memo) = super::rust_crate_rows::crate_memo_mut(
                                        &self.ready.crate_rows,
                                    )
                                {
                                    let bytes = std::mem::size_of_val(&key)
                                        + key.3.capacity()
                                        + rows.capacity() * std::mem::size_of::<(i64, String)>()
                                        + rows
                                            .iter()
                                            .map(|(_, path)| path.capacity())
                                            .sum::<usize>();
                                    memo.definition_modules.insert_bounded_weighed(
                                        key,
                                        rows.clone(),
                                        bytes,
                                    );
                                }
                                rows
                            };
                            for (id, path) in module_rows {
                                module_targets.insert(definition);
                                let mut continuation =
                                    resolved.completion.combine(&module.overlay_completion);
                                for (id, path) in
                                    (super::rust_crate_rows::RustCrateRows { ready: &self.ready })
                                        .crate_route(
                                        module,
                                        id,
                                        path,
                                        &route[route.len().min(1)..],
                                        demand.spelling(),
                                        ResolutionRootImportAnchor::Lexical,
                                        &mut continuation,
                                        cancellation,
                                    )?
                                {
                                    let rows = super::rust_crate_rows::RustCrateRows {
                                        ready: &self.ready,
                                    };
                                    let exports = rows.crate_exports(
                                        module,
                                        id,
                                        &path,
                                        namespace(demand.namespace()),
                                        demand.spelling(),
                                    )?;
                                    let continuation = continuation
                                        .combine(&rows.unplaced_exports_completion(&exports)?);
                                    for RustCrateExport {
                                        blob,
                                        declaration,
                                        crate_summary: export_crate_summary,
                                        module_path: export_module_path,
                                        mount,
                                        ..
                                    } in exports
                                    {
                                        let site = match declaration {
                                            RustCrateDeclaration::Site(site) => site,
                                            RustCrateDeclaration::MacroItem(declaration) => {
                                                let Some(unstaged) = self
                                                    .append_macro_item_bridges(
                                                        &source,
                                                        &mut additions,
                                                        mount,
                                                        blob,
                                                        declaration,
                                                        half,
                                                        Some(*prefix),
                                                        &route,
                                                        &demand,
                                                        &continuation,
                                                        cancellation,
                                                    )?
                                                else {
                                                    return Ok(
                                                        SelectedRustContextOutcome::Cancelled,
                                                    );
                                                };
                                                unstaged_items = unstaged_items.combine(&unstaged);
                                                continue;
                                            }
                                        };
                                        let Some(lowered) = append_export_bridges(
                                            &mut additions,
                                            &self.ready,
                                            half,
                                            &modules,
                                            &halves,
                                            &exports_by_site,
                                            &recipes,
                                            Some(*prefix),
                                            &route,
                                            &demand,
                                            mounts.mount_by_ordinal(mount)?.fragment(),
                                            site,
                                            export_crate_summary,
                                            &export_module_path,
                                            &continuation,
                                            cancellation,
                                        )?
                                        else {
                                            return Ok(SelectedRustContextOutcome::Cancelled);
                                        };
                                        if !lowered {
                                            unstaged_items = unstaged_items.combine(
                                                &unlowered_export_declaration(
                                                    &self.ready.context_identities,
                                                    blob,
                                                    mounts
                                                        .mount_by_ordinal(mount)?
                                                        .persisted_relative_path(),
                                                    site,
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let unknown = resolved.targets.is_empty()
                || resolved
                    .targets
                    .iter()
                    .any(|target| !known_targets.contains(target));
            let mixed = !module_targets.is_empty()
                && resolved
                    .targets
                    .iter()
                    .any(|target| !module_targets.contains(target));
            let unstaged_only =
                additions.len() == before && unstaged_items != ResolutionCompletion::Complete;
            // A type prefix is handled by the typed member route, not by a
            // crate module walk. `Self` and type parameters retain their
            // existing selected-member behavior. A known nominal type is
            // likewise a usable route prefix when unrelated lexical gaps keep
            // its full binding answer open; retain those reasons below.
            let type_member = additions.len() == before
                && unknown
                && !mixed
                && !unstaged_only
                && route.is_empty()
                && prefix_kind == RoutePrefixKind::MemberType;
            if type_member && resolved.completion != ResolutionCompletion::Complete {
                additions.push(deadend(
                    identity.fragment(),
                    *token,
                    *anchor,
                    *anchor_semantic,
                    Some(*prefix),
                    &route,
                    &demand,
                    resolved.completion.combine(&unstaged_items),
                ));
            }
            // The bare two-segment shape of the same question the route-head
            // guard above answers: `ext_crate::Widget` carries its root as the
            // prefix reference, whose lexical lookup and whose Cargo dependency
            // lookup both came back empty. That is a boundary, and a boundary
            // is the whole answer, so the coarse reasons below are discharged
            // where it is claimed rather than left to defeat the all-boundary
            // predicate in `rust/native_points.rs`.
            let bound_in_the_crate = additions.len() == before
                && !known_prefix
                && unstaged_items == ResolutionCompletion::Complete
                && prefix_bound_in_the_crate(&self.ready, *prefix, resolved, cancellation)?;
            let external_prefix = additions.len() == before
                && !known_prefix
                && !bound_in_the_crate
                && !type_member
                && prefix_kind == RoutePrefixKind::Other
                && prefix_left_the_indexed_workspace(&self.ready, resolved);
            // A known block-local type has a selected declaration but no
            // crate module projection for the remaining path.
            if ((additions.len() == before && (!module_targets.is_empty() || unknown))
                || mixed
                || unstaged_only
                || prefix_kind == RoutePrefixKind::BlockLocalType)
                && !type_member
            {
                let mut completion = resolved.completion.combine(&unstaged_items);
                if external_prefix {
                    let status = if matches!(
                        &resolved.completion,
                        ResolutionCompletion::Incomplete(reasons)
                            if reasons.iter().any(|reason| matches!(
                                reason,
                                ResolutionIncompleteReason::OpenBoundary {
                                    status: crate::analyzer::structural::BoundaryStatus::ExternalUnknown,
                                    ..
                                }
                            ))
                    ) {
                        crate::analyzer::structural::BoundaryStatus::ExternalUnknown
                    } else {
                        crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed
                    };
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::OpenBoundary {
                            semantic: *token,
                            status,
                            provenance: None,
                        },
                    ]));
                } else {
                    let dead_end = if unknown {
                        RouteDeadEnd::UnplacedRoutePrefix
                    } else if mixed {
                        RouteDeadEnd::MixedRoutePrefix
                    } else {
                        RouteDeadEnd::UnexportedRouteSegment
                    };
                    let rel_path = self
                        .mount_table()
                        .mount_for_fragment(identity.fragment())?
                        .map(|mount| mount.persisted_relative_path().to_owned());
                    let prefix_spelling = self
                        .ready
                        .rust_prefix_spellings(
                            &self.ready.lexical_source(),
                            &[*prefix],
                            cancellation,
                        )?
                        .remove(prefix);
                    let prefix_class = if dead_end == RouteDeadEnd::UnplacedRoutePrefix {
                        Some(classify_route_prefix(
                            &self.ready,
                            rel_path.as_deref(),
                            prefix_spelling.as_deref(),
                            resolved,
                            prefix.ordinal(),
                            route.is_empty(),
                            cancellation,
                        )?)
                    } else {
                        None
                    };
                    if prefix_class != Some(RoutePrefixClass::OpenInventory) {
                        completion = completion.combine(&route_dead_end(
                            &self.ready.context_identities,
                            dead_end,
                            rel_path.as_deref(),
                            prefix_spelling.as_deref(),
                            prefix_class,
                            &route,
                            &demand,
                        ));
                    }
                }
                additions.push(deadend(
                    identity.fragment(),
                    *token,
                    *anchor,
                    *anchor_semantic,
                    Some(*prefix),
                    &route,
                    &demand,
                    completion,
                ));
            }
        }
        let selected_mount_of = selected_mount_lookup(self.mount_table());
        let Some(extended) =
            context.extend_root_bridges(additions, cancellation, None, &selected_mount_of)?
        else {
            return Ok(SelectedRustContextOutcome::Cancelled);
        };
        context = extended;
        Ok(SelectedRustContextOutcome::Ready(context))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn overlay_base_blobs(&self) -> Result<Vec<(BindingFragmentId, i64)>> {
        let mut base_blobs = Vec::new();
        let mounts = self.mount_table();
        let mut content_mounts = Vec::with_capacity(self.ready.content_mounts.len());
        for request in &self.ready.content_mounts {
            content_mounts.push(
                mounts
                    .mount_for_path(
                        request.storage_language(),
                        request.persisted_relative_path(),
                    )?
                    .expect("selected content request has an operation mount"),
            );
        }
        for mount in &content_mounts {
            let blob: Option<i64> = self
                .ready
                .inventory
                .connection()
                .prepare_cached(FILE_BLOB)?
                .query_row([mount.persisted_relative_path()], |row| row.get(0))
                .optional()?;
            if let Some(blob) = blob {
                base_blobs.push((mount.fragment(), blob));
            }
        }
        Ok(base_blobs)
    }

    pub(super) fn crate_access_policy(
        &self,
        crate_keys: Vec<[u8; 32]>,
    ) -> Result<std::sync::Arc<super::rust_crate_access::RustCrateAccessPolicy>> {
        Ok(std::sync::Arc::new(
            super::rust_crate_access::RustCrateAccessPolicy {
                identity: self.ready.context_identities.semantic(crate_access_digest(
                    b"rust-point-crate-access:v1",
                    &crate_keys,
                )),
                crate_keys,
                base_blobs: self.overlay_base_blobs()?,
            },
        ))
    }

    pub(super) fn crate_set_access_policy(
        &self,
        crate_keys: Vec<[u8; 32]>,
    ) -> Result<std::sync::Arc<super::rust_crate_access::RustCrateSetAccessPolicy>> {
        Ok(std::sync::Arc::new(
            super::rust_crate_access::RustCrateSetAccessPolicy {
                identity: self.ready.context_identities.semantic(crate_access_digest(
                    b"rust-crate-set-access:v1",
                    &crate_keys,
                )),
                crate_keys,
                base_blobs: self.overlay_base_blobs()?,
            },
        ))
    }

    fn crate_context_from_bridges(
        &self,
        identities: SelectedContextIdentities,
        mut bridges: Vec<SelectedRootBridgeDescriptor>,
        completion: &ResolutionCompletion,
    ) -> Result<SelectedResolutionContextSet> {
        use crate::analyzer::resolution::model::RustRouteTopology;
        let mut topologies = HashMap::default();
        for bridge in &bridges {
            if let Some(topology) = bridge.rust_route_topology {
                topologies
                    .entry((bridge.source_import_token(), bridge.target_definition()))
                    .and_modify(|prior: &mut RustRouteTopology| *prior = prior.combine(topology))
                    .or_insert(topology);
            }
        }
        for bridge in &mut bridges {
            if bridge.rust_route_topology.is_some() {
                bridge.rust_route_topology = topologies
                    .get(&(bridge.source_import_token(), bridge.target_definition()))
                    .copied();
            }
        }
        let mut by_fragment: HashMap<_, Vec<_>> = HashMap::default();
        for bridge in bridges {
            by_fragment
                .entry(bridge.source_fragment())
                .or_default()
                .push(bridge);
        }
        // Only a mount that owns a bridge earns an entry here. The completion
        // is evidence about the read rather than about one mount, and the
        // context set combines it into one operand, so it rides on a single
        // entry: the first mount that owns a bridge when there is one and the
        // first selected mount otherwise, which then exists only to carry it.
        // A crate with neither a bridge nor anything incomplete contributes no
        // context set at all, whatever the mount count.
        // The bridges name their own mounts, so the entries come from draining
        // them rather than from walking the selection once per crate context.
        // Sorting by ordinal restores the order the walk produced, which is
        // what the context set is read in.
        let mounts = self.mount_table();
        let mut owners = by_fragment
            .into_iter()
            .map(|(fragment, bridges)| -> Result<_> {
                let mount = mounts
                    .mount_for_fragment(fragment)?
                    .expect("a selected root bridge leaves from a selected mount");
                Ok((mount, bridges))
            })
            .collect::<Result<Vec<_>>>()?;
        owners.sort_unstable_by_key(|(mount, _)| mount.ordinal());
        let evidence = if matches!(completion, ResolutionCompletion::Complete) {
            None
        } else if let Some((mount, _)) = owners.first() {
            Some(mount.clone())
        } else if mounts.mount_count() != 0 {
            Some(mounts.mount_by_ordinal(SelectedResolutionMountOrdinal::new(0))?)
        } else {
            None
        };
        let mut sparse = Vec::with_capacity(owners.len() + 1);
        for (mount, bridges) in owners {
            let carries_evidence = evidence
                .as_ref()
                .is_some_and(|carrier| carrier.ordinal() == mount.ordinal());
            sparse.push(SelectedResolutionMountContext::new(
                mount.ordinal(),
                mount.fragment(),
                mount.semantic_language(),
                bridges,
                if carries_evidence {
                    completion.clone()
                } else {
                    ResolutionCompletion::Complete
                },
            )?);
        }
        if sparse.is_empty()
            && let Some(mount) = evidence
        {
            sparse.push(SelectedResolutionMountContext::new(
                mount.ordinal(),
                mount.fragment(),
                mount.semantic_language(),
                Vec::new(),
                completion.clone(),
            )?);
        }
        SelectedResolutionContextSet::new(
            identities,
            sparse,
            mounts.mount_count(),
            &selected_mount_lookup(mounts),
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn deadend(
    fragment: BindingFragmentId,
    token: SemanticId,
    anchor: ResolutionRootImportAnchor,
    anchor_semantic: SemanticId,
    prefix: Option<SemanticId>,
    route: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
    completion: ResolutionCompletion,
) -> SelectedRootBridgeDescriptor {
    super::demand_closure::deadend_bridge(
        fragment,
        Language::Rust,
        token,
        anchor,
        anchor_semantic,
        prefix,
        route,
        demand,
        completion,
    )
}

/// The reason a crate context invents for one of its own persisted gaps. It
/// belongs to no file, so the context's own table numbers it and two
/// compilations of one gap agree.
#[doc(hidden)]
pub fn crate_gap_reason(
    conn: &rusqlite::Connection,
    identities: &SelectedContextIdentities,
    crate_key: &[u8; 32],
    kind: &str,
    subject: &str,
    detail: &str,
) -> Result<SemanticId> {
    crate_gap_reason_memoized(
        conn,
        &Default::default(),
        identities,
        crate_key,
        kind,
        subject,
        detail,
    )
}

fn crate_gap_reason_memoized(
    conn: &rusqlite::Connection,
    coordinates: &std::cell::RefCell<super::rust_reason_identity::BlobCoordinates>,
    identities: &SelectedContextIdentities,
    crate_key: &[u8; 32],
    kind: &str,
    subject: &str,
    detail: &str,
) -> Result<SemanticId> {
    let mut digest = CanonicalHasher::new(b"bifrost-rust-crate-gap-reason:v1");
    digest.field("crate", crate_key);
    digest.field("kind", kind.as_bytes());
    digest.field("subject", subject.as_bytes());
    digest.field(
        "detail",
        normalize_reason_detail_for_identity(conn, coordinates, detail)?.as_bytes(),
    );
    Ok(identities.semantic(digest.finish()))
}

pub(super) const ROOT_ROUTE_COVERAGE_UNAVAILABLE: &str = "RustPlacementRootCoverageUnavailable";

pub(super) fn inventory_reason(
    conn: &rusqlite::Connection,
    coordinates: &std::cell::RefCell<super::rust_reason_identity::BlobCoordinates>,
    identities: &SelectedContextIdentities,
    detail: &str,
) -> Result<SemanticId> {
    let mut digest = CanonicalHasher::new(b"bifrost-rust-unsupported-macro-module:v1");
    // Filtered inventory queries can render the same evidence with different
    // object-key order. Its identity must also match the unfiltered diagnostic
    // inventory, or the reader loses the invocation's named reason (#5780).
    let value: serde_json::Value =
        serde_json::from_str(detail).map_err(|error| StoreError::corrupt(error.to_string()))?;
    if !value.is_object() {
        return Err(StoreError::corrupt("inventory evidence must be an object"));
    }
    super::super::rust_crates::derivation::gap_evidence(&value)?;
    // The identity names content, not the store-local blob IDs that the
    // rendered evidence still carries for the public renderer to map to member
    // paths (#15816).
    digest.field(
        "detail",
        normalize_reason_detail_for_identity(conn, coordinates, detail)?.as_bytes(),
    );
    let evidence = value["evidence"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let all_evidence_is = |reason: &str| {
        !evidence.is_empty()
            && evidence
                .iter()
                .all(|item| item["reason"].as_str() == Some(reason))
    };
    let named = match evidence {
        _ if all_evidence_is("UnsupportedMacroGeneratedModule") => {
            brokk_bifrost_store_api::resolution::FrozenLabel::UnsupportedMacroGeneratedModule
        }
        _ if all_evidence_is("UnsupportedGlobConflictVisibility") => {
            return Ok(identities.named_unaudited_semantic(
                digest.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::UnsupportedGlobConflictVisibility,
                "a glob conflict group with mixed member visibility, whose export depends on rustc's import resolution order",
            ));
        }
        [item] if item["reason"].as_str() == Some("UnknownActivation") => {
            brokk_bifrost_store_api::resolution::FrozenLabel::UnknownActivation
        }
        [item]
            if item["reason"].as_str() == Some("OpenBoundary")
                && item["inventory"]["reason"].as_str() == Some("UncertifiedExternalGlob") =>
        {
            brokk_bifrost_store_api::resolution::FrozenLabel::UncertifiedExternalGlob
        }
        [item]
            if item["reason"].as_str() == Some("OpenBoundary")
                && item["inventory"]["reason"].as_str()
                    == Some(ROOT_ROUTE_COVERAGE_UNAVAILABLE) =>
        {
            brokk_bifrost_store_api::resolution::FrozenLabel::RustPlacementRootCoverageUnavailable
        }
        _ => return Ok(identities.semantic(digest.finish())),
    };
    Ok(identities.named_unaudited_semantic(
        digest.finish(),
        named,
        &brokk_bifrost_core::sorted_json::key_sorted_json(value),
    ))
}

/// Resolve the source-scope ordinal for a positioned prefix reference.
///
/// Prefers `lexical_scope_head` when it carries a source scope in `fragment`;
/// staged macro-expanded scope nodes may have no `source_scope` (`Some(None)`),
/// in which case this falls back to `source_scope_head` and finally to `None`
/// (callers then use the enclosing `module.scope`).
pub(super) fn resolve_prefix_source_scope(
    scope_ordinals: &super::super::resolution_lexical::NodeSourceScopes,
    fragment: BindingFragmentId,
    lexical_scope_head: Option<BindingNodeId>,
    source_scope_head: BindingNodeId,
) -> Option<ResolutionScopeId> {
    let lookup = |node: BindingNodeId, label: &str| {
        scope_ordinals
            .get(&node)
            .unwrap_or_else(|| panic!("{label} was batched"))
            .map(|(node_fragment, scope)| {
                assert_eq!(node_fragment, fragment);
                scope
            })
    };
    lexical_scope_head
        .and_then(|head| lookup(head, "prefix lexical scope"))
        .or_else(|| lookup(source_scope_head, "reference source scope"))
}

/// The incompleteness of a crate-declared macro item (`rust_crate_macro_items`)
/// with no capsule definition in this request: the item exists, and this
/// request cannot bind it. `module` says why: a module item has no capsule
/// definition at all (see `MACRO_ITEM_NAME_RANGE`); any other item's invoking
/// file was not staged.
pub(super) fn unstaged_macro_item(
    conn: &rusqlite::Connection,
    coordinates: &std::cell::RefCell<super::rust_reason_identity::BlobCoordinates>,
    identities: &SelectedContextIdentities,
    rel_path: &str,
    declaration: i64,
    module: bool,
) -> Result<ResolutionCompletion> {
    Ok(ResolutionCompletion::incomplete([
        ResolutionIncompleteReason::UnsupportedSemantic(inventory_reason(
            conn,
            coordinates,
            identities,
            &serde_json::json!({
                "evidence": [{
                    "rel_path": rel_path,
                    "declaration": declaration,
                    "reason": if module { "MacroModuleItem" } else { "UnstagedMacroItem" },
                }]
            })
            .to_string(),
        )?),
    ]))
}

/// The incompleteness of a root half whose file is placed only in crates the
/// request is not made on behalf of (`topologies`): the half's root anchor
/// names one of those crates, and the request compiles no route for them.
pub(super) fn placed_outside_request_crates(
    conn: &rusqlite::Connection,
    coordinates: &std::cell::RefCell<super::rust_reason_identity::BlobCoordinates>,
    identities: &SelectedContextIdentities,
    rel_path: &str,
    topologies: impl Iterator<Item = i64>,
) -> Result<ResolutionCompletion> {
    Ok(ResolutionCompletion::incomplete([
        ResolutionIncompleteReason::UnsupportedSemantic(inventory_reason(
            conn,
            coordinates,
            identities,
            &serde_json::json!({
                "evidence": [{
                    "rel_path": rel_path,
                    "topologies": topologies.collect::<Vec<_>>(),
                    "reason": "PlacedOutsideRequestCrates",
                }]
            })
            .to_string(),
        )?),
    ]))
}

/// Why a qualified path's route stopped at its prefix. Each is a named
/// incompleteness reason: the answer publishes the name and its evidence, so a
/// reader can tell these apart from every other `UnsupportedSemantic`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RouteDeadEnd {
    /// The prefix resolved, but to nothing the selected crates place: no
    /// module and no declaration of theirs, and it did not leave the workspace
    /// for an unindexed dependency. The route has nowhere to continue.
    UnplacedRoutePrefix,
    /// The prefix resolved both to a module and to a declaration that is not
    /// a module, so the route cannot say which one it continues through.
    MixedRoutePrefix,
    /// The prefix is a module the crates place, and it exports nothing under
    /// the demanded name in the demanded namespace that this request can bind.
    UnexportedRouteSegment,
}

impl RouteDeadEnd {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::UnplacedRoutePrefix => "UnplacedRoutePrefix",
            Self::MixedRoutePrefix => "MixedRoutePrefix",
            Self::UnexportedRouteSegment => "UnexportedRouteSegment",
        }
    }
}

/// What an unplaced route prefix is, for the reply: each class routes to
/// different work. Decided from what the rows hold, never from the source text:
/// the prefix's own binding (its targets and the boundary or prelude gap its
/// completion carries), the declaration kind of its targets, the language's
/// fixed primitive type names and standard crate names, and the `Self`
/// keyword segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RoutePrefixClass {
    /// A crate outside the workspace the index does not hold (`smallvec`,
    /// `clap`): an external boundary.
    ExternalCrate,
    /// A crate of this workspace (`tract_core`) that the route still could not
    /// place: an engine gap, since the index holds the crate.
    WorkspaceCrate,
    /// The standard library (`std`, `core`, `alloc`, and items bound from
    /// them, such as `Box` or an imported `Arc`), which the index does not hold.
    Std,
    /// A primitive type (`i64::MIN`, `f32::from_bits`).
    Primitive,
    /// A generic type parameter (`T::one`): resolvable through its bounds.
    GenericParameter,
    /// `Self` inside a trait or an impl: resolvable through the owner.
    SelfQualifier,
    /// Bound through a glob or re-export whose target module's inventory is
    /// open (an undecided item macro), so the name may be generated there.
    OpenInventory,
    Other,
}

impl RoutePrefixClass {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::ExternalCrate => "external_crate",
            Self::WorkspaceCrate => "workspace_crate",
            Self::Std => "std",
            Self::Primitive => "primitive",
            Self::GenericParameter => "generic_parameter",
            Self::SelfQualifier => "self_qualifier",
            Self::OpenInventory => "open_inventory",
            Self::Other => "other",
        }
    }
}

/// The crates of the Rust standard distribution, as a route head names them.
pub(super) const STANDARD_CRATES: [&str; 3] = ["std", "core", "alloc"];
/// Rust's primitive type names. A prefix spelled so and bound to nothing
/// names the primitive; a declaration of the same name would bind it.
const PRIMITIVE_TYPES: [&str; 19] = [
    "bool", "char", "str", "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64",
    "u128", "usize", "f16", "f32", "f64", "f128",
];
/// The Rust 2021 standard prelude's names that can head a type path. A prefix
/// spelled so and bound to nothing is the prelude item.
const STD_PRELUDE: [&str; 37] = [
    "Box",
    "Vec",
    "String",
    "Option",
    "Result",
    "Some",
    "None",
    "Ok",
    "Err",
    "Default",
    "Clone",
    "Copy",
    "Send",
    "Sync",
    "Sized",
    "Unpin",
    "Drop",
    "Fn",
    "FnMut",
    "FnOnce",
    "Iterator",
    "IntoIterator",
    "DoubleEndedIterator",
    "ExactSizeIterator",
    "Extend",
    "FromIterator",
    "ToOwned",
    "ToString",
    "AsRef",
    "AsMut",
    "Into",
    "From",
    "TryFrom",
    "TryInto",
    "PartialEq",
    "Eq",
    "PartialOrd",
];
/// How the selected crates declare a crate name: `workspace`, `external` or
/// `standard` (`resolution_unit_summary_dependencies.boundary`).
const DEPENDENCY_BOUNDARY: &str = "SELECT dependency.boundary
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_unit_summary_dependency_names AS name
  ON name.summary_id=unit.summary_id AND name.extern_name=?1
 CROSS JOIN main.resolution_unit_summary_dependencies AS dependency
  ON dependency.summary_id=name.summary_id
 AND dependency.dependency_ordinal=name.dependency_ordinal
 ORDER BY dependency.boundary LIMIT 1";
/// The root segment of each non-glob import in the prefix's file that binds
/// the prefix's name.
const IMPORT_ROOTS: &str = "SELECT segment.segment FROM temp.selected_resolution_mounts AS mount
 CROSS JOIN source_rust_import_targets AS import ON import.blob_id=mount.blob_id
 CROSS JOIN source_rust_import_module_segments AS segment
  ON segment.blob_id=import.blob_id AND segment.import_ordinal=import.ordinal AND segment.ordinal=0
 WHERE mount.mount_ordinal=?1 AND import.bound_name=?2 AND import.is_glob=0";
/// Whether a selected declaration with this route prefix has a structured
/// attribute-generated surface fact. The prefix name comes from its parsed
/// route; the boundary decision comes from the persisted declaration property.
const GENERATED_SURFACE_PREFIX: &str = "SELECT json_object('evidence', json_array(json_object(
 'reason', 'GeneratedItemSurface',
 'member_blob', declaration.blob_id,
 'declaration_id', declaration.declaration_id,
 'rel_path', mount.persisted_relative_path)))
FROM temp.selected_resolution_mounts AS mount
CROSS JOIN source_rust_declaration_properties AS properties
 ON properties.blob_id=mount.blob_id AND properties.generated_surface=1
CROSS JOIN source_declarations AS declaration
 ON declaration.blob_id=properties.blob_id AND declaration.declaration_id=properties.declaration_id
CROSS JOIN source_declaration_units AS mapping
 ON mapping.blob_id=declaration.blob_id AND mapping.declaration_id=declaration.declaration_id
CROSS JOIN code_units AS unit
 ON unit.blob_id=mapping.blob_id AND unit.unit_key=mapping.unit_key
WHERE mount.mount_ordinal=?1 AND unit.identifier=?2
 AND properties.nearest_declaration_boundary=0
ORDER BY declaration.declaration_id LIMIT 1";
/// Whether the route enters an attribute-generated inline module in this
/// source file, such as the declaration carried by `#[cxx::bridge]`.
const GENERATED_SURFACE_MODULE_PREFIX: &str =
    "SELECT json_object('evidence', json_array(json_object(
 'reason', 'GeneratedItemSurface',
 'member_blob', scope.blob_id,
 'declaration_id', scope.declaration_id,
 'rel_path', mount.persisted_relative_path,
 'module', scope.module_name)))
FROM temp.selected_resolution_mounts AS mount
CROSS JOIN source_rust_module_scopes AS scope
 ON scope.blob_id=mount.blob_id AND scope.module_name=?2
CROSS JOIN source_rust_declaration_properties AS properties
 ON properties.blob_id=scope.blob_id AND properties.declaration_id=scope.declaration_id
WHERE mount.mount_ordinal=?1 AND scope.declaration_id IS NOT NULL
 AND properties.generated_surface=1
ORDER BY scope.declaration_id LIMIT 1";
/// Whether a selected module declaration has a generated attribute boundary,
/// including when its module scope was withheld by that attribute.
const GENERATED_SURFACE_MODULE_DECLARATION_PREFIX: &str =
    "SELECT json_object('evidence', json_array(json_object(
 'reason', 'GeneratedItemSurface',
 'member_blob', declaration.blob_id,
 'declaration_id', declaration.declaration_id,
 'rel_path', mount.persisted_relative_path,
 'module', declaration.module_name)))
FROM temp.selected_resolution_mounts AS mount
CROSS JOIN source_rust_module_declarations AS declaration
 ON declaration.blob_id=mount.blob_id AND declaration.module_name=?2
CROSS JOIN source_rust_declaration_properties AS properties
 ON properties.blob_id=declaration.blob_id AND properties.declaration_id=declaration.declaration_id
WHERE mount.mount_ordinal=?1 AND properties.generated_surface=1
ORDER BY declaration.declaration_id LIMIT 1";
/// Whether an unmounted source file declares a module scope with a persisted
/// attribute-generated surface, such as a `#[cxx::bridge]` module.
const GENERATED_SURFACE_SOURCE_MODULE_PREFIX: &str =
    "SELECT json_object('evidence', json_array(json_object(
 'reason', 'GeneratedItemSurface',
 'member_blob', scope.blob_id,
 'declaration_id', scope.declaration_id,
 'rel_path', ?3,
 'module', scope.module_name)))
FROM source_rust_module_scopes AS scope
CROSS JOIN source_rust_declaration_properties AS properties
 ON properties.blob_id=scope.blob_id AND properties.declaration_id=scope.declaration_id
WHERE scope.blob_id=?1 AND scope.module_name=?2 AND scope.declaration_id IS NOT NULL
 AND properties.generated_surface=1 AND properties.nearest_declaration_boundary=0
ORDER BY scope.declaration_id LIMIT 1";
/// Whether a mounted target is a generic type parameter's declaration.
const GENERIC_TYPE_PARAMETER_TARGET: &str = "SELECT EXISTS(SELECT 1
 FROM temp.selected_resolution_mounts AS mount
 CROSS JOIN resolution_semantic_sites AS semantic
  ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
 CROSS JOIN source_declarations AS declaration
  ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id
 CROSS JOIN source_rust_item_generic_parameters AS parameter
  ON parameter.blob_id=declaration.blob_id
  AND parameter.name_occurrence_id=declaration.name_occurrence_id
  AND parameter.syntax_kind='type_parameter'
 WHERE mount.mount_ordinal=?1)";
/// Whether a mounted target is a non-module, non-block-local type declaration.
/// Module paths continue through crate rows; block-local declarations have no
/// placed module continuation and keep the route dead-end classification.
const NOMINAL_TYPE_TARGET: &str = "SELECT EXISTS(SELECT 1
 FROM temp.selected_resolution_mounts AS mount
 CROSS JOIN resolution_semantic_sites AS semantic
  ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
 CROSS JOIN source_rust_declaration_properties AS properties
  ON properties.blob_id=bridge.blob_id AND properties.declaration_id=bridge.declaration_id
 WHERE mount.mount_ordinal=?1 AND properties.nearest_declaration_boundary=0
  AND properties.declaration_kind IN (0,1,2,3,13,14))";
/// Whether a target is a block-local type declaration whose binder is known
/// even though its missing parser-unit projection left a gap on the item.
const BLOCK_LOCAL_TYPE_TARGET: &str = "SELECT EXISTS(SELECT 1
 FROM temp.selected_resolution_mounts AS mount
 CROSS JOIN resolution_semantic_sites AS semantic
  ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
 CROSS JOIN source_rust_declaration_properties AS properties
  ON properties.blob_id=bridge.blob_id AND properties.declaration_id=bridge.declaration_id
 WHERE mount.mount_ordinal=?1 AND properties.nearest_declaration_boundary=1
  AND properties.declaration_kind IN (0,1,2,3,13))";
/// Whether one incomplete prefix reason is exactly the parser-unit gap on one
/// of the block-local type declarations selected by that prefix.
const BLOCK_LOCAL_TYPE_GAP_FOR_TARGET: &str = "SELECT EXISTS(SELECT 1
 FROM temp.selected_resolution_mounts AS mount
 CROSS JOIN resolution_gap_reasons AS gap
  ON gap.blob_id=mount.blob_id AND gap.reason=?2 AND gap.origin=?4
 CROSS JOIN resolution_semantic_sites AS semantic
  ON semantic.blob_id=gap.blob_id AND semantic.source_site=gap.site
  AND semantic.semantic_key=?3 AND semantic.semantic_role='definition'
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
 CROSS JOIN source_rust_declaration_properties AS properties
  ON properties.blob_id=bridge.blob_id AND properties.declaration_id=bridge.declaration_id
 WHERE mount.mount_ordinal=?1 AND properties.nearest_declaration_boundary=1
  AND properties.declaration_kind IN (0,1,2,3,13))";
/// Whether every target of a resolved route prefix is a generic type
/// parameter's declaration, as `T` is in `T::one`. Such a prefix is a type
/// whose members come from the parameter's bounds, which the typed member
/// route reads; it is never a module the crate route continues through. No
/// targets is not a parameter.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn prefix_names_type_parameters(
    ready: &ReadySelectedResolution<'_, '_>,
    targets: &[SemanticId],
) -> Result<bool> {
    if targets.is_empty() {
        return Ok(false);
    }
    let conn = ready.inventory.connection();
    for target in targets {
        let (Some(ordinal), Some(key)) = (target.ordinal(), target.local_key()) else {
            return Ok(false);
        };
        let parameter: bool = conn
            .prepare_cached(GENERIC_TYPE_PARAMETER_TARGET)?
            .query_row(params![ordinal, key], |row| row.get(0))?;
        if !parameter {
            return Ok(false);
        }
    }
    Ok(true)
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn prefix_names_nominal_types(
    ready: &ReadySelectedResolution<'_, '_>,
    targets: &[SemanticId],
) -> Result<bool> {
    if targets.is_empty() {
        return Ok(false);
    }
    let conn = ready.inventory.connection();
    for target in targets {
        let (Some(ordinal), Some(key)) = (target.ordinal(), target.local_key()) else {
            return Ok(false);
        };
        let nominal_type: bool = conn
            .prepare_cached(NOMINAL_TYPE_TARGET)?
            .query_row(params![ordinal, key], |row| row.get(0))?;
        if !nominal_type {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether this incomplete prefix answer contains only known gaps on the exact
/// block-local type declarations it selected. Scope/binder and visibility
/// gaps do not undo the declaration's name or Type namespace.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn block_local_type_prefix_binding_is_decided(
    ready: &ReadySelectedResolution<'_, '_>,
    targets: &[SemanticId],
    completion: &ResolutionCompletion,
) -> Result<bool> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok(false);
    };
    if targets.is_empty() || reasons.is_empty() {
        return Ok(false);
    }
    let conn = ready.inventory.connection();
    for target in targets {
        let (Some(ordinal), Some(key)) = (target.ordinal(), target.local_key()) else {
            return Ok(false);
        };
        let local_type: bool = conn
            .prepare_cached(BLOCK_LOCAL_TYPE_TARGET)?
            .query_row(params![ordinal, key], |row| row.get(0))?;
        if !local_type {
            return Ok(false);
        }
    }
    let origins = [
        crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
            crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::
                    UnsupportedScopeOrBinder,
            ),
        ),
        crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
            crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::
                    UnsupportedVisibility,
            ),
        ),
    ];
    for reason in reasons.iter() {
        let ResolutionIncompleteReason::UnsupportedSemantic(reason) = reason else {
            return Ok(false);
        };
        let (Some(reason_ordinal), Some(reason_key)) = (reason.ordinal(), reason.local_key())
        else {
            return Ok(false);
        };
        let mut matched = false;
        for target in targets {
            if target.ordinal() != Some(reason_ordinal) {
                continue;
            }
            let target_key = target
                .local_key()
                .expect("fragment-local type target has a local key");
            for &origin in &origins {
                let exact_gap: bool = conn
                    .prepare_cached(BLOCK_LOCAL_TYPE_GAP_FOR_TARGET)?
                    .query_row(
                        params![reason_ordinal, reason_key, target_key, origin],
                        |row| row.get(0),
                    )?;
                matched |= exact_gap;
            }
        }
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}

/// How a route prefix participates in continuation. A block-local type
/// shadows a module route, but its missing parser-unit projection cannot
/// answer a member lookup; that path remains an explicit unplaced-route gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RoutePrefixKind {
    MemberType,
    BlockLocalType,
    Other,
}

impl RoutePrefixKind {
    pub(super) const fn is_type(self) -> bool {
        matches!(self, Self::MemberType | Self::BlockLocalType)
    }
}

/// Classify a positioned Rust path prefix using its selected binding and the
/// exact incomplete reasons attached to that binding.
pub(super) fn route_prefix_kind(
    ready: &ReadySelectedResolution<'_, '_>,
    spelling: Option<&str>,
    targets: &[SemanticId],
    completion: &ResolutionCompletion,
) -> Result<RoutePrefixKind> {
    if spelling == Some("Self") || prefix_names_type_parameters(ready, targets)? {
        return Ok(RoutePrefixKind::MemberType);
    }
    if block_local_type_prefix_binding_is_decided(ready, targets, completion)? {
        return Ok(RoutePrefixKind::BlockLocalType);
    }
    if prefix_names_nominal_types(ready, targets)? {
        return Ok(RoutePrefixKind::MemberType);
    }
    Ok(RoutePrefixKind::Other)
}

/// Whether a route prefix has left the indexed workspace.
///
/// Either the prefix named no target at all, or every target it named is an
/// entry of the language's fixed universe table. A universe entry is a
/// language builtin - a primitive type name such as `i64` - that no selected
/// source scope declares and no workspace catalog holds, and whose associated
/// items live in the unindexed std. `i64::MIN` is therefore beyond a boundary,
/// exactly as a `std::` or external-crate root is, and never a dead end inside
/// the workspace. A source declaration that shadows the primitive is an
/// ordinary selected target, so its route keeps its dead end.
pub(super) fn prefix_left_the_indexed_workspace(
    ready: &ReadySelectedResolution<'_, '_>,
    resolved: &super::rust_prefix::RustQualifiedPrefixResolution,
) -> bool {
    // A prefix proved bound to nothing left the workspace through an import
    // the index does not hold; a prefix bound only to fixed universe entries
    // names a language builtin, whose members are as unindexed as that import.
    super::rust_prefix::rust_prefix_left_the_workspace(resolved)
        || prefix_targets_are_universe_entries(ready, &resolved.targets)
}

/// Whether every target this prefix resolved to is an entry of the language's
/// fixed universe table rather than a declaration this request indexes. The
/// identity carries the digest it was interned under, so a source declaration
/// cannot match one.
fn prefix_targets_are_universe_entries(
    ready: &ReadySelectedResolution<'_, '_>,
    targets: &[SemanticId],
) -> bool {
    if targets.is_empty() {
        return false;
    }
    let names = ready.shared_names();
    targets.iter().all(|target| {
        target
            .shared_name_id()
            .and_then(|name| names.digest_for_id(name))
            .is_some_and(|digest| {
                crate::analyzer::resolution::universe_is_entry_digest(Language::Rust, digest)
            })
    })
}

/// Classify the prefix a route stopped at. `spelling` is the prefix path's
/// root segment; `head` says the prefix is that root alone. A root proved
/// bound to nothing is an extern-prelude crate name only when it is the head.
/// `rel_path` is the reference's file, whose open inventories
/// (`GAP_DETAILS`) name the reasons an open glob target gives.
/// The route-prefix class of a persisted `resolution_unit_summary_dependencies.boundary`
/// tag. The column's CHECK admits exactly these three tags; any other tag is a
/// corrupt row, never a crate class.
fn route_prefix_class_for_boundary(boundary: &str) -> Result<RoutePrefixClass> {
    match boundary {
        "workspace" => Ok(RoutePrefixClass::WorkspaceCrate),
        // Preserve pre-M2a classification for persisted `standard` rows outside
        // `STANDARD_CRATES` so `route_dead_end` reason identities stay unchanged.
        "external" | "standard" => Ok(RoutePrefixClass::ExternalCrate),
        other => Err(StoreError::corrupt(format!(
            "invalid persisted dependency boundary {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn classify_route_prefix(
    ready: &ReadySelectedResolution<'_, '_>,
    rel_path: Option<&str>,
    spelling: Option<&str>,
    resolved: &super::rust_prefix::RustQualifiedPrefixResolution,
    prefix_mount: Option<u32>,
    head: bool,
    cancellation: &CancellationToken,
) -> Result<RoutePrefixClass> {
    let conn = ready.inventory.connection();
    if spelling == Some("Self") {
        return Ok(RoutePrefixClass::SelfQualifier);
    }
    let has_targets = !resolved.targets.is_empty();
    if has_targets && prefix_names_type_parameters(ready, &resolved.targets)? {
        return Ok(RoutePrefixClass::GenericParameter);
    }
    // A primitive type name binds nothing, or binds the primitive the
    // universe table supplies when no source scope declares one. Both name the
    // same unindexed type, and a shadowing declaration does not reach here.
    if spelling.is_some_and(|spelling| PRIMITIVE_TYPES.contains(&spelling))
        && (!has_targets || prefix_targets_are_universe_entries(ready, &resolved.targets))
    {
        return Ok(RoutePrefixClass::Primitive);
    }
    let standard = |spelling: &str| STANDARD_CRATES.contains(&spelling);
    let crate_class = |name: &str| -> Result<Option<RoutePrefixClass>> {
        if standard(name) {
            return Ok(Some(RoutePrefixClass::Std));
        }
        let boundary: Option<String> = conn
            .prepare_cached(DEPENDENCY_BOUNDARY)?
            .query_row([name], |row| row.get(0))
            .optional()?;
        boundary
            .as_deref()
            .map(route_prefix_class_for_boundary)
            .transpose()
    };
    if !has_targets && let Some(spelling) = spelling {
        if let Some(class) = crate_class(spelling)? {
            return Ok(class);
        }
        if STD_PRELUDE.contains(&spelling) {
            return Ok(RoutePrefixClass::Std);
        }
        if let Some(ordinal) = prefix_mount {
            let roots = conn
                .prepare_cached(IMPORT_ROOTS)?
                .query_map(params![ordinal, spelling], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for root in &roots {
                if is_module_anchor(root) {
                    return Ok(RoutePrefixClass::WorkspaceCrate);
                }
                if let Some(class) = crate_class(root)? {
                    return Ok(class);
                }
            }
        }
    }
    let mut boundary_roots = Vec::new();
    let mut prelude_gap = false;
    let mut unsupported = Vec::new();
    if let ResolutionCompletion::Incomplete(reasons) = &resolved.completion {
        for reason in reasons.iter() {
            match reason {
                ResolutionIncompleteReason::OpenBoundary {
                    semantic,
                    status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                    ..
                } => {
                    let is_prelude_gap = if let (Some(ordinal), Some(key)) =
                        (semantic.ordinal(), semantic.local_key())
                        && let Some((origin, _)) = persisted_gap_frontier(ready, ordinal, key)?
                    {
                        crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_from_code(origin)?
                            == crate::analyzer::resolution::LoweringGapOrigin::ExternalPreludeBoundary
                    } else {
                        false
                    };
                    if is_prelude_gap {
                        prelude_gap = true;
                        unsupported.push(*semantic);
                    } else if !has_targets {
                        boundary_roots.push(*semantic);
                    }
                }
                ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                    unsupported.push(*semantic);
                    if let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key())
                        && let Some((origin, _)) = persisted_gap_frontier(ready, ordinal, key)?
                    {
                        prelude_gap |= crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_from_code(origin)?
                            == crate::analyzer::resolution::LoweringGapOrigin::ExternalPreludeBoundary;
                    }
                }
                _ => {}
            }
        }
    }
    if !boundary_roots.is_empty() {
        // The import that bound the prefix left the workspace; its root crate
        // says which world it went to.
        let roots =
            ready.rust_prefix_spellings(&ready.lexical_source(), &boundary_roots, cancellation)?;
        return Ok(if roots.values().any(|root| standard(root)) {
            RoutePrefixClass::Std
        } else {
            RoutePrefixClass::ExternalCrate
        });
    }
    if unsupported.iter().any(|semantic| {
        ready
            .context_identities
            .named_reason(*semantic)
            .is_some_and(|(kind, _)| kind == "UnsupportedMacroGeneratedModule")
    }) {
        return Ok(RoutePrefixClass::OpenInventory);
    }
    if !unsupported.is_empty()
        && let Some(rel_path) = rel_path
    {
        let details = ready
            .inventory
            .rust_point_gap_details(rel_path, cancellation)?;
        if any_matching_gap_detail(details, cancellation, |detail| {
            Ok(unsupported.contains(&inventory_reason(
                ready.inventory.connection(),
                ready.inventory.rust_reason_coordinates(),
                &ready.context_identities,
                detail,
            )?))
        })? {
            return Ok(RoutePrefixClass::OpenInventory);
        }
    }
    if has_targets {
        return Ok(RoutePrefixClass::Other);
    }
    if !matches!(resolved.completion, ResolutionCompletion::Incomplete(_)) {
        // Bound to nothing and proved so: the head is an extern-prelude name.
        return Ok(match spelling {
            Some(spelling) if head && standard(spelling) => RoutePrefixClass::Std,
            Some(_) if head => RoutePrefixClass::ExternalCrate,
            _ => RoutePrefixClass::Other,
        });
    }
    Ok(if prelude_gap {
        RoutePrefixClass::Std
    } else {
        RoutePrefixClass::Other
    })
}

fn any_matching_gap_detail(
    details: impl IntoIterator<Item = String>,
    cancellation: &CancellationToken,
    mut matches: impl FnMut(&str) -> Result<bool>,
) -> Result<bool> {
    for detail in details {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        if matches(&detail)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The incompleteness of a route that stopped at its prefix, as one named
/// reason. The evidence names the file, the route and the demand, so two
/// sites of one file that ask the same question share the reason.
/// Whether the prefix's file has a non-glob import that binds the prefix's
/// spelling through a path rooted at `crate`, `self` or `super`. Such a path
/// names a module of this crate, so a prefix it binds cannot have left the
/// workspace: a route that found nothing is the dead end, not an unindexed
/// boundary (`use crate::missing::Local; Local::new()`).
const ANCHORED_IMPORT_BINDS: &str = "SELECT EXISTS(SELECT 1
 FROM temp.selected_resolution_mounts AS mount
 CROSS JOIN source_rust_import_targets AS import
  ON import.blob_id=mount.blob_id AND import.bound_name=?2 AND import.is_glob=0
 CROSS JOIN source_rust_import_module_segments AS segment
  ON segment.blob_id=import.blob_id AND segment.import_ordinal=import.ordinal AND segment.ordinal=0
  AND segment.segment IN ('crate','self','super')
 WHERE mount.mount_ordinal=?1)";

/// A route prefix that resolved to nothing, completely, through an import
/// anchored in this crate (`ANCHORED_IMPORT_BINDS`). The route stayed in the
/// workspace. It is not answered as a proved absence: measured on the census,
/// such walks still miss real declarations (items a macro declares in another
/// crate, re-export chains across crates), so the answer is the dead end.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn prefix_bound_in_the_crate(
    ready: &ReadySelectedResolution<'_, '_>,
    prefix: SemanticId,
    resolved: &super::rust_prefix::RustQualifiedPrefixResolution,
    cancellation: &CancellationToken,
) -> Result<bool> {
    if !resolved.targets.is_empty() || resolved.completion != ResolutionCompletion::Complete {
        return Ok(false);
    }
    let Some(ordinal) = prefix.ordinal() else {
        return Ok(false);
    };
    let Some(spelling) = ready
        .rust_prefix_spellings(&ready.lexical_source(), &[prefix], cancellation)?
        .remove(&prefix)
    else {
        return Ok(false);
    };
    Ok(ready
        .inventory
        .connection()
        .prepare_cached(ANCHORED_IMPORT_BINDS)?
        .query_row(params![ordinal, spelling], |row| row.get(0))?)
}

/// A crate export row names a declaration whose file's lowering produced no
/// definition for it: the producer withheld the item (an attribute it treats
/// as possibly item-transforming, for one). The row proves the name is
/// declared, so the walk is not a proved absence; this names why it is open.
pub(super) fn unlowered_export_declaration(
    identities: &SelectedContextIdentities,
    producer_blob: i64,
    rel_path: &str,
    site: u32,
) -> ResolutionCompletion {
    // Preserve the canonical path/site key. The SQLite row ID belongs only
    // to the private rendering recipe, never the reason's content identity.
    let mut evidence = serde_json::json!({
        "evidence": [{
            "reason": "UnloweredExportedDeclaration",
            "rel_path": rel_path,
            "declaration_site": site,
        }]
    });
    let mut digest = CanonicalHasher::new(b"bifrost-rust-unlowered-export:v1");
    digest.field("evidence", evidence.to_string().as_bytes());
    let digest = digest.finish();
    evidence["evidence"][0]["member_blob"] = serde_json::json!(producer_blob);
    // Export readers join both path and blob to the selected mount table,
    // whose UNIQUE(language, path) admits one producer per path in a context.
    // Assert that invariant before named_semantic's first-evidence insertion.
    debug_assert!(
        {
            match identities.named_reason(identities.semantic(digest)) {
                Some((_, prior)) => {
                    serde_json::from_str::<serde_json::Value>(&prior)
                        .expect("unlowered export evidence is JSON")["evidence"][0]["member_blob"]
                        .as_i64()
                        == Some(producer_blob)
                }
                None => true,
            }
        },
        "one unlowered export identity cannot name two selected producer blobs"
    );
    ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
        identities.named_unaudited_semantic(
            digest,
            brokk_bifrost_store_api::resolution::FrozenLabel::UnloweredExportedDeclaration,
            &evidence.to_string(),
        ),
    )])
}

pub(super) fn route_dead_end(
    identities: &SelectedContextIdentities,
    dead_end: RouteDeadEnd,
    rel_path: Option<&str>,
    prefix: Option<&str>,
    prefix_class: Option<RoutePrefixClass>,
    route: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
) -> ResolutionCompletion {
    let evidence = serde_json::json!({
        "evidence": [{
            "reason": dead_end.name(),
            "rel_path": rel_path,
            "prefix": prefix,
            "prefix_class": prefix_class.map(RoutePrefixClass::label),
            "route": route.iter().map(ResolutionLookupSemanticRecipe::spelling).collect::<Vec<_>>(),
            "demand": demand.spelling(),
            "namespace": namespace(demand.namespace()),
        }]
    })
    .to_string();
    let mut digest = CanonicalHasher::new(b"bifrost-rust-route-dead-end:v1");
    digest.field("evidence", evidence.as_bytes());
    ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
        identities.named_unaudited_semantic(
            digest.finish(),
            match dead_end {
                RouteDeadEnd::UnplacedRoutePrefix => {
                    brokk_bifrost_store_api::resolution::FrozenLabel::UnplacedRoutePrefix
                }
                RouteDeadEnd::MixedRoutePrefix => {
                    brokk_bifrost_store_api::resolution::FrozenLabel::MixedRoutePrefix
                }
                RouteDeadEnd::UnexportedRouteSegment => {
                    brokk_bifrost_store_api::resolution::FrozenLabel::UnexportedRouteSegment
                }
            },
            &evidence,
        ),
    )])
}

/// A leading `::name` whose root the crate rows cannot decide: the crate's
/// edition is unknown (a detached file has no manifest), or a binder's cfg is
/// undecidable. The meaning of the path differs between the answers the rows
/// could not choose, so the route is open rather than a proved absence.
pub(super) fn unavailable_absolute_root(
    identities: &SelectedContextIdentities,
    reason: &str,
    name: &str,
) -> ResolutionCompletion {
    let evidence = serde_json::json!({
        "evidence": [{
            "reason": "UnavailableAbsoluteRoot",
            "detail": reason,
            "name": name,
        }]
    })
    .to_string();
    let mut digest = CanonicalHasher::new(b"bifrost-rust-unavailable-absolute-root:v1");
    digest.field("evidence", evidence.as_bytes());
    ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
        identities.named_unaudited_semantic(
            digest.finish(),
            brokk_bifrost_store_api::resolution::FrozenLabel::UnavailableAbsoluteRoot,
            &evidence,
        ),
    )])
}

/// A crate's edition, implicit prelude kind, and target kind, from its summary row.
pub(super) const TOPOLOGY_PRELUDE: &str =
    "SELECT contexts.edition, contexts.prelude, contexts.target_kind, contexts.extern_prelude_open
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS contexts
  ON contexts.summary_id=unit.summary_id
 WHERE unit.summary_id = ?1";

/// Whether the crate summary's context leaves the extern prelude open
/// (`extern_prelude_open`, #14451): a rustflags `--extern std=...` can replace
/// the implicit `std` prelude, so the prelude proves no macro binding. No row
/// reads as open, like the column default.
pub(super) const SUMMARY_EXTERN_PRELUDE_OPEN: &str = "SELECT contexts.extern_prelude_open
 FROM selected_rust_unit_summaries AS unit
 CROSS JOIN main.rust_resolution_unit_summary_contexts AS contexts
  ON contexts.summary_id=unit.summary_id
 WHERE unit.summary_id = ?1";

/// The open boundary for an unqualified name that falls through every scope
/// of a crate whose implicit prelude supplies it: a semantic naming the
/// prelude crate (std or core), the edition's prelude module and the name.
/// `None` when the crate has no prelude (`#![no_core]`) or its prelude does
/// not inject the name in that namespace.
pub(super) fn prelude_boundary(
    conn: &rusqlite::Connection,
    identities: &SelectedContextIdentities,
    crate_summary: i64,
    demand: &ResolutionLookupSemanticRecipe,
) -> Result<
    Option<(
        SemanticId,
        brokk_bifrost_store_api::resolution::RustStandardCrate,
        bool,
    )>,
> {
    use brokk_bifrost_rust::prelude::{
        RustEdition, RustPreludeCrate, RustPreludeNamespace, rust_prelude_name,
    };
    let namespace = match demand.namespace() {
        ResolutionNamespace::Type => RustPreludeNamespace::Type,
        ResolutionNamespace::Value | ResolutionNamespace::Callable => RustPreludeNamespace::Value,
        ResolutionNamespace::Macro => RustPreludeNamespace::Macro,
        _ => return Ok(None),
    };
    let (edition, prelude, extern_prelude_open): (String, String, Option<bool>) = conn
        .prepare_cached(TOPOLOGY_PRELUDE)?
        .query_row([crate_summary], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(3)?))
        })?;
    let edition = RustEdition::from_crate_row(&edition).expect("schema checks the edition");
    let prelude = match prelude.as_str() {
        "std" => RustPreludeCrate::Std,
        "core" => RustPreludeCrate::Core,
        "none" => return Ok(None),
        other => unreachable!("schema checks the prelude: {other}"),
    };
    let Some(entry) = rust_prelude_name(demand.spelling(), namespace, edition, prelude) else {
        return Ok(None);
    };
    let evidence = serde_json::json!({
        "crate": prelude.name(),
        "prelude": edition.prelude_module(),
        "name": entry.name,
        "namespace": self::namespace(demand.namespace()),
    })
    .to_string();
    let mut digest = CanonicalHasher::new(b"bifrost-rust-prelude-boundary:v1");
    digest.field("evidence", evidence.as_bytes());
    let krate = match prelude {
        RustPreludeCrate::Std => brokk_bifrost_store_api::resolution::RustStandardCrate::Std,
        RustPreludeCrate::Core => brokk_bifrost_store_api::resolution::RustStandardCrate::Core,
    };
    Ok(Some((
        identities.named_unaudited_semantic(
            digest.finish(),
            brokk_bifrost_store_api::resolution::FrozenLabel::RustPreludeItem,
            &evidence,
        ),
        krate,
        extern_prelude_open == Some(false),
    )))
}

pub(super) fn namespace(namespace: ResolutionNamespace) -> &'static str {
    match namespace {
        ResolutionNamespace::Type => "type",
        ResolutionNamespace::Macro => "macro",
        _ => "value",
    }
}

#[allow(clippy::too_many_arguments)]
fn append_export_bridges(
    out: &mut Vec<SelectedRootBridgeDescriptor>,
    operation: &ReadySelectedResolution<'_, '_>,
    import_half: &SelectedRootPathHalf,
    modules: &[Module],
    halves: &[SelectedRootPathHalf],
    exports_by_site: &BTreeMap<(BindingFragmentId, ResolutionSiteId), Vec<usize>>,
    recipes: &HashMap<(BindingFragmentId, SemanticId), ResolutionLookupSemanticRecipe>,
    prefix: Option<SemanticId>,
    route: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
    target_fragment: BindingFragmentId,
    site: u32,
    crate_summary: i64,
    export_module_path: &str,
    continuation: &ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Option<bool>> {
    // Blobs are content addressed, so two byte-identical files at different
    // module paths share one blob id. The export row's own container path is
    // what names the mount that declares it.
    let declaring = modules.iter().filter(|module| {
        module.fragment == target_fragment
            && module.crate_summary == crate_summary
            && (module.path == export_module_path
                || demand.namespace() == ResolutionNamespace::Macro)
    });
    // Whether the declaring file lowered this declaration at all: a lowered
    // declaration has export halves at its site, whatever their demand.
    let lowered = declaring.clone().any(|module| {
        exports_by_site.contains_key(&(module.fragment, ResolutionSiteId::new(site)))
    });
    let names = operation.shared_names();
    let assembly = assemble_root_bridges(
        operation,
        declaring
            .flat_map(|module| exports_by_site.get(&(module.fragment, ResolutionSiteId::new(site))))
            .flatten()
            .map(|index| RootBridgePair {
                import_half,
                export_half: &halves[*index],
                extra: (),
            }),
        &RustRootBridgeRules {
            names: &names,
            recipes,
            prefix,
            route,
            demand,
            continuation,
        },
        cancellation,
    )?;
    let Some(assembly) = assembly else {
        return Ok(None);
    };
    out.extend(assembly.into_iter().map(|mut bridge| {
        bridge.rust_route_topology =
            Some(crate::analyzer::resolution::model::RustRouteTopology::exact(crate_summary));
        bridge
    }));
    Ok(Some(lowered))
}

/// Topology/name selection above admits the canonical declaration. This rule
/// checks its namespace and keeps binding evidence on that individual bridge.
struct RustRootBridgeRules<'a> {
    names: &'a dyn SharedNameInterner,
    recipes: &'a HashMap<(BindingFragmentId, SemanticId), ResolutionLookupSemanticRecipe>,
    prefix: Option<SemanticId>,
    route: &'a [ResolutionLookupSemanticRecipe],
    demand: &'a ResolutionLookupSemanticRecipe,
    continuation: &'a ResolutionCompletion,
}

impl RootBridgeRules for RustRootBridgeRules<'_> {
    type Extra = ();
    type Admission = (ResolutionLookupSemanticRecipe, ResolutionCompletion);

    fn admit(
        &self,
        _operation: &ReadySelectedResolution<'_, '_>,
        pair: &RootBridgePair<'_, Self::Extra>,
        _cancellation: &CancellationToken,
    ) -> Result<Option<Self::Admission>> {
        let () = pair.extra;
        let SelectedRootPathHalf::Export {
            identity,
            demand,
            incomplete_reasons,
            ..
        } = pair.export_half
        else {
            return Ok(None);
        };
        let Some(target_demand) = self.recipes.get(&(identity.fragment(), *demand)) else {
            return Ok(None);
        };
        if target_demand.namespace() != self.demand.namespace() {
            return Ok(None);
        }
        let completion = if incomplete_reasons.is_empty() {
            ResolutionCompletion::Complete
        } else {
            ResolutionCompletion::incomplete(incomplete_reasons.iter().copied())
        };
        Ok(Some((
            target_demand.clone(),
            completion.combine(self.continuation),
        )))
    }

    fn descriptor(
        &self,
        pair: &RootBridgePair<'_, Self::Extra>,
        (target_demand, completion): Self::Admission,
    ) -> SelectedRootBridgeDescriptor {
        let (identity, token, anchor, anchor_semantic) = match pair.import_half {
            SelectedRootPathHalf::Import {
                identity,
                token,
                anchor,
                anchor_semantic,
                ..
            }
            | SelectedRootPathHalf::Reference {
                identity,
                token,
                anchor,
                anchor_semantic,
                ..
            } => (*identity, *token, *anchor, *anchor_semantic),
            SelectedRootPathHalf::Export { .. } => {
                unreachable!("a source route is an import or reference half")
            }
        };
        let SelectedRootPathHalf::Export {
            identity: target,
            token: export,
            ..
        } = pair.export_half
        else {
            unreachable!("admission requires an export half")
        };
        let bridge = if let Some(prefix) = self.prefix {
            SelectedRootBridgeDescriptor::from_selected_path_tokens_with_prefix(
                identity.fragment(),
                Language::Rust,
                token,
                anchor,
                anchor_semantic,
                target.fragment(),
                Language::Rust,
                *export,
                prefix,
                self.route.to_vec(),
                self.demand.clone(),
                target_demand,
                completion,
            )
        } else {
            SelectedRootBridgeDescriptor::from_selected_path_tokens(
                identity.fragment(),
                Language::Rust,
                token,
                anchor,
                anchor_semantic,
                target.fragment(),
                Language::Rust,
                *export,
                self.route.to_vec(),
                self.demand.clone(),
                target_demand,
                completion,
            )
        };
        bridge.with_selected_export(self.names, pair.export_half)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    vec![
        (
            "rust_unit_summary_package_members",
            super::super::rust_unit_summaries::PACKAGE_ROWS_SQL,
            1,
        ),
        (
            "rust_unit_summary_cargo_file_owners",
            super::super::rust_unit_summaries::CARGO_FILE_OWNER_ROWS_SQL,
            0,
        ),
        (
            "rust_unit_summary_cargo_routes",
            super::super::rust_unit_summaries::CARGO_ROUTE_ROWS_SQL,
            1,
        ),
        ("rust_point_naming", NAMING, 1),
        ("rust_point_file_blob", FILE_BLOB, 1),
        ("rust_point_macro_hosts", MACRO_HOST_FILES, 1),
        (
            "rust_point_access_placements",
            super::rust_crate_access::PLACEMENTS,
            3,
        ),
        (
            "rust_point_access_reference_placements",
            super::rust_crate_access::REFERENCE_PLACEMENTS,
            3,
        ),
        (
            "rust_point_access_memberships",
            super::rust_crate_access::MEMBERSHIPS,
            2,
        ),
        (
            "rust_point_access_visibility",
            super::rust_crate_access::VISIBILITY,
            6,
        ),
        ("rust_point_crate", CRATE, 1),
        ("rust_point_topology_prelude", TOPOLOGY_PRELUDE, 1),
        (
            "rust_point_topology_extern_prelude_open",
            SUMMARY_EXTERN_PRELUDE_OPEN,
            1,
        ),
        ("rust_graph_crate_keys", CRATE_KEYS, 0),
        ("rust_graph_crate_member_files", CRATE_MEMBER_FILES, 1),
        ("rust_point_cfg", CFG, 1),
        (
            "rust_point_macro_import_target_range",
            MACRO_IMPORT_TARGET_ARENA,
            1,
        ),
        (
            "rust_point_imported_macro_definition",
            SELECT_IMPORTED_MACRO_DEFINITION,
            3,
        ),
        ("rust_point_boundary_import_names", BOUNDARY_IMPORT_NAMES, 2),
        ("rust_point_file_crates", FILE_CRATES, 2),
        ("rust_graph_crates_reaching", CRATES_REACHING, 1),
        ("rust_point_modules", MODULES, 1),
        ("rust_scope_closure_mounts", CLOSURE_SCOPE_MOUNTS, 1),
        ("rust_point_module_placements", MODULE_PLACEMENTS, 2),
        ("rust_point_named", NAMED, 7),
        ("rust_point_import_root_name", IMPORT_ROOT_NAME, 3),
        (
            "rust_point_overlay_import_targets",
            OVERLAY_IMPORT_TARGETS,
            2,
        ),
        ("rust_point_globs", GLOBS, 4),
        (
            "rust_point_glob_shadowed_by_explicit_import",
            GLOB_SHADOWED_BY_EXPLICIT_IMPORT,
            9,
        ),
        (
            "rust_point_unconditional_type_import_shadows_glob",
            super::rust_crate_rows::UNCONDITIONAL_TYPE_IMPORT_SHADOWS_GLOB,
            3,
        ),
        ("rust_point_scopes", SCOPES, 2),
        ("rust_point_dependency", DEPENDENCY.as_str(), 3),
        ("rust_point_dependency_boundary", DEPENDENCY_BOUNDARY, 1),
        ("rust_point_parent", PARENT, 2),
        ("rust_point_container_declaration", CONTAINER_DECLARATION, 2),
        (
            "rust_macro_publication_module_changed",
            MACRO_PUBLICATION_MODULE_CHANGED,
            2,
        ),
        (
            "rust_import_type_namespace_absent",
            IMPORT_TYPE_NAMESPACE_ABSENT,
            5,
        ),
        (
            "rust_binding_publication_inputs",
            super::super::rust_unit_summaries::BINDING_PUBLICATION_INPUTS_SQL,
            6,
        ),
        ("rust_published_export", PUBLISHED_EXPORT, 6),
        ("rust_published_module_export", PUBLISHED_MODULE_EXPORT, 6),
        ("rust_published_macro_prelude", PUBLISHED_MACRO_PRELUDE, 6),
        (
            "rust_published_macro_own_binding_complete",
            PUBLISHED_MACRO_OWN_BINDING_COMPLETE,
            3,
        ),
        (
            "rust_published_macro_local_binding_complete",
            PUBLISHED_MACRO_LOCAL_BINDING_COMPLETE,
            5,
        ),
        (
            "rust_published_macro_local_owner_unblocked",
            PUBLISHED_MACRO_LOCAL_OWNER_UNBLOCKED,
            6,
        ),
        (
            "rust_published_macro_prelude_complete",
            PUBLISHED_MACRO_PRELUDE_COMPLETE,
            2,
        ),
        ("rust_point_anchored_import_binds", ANCHORED_IMPORT_BINDS, 2),
        ("rust_published_root_reexport", PUBLISHED_ROOT_REEXPORT, 6),
        (
            "rust_published_module_prefix",
            PUBLISHED_MODULE_PREFIX_ROUTE,
            6,
        ),
        (
            "rust_certified_macro_module_prefix",
            CERTIFIED_MACRO_MODULE_PREFIX_ROUTE,
            6,
        ),
        ("rust_local_owner_chain", LOCAL_OWNER_CHAIN, 4),
        (
            "rust_certified_local_macro_module_prefix",
            CERTIFIED_LOCAL_MACRO_MODULE_PREFIX_ROUTE,
            4,
        ),
        ("rust_local_glob_import_scopes", LOCAL_GLOB_IMPORT_SCOPES, 5),
        (
            "rust_absolute_root_imports",
            super::rust_crate_rows::ABSOLUTE_ROOT_IMPORTS,
            2,
        ),
        (
            "rust_point_module_import_prefix_starts",
            IMPORT_MODULE_PREFIX_STARTS,
            7,
        ),
        (
            "rust_point_macro_gated_unmounted_file",
            MACRO_GATED_UNMOUNTED_FILE,
            1,
        ),
        (
            "rust_point_generated_surface_prefix",
            GENERATED_SURFACE_PREFIX,
            2,
        ),
        (
            "rust_point_generated_surface_module_prefix",
            GENERATED_SURFACE_MODULE_PREFIX,
            2,
        ),
        (
            "rust_point_generated_surface_module_declaration_prefix",
            GENERATED_SURFACE_MODULE_DECLARATION_PREFIX,
            2,
        ),
        (
            "rust_point_generated_surface_source_module_prefix",
            GENERATED_SURFACE_SOURCE_MODULE_PREFIX,
            3,
        ),
        ("rust_point_active_placed_modules", ACTIVE_PLACED_MODULES, 2),
        (
            "rust_point_placement_terminal_node",
            PLACEMENT_TERMINAL_NODE,
            1,
        ),
        (
            "rust_point_derive_helper_conditions",
            DERIVE_HELPER_CONDITIONS,
            4,
        ),
        ("rust_point_unindexed_scope", UNINDEXED_SCOPE, 6),
        (
            "rust_prelude_unindexed_macro_use_scope",
            UNINDEXED_MACRO_USE_SCOPE,
            6,
        ),
        ("rust_prelude_open_owner", PRELUDE_OPEN_OWNER, 2),
        ("rust_prelude_direct_glob", PRELUDE_DIRECT_GLOB, 2),
        ("rust_prelude_unselected_glob", PRELUDE_UNSELECTED_GLOB, 5),
        (
            "rust_prelude_local_external_glob",
            PRELUDE_LOCAL_EXTERNAL_GLOB,
            5,
        ),
        ("rust_point_external_binding", EXTERNAL_BINDING, 7),
        ("rust_point_definition_module", DEFINITION_MODULE, 4),
        ("rust_point_macro_item_module", MACRO_ITEM_MODULE, 5),
        ("rust_point_named_macro_module", NAMED_MACRO_MODULE, 3),
        ("rust_point_macro_item_hosts", MACRO_ITEM_HOSTS, 1),
        ("rust_point_macro_item_name", MACRO_ITEM_NAME_RANGE, 2),
        ("rust_point_macro_items_present", MACRO_ITEMS_PRESENT, 0),
        ("rust_point_nominal_type_target", NOMINAL_TYPE_TARGET, 2),
        (
            "rust_point_block_local_type_target",
            BLOCK_LOCAL_TYPE_TARGET,
            2,
        ),
        (
            "rust_point_block_local_type_gap_for_target",
            BLOCK_LOCAL_TYPE_GAP_FOR_TARGET,
            4,
        ),
        ("rust_point_gaps", GAPS, 1),
        (
            "rust_point_summary_has_unresolved_import_gaps",
            SUMMARY_HAS_UNRESOLVED_IMPORT_GAPS,
            1,
        ),
        (
            "rust_point_consulted_unresolved_import_gaps",
            CONSULTED_UNRESOLVED_IMPORT_GAPS,
            9,
        ),
        (
            "rust_point_trait_visible_at",
            super::rust_crate_rows::TRAIT_VISIBLE_AT,
            8,
        ),
        (
            "rust_point_trait_impls_visible_at",
            super::rust_crate_rows::TRAIT_IMPLS_VISIBLE_AT,
            8,
        ),
        (
            "rust_point_trait_impl_member_at",
            super::rust_crate_rows::TRAIT_IMPL_MEMBER_AT,
            9,
        ),
        (
            "rust_point_reference_module_placements",
            super::rust_crate_rows::REFERENCE_MODULE_PLACEMENTS,
            2,
        ),
        (
            "rust_point_owner_declaration",
            super::rust_crate_rows::OWNER_DECLARATION,
            2,
        ),
        (
            "rust_point_external_type_identity",
            super::rust_crate_rows::EXTERNAL_TYPE_IDENTITY,
            3,
        ),
        (
            "rust_point_impl_item_traits",
            super::rust_crate_rows::IMPL_ITEM_TRAITS,
            3,
        ),
        (
            "rust_point_store_trait_impl_rows",
            super::super::RUST_TRAIT_IMPL_ROWS_SQL.as_str(),
            5,
        ),
        (
            "rust_point_store_traits_of_impl",
            super::super::RUST_TRAITS_OF_IMPL_SQL.as_str(),
            5,
        ),
        (
            "rust_point_store_trait_impl_spellings",
            super::super::RUST_TRAIT_IMPL_SPELLINGS_SQL.as_str(),
            5,
        ),
        (
            "rust_point_store_traits_implemented_by",
            super::super::RUST_TRAITS_IMPLEMENTED_BY_SQL.as_str(),
            5,
        ),
        (
            "rust_point_store_types_implementing",
            super::super::RUST_TYPES_IMPLEMENTING_SQL.as_str(),
            5,
        ),
        (
            "rust_point_reference_names_macro_module",
            super::rust_crate_rows::REFERENCE_NAMES_MACRO_MODULE,
            3,
        ),
        (
            "rust_point_reference_file_adds_edge",
            super::rust_crate_rows::REFERENCE_FILE_ADDS_EDGE,
            1,
        ),
        (
            "rust_point_reference_unit_adds_macro_scope",
            super::rust_crate_rows::REFERENCE_UNIT_ADDS_MACRO_SCOPE,
            2,
        ),
        (
            "rust_point_reference_names_workspace_crate",
            super::rust_crate_rows::REFERENCE_NAMES_WORKSPACE_CRATE.as_str(),
            4,
        ),
        ("rust_point_import_inventory", IMPORT_INVENTORY, 1),
        ("rust_point_gap_details", GAP_DETAILS, 1),
        ("rust_published_open_inventory", PUBLISHED_OPEN_INVENTORY, 6),
        ("rust_published_binding_exact", PUBLISHED_BINDING_EXACT, 6),
        (
            "rust_point_binding_target_topology",
            BINDING_TARGET_TOPOLOGY,
            1,
        ),
        ("rust_point_binding_inventory", BINDING_INVENTORY, 6),
        (
            "rust_point_unknown_import_inventory",
            UNKNOWN_IMPORT_INVENTORY,
            6,
        ),
        ("rust_point_open_route", OPEN_ROUTE, 3),
    ]
}

/// One Rust file's package naming: the module components its definitions'
/// packages are built from.
///
/// The naming is a property of the file alone, and a caller that hydrates a
/// mount's definition units hydrates many rows of one file. Reading it once per
/// row through `Connection::query_row`, which prepares the statement on every
/// call, ran `rust_crate_point_naming.sql` 42,457 times over the 200 tract
/// usages points (77 percent of their statements, none of them reusing a
/// prepared statement), mostly asking one target file's naming again for each
/// of its definitions. Callers now read it once per mount, through the
/// reader's statement cache, and keep it for that one hydration.
pub(super) struct RustFileNaming {
    package: Box<[String]>,
    root: Box<[String]>,
}

impl RustFileNaming {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(super) fn read(
        ready: &ReadySelectedResolution<'_, '_>,
        file: &ProjectFile,
    ) -> Result<Option<Self>> {
        let path = crate::path_utils::rel_path_string(file);
        let naming: Option<(String, String)> = ready
            .inventory
            .connection()
            .prepare_cached(NAMING)?
            .query_row([&path], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        let Some((package, root)) = naming else {
            return Ok(None);
        };
        let components = |json: &str| {
            serde_json::from_str::<Box<[String]>>(json)
                .map_err(|error| StoreError::corrupt(error.to_string()))
        };
        Ok(Some(Self {
            package: components(&package)?,
            root: components(&root)?,
        }))
    }

    pub(super) fn package_prefix(
        &self,
        anchor: brokk_bifrost_core::analyzer::PackageAnchor,
    ) -> brokk_bifrost_core::analyzer::fq_name::FqName {
        use brokk_bifrost_core::analyzer::{
            PackageAnchor,
            fq_name::{FqName, SegmentKind, segment_interner},
        };
        let (components, pop) = match anchor {
            PackageAnchor::OwnModule { pop } => (&self.package, usize::from(pop)),
            PackageAnchor::CrateRoot => (&self.root, 0),
        };
        let keep = components.len().saturating_sub(pop);
        let mut fq = FqName::new();
        for name in components.iter().take(keep) {
            fq.push(segment_interner().intern(name, SegmentKind::Package));
        }
        fq
    }
}

/// One access policy's own content key: its domain and its crate keys.
fn crate_access_digest(domain: &[u8], crate_keys: &[[u8; 32]]) -> [u8; 32] {
    let mut digest = CanonicalHasher::new(domain);
    digest.field("crate_keys", crate_keys.as_flattened());
    digest.finish()
}

impl SelectedResolutionOperation<'_, '_> {
    /// Install the combined Rust memo and read snapshot used by scoped point
    /// paths. Native graph units use `RustGraphStageTables` with the generic
    /// graph guard instead, so context and batch reads share those same Rust
    /// rows inside the language-neutral authority and transaction boundary.
    #[doc(hidden)]
    pub fn crate_stage_memos(&self) -> Result<super::rust_crate_rows::CrateStageMemos<'_>> {
        self.ready.crate_stage_memos()
    }
    #[doc(hidden)]
    pub fn rust_graph_stage_tables(&self) -> super::rust_crate_rows::RustGraphStageTables<'_> {
        super::rust_crate_rows::RustGraphStageTables::install(
            &self.ready.crate_rows,
            self.ready.inventory.crate_access_memo(),
            self.ready.inventory.retention_budget(),
        )
    }
}

impl<'a, 'store> super::RustForwardBuildView<'a, 'store> {
    pub(super) fn crate_stage_memos(&self) -> Result<super::rust_crate_rows::CrateStageMemos<'a>> {
        super::rust_crate_rows::CrateStageMemos::install(
            self.inventory,
            self.crate_rows,
            self.inventory.crate_access_memo(),
            self.inventory.authority_validations(),
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(super) fn narrow_forward_scope_to_crates(
        &self,
        crate_keys: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Result<Option<ForwardCrateScope<'a, 'store>>> {
        if crate_keys.is_empty() || cancellation.is_cancelled() {
            return Ok(None);
        }
        let keys = serde_json::to_string(
            &crate_keys
                .iter()
                .map(|key| super::super::resolution_lexical::hex_digest(*key))
                .collect::<Vec<_>>(),
        )
        .expect("crate key strings are JSON serializable");
        let detached: i64 = self
            .inventory
            .connection()
            .prepare_cached(DETACHED_SCOPE_CRATES)?
            .query_row([&keys], |row| row.get(0))?;
        if detached > 0 {
            return Ok(None);
        }
        // The scope rows belong to this request, which writes them and puts
        // them back, so they are accounted to it. An unaccounted temp write
        // reads as somebody else's, and the selection is discarded with its
        // retained operation when the inventory drops.
        self.inventory.narrow_scope_mounts(crate_keys)?;
        Ok(Some(ForwardCrateScope {
            inventory: self.inventory,
        }))
    }
}

/// The selector count is a live validity condition, not a debug invariant.
/// Stale inventory retains its original root blocker reasons for completion;
/// callers proving absence must refuse it.
pub(super) enum PublishedInventory {
    Current(Vec<String>),
    Stale {
        mismatches: Vec<String>,
        causes: Vec<String>,
    },
}

pub(super) fn published_inventory(
    conn: &rusqlite::Connection,
    crate_summary: i64,
    module: &str,
    namespace: &str,
    name: &str,
    requester: i64,
    requester_path: &str,
) -> Result<PublishedInventory> {
    let mut statement = conn.prepare_cached(PUBLISHED_OPEN_INVENTORY)?;
    let mut rows = statement.query(params![
        crate_summary,
        module,
        namespace,
        name,
        requester,
        requester_path
    ])?;
    let mut details = Vec::new();
    let mut mismatches = Vec::new();
    let mut causes = Vec::new();
    while let Some(row) = rows.next()? {
        match (
            row.get::<_, Option<String>>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<String>>(2)?,
        ) {
            (Some(detail), None, None) => details.push(detail),
            (None, Some(mismatch), None) => mismatches.push(mismatch),
            (None, None, Some(cause)) => causes.push(cause),
            other => unreachable!("inventory rows have one detail, mismatch or cause: {other:?}"),
        }
    }
    Ok(if mismatches.is_empty() {
        debug_assert!(
            causes.is_empty(),
            "current inventory has stale causes: {causes:?}"
        );
        PublishedInventory::Current(details)
    } else {
        assert!(
            !causes.is_empty(),
            "a foreign blocker mismatch has a root cause: {mismatches:?}"
        );
        // A stale selector cannot erase independent request-time obligations,
        // including EditedMacroHost. Its macro cause has an empty invocation
        // name: the existing symbolic reader treats that key as unavailable,
        // keeping it unanchored rather than discharging a stale obligation.
        causes.extend(details);
        PublishedInventory::Stale { mismatches, causes }
    })
}

fn published_inventory_with_consulted_units(
    conn: &rusqlite::Connection,
    crate_summary: i64,
    module: &str,
    namespace: &str,
    name: &str,
    requester: i64,
    requester_path: &str,
) -> Result<(PublishedInventory, BTreeSet<[u8; 32]>)> {
    let mut statement = conn.prepare_cached(PUBLISHED_OPEN_INVENTORY_WITH_CONSULTED_UNITS)?;
    let mut rows = statement.query(params![
        crate_summary,
        module,
        namespace,
        name,
        requester,
        requester_path
    ])?;
    let mut details = Vec::new();
    let mut mismatches = Vec::new();
    let mut causes = Vec::new();
    let mut units = BTreeSet::new();
    while let Some(row) = rows.next()? {
        match (
            row.get::<_, Option<String>>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<Vec<u8>>>(3)?,
        ) {
            (Some(detail), None, None, None) => details.push(detail),
            (None, Some(mismatch), None, None) => mismatches.push(mismatch),
            (None, None, Some(cause), None) => causes.push(cause),
            (None, None, None, Some(key)) => {
                units.insert(glob_evidence_unit_key(key)?);
            }
            other => {
                unreachable!("inventory rows have one detail, mismatch, cause or unit: {other:?}")
            }
        }
    }
    let inventory = if mismatches.is_empty() {
        debug_assert!(
            causes.is_empty(),
            "current inventory has stale causes: {causes:?}"
        );
        PublishedInventory::Current(details)
    } else {
        assert!(
            !causes.is_empty(),
            "a foreign blocker mismatch has a root cause: {mismatches:?}"
        );
        // A stale selector cannot erase independent request-time obligations,
        // including EditedMacroHost. Its macro cause has an empty invocation
        // name: the existing symbolic reader treats that key as unavailable,
        // keeping it unanchored rather than discharging a stale obligation.
        causes.extend(details);
        PublishedInventory::Stale { mismatches, causes }
    };
    Ok((inventory, units))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn local_glob_stale_causes_for_test(
    conn: &rusqlite::Connection,
    summary: i64,
    module: &str,
    namespace: &str,
    name: &str,
) -> Result<Option<Vec<String>>> {
    let (inventory, _) = published_inventory_with_consulted_units(
        conn, summary, module, namespace, name, summary, module,
    )?;
    Ok(match inventory {
        PublishedInventory::Stale { causes, .. } => Some(causes),
        PublishedInventory::Current(_) => None,
    })
}

fn glob_evidence_unit_key(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        StoreError::corrupt(format!(
            "Rust glob evidence unit key has {} bytes",
            bytes.len()
        ))
    })
}

struct GlobBinding {
    complete: bool,
    has_endpoints: bool,
}

fn published_binding_exact_with_units(
    conn: &rusqlite::Connection,
    crate_summary: i64,
    module: &str,
    namespace: &str,
    name: &str,
    requester: i64,
    requester_path: &str,
) -> Result<(Option<GlobBinding>, BTreeSet<[u8; 32]>)> {
    let mut statement = conn.prepare_cached(PUBLISHED_BINDING_EXACT_WITH_UNITS)?;
    let mut rows = statement.query(params![
        crate_summary,
        module,
        namespace,
        name,
        requester,
        requester_path
    ])?;
    let mut answer = None;
    let mut units = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let complete: bool = row.get(0)?;
        let path: Option<String> = row.get(2)?;
        let unit_key: Option<Vec<u8>> = row.get(4)?;
        let binding = answer.get_or_insert(GlobBinding {
            complete,
            has_endpoints: false,
        });
        debug_assert_eq!(binding.complete, complete);
        binding.has_endpoints |= path.is_some();
        if let Some(unit_key) = unit_key {
            units.insert(glob_evidence_unit_key(unit_key)?);
        }
    }
    Ok((answer, units))
}

fn glob_closure_name_gap_with_units(
    conn: &rusqlite::Connection,
    target: i64,
    module: &str,
    name: &str,
) -> Result<(bool, BTreeSet<[u8; 32]>, bool)> {
    let mut statement = conn.prepare_cached(GLOB_CLOSURE_NAME_GAP_WITH_UNITS)?;
    let mut rows = statement.query(params![target, module, name])?;
    let mut has_gap = false;
    let mut units = BTreeSet::new();
    let mut unrecordable_dependency = false;
    while let Some(row) = rows.next()? {
        match (row.get::<_, i64>(0)?, row.get::<_, Option<Vec<u8>>>(1)?) {
            (0, Some(key)) => {
                units.insert(glob_evidence_unit_key(key)?);
            }
            (0, None) => unrecordable_dependency = true,
            (1, None) => has_gap = true,
            other => unreachable!("unexpected glob closure row: {other:?}"),
        }
    }
    Ok((has_gap, units, unrecordable_dependency))
}

pub(in crate::analyzer::store) const LOCAL_GLOB_NAME_ROUTES: &str =
    "SELECT owner.unit_key, owner.summary_id, route.module_path,
                    route.target_unit_key, target.summary_id,
                    route.target_module_path, source.cfg_condition
 FROM main.resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_path
 CROSS JOIN selected_rust_unit_summaries owner USING(summary_id)
 CROSS JOIN temp.selected_unit_member_blobs attachment
   ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
 CROSS JOIN source_imports import ON import.blob_id=attachment.blob_id
 CROSS JOIN source_rust_import_targets source ON source.blob_id=import.blob_id
   AND source.source_import_id=import.import_id
 LEFT JOIN main.rust_resolution_unit_summary_glob_imports route
   ON route.summary_id=member.summary_id AND route.member_ordinal=member.member_ordinal
   AND route.source_import_id=import.import_id AND route.route_ordinal=source.ordinal
 LEFT JOIN selected_rust_unit_summaries target ON target.unit_key=route.target_unit_key
 WHERE member.rel_path=?1 AND import.declaration_start_byte=?2 AND import.is_wildcard=1
   AND json((SELECT json_group_array(segment ORDER BY ordinal) FROM source_import_segments
             WHERE blob_id=import.blob_id AND import_id=import.import_id))=json(?3)
 ORDER BY owner.unit_key, member.member_ordinal, import.import_id,
          source.ordinal, route.module_path, route.binder_scope,
          route.target_unit_key, route.target_module_path, source.cfg_condition";

pub use brokk_bifrost_resolution::inventory::RustLocalGlobNameAbsenceEvidence;

pub(in crate::analyzer::store) const FACADE_GLOB_SUMMARY_FILE_CURRENT_SQL: &str =
    "SELECT count(*) > 0 AND COALESCE(MIN(COALESCE(
           (SELECT MIN(attachment.blob_id IS member.blob_id)
            FROM temp.selected_unit_member_blobs attachment
            WHERE attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal), 0)), 0)
         FROM main.resolution_unit_summary_members member
         WHERE member.summary_id=?1 AND member.rel_path=?2";

pub(in crate::analyzer::store) const FACADE_GLOB_SUMMARY_MODULE_FILES_SQL: &str =
    "SELECT DISTINCT member.rel_path, COALESCE(
          (SELECT MIN(attachment.blob_id IS member.blob_id)
           FROM temp.selected_unit_member_blobs attachment
           WHERE attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal), 0)
        FROM temp.rust_unit_summary_placements placement
        CROSS JOIN main.resolution_unit_summary_members member
          ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
        WHERE placement.summary_id=?1 AND placement.module_path=?2";

pub(in crate::analyzer::store) const FACADE_GLOB_CARRIER_OWNERS_SQL: &str =
    "SELECT owner.unit_key, COALESCE(
              (SELECT MIN(attachment.blob_id IS member.blob_id)
               FROM temp.selected_unit_member_blobs attachment
               WHERE attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal), 0)
            FROM main.resolution_unit_summary_members member
            CROSS JOIN selected_rust_unit_summaries owner USING(summary_id)
            WHERE member.rel_path=?1";

// These reads join source facts to a published summary. An early cutoff may
// keep the summary while replacing a member attachment; never combine them.
// Correlate the selected view per member so it is not materialized in full;
// a missing attachment and any differing attachment both refuse.
fn glob_summary_file_is_current(
    conn: &rusqlite::Connection,
    summary: i64,
    file: &str,
) -> Result<bool> {
    let mut statement = conn.prepare_cached(FACADE_GLOB_SUMMARY_FILE_CURRENT_SQL)?;
    Ok(statement.query_row(params![summary, file], |row| row.get(0))?)
}

fn glob_summary_module_files(
    conn: &rusqlite::Connection,
    summary: i64,
    module: &str,
) -> Result<(Vec<String>, bool)> {
    let rows = conn
        .prepare_cached(FACADE_GLOB_SUMMARY_MODULE_FILES_SQL)?
        .query_map(params![summary, module], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let current = !rows.is_empty() && rows.iter().all(|(_, current)| *current);
    Ok((rows.into_iter().map(|(file, _)| file).collect(), current))
}

// A selected, request-local Type-root contradiction check for the same carrier.
fn glob_parent_root_evidence(
    conn: &rusqlite::Connection,
    file: &str,
    start: usize,
    segments: &[String],
    name: &str,
    evidence: &mut brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence,
) -> Result<()> {
    use brokk_bifrost_core::analyzer::carried_context::{
        RustProducerDimension, charge_rust_producer_work,
    };
    use brokk_bifrost_resolution::inventory::RustGlobRootEvidence;
    macro_rules! charge {
        () => {
            if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
                evidence.stopped = true;
                return Ok(());
            }
            evidence.sql_statements += 1;
        };
    }
    charge!();
    let encoded = serde_json::to_string(segments).expect("glob path strings");
    let routes = conn
        .prepare_cached(LOCAL_GLOB_NAME_ROUTES)?
        .query_map(params![file, start, encoded], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if routes.is_empty() {
        return Ok(());
    }
    let mut selected: Option<RustGlobRootEvidence> = None;
    for (owner, requester, requester_path, target_key, target, module, cfg) in routes {
        evidence
            .consulted_unit_keys
            .insert(glob_evidence_unit_key(owner)?);
        let (Some(requester_path), Some(target_key), Some(target), Some(module)) =
            (requester_path, target_key, target, module)
        else {
            return Ok(());
        };
        evidence
            .consulted_unit_keys
            .insert(glob_evidence_unit_key(target_key)?);
        evidence.consulted_files.insert(file.to_owned());
        charge!();
        if !glob_summary_file_is_current(conn, requester, file)? {
            return Ok(());
        }
        if cfg != "always"
            || requester != target
            || !(requester_path == module || requester_path.starts_with(&(module.clone() + "::")))
        {
            return Ok(());
        }
        charge!();
        let (inventory, units) = published_inventory_with_consulted_units(
            conn,
            target,
            &module,
            "type",
            name,
            requester,
            &requester_path,
        )?;
        evidence.consulted_unit_keys.extend(units);
        if !matches!(inventory, PublishedInventory::Current(_)) {
            return Ok(());
        }
        charge!();
        let (binding, units) = published_binding_exact_with_units(
            conn,
            target,
            &module,
            "type",
            name,
            requester,
            &requester_path,
        )?;
        evidence.consulted_unit_keys.extend(units);
        let has_endpoints = binding.is_some_and(|binding| binding.has_endpoints);
        charge!();
        let (files, current) = glob_summary_module_files(conn, target, &module)?;
        evidence.consulted_files.extend(files.iter().cloned());
        if !current {
            return Ok(());
        }
        let [parent_file] = files.as_slice() else {
            return Ok(());
        };
        let candidate = RustGlobRootEvidence {
            module,
            file: parent_file.clone(),
            has_endpoints,
        };
        if let Some(previous) = &mut selected {
            if previous.module != candidate.module || previous.file != candidate.file {
                return Ok(());
            }
            previous.has_endpoints |= candidate.has_endpoints;
        } else {
            selected = Some(candidate);
        }
    }
    evidence.root = selected;
    Ok(())
}

// The selected provider's uncertain route is a non-contradiction check, not
// evidence that an external item binds the name. The consumer must prove the
// source leaf, its extern root, each unit's dependency and the macro claim.
fn glob_undetermined_parent(
    conn: &rusqlite::Connection,
    file: &str,
    start: usize,
    segments: &[String],
    namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
    name: &str,
    evidence: &mut brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence,
) -> Result<()> {
    use brokk_bifrost_core::analyzer::carried_context::{
        RustProducerDimension, charge_rust_producer_work,
    };
    use brokk_bifrost_resolution::inventory::RustGlobUndeterminedParent;
    macro_rules! charge {
        () => {
            if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
                evidence.stopped = true;
                return Ok(());
            }
            evidence.sql_statements += 1;
        };
    }
    charge!();
    let encoded = serde_json::to_string(segments).expect("glob path strings");
    let routes = conn
        .prepare_cached(LOCAL_GLOB_NAME_ROUTES)?
        .query_map(params![file, start, encoded], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if routes.is_empty() {
        return Ok(());
    }
    let mut selected: Option<RustGlobUndeterminedParent> = None;
    for (owner, requester, requester_path, target_key, target, module, cfg) in routes {
        evidence
            .consulted_unit_keys
            .insert(glob_evidence_unit_key(owner)?);
        let (Some(requester_path), Some(target_key), Some(target), Some(module)) =
            (requester_path, target_key, target, module)
        else {
            return Ok(());
        };
        evidence
            .consulted_unit_keys
            .insert(glob_evidence_unit_key(target_key)?);
        evidence.consulted_files.insert(file.to_owned());
        charge!();
        if !glob_summary_file_is_current(conn, requester, file)? {
            return Ok(());
        }
        if cfg != "always"
            || requester != target
            || !(requester_path == module || requester_path.starts_with(&(module.clone() + "::")))
        {
            return Ok(());
        }
        charge!();
        let (inventory, units) = published_inventory_with_consulted_units(
            conn,
            target,
            &module,
            namespace.as_str(),
            name,
            requester,
            &requester_path,
        )?;
        evidence.consulted_unit_keys.extend(units);
        let PublishedInventory::Current(details) = inventory else {
            return Ok(());
        };
        let mut paths = Vec::new();
        for detail in details {
            let detail: serde_json::Value = serde_json::from_str(&detail)
                .map_err(|error| StoreError::corrupt(error.to_string()))?;
            for item in super::super::rust_crates::derivation::gap_evidence(&detail)? {
                if item["reason"] == "CyclicExpansion" {
                    continue;
                }
                if item["reason"] != "OpenBoundary"
                    || item["boundary"] != "external_declared_unindexed"
                {
                    return Ok(());
                }
                // This wildcard is an open competitor, not an import of the
                // requested name. Keep the parent undetermined so the facade
                // consumer must prove its explicit leaf and non-contradiction.
                if item["inventory"]["reason"] == "UncertifiedExternalGlob"
                    && item["import_paths"].is_null()
                {
                    continue;
                }
                let Some(import_paths) = item["import_paths"].as_array() else {
                    return Ok(());
                };
                for path in import_paths {
                    let Some(path) = path.as_array().and_then(|path| {
                        path.iter()
                            .map(|part| part.as_str().map(str::to_owned))
                            .collect::<Option<Vec<_>>>()
                    }) else {
                        return Ok(());
                    };
                    paths.push(path);
                }
            }
        }
        charge!();
        let (binding, units) = published_binding_exact_with_units(
            conn,
            target,
            &module,
            namespace.as_str(),
            name,
            requester,
            &requester_path,
        )?;
        evidence.consulted_unit_keys.extend(units);
        if binding.is_some_and(|binding| binding.has_endpoints) {
            return Ok(());
        }
        charge!();
        let (source_files, current) = glob_summary_module_files(conn, target, &module)?;
        evidence
            .consulted_files
            .extend(source_files.iter().cloned());
        if !current {
            return Ok(());
        }
        let [source_file] = source_files.as_slice() else {
            return Ok(());
        };
        paths.sort();
        paths.dedup();
        let candidate = RustGlobUndeterminedParent {
            module,
            file: source_file.clone(),
            published_paths: paths,
        };
        if selected
            .as_ref()
            .is_some_and(|previous| previous != &candidate)
        {
            return Ok(());
        }
        selected = Some(candidate);
    }
    evidence.undetermined = selected;
    Ok(())
}

impl crate::analyzer::store::AnalyzerStore {
    /// Ask the published local binding authority, including its negative and
    /// open-inventory obligations. The import is selected by parser facts,
    /// never by its rendered source text. Missing routes cannot prove absence.
    pub fn rust_local_glob_name_absence(
        conn: &rusqlite::Connection,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
        name: &str,
    ) -> Result<brokk_bifrost_rust::graph_support::RustGlobNameAbsence> {
        let evidence = Self::rust_local_glob_name_absence_with_evidence(
            conn, file, start, segments, namespace, name,
        )?;
        if evidence.stale_foreign_blockers {
            return Err(StoreError::stale_generation(format!(
                "Rust blocker selector count mismatch: {:?}",
                evidence.stale_mismatches
            )));
        }
        Ok(evidence.answer)
    }

    /// Resolve only the conditional explicit import behind the same selected glob
    /// routes and inventory used for absence. A missing or mixed proof stays open.
    pub fn rust_glob_external_import_with_evidence(
        conn: &rusqlite::Connection,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
        name: &str,
    ) -> Result<brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence> {
        use brokk_bifrost_core::analyzer::carried_context::{
            RustProducerDimension, charge_rust_producer_work,
        };
        use brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence;
        let mut preflight = RustGlobExternalImportEvidence {
            stopped: false,
            sql_statements: 0,
            consulted_files: BTreeSet::from([file.to_owned()]),
            leaf: None,
            undetermined: None,
            root: None,
            consulted_unit_keys: BTreeSet::new(),
        };
        if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
            preflight.stopped = true;
            return Ok(preflight);
        }
        preflight.sql_statements += 1;
        // Check every selected owner, even one whose edited or missing attachment
        // would make the route join omit it entirely.
        let owners = conn
            .prepare_cached(FACADE_GLOB_CARRIER_OWNERS_SQL)?
            .query_map([file], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, bool>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let current = !owners.is_empty() && owners.iter().all(|(_, current)| *current);
        for (key, _) in owners {
            preflight
                .consulted_unit_keys
                .insert(glob_evidence_unit_key(key)?);
        }
        if !current {
            return Ok(preflight);
        }
        if namespace == brokk_bifrost_rust::graph_support::RustGlobNamespace::Type {
            glob_parent_root_evidence(conn, file, start, segments, name, &mut preflight)?;
            return Ok(preflight);
        }
        let mut evidence = Self::rust_glob_agreed_import_with_evidence(
            conn, file, start, segments, namespace, name,
        )?;
        evidence.sql_statements += preflight.sql_statements;
        evidence.consulted_files.extend(preflight.consulted_files);
        evidence
            .consulted_unit_keys
            .extend(preflight.consulted_unit_keys);
        if evidence.leaf.is_none() && !evidence.stopped {
            glob_undetermined_parent(conn, file, start, segments, namespace, name, &mut evidence)?;
        }
        Ok(evidence)
    }

    fn rust_glob_agreed_import_with_evidence(
        conn: &rusqlite::Connection,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
        name: &str,
    ) -> Result<brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence> {
        use brokk_bifrost_core::analyzer::carried_context::{
            RustProducerDimension, charge_rust_producer_work,
        };
        use brokk_bifrost_resolution::inventory::{
            RustGlobExternalImportEvidence, RustGlobExternalImportLeaf,
        };
        let mut evidence = RustGlobExternalImportEvidence {
            stopped: false,
            sql_statements: 0,
            consulted_files: BTreeSet::new(),
            leaf: None,
            undetermined: None,
            root: None,
            consulted_unit_keys: BTreeSet::new(),
        };
        macro_rules! charge_statement {
            () => {
                if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
                    evidence.stopped = true;
                    return Ok(evidence);
                }
                evidence.sql_statements += 1;
            };
        }
        charge_statement!();
        let encoded = serde_json::to_string(segments).expect("glob path strings");
        let routes = conn
            .prepare_cached(LOCAL_GLOB_NAME_ROUTES)?
            .query_map(params![file, start, encoded], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if routes.is_empty() {
            return Ok(evidence);
        }
        let mut selected: Option<RustGlobExternalImportLeaf> = None;
        for (owner, requester, requester_path, target_key, target, module, cfg) in routes {
            evidence
                .consulted_unit_keys
                .insert(glob_evidence_unit_key(owner)?);
            let (Some(requester_path), Some(target_key), Some(target), Some(module)) =
                (requester_path, target_key, target, module)
            else {
                return Ok(evidence);
            };
            evidence
                .consulted_unit_keys
                .insert(glob_evidence_unit_key(target_key)?);
            evidence.consulted_files.insert(file.to_owned());
            charge_statement!();
            if !glob_summary_file_is_current(conn, requester, file)? {
                return Ok(evidence);
            }
            if cfg != "always" {
                return Ok(evidence);
            }
            charge_statement!();
            let (inventory, units) = published_inventory_with_consulted_units(
                conn,
                target,
                &module,
                namespace.as_str(),
                name,
                requester,
                &requester_path,
            )?;
            evidence.consulted_unit_keys.extend(units);
            let PublishedInventory::Current(details) = inventory else {
                return Ok(evidence);
            };
            let [detail] = details.as_slice() else {
                return Ok(evidence);
            };
            let detail: serde_json::Value = serde_json::from_str(detail)
                .map_err(|error| StoreError::corrupt(error.to_string()))?;
            let items = super::super::rust_crates::derivation::gap_evidence(&detail)?;
            let [item] = items else {
                return Ok(evidence);
            };
            if item["reason"] != "OpenBoundary" || item["boundary"] != "external_declared_unindexed"
            {
                return Ok(evidence);
            }
            let Some(paths) = item["import_paths"].as_array() else {
                return Ok(evidence);
            };
            let [path] = paths.as_slice() else {
                return Ok(evidence);
            };
            let Some(path) = path.as_array().and_then(|path| {
                path.iter()
                    .map(|part| part.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
            }) else {
                return Ok(evidence);
            };
            charge_statement!();
            let (binding, units) = published_binding_exact_with_units(
                conn,
                target,
                &module,
                namespace.as_str(),
                name,
                requester,
                &requester_path,
            )?;
            evidence.consulted_unit_keys.extend(units);
            if binding.is_some_and(|binding| binding.has_endpoints) {
                return Ok(evidence);
            }
            charge_statement!();
            let (source_files, current) = glob_summary_module_files(conn, target, &module)?;
            evidence.consulted_files.extend(source_files);
            if !current {
                return Ok(evidence);
            }
            charge_statement!();
            let rows = conn.prepare_cached("SELECT member.rel_path, imported.bound_name, imported.imported_name,
                imported.cfg_condition, imported.leading_absolute, imported.visibility,
                source.declaration_start_byte,source.declaration_end_byte,source.target_start_byte,source.target_end_byte,
                (SELECT json_group_array(segment ORDER BY ordinal) FROM source_rust_import_module_segments
                 WHERE blob_id=imported.blob_id AND import_ordinal=imported.ordinal)
                FROM temp.rust_unit_summary_placements placement
                CROSS JOIN main.resolution_unit_summary_members member
                  ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
                CROSS JOIN temp.selected_unit_member_blobs attachment
                  ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
                 AND attachment.blob_id=member.blob_id
                CROSS JOIN source_rust_module_scopes scope ON scope.blob_id=member.blob_id AND scope.ordinal=placement.scope_ordinal
                CROSS JOIN source_rust_import_targets imported ON imported.blob_id=member.blob_id AND imported.native_scope=scope.resolution_scope
                CROSS JOIN source_imports source ON source.blob_id=imported.blob_id AND source.import_id=imported.source_import_id
                WHERE placement.summary_id=?1 AND placement.module_path=?2 AND imported.is_glob=0
                  AND imported.bound_name=?3 AND imported.local_start IS NULL")?
                .query_map(params![target, module, name], |row| Ok((
                    row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?, row.get::<_, bool>(4)?, row.get::<_, String>(5)?,
                    row.get::<_, usize>(6)?, row.get::<_, usize>(7)?, row.get::<_, Option<usize>>(8)?, row.get::<_, Option<usize>>(9)?, row.get::<_, String>(10)?,
                )))?.collect::<rusqlite::Result<Vec<_>>>()?;
            let mut matches = Vec::new();
            for (
                file,
                visible_name,
                imported_name,
                cfg,
                absolute,
                _visibility,
                declaration_start,
                declaration_end,
                target_start,
                target_end,
                parts,
            ) in rows
            {
                let mut written_path: Vec<String> = serde_json::from_str(&parts)
                    .map_err(|error| StoreError::corrupt(error.to_string()))?;
                if imported_name != "self" {
                    written_path.push(imported_name);
                }
                if written_path != path {
                    continue;
                }
                // The carrier is a descendant in the same selected unit; Rust's
                // normal private visibility therefore includes the requester.
                if cfg != "always"
                    || absolute
                    || requester != target
                    || !(requester_path == module
                        || requester_path.starts_with(&(module.clone() + "::")))
                {
                    return Ok(evidence);
                }
                matches.push(RustGlobExternalImportLeaf {
                    module: module.clone(),
                    file,
                    visible_name,
                    written_path,
                    declaration_start,
                    declaration_end,
                    target_start,
                    target_end,
                });
            }
            let [leaf] = matches.as_slice() else {
                return Ok(evidence);
            };
            if selected.as_ref().is_some_and(|previous| previous != leaf) {
                return Ok(evidence);
            }
            selected = Some(leaf.clone());
        }
        evidence.leaf = selected;
        Ok(evidence)
    }

    /// Read the absence answer and all selected and negative unit dependencies.
    pub fn rust_local_glob_name_absence_with_evidence(
        conn: &rusqlite::Connection,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
        name: &str,
    ) -> Result<RustLocalGlobNameAbsenceEvidence> {
        use brokk_bifrost_core::analyzer::carried_context::{
            RustProducerDimension, charge_rust_producer_work,
        };
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence as Answer;
        let namespace = namespace.as_str();
        let segments = serde_json::to_string(segments).expect("import path is strings");
        let mut evidence = RustLocalGlobNameAbsenceEvidence {
            answer: Answer::ExternalGlobInventoryUnavailable,
            consulted_unit_keys: BTreeSet::new(),
            stale_foreign_blockers: false,
            stale_mismatches: Vec::new(),
            unrecordable_dependency: false,
        };
        if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
            evidence.answer = Answer::Incomplete;
            evidence.unrecordable_dependency = true;
            return Ok(evidence);
        }
        let routes = conn
            .prepare_cached(LOCAL_GLOB_NAME_ROUTES)?
            .query_map(params![file, start, segments], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if routes.is_empty() {
            return Ok(evidence);
        }

        let mut external_unavailable = false;
        let mut route_missing = false;
        let mut incomplete = false;
        let mut present = false;
        for (owner, requester, requester_path, target_key, target, module, cfg) in routes {
            // A selected target key can have no joined summary until publication.
            // Only an entirely unrouted target is stable for this request.
            let unrouted = target_key.is_none() && module.is_none();
            evidence
                .consulted_unit_keys
                .insert(glob_evidence_unit_key(owner)?);
            if let Some(key) = target_key {
                evidence
                    .consulted_unit_keys
                    .insert(glob_evidence_unit_key(key)?);
            } else if requester_path.is_some() {
                evidence.unrecordable_dependency = true;
            }
            let (Some(requester_path), Some(target), Some(module)) =
                (requester_path, target, module)
            else {
                if unrouted {
                    route_missing = true;
                } else {
                    external_unavailable = true;
                }
                continue;
            };
            if cfg != "always" {
                incomplete = true;
                continue;
            }
            if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
                evidence.answer = Answer::Incomplete;
                evidence.unrecordable_dependency = true;
                return Ok(evidence);
            }
            let (inventory, units) = published_inventory_with_consulted_units(
                conn,
                target,
                &module,
                namespace,
                name,
                requester,
                &requester_path,
            )?;
            evidence.consulted_unit_keys.extend(units);
            match inventory {
                PublishedInventory::Stale { mismatches, .. } => {
                    evidence.stale_foreign_blockers = true;
                    evidence.stale_mismatches.extend(mismatches);
                    continue;
                }
                PublishedInventory::Current(details) if !details.is_empty() => {
                    let only_unknown_activation = gap_details_only_unknown_activation(&details)?;
                    external_unavailable |= !only_unknown_activation;
                    incomplete |= only_unknown_activation;
                    continue;
                }
                PublishedInventory::Current(_) => {}
            }
            if evidence.stale_foreign_blockers || external_unavailable {
                continue;
            }
            if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
                evidence.answer = Answer::Incomplete;
                evidence.unrecordable_dependency = true;
                return Ok(evidence);
            }
            let (binding, units) = published_binding_exact_with_units(
                conn,
                target,
                &module,
                namespace,
                name,
                requester,
                &requester_path,
            )?;
            evidence.consulted_unit_keys.extend(units);
            match binding {
                Some(binding) if binding.complete => present |= binding.has_endpoints,
                Some(_) => incomplete = true,
                None => {
                    // Unlisted names are absent only in a closed owner. A
                    // missing owner is a missing publication, never emptiness.
                    if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
                        evidence.answer = Answer::Incomplete;
                        evidence.unrecordable_dependency = true;
                        return Ok(evidence);
                    }
                    let closed: Option<bool> = conn
                        .prepare_cached(
                            "SELECT owner.closed FROM selected_rust_unit_summaries unit
 JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
 WHERE unit.summary_id=?1 AND owner.kind='module' AND owner.module_path=?2",
                        )?
                        .query_row(params![target, module], |row| row.get(0))
                        .optional()?;
                    if closed != Some(true) {
                        incomplete = true;
                        continue;
                    }
                    // A name no lookup demanded has no certificate and no
                    // blocker, so `closed` cannot see a binding-level gap on
                    // it: the producer ties such a gap to a name only when the
                    // name is demanded. Read the gaps of the closure directly.
                    if !charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1) {
                        evidence.answer = Answer::Incomplete;
                        evidence.unrecordable_dependency = true;
                        return Ok(evidence);
                    }
                    let (has_gap, units, unrecordable) =
                        glob_closure_name_gap_with_units(conn, target, &module, name)?;
                    evidence.consulted_unit_keys.extend(units);
                    evidence.unrecordable_dependency |= unrecordable;
                    incomplete |= has_gap;
                }
            }
        }
        evidence.answer = if evidence.stale_foreign_blockers {
            Answer::Incomplete
        } else if external_unavailable || (route_missing && incomplete) {
            Answer::ExternalGlobInventoryUnavailable
        } else if route_missing {
            Answer::SelectedGlobRouteMissing
        } else if incomplete {
            Answer::Incomplete
        } else if present {
            Answer::Present
        } else {
            Answer::ClosedAbsent
        };
        Ok(evidence)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rust_local_glob_name_absence_with_progress(
        conn: &rusqlite::Connection,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
        name: &str,
        charge: &mut dyn FnMut(usize) -> bool,
    ) -> Result<brokk_bifrost_rust::graph_support::RustGlobNameAbsence> {
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence as Answer;
        let RustSelectedBuildOutcome::Ready(routes) =
            local_glob_routes(conn, file, start, segments, charge)?
        else {
            return Ok(Answer::Incomplete);
        };
        local_glob_name_absence_for_routes(conn, &routes, namespace, name, charge)
    }
}

fn gap_details_only_unknown_activation(details: &[String]) -> Result<bool> {
    let mut only_unknown_activation = true;
    for detail in details {
        let detail: serde_json::Value =
            serde_json::from_str(detail).map_err(|error| StoreError::corrupt(error.to_string()))?;
        let items = super::super::rust_crates::derivation::gap_evidence(&detail)?;
        only_unknown_activation &= matches!(items, [item] if item["reason"] == "UnknownActivation");
    }
    Ok(only_unknown_activation)
}

/// Shared absence algorithm over already selected source routes. Callers that
/// classify one Cargo placement restrict the route set before asking it.
pub(super) fn local_glob_name_absence_for_routes(
    conn: &rusqlite::Connection,
    routes: &[LocalGlobRoute],
    namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
    name: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<brokk_bifrost_rust::graph_support::RustGlobNameAbsence> {
    use brokk_bifrost_rust::graph_support::RustGlobNameAbsence as Answer;
    let namespace = namespace.as_str();
    if routes.is_empty() {
        return Ok(Answer::ExternalGlobInventoryUnavailable);
    }
    // Keep scanning remaining routes' inventories even after an unavailable
    // route so a stale foreign blocker on another placement still surfaces as
    // a stale-generation error, matching `rust_local_glob_name_absence`.
    let mut external_unavailable = false;
    let mut incomplete = false;
    let mut present = false;
    for (requester, requester_path, target, module, cfg) in routes {
        let (Some(requester_path), Some(target), Some(module)) =
            (requester_path.as_deref(), *target, module.as_deref())
        else {
            external_unavailable = true;
            continue;
        };
        if cfg != "always" {
            incomplete = true;
            continue;
        }
        // This relation follows recursive glob obligations with UNION keys;
        // no Rust recursion or arbitrary depth bound is introduced here.
        if !charge(1) {
            return Ok(Answer::Incomplete);
        }
        match published_inventory(
            conn,
            target,
            module,
            namespace,
            name,
            *requester,
            requester_path,
        )? {
            PublishedInventory::Stale { mismatches, .. } => {
                return Err(StoreError::stale_generation(format!(
                    "Rust blocker selector count mismatch: {mismatches:?}"
                )));
            }
            PublishedInventory::Current(details) if !details.is_empty() => {
                let only_unknown_activation = gap_details_only_unknown_activation(&details)?;
                external_unavailable |= !only_unknown_activation;
                incomplete |= only_unknown_activation;
                continue;
            }
            PublishedInventory::Current(_) => {}
        }
        if external_unavailable {
            continue;
        }
        if !charge(1) {
            return Ok(Answer::Incomplete);
        }
        match published_binding_exact(
            conn,
            target,
            module,
            namespace,
            name,
            *requester,
            requester_path,
        )? {
            Some((true, endpoints)) => {
                present |= !endpoints.is_empty();
            }
            Some((false, _)) => incomplete = true,
            None => {
                // Unlisted names are absent only in a closed owner. A
                // missing owner is a missing publication, never emptiness.
                if !charge(1) {
                    return Ok(Answer::Incomplete);
                }
                let closed: Option<bool> = conn
                    .prepare_cached(
                        "SELECT owner.closed FROM selected_rust_unit_summaries unit
 JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
 WHERE unit.summary_id=?1 AND owner.kind='module' AND owner.module_path=?2",
                    )?
                    .query_row(params![target, module], |row| row.get(0))
                    .optional()?;
                if closed != Some(true) {
                    incomplete = true;
                    continue;
                }
                // A name no lookup demanded has no certificate and no
                // blocker, so `closed` cannot see a binding-level gap on
                // it: the producer ties such a gap to a name only when the
                // name is demanded. Read the gaps of the closure directly.
                if !charge(1) {
                    return Ok(Answer::Incomplete);
                }
                incomplete |= conn
                    .prepare_cached(GLOB_CLOSURE_NAME_GAP)?
                    .exists(params![target, module, name])?;
            }
        }
    }
    Ok(if external_unavailable {
        Answer::ExternalGlobInventoryUnavailable
    } else if incomplete {
        Answer::Incomplete
    } else if present {
        Answer::Present
    } else {
        Answer::ClosedAbsent
    })
}

pub(super) type LocalGlobRoute = (i64, Option<String>, Option<i64>, Option<String>, String);

pub(super) struct SelectedMacroGlobRoutes {
    pub(super) closed: bool,
    pub(super) prefix_certified: bool,
    pub(super) routes: Vec<LocalGlobRoute>,
}

/// Check the published imports for one visible glob in this exact placement.
pub(super) fn selected_macro_glob_routes(
    read: MacroPublicationRead<'_>,
    (crate_summary, module): (i64, &str),
    file: &str,
    import: &brokk_bifrost_rust::imports::RustProjectedImport,
    edition: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<SelectedMacroGlobRoutes>> {
    let conn = read.conn;
    let Some(path) = &import.import.info.path else {
        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
    };
    let RustSelectedBuildOutcome::Ready(mut routes) = local_glob_routes(
        conn,
        file,
        path.declaration_start_byte,
        &path.segments,
        charge,
    )?
    else {
        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
    };
    // A route selected for a different Cargo placement is no witness.
    routes.retain(|(owner, owner_module, _, _, _)| {
        *owner == crate_summary && owner_module.as_deref() == Some(module)
    });
    let prefix = path.segments.iter().map(String::as_str).collect::<Vec<_>>();
    let mut prefix_certified = true;
    let closed = if matches!(
        import.owner,
        brokk_bifrost_rust::imports::RustImportOwner::LocalOnly { .. }
    ) {
        if !charge(1) {
            return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
        }
        let segments = serde_json::to_string(&path.segments).expect("import path is strings");
        let scopes = conn
            .prepare_cached(LOCAL_GLOB_IMPORT_SCOPES)?
            .query_map(
                params![
                    crate_summary,
                    module,
                    file,
                    path.declaration_start_byte,
                    segments
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<u32>>(2)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if scopes.is_empty() || scopes.iter().any(|(_, _, scope)| scope.is_none()) {
            return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
        }
        let mut all_closed = true;
        for (blob, persisted_blob, scope) in scopes {
            let scope = i64::from(scope.expect("checked non-null local glob scope"));
            match macro_import_publications_are_current(
                read,
                crate_summary,
                module,
                &prefix,
                import,
                Some(MacroImportLocalScope {
                    blob,
                    persisted_blob,
                    scope,
                }),
                edition,
                charge,
            )? {
                Ok(closed) => all_closed &= closed,
                Err(StandardMacroIdentityUnknown::Ambiguous) => {
                    return Ok(Err(StandardMacroIdentityUnknown::Ambiguous));
                }
                Err(reason) => {
                    // When an open sibling local glob (e.g. `use std::*;` beside
                    // `use custom::*;`) leaves the local prefix owner incomplete,
                    // preserve positive-endpoint ambiguity by still validating
                    // currency of the producer's selected glob targets while
                    // marking both negative authority (`all_closed = false`) and
                    // single-endpoint certification (`prefix_certified = false`)
                    // uncertified.
                    let selected_targets = routes
                        .iter()
                        .filter_map(|(_, _, target, target_module, _)| {
                            Some(((*target)?, target_module.clone()?))
                        })
                        .collect::<Vec<_>>();
                    if selected_targets.is_empty() {
                        return Ok(Err(reason));
                    }
                    if !macro_publication_module_is_current(read, crate_summary, module, charge)? {
                        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
                    }
                    match macro_publication_targets_are_current(
                        read,
                        selected_targets,
                        true,
                        None,
                        charge,
                    )? {
                        Ok(_) => {
                            all_closed = false;
                            prefix_certified = false;
                        }
                        Err(target_reason) => return Ok(Err(target_reason)),
                    }
                }
            }
        }
        all_closed
    } else {
        match macro_import_publications_are_current(
            read,
            crate_summary,
            module,
            &prefix,
            import,
            None,
            edition,
            charge,
        )? {
            Ok(closed) => closed,
            Err(reason) => return Ok(Err(reason)),
        }
    };
    Ok(Ok(SelectedMacroGlobRoutes {
        closed,
        prefix_certified,
        routes,
    }))
}

/// Resolve a type-namespace qualifier imported by an active block glob.
pub(super) fn local_glob_qualifier_starts(
    read: MacroPublicationRead<'_>,
    selected: SelectedMacroGlobRoutes,
    name: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroModuleWalk<BTreeSet<(i64, String)>>> {
    let conn = read.conn;
    use StandardMacroIdentityUnknown as Unknown;
    use brokk_bifrost_rust::graph_support::{RustGlobNameAbsence as Absence, RustGlobNamespace};
    if !selected.prefix_certified {
        return Ok(Err(Unknown::Unresolved));
    }
    let SelectedMacroGlobRoutes { closed, routes, .. } = selected;
    if routes.is_empty() {
        return Ok(Err(Unknown::ExternalGlobInventoryUnavailable));
    }
    let mut roots = BTreeSet::new();
    for route in &routes {
        let (requester, Some(requester_module), Some(target), Some(target_module), _) = route
        else {
            return Ok(Err(Unknown::ExternalGlobInventoryUnavailable));
        };
        if !macro_publication_inputs_are_current(
            read,
            *target,
            target_module,
            MacroPublicationOwner::Module,
            name,
            "type",
            charge,
        )? {
            return Ok(Err(Unknown::Unresolved));
        }
        match local_glob_name_absence_for_routes(
            conn,
            std::slice::from_ref(route),
            RustGlobNamespace::Type,
            name,
            charge,
        )? {
            Absence::ClosedAbsent if closed => continue,
            Absence::Present => (),
            Absence::ClosedAbsent | Absence::Incomplete => return Ok(Err(Unknown::Unresolved)),
            Absence::ExternalGlobInventoryUnavailable | Absence::SelectedGlobRouteMissing => {
                return Ok(Err(Unknown::ExternalGlobInventoryUnavailable));
            }
        }
        if !charge(1) {
            return Ok(Err(Unknown::Unresolved));
        }
        let Some((true, endpoints)) = published_binding_exact(
            conn,
            *target,
            target_module,
            "type",
            name,
            *requester,
            requester_module,
        )?
        else {
            return Ok(Err(Unknown::Unresolved));
        };
        if endpoints.len() > 1 {
            return Ok(Err(Unknown::Ambiguous));
        }
        if !matches!(endpoints.as_slice(), [(Some(_), _, _)]) || !charge(1) {
            return Ok(Err(Unknown::Unresolved));
        }
        let starts = published_module_starts(
            conn,
            *target,
            target_module,
            name,
            *requester,
            requester_module,
        )?;
        if starts.is_empty() {
            // A type name that resolves to a non-module still blocks std.
            return Ok(Err(Unknown::Unresolved));
        }
        roots.extend(starts);
    }
    Ok(Ok(roots))
}

/// Selected route producer shared by absence proofs and exact macro identity.
/// Grouped globs are keyed by their structured segments, not just their span.
pub(super) fn local_glob_routes(
    conn: &rusqlite::Connection,
    file: &str,
    start: usize,
    segments: &[String],
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<RustSelectedBuildOutcome<Vec<LocalGlobRoute>>> {
    let segments = serde_json::to_string(segments).expect("import path is strings");
    if !charge(1) {
        return Ok(RustSelectedBuildOutcome::Stopped);
    }
    Ok(RustSelectedBuildOutcome::Ready(
        conn.prepare_cached(
            "SELECT owner.summary_id, route.module_path, target.summary_id,
                    route.target_module_path, source.cfg_condition
 FROM selected_rust_unit_summaries owner
 JOIN main.resolution_unit_summary_members member USING(summary_id)
 JOIN temp.selected_unit_member_blobs attachment
   ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
 JOIN source_imports import ON import.blob_id=attachment.blob_id
 JOIN source_rust_import_targets source ON source.blob_id=import.blob_id
   AND source.source_import_id=import.import_id
 LEFT JOIN main.rust_resolution_unit_summary_glob_imports route
   ON route.summary_id=member.summary_id AND route.member_ordinal=member.member_ordinal
   AND route.source_import_id=import.import_id AND route.route_ordinal=source.ordinal
 LEFT JOIN selected_rust_unit_summaries target ON target.unit_key=route.target_unit_key
 WHERE member.rel_path=?1 AND import.declaration_start_byte=?2 AND import.is_wildcard=1
   AND json((SELECT json_group_array(segment ORDER BY ordinal) FROM source_import_segments
             WHERE blob_id=import.blob_id AND import_id=import.import_id))=json(?3)",
        )?
        .query_map(params![file, start, segments], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?,
    ))
}

// One membership producer for forward context and textual macro activation.
#[allow(clippy::type_complexity)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: selected macro and crate membership owner"
)]
pub(super) fn file_crates_and_mount(
    inventory: &SelectedResolutionMountInventory<'_>,
    caller: &Path,
    cancellation: &CancellationToken,
    charge: &mut dyn FnMut(usize) -> Result<()>,
) -> Result<(
    Vec<[u8; 32]>,
    Option<(SelectedResolutionMountOrdinal, Language)>,
    Vec<RustConfigurationTarget>,
)> {
    if cancellation.is_cancelled() {
        return Ok((Vec::new(), None, Vec::new()));
    }
    let path = crate::path_utils::normalize_pattern(&caller.to_string_lossy());
    charge(1)?;
    let (blob, ordinal, semantic): (Option<i64>, Option<u32>, Option<String>) = inventory
        .connection()
        .prepare_cached(FILE_BLOB_AND_MOUNT)?
        .query_row([&path], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    let mount = selected_mount_columns(ordinal, semantic)?;
    let Some(blob) = blob else {
        return Ok((Vec::new(), mount, Vec::new()));
    };
    charge(1)?;
    let mut statement = inventory.connection().prepare_cached(FILE_CRATES)?;
    let rows = statement.query_map(params![blob, path], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, bool>(4)?,
        ))
    })?;
    let mut keys = Vec::new();
    let mut targets = Vec::new();
    for row in rows {
        let (key, manifest, kind, name, build_script) = row?;
        keys.push(key.try_into().expect("crate-key schema constraint"));
        if let Some(manifest_path) = manifest {
            targets.push(RustConfigurationTarget {
                manifest_path,
                target_kind: kind,
                target_name: name,
                cfg_authority: if build_script {
                    RustCfgAuthority::IncompleteBuildScript
                } else {
                    RustCfgAuthority::Configuration
                },
            });
        }
    }
    Ok((keys, mount, targets))
}

impl SelectedResolutionMountInventory<'_> {
    /// Crates compiling this path by active placement, with their configuration
    /// targets. This differs from the selected published units containing it.
    #[doc(hidden)]
    pub fn rust_file_compilation_targets_for_selection(
        &self,
        caller: &Path,
    ) -> Result<(Vec<[u8; 32]>, RustFileConfigurationTargets)> {
        self.rust_file_compilation_targets(caller, &self.selected_read_cancellation())
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: covered by the typed compilation-target derivation"
    )]
    pub fn rust_file_compilation_targets(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<(Vec<[u8; 32]>, RustFileConfigurationTargets)> {
        let (keys, _, targets) =
            file_crates_and_mount(self, caller, cancellation, &mut |_| Ok(()))?;
        let snapshot = self
            .languages()?
            .iter()
            .find(|language| language.snapshot_id().lang == "rust")
            .map(|language| language.snapshot_id());
        let mut membership_complete = !cancellation.is_cancelled();
        if let Some(snapshot) = snapshot {
            // Path-scoped: only partial selected units whose scope can affect
            // `caller` mark membership incomplete. Intentionally unavailable
            // targets are not published units, so they never appear here; the
            // per-file availability below attributes them.
            membership_complete &= matches!(self.rust_selected_units_known_for_path(&snapshot, &selected_path_key(caller))?, super::super::rust_unit_summaries::RustSelectedUnitsPublication::Published { partial, discovery_complete } if discovery_complete && partial.is_empty());
            for (unit, state) in super::super::rust_unit_summaries::rust_file_unit_availability(
                self.connection(),
                &snapshot,
                &selected_path_key(caller),
            )? {
                state.require_published_or_stale(&unit)?;
                // Anything but a complete published unit (including a stale
                // summary in the upgrade window) leaves membership partial.
                membership_complete &= matches!(
                    state,
                    super::super::rust_unit_summaries::RustUnitAvailability::Published {
                        complete: true,
                        ..
                    }
                );
            }
            membership_complete &= self.rust_source_listing_complete(
                &snapshot,
                super::super::rust_source_listing_derivation_identity(),
            )?;
        } else {
            membership_complete = false;
        }
        membership_complete &=
            !super::super::rust_unit_summaries::rust_selection_has_overlay(self.connection())?;
        membership_complete &= targets.len() == keys.len();
        Ok((
            keys,
            RustFileConfigurationTargets {
                targets,
                membership_complete,
            },
        ))
    }
}

#[cfg(test)]
mod glob_selected_source_generation_tests {
    use super::{glob_summary_file_is_current, glob_summary_module_files};

    #[test]
    fn refuses_missing_or_edited_attachment_for_any_placement() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE resolution_unit_summary_members(summary_id INTEGER, member_ordinal INTEGER, blob_id INTEGER, rel_path TEXT);
             CREATE TEMP TABLE selected_unit_member_blobs(summary_id INTEGER, member_ordinal INTEGER, blob_id INTEGER);
             CREATE TEMP TABLE rust_unit_summary_placements(summary_id INTEGER, member_ordinal INTEGER, module_path TEXT);
             INSERT INTO resolution_unit_summary_members VALUES (1, 0, 10, 'src/lib.rs'), (1, 1, 11, 'src/other.rs');
             INSERT INTO selected_unit_member_blobs VALUES (1, 0, 10), (1, 1, 11);
             INSERT INTO rust_unit_summary_placements VALUES (1, 0, 'crate'), (1, 1, 'crate');",
        ).unwrap();
        assert!(glob_summary_file_is_current(&conn, 1, "src/lib.rs").unwrap());
        assert!(!glob_summary_file_is_current(&conn, 1, "src/missing.rs").unwrap());
        let (files, current) = glob_summary_module_files(&conn, 1, "crate").unwrap();
        assert!(current);
        assert_eq!(files.len(), 2);
        conn.execute(
            "UPDATE selected_unit_member_blobs SET blob_id=12 WHERE member_ordinal=1",
            [],
        )
        .unwrap();
        assert!(!glob_summary_file_is_current(&conn, 1, "src/other.rs").unwrap());
        assert!(!glob_summary_module_files(&conn, 1, "crate").unwrap().1);
        conn.execute(
            "DELETE FROM selected_unit_member_blobs WHERE member_ordinal=1",
            [],
        )
        .unwrap();
        assert!(!glob_summary_file_is_current(&conn, 1, "src/other.rs").unwrap());
        assert!(!glob_summary_module_files(&conn, 1, "crate").unwrap().1);
        assert!(
            !glob_summary_module_files(&conn, 1, "crate::missing")
                .unwrap()
                .1
        );
    }

    #[test]
    fn null_recorded_blob_and_conflicting_attachments_refuse() {
        use crate::analyzer::store::AnalyzerStore;
        use brokk_bifrost_rust::graph_support::RustGlobNamespace;

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE resolution_unit_summary_members(summary_id INTEGER, member_ordinal INTEGER, blob_id INTEGER, rel_path TEXT);
             CREATE TEMP TABLE selected_unit_member_blobs(summary_id INTEGER, member_ordinal INTEGER, blob_id INTEGER);
             CREATE TEMP TABLE rust_unit_summary_placements(summary_id INTEGER, member_ordinal INTEGER, module_path TEXT);
             CREATE TEMP TABLE facade_test_selected_units(summary_id INTEGER, unit_key BLOB);
             CREATE TEMP VIEW selected_rust_unit_summaries AS SELECT summary_id, unit_key FROM facade_test_selected_units;
             INSERT INTO resolution_unit_summary_members VALUES (1, 0, 10, 'src/lib.rs'), (2, 0, NULL, 'src/lib.rs');
             INSERT INTO selected_unit_member_blobs VALUES (1, 0, 10);
             INSERT INTO rust_unit_summary_placements VALUES (2, 0, 'crate');",
        ).unwrap();
        let first = [0_u8; 32];
        let second = [1_u8; 32];
        conn.execute(
            "INSERT INTO facade_test_selected_units VALUES (1, ?1), (2, ?2)",
            rusqlite::params![first.as_slice(), second.as_slice()],
        )
        .unwrap();
        assert!(!glob_summary_file_is_current(&conn, 2, "src/lib.rs").unwrap());
        let (files, current) = glob_summary_module_files(&conn, 2, "crate").unwrap();
        assert_eq!(files, ["src/lib.rs"]);
        assert!(!current);
        let ask = || {
            AnalyzerStore::rust_glob_external_import_with_evidence(
                &conn,
                "src/lib.rs",
                0,
                &["super".to_owned()],
                RustGlobNamespace::Type,
                "alias",
            )
            .unwrap()
        };
        let evidence = ask();
        assert!(!evidence.stopped);
        assert_eq!(evidence.sql_statements, 1);
        assert_eq!(
            evidence.consulted_files,
            std::collections::BTreeSet::from(["src/lib.rs".to_owned()])
        );
        assert_eq!(
            evidence.consulted_unit_keys,
            std::collections::BTreeSet::from([first, second])
        );
        assert!(evidence.root.is_none());

        conn.execute(
            "DELETE FROM facade_test_selected_units WHERE summary_id=2",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO selected_unit_member_blobs VALUES (1, 0, 11)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_unit_summary_placements VALUES (1, 0, 'crate')",
            [],
        )
        .unwrap();
        assert!(!glob_summary_file_is_current(&conn, 1, "src/lib.rs").unwrap());
        assert!(!glob_summary_module_files(&conn, 1, "crate").unwrap().1);
        let evidence = ask();
        assert_eq!(evidence.sql_statements, 1);
        assert_eq!(
            evidence.consulted_unit_keys,
            std::collections::BTreeSet::from([first])
        );
        assert!(evidence.root.is_none());
    }
}

#[cfg(test)]
mod gap_detail_memo_tests {
    use super::any_matching_gap_detail;
    use crate::CancellationToken;
    use crate::analyzer::store::resolution_lexical::{GapDetailsReadKey, SiteRowMemo};
    use crate::analyzer::store::resolution_selection::SelectedResolutionReadStamp;

    #[test]
    fn prefix_decision_and_examined_order_match_on_a_memo_hit() {
        let cancellation = CancellationToken::new();
        let rows = vec![
            "first".to_owned(),
            "matching".to_owned(),
            "later".to_owned(),
        ];
        let mut memo = SiteRowMemo::default();
        assert!(memo.enter(Some(1)));
        let key = GapDetailsReadKey {
            selection: [1; 32],
            stamp: SelectedResolutionReadStamp {
                main_data_version: 1,
                main_schema_version: 1,
                temp_schema_version: 1,
                unowned_changes: 0,
                rolled_back: false,
            },
            selected_rows_generation: 0,
            rel_path: "file.rs".to_owned(),
        };
        memo.insert_gap_details(key.clone(), rows.clone());
        let hit = memo.gap_details(&key).unwrap().clone();
        let mut republished = key.clone();
        republished.selection[0] ^= 1;
        assert!(
            memo.gap_details(&republished).is_none(),
            "changed selection fingerprint misses"
        );
        let mut miss_examined = Vec::new();
        let miss_decision = any_matching_gap_detail(rows, &cancellation, |detail| {
            miss_examined.push(detail.to_owned());
            Ok(detail == "matching")
        })
        .unwrap();
        let mut hit_examined = Vec::new();
        let hit_decision = any_matching_gap_detail(hit, &cancellation, |detail| {
            hit_examined.push(detail.to_owned());
            Ok(detail == "matching")
        })
        .unwrap();
        assert!(miss_decision);
        assert_eq!(hit_decision, miss_decision);
        assert_eq!(hit_examined, miss_examined);
        assert_eq!(hit_examined, ["first", "matching"]);
    }

    #[test]
    fn published_macro_local_owner_unblocked_inspects_wrapped_evidence_entries() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute(
            "INSERT INTO blobs(id, blob_oid, lang) VALUES(10, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch, derivation_identity, complete, output_digest, publication_state) VALUES(999999, 'rust', 'rust_crate', zeroblob(32), zeroblob(32), 'epoch', zeroblob(32), 1, zeroblob(32), 'complete')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_members(summary_id, member_ordinal, blob_id, rel_path, source_role) VALUES(999999, 0, 10, 'src/lib.rs', 'source')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id, owner_handle, kind, module_path, member_ordinal, native_scope, parent_owner_handle, closed) VALUES(999999, 0, 'local', 'crate', 0, 7, NULL, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id, owner_handle, namespace, name, reason, boundary, evidence_unit_key, evidence_module_path, evidence_kind, blocker_ordinal, evidence_form, evidence_member_ordinal, evidence_declaration_id, evidence_invocation_occurrence_id, evidence_import_ordinal, evidence_owner_handle, evidence_reason, evidence_name, evidence_namespace, evidence_occurrences) VALUES(999999, 0, 'macro', 'println', 'OpenBoundary', 'external_declared_unindexed', zeroblob(32), 'crate', 'owner', 0, 'owner', NULL, NULL, NULL, NULL, 0, 'OpenBoundary', 'println', 'macro', 1)",
            [],
        )
        .unwrap();
        crate::analyzer::store::selected_summary_write(
            crate::analyzer::store::SelectedSummaryWriteTarget::Now(&conn),
            crate::analyzer::store::SelectedSummaryWrite::InsertGapFixture,
            None,
            false,
        )
        .unwrap();

        let query = |conn: &rusqlite::Connection| -> Option<bool> {
            conn.prepare_cached(super::PUBLISHED_MACRO_LOCAL_OWNER_UNBLOCKED)
                .unwrap()
                .query_row(
                    rusqlite::params![
                        999999_i64,
                        "crate",
                        10_i64,
                        7_i64,
                        "println",
                        r#"["std","println"]"#
                    ],
                    |row| row.get(0),
                )
                .unwrap()
        };

        // Missing gap row: no positive evidence that the blocker came solely from ["std","println"].
        assert_eq!(query(&conn), Some(false));

        // Wrapped $.evidence matching solely ["std","println"]: allowed.
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id, gap_kind, subject, detail) VALUES(999999, 'open_export_inventory', 'crate::println', jsonb(?1))",
            [r#"{"evidence":[{"member_blob":10,"binder_scope":7,"namespace":"macro","reason":"OpenBoundary","boundary":"external_declared_unindexed","import_paths":[["std","println"]]}]}"#],
        )
        .unwrap();
        assert_eq!(query(&conn), Some(true));

        // Competing unindexed sysroot path ["core","println"] inside wrapped $.evidence: rejected.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps SET detail=jsonb(?1) WHERE summary_id=999999 AND gap_kind='open_export_inventory' AND subject='crate::println'",
            [r#"{"evidence":[{"member_blob":10,"binder_scope":7,"namespace":"macro","reason":"OpenBoundary","boundary":"external_declared_unindexed","import_paths":[["std","println"],["core","println"]]}]}"#],
        )
        .unwrap();
        assert_eq!(query(&conn), Some(false));

        // Second wrapped $.evidence entry with another path: rejected.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps SET detail=jsonb(?1) WHERE summary_id=999999 AND gap_kind='open_export_inventory' AND subject='crate::println'",
            [r#"{"evidence":[{"member_blob":10,"binder_scope":7,"namespace":"macro","reason":"OpenBoundary","boundary":"external_declared_unindexed","import_paths":[["std","println"]]},{"member_blob":10,"binder_scope":7,"namespace":"macro","reason":"OpenBoundary","boundary":"external_declared_unindexed","import_paths":[["ext","println"]]}]}"#],
        )
        .unwrap();
        assert_eq!(query(&conn), Some(false));

        // Empty import_paths inside wrapped $.evidence: rejected.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps SET detail=jsonb(?1) WHERE summary_id=999999 AND gap_kind='open_export_inventory' AND subject='crate::println'",
            [r#"{"evidence":[{"member_blob":10,"binder_scope":7,"namespace":"macro","reason":"OpenBoundary","boundary":"external_declared_unindexed","import_paths":[]}]}"#],
        )
        .unwrap();
        assert_eq!(query(&conn), Some(false));
    }

    #[test]
    fn open_route_and_glob_closure_preserve_flat_unknown_activation_gaps() {
        use super::{GLOB_CLOSURE_NAME_GAP_WITH_UNITS, OPEN_ROUTE};
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TEMP VIEW selected_rust_unit_summaries AS
               SELECT 1 AS summary_id, zeroblob(32) AS unit_key;
             CREATE TEMP TABLE selected_rust_unplaced_gaps(
               summary_id INTEGER NOT NULL,
               subject TEXT NOT NULL,
               detail BLOB NOT NULL
             );
             CREATE TABLE main.rust_resolution_unit_summary_glob_imports(
               summary_id INTEGER NOT NULL,
               module_path TEXT NOT NULL,
               binder_scope INTEGER NOT NULL,
               target_unit_key BLOB NOT NULL,
               target_module_path TEXT NOT NULL
             );
             CREATE TABLE main.rust_resolution_unit_summary_gaps(
               summary_id INTEGER NOT NULL,
               gap_kind TEXT NOT NULL,
               subject TEXT NOT NULL,
               detail BLOB NOT NULL
             );",
        )
        .unwrap();

        let cases = [
            (
                "flat_mod",
                r#"{"path":"src/flat_mod.rs","activation":-1}"#,
                true,
            ),
            ("empty_ev", r#"{"evidence":[]}"#, true),
            (
                "pure_enum_variant",
                r#"{"evidence":[{"subject_level":"module","member_blob":1,"declaration_id":7,"cfg_condition":"atom mystery"}]}"#,
                false,
            ),
            (
                "module_owner_only",
                r#"{"evidence":[{"member_blob":0,"binder_scope":0}]}"#,
                true,
            ),
            (
                "module_owner_and_scoped_binding",
                r#"{"evidence":[{"member_blob":0,"binder_scope":0},{"member_blob":10,"binder_scope":7}]}"#,
                true,
            ),
            (
                "enum_variant_and_module_owner",
                r#"{"evidence":[{"subject_level":"module","member_blob":1,"declaration_id":7},{"member_blob":0,"binder_scope":0}]}"#,
                true,
            ),
            (
                "enum_variant_and_module_owner_with_enum_fields",
                r#"{"evidence":[{"subject_level":"module","member_blob":1,"declaration_id":7},{"subject_level":"module","declaration_id":9,"member_blob":0,"binder_scope":0}]}"#,
                true,
            ),
            (
                "enum_variant_and_scoped_binding",
                r#"{"evidence":[{"subject_level":"module","member_blob":1,"declaration_id":7},{"subject_level":"binding","member_blob":10,"binder_scope":7}]}"#,
                false,
            ),
            (
                "enum_variant_scoped_and_unscoped_binding",
                r#"{"evidence":[{"subject_level":"module","member_blob":1,"declaration_id":7},{"subject_level":"binding","member_blob":10,"binder_scope":7},{"subject_level":"binding","member_blob":1}]}"#,
                true,
            ),
            (
                "enum_variant_scoped_and_damaged",
                r#"{"evidence":[{"subject_level":"module","member_blob":1,"declaration_id":7},{"subject_level":"binding","member_blob":10,"binder_scope":7},"damaged"]}"#,
                true,
            ),
            (
                "mixed_evidence",
                r#"{"evidence":[{"subject_level":"module","member_blob":1,"declaration_id":7,"cfg_condition":"atom mystery"},{"subject_level":"binding","member_blob":1,"declaration_id":8,"cfg_condition":"atom mystery"}]}"#,
                true,
            ),
            (
                "scoped_only",
                r#"{"evidence":[{"binder_scope":7,"member_blob":10}]}"#,
                false,
            ),
            (
                "scoped_and_module",
                r#"{"evidence":[{"binder_scope":7,"member_blob":10},{"subject_level":"binding"}]}"#,
                true,
            ),
            (
                "scoped_and_damaged",
                r#"{"evidence":[{"binder_scope":7,"member_blob":10},"damaged"]}"#,
                true,
            ),
            ("malformed_entry", r#"{"evidence":["damaged"]}"#, true),
            (
                "string_spoof",
                r#"{"evidence":["{\"subject_level\":\"module\",\"declaration_id\":7}"]}"#,
                true,
            ),
        ];

        for (name, detail, expect_visible) in cases {
            conn.execute("DELETE FROM main.rust_resolution_unit_summary_gaps", [])
                .unwrap();
            conn.execute(
                "INSERT INTO main.rust_resolution_unit_summary_gaps(summary_id, gap_kind, subject, detail)
                 VALUES (1, 'unknown_activation', ?1, jsonb(?2))",
                rusqlite::params![format!("crate::provider::{name}"), detail],
            )
            .unwrap();
            let closure_row_kinds: Vec<i64> = conn
                .prepare(GLOB_CLOSURE_NAME_GAP_WITH_UNITS)
                .unwrap()
                .query_map(rusqlite::params![1i64, "crate::provider", name], |row| {
                    row.get(0)
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            let closure_hits = closure_row_kinds.contains(&1);
            let open_route_hits: Vec<String> = conn
                .prepare(OPEN_ROUTE)
                .unwrap()
                .query_map(rusqlite::params![1i64, "crate::provider", name], |row| {
                    row.get(0)
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert!(
                closure_row_kinds.contains(&0),
                "GLOB_CLOSURE_NAME_GAP_WITH_UNITS missing closure unit row for {name}: {closure_row_kinds:?}"
            );
            assert_eq!(
                closure_hits, expect_visible,
                "GLOB_CLOSURE_NAME_GAP_WITH_UNITS visibility mismatch for {name}: {detail}"
            );
            assert_eq!(
                !open_route_hits.is_empty(),
                expect_visible,
                "OPEN_ROUTE visibility mismatch for {name}: {detail} -> {open_route_hits:?}"
            );
            if name == "module_owner_and_scoped_binding" {
                let detail: serde_json::Value = serde_json::from_str(&open_route_hits[0]).unwrap();
                assert_eq!(
                    detail["evidence"],
                    serde_json::json!([{ "member_blob": 0, "binder_scope": 0 }])
                );
            }
        }
    }
}

#[cfg(test)]
mod persisted_boundary_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: an unrecognized persisted dependency boundary classified a crate prefix as external"
    )]
    fn corrupt_dependency_boundary_fails_closed_through_the_production_query() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch(
            "CREATE TEMP TABLE selected_rust_unit_summaries AS SELECT 1 AS summary_id",
        )
        .unwrap();
        let insert = |ordinal: i64, name: &str, boundary: &str| {
            conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_dependencies(summary_id, dependency_ordinal, dependency_unit_key, consumed_interface_digest, boundary)
                 VALUES(1, ?1, ?3, zeroblob(32), ?2)",
                params![ordinal, boundary, [ordinal as u8 + 1; 32].as_slice()],
            )
            .unwrap();
            conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_dependency_names(summary_id, role, name, dependency_ordinal) VALUES(1, 'extern', ?2, ?1)",
                params![ordinal, name],
            )
            .unwrap();
        };
        insert(0, "ws_crate", "workspace");
        insert(1, "ext_crate", "external");
        insert(2, "std_crate", "standard");
        insert(3, "bad_crate", "corrupt_boundary");
        insert(4, "short_std_crate", "std");
        let classify = |name: &str| -> Result<Option<RoutePrefixClass>> {
            let boundary: Option<String> = conn
                .prepare_cached(DEPENDENCY_BOUNDARY)?
                .query_row([name], |row| row.get(0))
                .optional()?;
            boundary
                .as_deref()
                .map(route_prefix_class_for_boundary)
                .transpose()
        };
        assert_eq!(
            classify("ws_crate").unwrap(),
            Some(RoutePrefixClass::WorkspaceCrate)
        );
        assert_eq!(
            classify("ext_crate").unwrap(),
            Some(RoutePrefixClass::ExternalCrate)
        );
        assert_eq!(
            classify("std_crate").unwrap(),
            Some(RoutePrefixClass::ExternalCrate)
        );
        let error = classify("short_std_crate").unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
        assert_eq!(classify("absent").unwrap(), None);
        let error = classify("bad_crate").unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
        assert!(error.to_string().contains("corrupt_boundary"), "{error}");
    }
}

#[cfg(test)]
mod generated_surface_order_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    /// The four generated-surface lookups pick one declaration among several
    /// that match; the pick enters the completion digest, so it must follow the
    /// declaration id and not the scan direction.
    #[test]
    #[hardwon("#15764: LIMIT 1 without ORDER BY chose the generated declaration by scan order")]
    fn generated_surface_declaration_choice_is_scan_order_independent() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch(
            "CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal INTEGER PRIMARY KEY, storage_language TEXT, persisted_relative_path TEXT, blob_id INTEGER);
             INSERT INTO temp.selected_resolution_mounts VALUES(1,'rust','src/lib.rs',5);",
        )
        .unwrap();
        for declaration in [3_i64, 9, 14] {
            conn.execute(
                "INSERT INTO source_declarations(blob_id, declaration_id, occurrence_id, start_byte, end_byte, start_line, end_line, provenance)
                 VALUES(5, ?1, ?1, 0, 1, 1, 1, 0)",
                [declaration],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_rust_declaration_properties(blob_id, declaration_id, visibility, cfg_condition, nearest_declaration_boundary, generated_surface)
                 VALUES(5, ?1, 'public', '', 0, 1)",
                [declaration],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_rust_module_declarations(blob_id, declaration_id, module_name, macro_use, test_gated)
                 VALUES(5, ?1, 'bridge', 0, 0)",
                [declaration],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_rust_module_scopes(blob_id, ordinal, declaration_id, module_name, imports_macros)
                 VALUES(5, ?1, ?1, 'bridge', 0)",
                [declaration],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO code_units(blob_id, lang, unit_key, kind, short_name, identifier, content_qualifier, synthetic, is_type_alias, in_declarations, in_definition_lookup)
                 VALUES(5, 'rust', ?1, 0, 'bridge', 'bridge', '', 0, 0, 1, 1)",
                [declaration],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_declaration_units(blob_id, declaration_id, unit_key) VALUES(5, ?1, ?1)",
                [declaration],
            )
            .unwrap();
        }
        let run = |sql: &str, reverse: bool, params: &[&dyn rusqlite::ToSql]| -> String {
            conn.pragma_update(None, "reverse_unordered_selects", reverse)
                .unwrap();
            conn.prepare(sql)
                .unwrap()
                .query_row(params, |row| row.get::<_, String>(0))
                .unwrap()
        };
        let cases: [(&str, &str, Vec<&dyn rusqlite::ToSql>); 4] = [
            ("prefix", GENERATED_SURFACE_PREFIX, vec![&1_i64, &"bridge"]),
            (
                "module scope",
                GENERATED_SURFACE_MODULE_PREFIX,
                vec![&1_i64, &"bridge"],
            ),
            (
                "module declaration",
                GENERATED_SURFACE_MODULE_DECLARATION_PREFIX,
                vec![&1_i64, &"bridge"],
            ),
            (
                "source module",
                GENERATED_SURFACE_SOURCE_MODULE_PREFIX,
                vec![&5_i64, &"bridge", &"src/lib.rs"],
            ),
        ];
        for (name, sql, params) in &cases {
            let forward = run(sql, false, params);
            let reversed = run(sql, true, params);
            assert_eq!(forward, reversed, "{name}");
            let detail: serde_json::Value = serde_json::from_str(&forward).unwrap();
            assert_eq!(
                detail["evidence"][0]["declaration_id"], 3,
                "{name}: the lowest declaration id is the content order"
            );
        }
    }
}

#[cfg(test)]
mod prelude_direct_glob_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#16814: each direct external glob rebuilt the whole module's prelude evidence")]
    fn prelude_direct_glob_evidence_is_read_once_per_module() {
        use super::super::selected_sql_trace::{
            begin_production_selected_sql_trace_on_connection,
            finish_production_selected_sql_trace_on_connection,
        };
        use crate::analyzer::store::{AnalyzerStore, planner_statistics::pinned_plans};

        use crate::analyzer::store::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
            tests::qualifier_completion_gap_fixture,
        };
        use brokk_bifrost_core::analyzer::model::Language;

        let (selection_store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = selection_store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture must select");
        };

        for n in [3, 8] {
            let source = (0..n)
                .map(|i| format!("use ::ext{i}::prelude::*;\n"))
                .collect::<String>();
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let imports =
                brokk_bifrost_rust::imports::rust_import_projection(tree.root_node(), &source, "");
            assert_eq!(imports.len(), n);
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            pinned_plans::prepare_pin_context(&conn);
            crate::analyzer::store::rust_crates::register_point_export_functions(&conn).unwrap();
            // Populate the persisted schema and the operation's attachment coordinates.
            // Foreign keys outside the queried relations are irrelevant to this SQL-boundary fixture.
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
                 VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');
                 INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
                 VALUES(1,'lib','app','2021','std',jsonb('[]'),1,0);
                 INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
                 VALUES(1,0,1,'src/lib.rs','declared');
                 INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_surface_ordinal)
                 VALUES(1,'',0,0);
                 DROP VIEW temp.rust_unit_summary_placements;
                 CREATE TEMP TABLE rust_unit_summary_placements(summary_id,member_ordinal,module_path);
                 INSERT INTO rust_unit_summary_placements VALUES(1,0,'crate');
                 DROP VIEW temp.surface_dense;
                 CREATE TEMP TABLE surface_dense(blob_id,id_space,surface_ordinal,dense_id);
                 INSERT INTO surface_dense VALUES(1,7,0,0);
                 INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros,resolution_scope)
                 VALUES(1,0,'',0,0);",
            ).unwrap();
            for (i, import) in imports.iter().enumerate() {
                let path = import.import.info.path.as_ref().unwrap();
                let root = &path.segments[0];
                conn.execute(
                    "INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,path_kind,declaration_occurrence_id,declaration_start_byte,declaration_end_byte)
                     VALUES(1,?1,'',1,1,'namespace',?1,?2,?2)",
                    params![i, path.declaration_start_byte],
                ).unwrap();
                conn.execute(
                    "INSERT INTO source_rust_import_contexts(blob_id,declaration_occurrence_id,declaration_start_byte,declaration_end_byte,owner_module,visibility,cfg_condition,native_scope)
                     VALUES(1,?1,?2,?2,'','private','always',0)",
                    params![i, path.declaration_start_byte],
                ).unwrap();
                conn.execute(
                    "INSERT INTO rust_import_targets(blob_id,lang,ordinal,source_import_id,source_context_occurrence_id,module_path,bound_name,is_glob,cfg_condition,is_extern_crate,is_macro_use,leading_absolute)
                     VALUES(1,'rust',?1,?1,?1,?2,'*',NULL,NULL,NULL,NULL,NULL)",
                    params![i, format!("{root}::prelude")],
                ).unwrap();
                for (ordinal, segment) in path.segments.iter().enumerate() {
                    conn.execute(
                        "INSERT INTO source_import_segments VALUES(1,?1,?2,?3)",
                        params![i, ordinal, segment],
                    )
                    .unwrap();
                }
                conn.execute(
                    "INSERT INTO rust_resolution_unit_summary_dependencies(summary_id,ordinal,extern_name,kind,availability)
                     VALUES(1,?1,?2,'normal','unassigned')", params![i, root],
                ).unwrap();
                conn.execute(
                    "INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'external_dependency',?1,jsonb('{}'))", [root],
                ).unwrap();
            }
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_gaps
                 SELECT 1,'external_dependency','crate::*',jsonb_object('evidence',json_group_array(json_object('import_ordinal',ordinal,'member_blob',1)))
                 FROM rust_import_targets WHERE blob_id=1", [],
            ).unwrap();
            let equality = std::cell::RefCell::new(HashMap::default());
            // This absolute, unassigned dependency path does not use selection.
            let read = MacroPublicationRead {
                conn: &conn,
                selection: &selection,
                surface_equality: &equality,
                caller_path: "src/lib.rs",
            };
            let mut direct_globs = None;
            let mut charges = Vec::new();
            begin_production_selected_sql_trace_on_connection(&conn);
            for import in &imports {
                let segments = import
                    .import
                    .path()
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>();
                assert_eq!(
                    prelude_macro_import_publications_are_current(
                        read,
                        1,
                        "crate",
                        &segments,
                        import,
                        "2021",
                        &mut direct_globs,
                        &mut |amount| {
                            charges.push(amount);
                            true
                        },
                    )
                    .unwrap(),
                    Ok(true)
                );
            }
            let cost = finish_production_selected_sql_trace_on_connection(&conn);
            assert_eq!(
                charges,
                vec![1; 2 * n],
                "dependency probe and closure admission per glob"
            );
            assert_eq!(
                cost.statements
                    .iter()
                    .filter(|sql| sql.trim() == PRELUDE_DIRECT_GLOB.trim())
                    .count(),
                1,
                "N={n}: one module evidence read"
            );
        }
    }
}

#[cfg(test)]
mod macro_surface_format_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_store_api::structural_vocabulary::{
        StructuralFormatIdentity, structural_format_identity,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#16766: macro surface comparison read foreign or building child facts before format admission"
    )]
    fn macro_surface_refuses_foreign_format_before_child_reads() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_fact_manifests(blob_id INTEGER PRIMARY KEY, facts_version INTEGER, structural_format_identity BLOB, publication_state TEXT);
          CREATE TABLE blob_meta(blob_id INTEGER PRIMARY KEY, is_complete INTEGER);
          INSERT INTO blob_meta VALUES(1,1),(2,1);
          CREATE TABLE source_rust_manifests(
            blob_id INTEGER PRIMARY KEY,module_facts_version INTEGER NOT NULL,root_occurrence_id INTEGER NOT NULL,
            root_start_byte INTEGER NOT NULL,root_end_byte INTEGER NOT NULL,root_provenance INTEGER NOT NULL,
            item_facts_version INTEGER NOT NULL,logical_rows INTEGER NOT NULL,payload_bytes INTEGER NOT NULL,
            macro_facts_version INTEGER NOT NULL,type_forms_version INTEGER NOT NULL,
            macro_contexts_version INTEGER NOT NULL,census_version INTEGER NOT NULL,impl_count INTEGER NOT NULL,
            boundary_count INTEGER NOT NULL,arguments_version INTEGER NOT NULL);
          CREATE VIEW source_rust_module_manifests AS SELECT blob_id,module_facts_version AS facts_version,
            root_occurrence_id,root_start_byte,root_end_byte,root_provenance FROM source_rust_manifests;
          CREATE VIEW source_rust_item_manifests AS SELECT blob_id,item_facts_version AS facts_version,
            logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version
            FROM source_rust_manifests;
          CREATE TABLE source_rust_item_contexts(blob_id INTEGER, occurrence_id INTEGER, provenance INTEGER, expanding_attribute_starts TEXT);
          CREATE TABLE source_rust_item_syntax(blob_id INTEGER, occurrence_id INTEGER, has_error INTEGER);
          CREATE TABLE source_rust_macro_definitions(blob_id INTEGER);
          CREATE TABLE source_rust_item_macro_expansions(blob_id INTEGER, source_position INTEGER);
          INSERT INTO source_rust_manifests VALUES
            (1,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1),
            (2,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1);
          INSERT INTO source_rust_item_contexts VALUES(1,0,0,'invalid-json');
          INSERT INTO source_rust_item_syntax VALUES(1,0,0);").unwrap();
        let expected = structural_format_identity(Language::Rust);
        let global = if expected.witness.is_some() {
            expected.facts_version - StructuralFormatIdentity::TOKENIZED_MARKER
        } else {
            expected.facts_version
        };
        let witness = if expected.witness == Some([0x5a; 32]) {
            [0x5b; 32]
        } else {
            [0x5a; 32]
        };
        let foreign = StructuralFormatIdentity::new(global, Some(witness));
        for blob in [1, 2] {
            conn.execute(
                "INSERT INTO source_fact_manifests VALUES(?1,?2,?3,'complete')",
                params![
                    blob,
                    expected.facts_version,
                    expected.witness.as_ref().map(|w| w.as_slice())
                ],
            )
            .unwrap();
        }
        let oid = "0000000000000000000000000000000000000001";
        let compare = || blob_macro_publication_surface_equal(&conn, 1, 2, oid, oid, &mut |_| true);
        assert!(
            compare().is_err(),
            "current format must reach the malformed child"
        );
        for blob in [1, 2] {
            conn.execute("UPDATE source_fact_manifests SET facts_version=?1, structural_format_identity=?2 WHERE blob_id=?3", params![foreign.facts_version, witness.as_slice(), blob]).unwrap();
            let error = compare().expect_err("foreign format must be unavailable");
            assert!(
                error.is_missing_required_source_facts(),
                "blob {blob}: {error}"
            );
            conn.execute("UPDATE source_fact_manifests SET facts_version=?1, structural_format_identity=?2 WHERE blob_id=?3", params![expected.facts_version, expected.witness.as_ref().map(|w| w.as_slice()), blob]).unwrap();
        }
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='building' WHERE blob_id=1",
            [],
        )
        .unwrap();
        assert_eq!(
            compare().expect("a building current-format manifest is incomplete"),
            Some(false),
            "a building manifest must not reach the malformed child"
        );
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1",
            [],
        )
        .unwrap();
        conn.execute("UPDATE blob_meta SET is_complete=0 WHERE blob_id=1", [])
            .unwrap();
        assert_eq!(
            compare().expect("a withdrawn current-format blob is unavailable"),
            Some(false),
            "a withdrawn blob must not reach the malformed child"
        );
        conn.execute("UPDATE blob_meta SET is_complete=1 WHERE blob_id=1", [])
            .unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET structural_format_identity=x'01' WHERE blob_id=2",
            [],
        )
        .unwrap();
        let error = compare().expect_err("malformed format must be corrupt");
        assert!(error.is_corrupt(), "{error}");
    }
}
