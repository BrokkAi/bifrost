// Rust-only reverse rows use the empty parse variant.
//! Query-local reverse discovery from persisted crate and reference rows.

use super::super::resolution_prepare::resolution_rows::{
    gap_origin_code, gap_origin_from_code, language_code, namespace_code, site_kind_code,
};
use super::reverse_candidates::{
    ReverseCandidateKey, ReverseContextWitness, read_reverse_candidates,
};
use super::reverse_nomination::{PersistedTargetOutcome, ReverseNominationOutcome};
use super::*;

enum RustReverseCandidateOutcome {
    Ready((RustReverseCandidateSet, bool)),
    Unavailable(super::super::resolution_selection::MissingDefinitionReason),
    Cancelled,
}

use crate::analyzer::resolution::ResolutionCompletionAccumulator;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionGapKind, ResolutionMemberKind, ResolutionScopeId,
};
pub use brokk_bifrost_resolution::operation::rust::{
    RustReverseConfirmation, RustRowBindingCandidates,
};
use rusqlite::{OptionalExtension, params};
use std::sync::OnceLock;

#[cfg(any(test, feature = "test-support"))]
thread_local! { static BEFORE_MASKED_INVENTORY_FOR_TEST: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None); }
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn before_masked_inventory_for_test(hook: impl FnOnce() + 'static) {
    BEFORE_MASKED_INVENTORY_FOR_TEST
        .with(|slot| assert!(slot.borrow_mut().replace(Box::new(hook)).is_none()));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod reverse_store_fault {
    use brokk_bifrost_core::path_normalization::NormalizePath;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    // A policy can reach the selected reader on another worker or retry its unit.
    static ACTIVE: Mutex<Vec<Arc<Fault>>> = Mutex::new(Vec::new());

    struct Fault {
        root: PathBuf,
        identifier: String,
        hits: AtomicUsize,
    }

    #[must_use]
    pub struct Guard(Arc<Fault>);

    impl Guard {
        pub fn hits(&self) -> usize {
            self.0.hits.load(Ordering::Relaxed)
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            ACTIVE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .retain(|fault| !Arc::ptr_eq(fault, &self.0));
        }
    }

    pub fn install(root: &Path, identifier: &str) -> Guard {
        let fault = Arc::new(Fault {
            root: root.canonicalize().expect("fixture workspace").normalize(),
            identifier: identifier.to_owned(),
            hits: AtomicUsize::new(0),
        });
        ACTIVE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Arc::clone(&fault));
        Guard(fault)
    }

    pub(super) fn active(root: &Path, targets: &[super::CodeUnit]) -> bool {
        let active = ACTIVE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(fault) = active.iter().find(|fault| {
            fault.root == root && targets.iter().any(|t| t.identifier() == fault.identifier)
        }) else {
            return false;
        };
        fault.hits.fetch_add(1, Ordering::Relaxed);
        true
    }
}

pub(crate) mod inactive;
mod retained;
use super::reverse::{ReverseBlobControl, execute_reverse_blobs, execute_reverse_partitions};

/// The namespaces a Rust name can be looked up in. A reverse candidate is a
/// reference that looks the target's name up in any of them, and an export
/// half is a route from the crate root under one of them.
pub(super) const REVERSE_LOOKUP_NAMESPACES: [ResolutionNamespace; 6] = [
    ResolutionNamespace::Type,
    ResolutionNamespace::Value,
    ResolutionNamespace::Callable,
    ResolutionNamespace::Constructor,
    ResolutionNamespace::Constant,
    ResolutionNamespace::Macro,
];

pub(crate) const DEFINITION_SITE_SQL: &str = super::reverse_nomination::REVERSE_DEFINITION_SITE_SQL;
#[doc(hidden)]
pub const SAME_BLOB_TYPE_EXPORT_KEYS_SQL: &str = r#"
SELECT DISTINCT sites.semantic_key
FROM source_native_declaration_bridges AS export_bridge
CROSS JOIN source_declaration_units AS export_unit
  ON export_unit.blob_id=export_bridge.blob_id
 AND export_unit.declaration_id=export_bridge.declaration_id
CROSS JOIN source_native_declaration_bridges AS target_bridge
  ON target_bridge.blob_id=?1 AND target_bridge.source_site=?3
CROSS JOIN source_declaration_units AS target_unit
  ON target_unit.blob_id=target_bridge.blob_id
 AND target_unit.declaration_id=target_bridge.declaration_id
 AND target_unit.unit_key=export_unit.unit_key
CROSS JOIN main.resolution_unit_summary_members AS candidate
  INDEXED BY resolution_unit_summary_members_path
  ON candidate.rel_path=?4
 AND EXISTS(SELECT 1 FROM temp.selected_unit_member_blobs AS attachment
            WHERE attachment.summary_id=candidate.summary_id
              AND attachment.member_ordinal=candidate.member_ordinal
              AND attachment.blob_id=?1)
CROSS JOIN selected_rust_unit_summaries AS owner
  ON owner.summary_id=candidate.summary_id
-- Rust-only derived-from blob until #11183 M3 converts Rust child rows
CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS exports
  INDEXED BY rust_resolution_unit_summary_exports_surface_declaration
  ON exports.summary_id=candidate.summary_id
 AND exports.declaration_member_ordinal=candidate.member_ordinal
 AND exports.declaration_site_surface_ordinal=(SELECT surface_ordinal FROM temp.surface_dense WHERE blob_id=?1 AND id_space=0 AND dense_id=export_bridge.source_site)
 AND exports.origin='declaration'
CROSS JOIN resolution_semantic_sites AS sites
  ON sites.blob_id=?1
 AND sites.source_site=export_bridge.source_site
 AND sites.semantic_role='definition'
WHERE export_bridge.blob_id=?1
  AND exports.namespace='type' AND exports.name=?2
  AND export_bridge.source_site<>?3
"#;
#[doc(hidden)]
pub const BASE_TARGET_ACTIVATION_SQL: &str = r#"
WITH target_unit AS (
  SELECT units.unit_key
  FROM source_native_declaration_bridges AS bridge
  CROSS JOIN source_declaration_units AS units
    ON units.blob_id=bridge.blob_id AND units.declaration_id=bridge.declaration_id
  WHERE bridge.blob_id=?1 AND bridge.source_site=?2
)
SELECT properties.cfg_condition, json(context.cfg_atoms), context.target_kind
FROM source_declaration_units AS units
CROSS JOIN target_unit ON target_unit.unit_key=units.unit_key
CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=units.blob_id AND bridge.declaration_id=units.declaration_id
CROSS JOIN resolution_semantic_sites AS site
  ON site.blob_id=bridge.blob_id AND site.source_site=bridge.source_site
 AND site.semantic_role='definition'
CROSS JOIN source_rust_declaration_properties AS properties
  ON properties.blob_id=bridge.blob_id AND properties.declaration_id=bridge.declaration_id
CROSS JOIN main.resolution_unit_summary_members AS members
  INDEXED BY resolution_unit_summary_members_blob
  ON members.blob_id=site.blob_id
CROSS JOIN selected_rust_unit_summaries AS owner
  ON owner.summary_id=members.summary_id
CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id=owner.summary_id
WHERE units.blob_id=?1
"#;
pub(crate) const CONTRACT_OWNER_SQL: &str = "SELECT target_mount.persisted_relative_path, owner_site.source_site, owner.member_kind FROM temp.selected_resolution_mounts AS target_mount CROSS JOIN resolution_member_owner_properties AS owner ON owner.blob_id=target_mount.blob_id AND owner.definition_semantic_key=?2 CROSS JOIN resolution_semantic_sites AS owner_site ON owner_site.blob_id=owner.blob_id AND owner_site.semantic_key=owner.owner_definition_semantic_key AND owner_site.semantic_role='definition' WHERE target_mount.mount_ordinal=?1";
const MEMBER_OWNER_IS_TRAIT_SQL: &str = r#"
SELECT EXISTS (
  SELECT 1
  FROM temp.selected_resolution_mounts AS mount
  CROSS JOIN resolution_semantic_sites AS owner_site
    ON owner_site.blob_id=mount.blob_id
   AND owner_site.semantic_key=?2
   AND owner_site.semantic_role='definition'
  CROSS JOIN source_native_declaration_bridges AS bridge
    ON bridge.blob_id=owner_site.blob_id
   AND bridge.source_site=owner_site.source_site
  CROSS JOIN source_rust_declaration_properties AS properties
    ON properties.blob_id=bridge.blob_id
   AND properties.declaration_id=bridge.declaration_id
  WHERE mount.mount_ordinal=?1
    -- RustDeclarationKind::Trait is encoded as 3 in this source projection.
    AND properties.declaration_kind=3
)
"#;
/// Whether a qualified path root's external boundary is explained by a
/// workspace dependency that exists only on another target of this package.
/// The current placement rows identify the package through the manifest file
/// version, so this does not confuse identically named dependencies in other
/// workspace packages.
#[doc(hidden)]
pub const OTHER_TARGET_WORKSPACE_DEPENDENCY_SQL: &str = r#"
SELECT
 EXISTS(
   SELECT 1
   FROM temp.selected_rust_container_placements AS placement
   CROSS JOIN selected_rust_unit_summaries AS current
     ON current.summary_id=placement.summary_id
   CROSS JOIN main.rust_unit_summary_dependency_names AS dependency_name
     ON dependency_name.summary_id=current.summary_id
    AND dependency_name.extern_name=?2
   WHERE placement.mount_ordinal=?1
 ),
 EXISTS(
   SELECT 1
   FROM temp.selected_rust_container_placements AS placement
   CROSS JOIN selected_rust_unit_summaries AS current
     ON current.summary_id=placement.summary_id
   CROSS JOIN main.rust_resolution_unit_summary_versions AS sibling_version
     INDEXED BY rust_resolution_unit_summary_versions_manifest
     ON sibling_version.workspace_id=current.workspace_id
    AND sibling_version.generation=current.generation
    AND sibling_version.manifest_file_version_id=current.manifest_file_version_id
    AND sibling_version.unit_key<>current.unit_key
   CROSS JOIN selected_rust_unit_summaries AS sibling
     ON sibling.summary_id=sibling_version.summary_id
    AND sibling.workspace_id=current.workspace_id
    AND sibling.generation=current.generation
   CROSS JOIN main.rust_unit_summary_dependency_names AS dependency_name
     ON dependency_name.summary_id=sibling.summary_id
    AND dependency_name.extern_name=?2
   CROSS JOIN main.resolution_unit_summary_dependencies AS dependency
     ON dependency.summary_id=sibling.summary_id
    AND dependency.dependency_ordinal=dependency_name.dependency_ordinal
    AND dependency.boundary='workspace'
   WHERE placement.mount_ordinal=?1
     AND current.manifest_file_version_id IS NOT NULL
 )
"#;
const REFERENCE_ROOT_LOOKUP_SQL: &str = "SELECT root_identity.spelling
 FROM temp.selected_resolution_mounts AS mount
 CROSS JOIN resolution_reference_lookup_identities AS root_reference
  ON root_reference.blob_id=mount.blob_id AND root_reference.semantic_key=?2
 CROSS JOIN resolution_identities AS root_identity
  ON root_identity.id=root_reference.identity_id
 WHERE mount.mount_ordinal=?1 AND root_identity.spelling IS NOT NULL
 LIMIT 1";
/// The crate root of every Cargo target that compiles one candidate file.
///
/// A file declared by both a library and a binary target is compiled once per
/// target. Confirmation resolves once per distinct root while retaining every
/// selected placement/unit authority that contributes to that root. The
/// row is the owning target's own crate root, not the candidate file: a caller
/// path is how a confirmation names the crate context it resolves under, and
/// the candidate sites travel separately as locators. Returning the candidate
/// file collapsed every owning target into one request, in which `crate::error`
/// in a dual-owned module named the library's `error` and the binary's at once
/// and neither owner could claim the site.
#[doc(hidden)]
pub const CALLER_ROOTS_SQL: &str = r#"
WITH source(blob_id,persisted_relative_path) AS (
  SELECT blob_id,persisted_relative_path
  FROM temp.selected_resolution_mounts
  WHERE storage_language='rust' AND persisted_relative_path=?1
  UNION ALL
  SELECT blob.id,mask.persisted_relative_path
  FROM temp.selected_resolution_overlay_masks AS mask
  CROSS JOIN workspace_file_versions AS version
    ON version.file_version_id=mask.masked_file_version_id
  CROSS JOIN blobs AS blob
    ON blob.blob_oid=version.blob_oid AND blob.lang=version.lang AND blob.parse_variant=x''
   AND blob.generation=version.generation
  WHERE mask.storage_language='rust' AND mask.persisted_relative_path=?1
)
SELECT DISTINCT roots.rel_path, owner.workspace_id, owner.generation,
 owner.unit_key, owner.summary_id, authority.summary_digest, authority.output_digest,
 authority.producer_epoch, authority.derivation_identity,
 source_placement.member_ordinal, source_placement.module_path,
 source_placement.source_kind, source_placement.scope_ordinal,
 root_placement.member_ordinal, root_placement.module_path,
 root_placement.source_kind, root_placement.scope_ordinal
FROM source
CROSS JOIN main.resolution_unit_summary_members AS source_members
  INDEXED BY resolution_unit_summary_members_blob
  ON source_members.blob_id=source.blob_id
 AND source_members.rel_path=source.persisted_relative_path
CROSS JOIN selected_rust_unit_summaries AS owner
  ON owner.summary_id=source_members.summary_id
CROSS JOIN main.rust_resolution_unit_summary_contexts AS owner_context
  ON owner_context.summary_id=owner.summary_id
CROSS JOIN temp.rust_unit_summary_placements AS source_placement
  ON source_placement.summary_id=owner.summary_id
 AND source_placement.member_ordinal=source_members.member_ordinal
CROSS JOIN temp.rust_unit_summary_placements AS root_placement
  ON root_placement.summary_id=owner.summary_id
 AND root_placement.module_path='crate'
 AND root_placement.source_kind='declared'
CROSS JOIN main.resolution_unit_summary_members AS roots
  ON roots.summary_id=root_placement.summary_id
 AND roots.member_ordinal=root_placement.member_ordinal
CROSS JOIN main.resolution_unit_summaries AS authority
  ON authority.summary_id=owner.summary_id
WHERE owner_context.target_kind<>'detached'
   OR NOT EXISTS (
     SELECT 1
     FROM main.resolution_unit_summary_members AS parent_member
       INDEXED BY resolution_unit_summary_members_blob
     CROSS JOIN selected_rust_unit_summaries AS container
       ON container.summary_id=parent_member.summary_id
     CROSS JOIN main.rust_resolution_unit_summary_contexts AS container_context
       ON container_context.summary_id=container.summary_id
      AND container_context.target_kind='detached'
     CROSS JOIN temp.rust_unit_summary_placements AS parent_placement
       ON parent_placement.summary_id=parent_member.summary_id
      AND parent_placement.member_ordinal=parent_member.member_ordinal
      AND parent_placement.module_path<>'crate'
     WHERE parent_member.blob_id=roots.blob_id
       AND parent_member.rel_path=roots.rel_path
       AND container.unit_key<>owner.unit_key
   )
ORDER BY roots.rel_path, owner.unit_key, owner.summary_id,
 source_placement.member_ordinal, source_placement.module_path,
 source_placement.source_kind, source_placement.scope_ordinal,
 root_placement.member_ordinal, root_placement.scope_ordinal

"#;
/// The declaration site of the owner a member declaration belongs to, keyed by
/// the member's own blob and source site.
///
/// Both seeks are covering: `resolution_semantic_sites` is keyed by
/// `(blob_id, source_site)` and by `(blob_id, semantic_role, semantic_key)`,
/// and `resolution_member_owner_properties` by `(blob_id,
/// definition_semantic_key, ..)`. A null owner preserves the distinction
/// between a free item or inherent method and an owned trait member; the
/// separate boolean admits only structurally inherent workspace items.
pub(crate) const MEMBER_OWNER_SITE_SQL: &str = r#"SELECT DISTINCT owner_site.source_site,
 EXISTS(
  SELECT 1 FROM source_native_declaration_bridges bridge
  JOIN source_declarations declaration ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id
  JOIN source_rust_declaration_properties property ON property.blob_id=declaration.blob_id AND property.declaration_id=declaration.declaration_id
  JOIN source_rust_item_body_children child ON child.blob_id=declaration.blob_id AND child.declaration_id=declaration.declaration_id
  JOIN source_rust_impl_items impl ON impl.blob_id=child.blob_id AND impl.declaration_id=child.owner_declaration_id
  JOIN source_declarations impl_declaration ON impl_declaration.blob_id=impl.blob_id AND impl_declaration.declaration_id=impl.declaration_id
  JOIN source_rust_item_contexts context ON context.blob_id=impl.blob_id AND context.occurrence_id=impl.context_occurrence_id
  LEFT JOIN source_rust_item_contexts parent ON parent.blob_id=context.blob_id AND parent.occurrence_id=context.parent_occurrence_id
  JOIN source_rust_item_syntax syntax ON syntax.blob_id=impl_declaration.blob_id AND syntax.occurrence_id=impl_declaration.occurrence_id
  WHERE bridge.blob_id=member_site.blob_id AND bridge.source_site=member_site.source_site
    AND declaration.provenance=0 AND impl_declaration.provenance=0
    AND property.nearest_declaration_boundary=2 AND property.trait_impl_member=0
    AND context.provenance=0
    AND (context.context_kind=0 OR (context.context_kind=6 AND parent.context_kind=1 AND parent.provenance=0))
    AND impl.trait_type_occurrence_id IS NULL AND impl.target_type_occurrence_id IS NOT NULL
    AND impl.body_occurrence_id IS NOT NULL AND syntax.has_error=0
    AND (SELECT COUNT(*) FROM source_rust_item_body_children siblings
         JOIN source_rust_impl_items other ON other.blob_id=siblings.blob_id AND other.declaration_id=siblings.owner_declaration_id
         WHERE siblings.blob_id=declaration.blob_id AND siblings.declaration_id=declaration.declaration_id)=1
    AND EXISTS(SELECT 1 FROM source_declaration_units own
        WHERE own.blob_id=declaration.blob_id AND own.declaration_id=declaration.declaration_id)
    AND NOT EXISTS(SELECT 1 FROM source_declaration_units own
        JOIN source_declaration_units duplicate ON duplicate.blob_id=own.blob_id AND duplicate.unit_key=own.unit_key
        WHERE own.blob_id=declaration.blob_id AND own.declaration_id=declaration.declaration_id
          AND duplicate.declaration_id<>own.declaration_id)
 )
 FROM resolution_semantic_sites AS member_site
 LEFT JOIN resolution_member_owner_properties AS owner
  ON owner.blob_id=member_site.blob_id AND owner.definition_semantic_key=member_site.semantic_key
 LEFT JOIN resolution_semantic_sites AS owner_site
  ON owner_site.blob_id=owner.blob_id AND owner_site.semantic_role='definition'
  AND owner_site.semantic_key=owner.owner_definition_semantic_key
 WHERE member_site.blob_id=?1 AND member_site.source_site=?2 AND member_site.semantic_role='definition'"#;

pub use super::reverse_nomination::ReverseCandidateSet as RustReverseCandidateSet;
use super::reverse_nomination::{
    ReverseExposure, ReverseExposureSeeds, ReverseExposureStep, ReverseLookupSource,
    ReverseNominationHooks, ReverseSourceLookup, group_reverse_inputs, merged_locators,
};

pub(crate) const EXPORTS_SQL: &str = include_str!("../rust_reverse_exports.sql");
/// A removed placement makes the definition unavailable. Added edges are a
/// separate frontier gap: persisted placements cannot confirm ownership in the
/// newly opened module, even when its target file already has another owner.
pub(crate) const UNPLACED_DECLARING_FILE_SQL: &str = "SELECT 1
 FROM temp.selected_rust_unplaced_placements AS removed
 CROSS JOIN selected_rust_unit_summaries AS unit ON unit.summary_id=removed.summary_id
 WHERE removed.rel_path=?1
 AND NOT EXISTS (
  SELECT 1 FROM main.resolution_unit_summary_members AS held
   INDEXED BY resolution_unit_summary_members_path
  CROSS JOIN selected_rust_unit_summaries AS holder ON holder.summary_id=held.summary_id
  CROSS JOIN temp.rust_unit_summary_placements AS placement
   ON placement.summary_id=held.summary_id AND placement.member_ordinal=held.member_ordinal
  WHERE held.rel_path=?1)";

/// Request-local unknown reach. Include edges into held files, notably a
/// detached root opening a Cargo source file, must not escape this guard.
/// Until selected placements can extend into those files, any added edge can
/// introduce ownership and routes not represented by the persisted inventory.
const OVERLAY_FRONTIER_SQL: &str = "SELECT 1 FROM temp.selected_rust_added_edges LIMIT 1";
// A cfg-alternative definition can share one CodeUnit with its active sibling
// while only the sibling has a selected export row. Keep the sibling routes
// available to reverse discovery; forward confirmation checks each candidate.
#[doc(hidden)]
pub const SAME_BLOB_TYPE_EXPORTS_SQL: &str = r#"
SELECT owner.summary_id, owner.unit_key, exports.module_path, exports.namespace,
       exports.name, exports.visibility, 0
FROM source_native_declaration_bridges AS export_bridge
CROSS JOIN source_declaration_units AS export_unit
  ON export_unit.blob_id=export_bridge.blob_id
 AND export_unit.declaration_id=export_bridge.declaration_id
CROSS JOIN source_native_declaration_bridges AS target_bridge
  ON target_bridge.blob_id=?1 AND target_bridge.source_site=?3
CROSS JOIN source_declaration_units AS target_unit
  ON target_unit.blob_id=target_bridge.blob_id
 AND target_unit.declaration_id=target_bridge.declaration_id
 AND target_unit.unit_key=export_unit.unit_key
CROSS JOIN main.resolution_unit_summary_members AS candidate
  INDEXED BY resolution_unit_summary_members_path
  ON candidate.rel_path=?4
 AND EXISTS(SELECT 1 FROM temp.selected_unit_member_blobs AS attachment
            WHERE attachment.summary_id=candidate.summary_id
              AND attachment.member_ordinal=candidate.member_ordinal
              AND attachment.blob_id=?1)
CROSS JOIN selected_rust_unit_summaries AS owner
  ON owner.summary_id=candidate.summary_id
CROSS JOIN temp.rust_unit_summary_placements AS placement
  ON placement.summary_id=owner.summary_id
 AND placement.member_ordinal=candidate.member_ordinal
-- Rust-only derived-from blob until #11183 M3 converts Rust child rows
CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS exports
  INDEXED BY rust_resolution_unit_summary_exports_surface_declaration
  ON exports.summary_id=candidate.summary_id
 AND exports.declaration_member_ordinal=candidate.member_ordinal
 AND exports.declaration_site_surface_ordinal=(SELECT surface_ordinal FROM temp.surface_dense WHERE blob_id=?1 AND id_space=0 AND dense_id=export_bridge.source_site)
 AND exports.module_path=placement.module_path
 AND exports.origin='declaration'
WHERE export_bridge.blob_id=?1
  AND exports.namespace IN ('type','value') AND exports.name=?2
  AND export_bridge.source_site<>?3
"#;
#[doc(hidden)]
pub const IMPORTS_SQL: &str = "SELECT DISTINCT sources.blob_id, route.bound_name, CASE WHEN sources.blob_id=bound_member.blob_id THEN route.binder_scope END, owner.summary_id, owner.unit_key, route.module_path FROM main.rust_resolution_unit_summary_import_routes AS route INDEXED BY rust_resolution_unit_summary_import_routes_target_identity CROSS JOIN selected_rust_unit_summaries AS owner ON owner.summary_id=route.summary_id CROSS JOIN main.resolution_unit_summary_members AS bound_member ON bound_member.summary_id=route.summary_id AND bound_member.member_ordinal=route.member_ordinal CROSS JOIN temp.rust_unit_summary_placements AS placement ON placement.summary_id=route.summary_id AND placement.module_path=route.module_path CROSS JOIN main.resolution_unit_summary_members AS sources ON sources.summary_id=placement.summary_id AND sources.member_ordinal=placement.member_ordinal WHERE route.target_unit_key=?1 AND route.target_module_path=?2 AND route.target_name=?3 AND route.namespace=?4";
#[doc(hidden)]
pub const GLOBS_SQL: &str = "SELECT DISTINCT sources.blob_id, CASE WHEN sources.blob_id=bound_member.blob_id THEN route.binder_scope END, owner.summary_id, owner.unit_key, route.module_path FROM main.rust_resolution_unit_summary_glob_imports AS route INDEXED BY rust_resolution_unit_summary_glob_imports_target_identity CROSS JOIN selected_rust_unit_summaries AS owner ON owner.summary_id=route.summary_id CROSS JOIN main.resolution_unit_summary_members AS bound_member ON bound_member.summary_id=route.summary_id AND bound_member.member_ordinal=route.member_ordinal CROSS JOIN temp.rust_unit_summary_placements AS placement ON placement.summary_id=route.summary_id AND placement.module_path=route.module_path CROSS JOIN main.resolution_unit_summary_members AS sources ON sources.summary_id=placement.summary_id AND sources.member_ordinal=placement.member_ordinal WHERE route.target_unit_key=?1 AND route.target_module_path=?2";
#[doc(hidden)]
pub const MODULE_SOURCES_SQL: &str = r#"
SELECT members.blob_id
FROM selected_rust_unit_summaries AS owner
CROSS JOIN main.resolution_unit_summary_placements AS placement
  ON placement.summary_id=owner.summary_id AND placement.container_path=CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END
CROSS JOIN selected_rust_unit_members AS members
  ON members.summary_id=placement.summary_id
 AND members.member_ordinal=placement.member_ordinal
WHERE owner.unit_key=?1
"#;
/// Every selected blob of every crate that compiles one blob.
///
/// A `macro_rules!` macro reaches the rest of its crate by textual scope:
/// `#[macro_use] mod definitions;` and a definition written above `mod child;`
/// both leave it visible in files that neither import nor export it, so no
/// import or export row names those files. The crate's own files are the
/// superset textual scope can reach; forward confirmation decides which
/// definition each invocation's textual scope holds.
#[doc(hidden)]
pub const TEXTUAL_MACRO_SOURCES_SQL: &str = r#"
SELECT DISTINCT members.blob_id
FROM main.resolution_unit_summary_members AS target
  INDEXED BY resolution_unit_summary_members_blob
CROSS JOIN selected_rust_unit_summaries AS owner
  ON owner.summary_id=target.summary_id
CROSS JOIN selected_rust_unit_members AS members
  ON members.summary_id=owner.summary_id
WHERE target.blob_id=?1
"#;
const TEXTUAL_MACRO_INVOCATION_RANGES_SQL: &str = "SELECT selected.persisted_relative_path, invocation.start_byte, invocation.macro_name FROM source_rust_macro_invocations AS invocation CROSS JOIN temp.selected_resolution_mounts AS selected ON selected.blob_id=invocation.blob_id WHERE invocation.blob_id=?1 AND invocation.macro_name=?2 AND selected.storage_language='rust'";
// Seek distinct product digests on the target index, then probe selections by
// digest. Only selected products have their endpoint range read. Work grows
// with distinct retained digests and selected products/endpoints, not with the
// number of endpoints in an unselected product. This stays one streaming SQL
// statement so the normal read progress and cancellation machinery applies.
#[doc(hidden)]
pub const ROOT_REFERENCES_SQL: &str = r#"
WITH RECURSIVE products(digest) AS (
 SELECT (SELECT min(r.authority_digest)
         FROM main.rust_placement_root_routes r INDEXED BY rust_placement_root_routes_target
         WHERE r.target_unit_key=?1 AND r.target_module_path=?2 AND r.target_name=?3)
 UNION ALL
 SELECT (SELECT min(r.authority_digest)
         FROM main.rust_placement_root_routes r INDEXED BY rust_placement_root_routes_target
         WHERE r.target_unit_key=?1 AND r.target_module_path=?2 AND r.target_name=?3
          AND r.authority_digest>products.digest)
 FROM products WHERE digest IS NOT NULL
)
SELECT route.blob_id, route.reference_source_site
FROM products
CROSS JOIN temp.selected_rust_base_root_route_coverage AS coverage
 ON coverage.authority_digest=?4 AND coverage.derivation_identity=?5
CROSS JOIN main.rust_placement_root_route_selections AS selection
 INDEXED BY rust_placement_root_route_selections_digest
 ON selection.product_digest=products.digest AND selection.workspace_id=coverage.workspace_id
 AND selection.lang='rust' AND selection.generation=coverage.generation
 AND selection.valid_from<=coverage.revision
 AND (selection.valid_until IS NULL OR coverage.revision<selection.valid_until)
CROSS JOIN main.rust_placement_root_routes AS route INDEXED BY rust_placement_root_routes_target
 ON route.target_unit_key=?1 AND route.target_module_path=?2 AND route.target_name=?3
 AND route.authority_digest=selection.product_digest AND route.summary_id=selection.summary_id
 AND route.rel_path=selection.rel_path AND route.blob_id=selection.blob_id
CROSS JOIN temp.selected_rust_unit_summaries AS owner
 ON owner.summary_id=selection.summary_id AND owner.unit_key=selection.unit_key
CROSS JOIN main.rust_placement_root_route_seals AS seal
 ON seal.summary_id=selection.summary_id AND seal.rel_path=selection.rel_path
 AND seal.blob_id=selection.blob_id AND seal.authority_digest=selection.product_digest
 AND seal.derivation_identity=?5
CROSS JOIN main.resolution_unit_summary_members AS member
 ON member.summary_id=route.summary_id AND member.member_ordinal=route.member_ordinal
 AND member.rel_path=route.rel_path
WHERE products.digest IS NOT NULL
 AND EXISTS(SELECT 1 FROM temp.selected_resolution_mounts AS mount
   INDEXED BY selected_resolution_mounts_blob_ordinal
   WHERE mount.blob_id=route.blob_id AND mount.storage_language='rust'
     AND mount.persisted_relative_path=route.rel_path)
"#;
fn read_root_references(
    conn: &rusqlite::Connection,
    key: &[u8],
    module: &str,
    spelling: &str,
    authority: &[u8; 32],
    derivation: &[u8; 32],
    cancellation: &CancellationToken,
) -> Result<Option<Vec<(i64, u32)>>> {
    super::super::resolution::read_resolution_statement(conn, cancellation, |conn| {
        let mut query = conn.prepare_cached(ROOT_REFERENCES_SQL)?;
        let rows = query
            .query_map(
                params![key, module, spelling, authority, derivation],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, u32>(1)?)),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(rows))
    })
}

/// Which selected Rust blobs carry a reference that looks one shared identity
/// up. This is the tier-1 discovery half of every cross-blob reverse question:
/// the blobs it names then answer from their own interiors.
///
/// The caller holds the interned id a shared `SemanticId` carries, which is
/// what the rows hold, so the discovery is one covering seek on the integer
/// and `resolution_identities` is not joined at all.
pub(crate) const REFERENCE_LOOKUP_BLOBS_SQL: &str = "SELECT DISTINCT names.blob_id FROM resolution_reference_lookup_identities AS names INDEXED BY resolution_reference_lookup_identities_identity WHERE names.identity_id=?1 AND EXISTS(SELECT 1 FROM temp.selected_resolution_mounts AS selected INDEXED BY selected_resolution_mounts_blob_ordinal WHERE selected.blob_id=names.blob_id AND selected.storage_language='rust')";
pub(crate) const LOCATORS_SQL: &str = "SELECT mounts.persisted_relative_path FROM temp.selected_resolution_mounts AS mounts INDEXED BY selected_resolution_mounts_blob_ordinal WHERE mounts.blob_id = ?1 AND mounts.storage_language = 'rust'";

/// A target's candidate gap sites, one row per (host, blob, site), kept for the
/// two gap queries the target is asked. A reverse operation creates the table
/// when it starts, and a target deletes its own rows when it is done. The
/// forward point path never opens the table, so its pinned statement counts do
/// not include it.
#[doc(hidden)]
pub const GAP_CANDIDATE_SITES_SCHEMA_SQL: &str =
    "CREATE TEMP TABLE IF NOT EXISTS selected_rust_reverse_gap_sites(
  target_key INTEGER NOT NULL,
  host       INTEGER NOT NULL,
  blob_id    INTEGER NOT NULL,
  site       INTEGER NOT NULL,
  PRIMARY KEY(target_key, host, blob_id, site)
) WITHOUT ROWID, STRICT;";

pub(crate) const GAP_CANDIDATE_SITES_SQL: &str =
    include_str!("rust_reverse_gap_candidate_sites.sql");

const RELEASE_GAP_CANDIDATE_SITES_SQL: &str =
    "DELETE FROM temp.selected_rust_reverse_gap_sites WHERE target_key=?1";

/// Whatever an exit between a target's two gap queries left behind.
const CLEAR_GAP_CANDIDATE_SITES_SQL: &str = "DELETE FROM temp.selected_rust_reverse_gap_sites";

const TARGET_SCOPED_REFERENCE_INVENTORY_GAPS_SQL: &str =
    include_str!("rust_reverse_gap_candidates.sql");

fn target_scoped_reference_inventory_gap_predicates_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let sql = TARGET_SCOPED_REFERENCE_INVENTORY_GAPS_SQL.replace(
            "{effective_gap_remains}",
            super::super::resolution_stage::frontier_completion::effective_gap_remains_sql(),
        );
        sql.replace(":qualified_origin", "?3")
            .replace(":local_base", "?4")
    })
}

pub(crate) fn target_scoped_reference_inventory_gaps_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        target_scoped_reference_inventory_gap_predicates_sql().replace(
            "{projection}",
            r#"-- A qualified placeholder can nominate its authored reference even when the
-- route index cannot lower that path. Other gap origins remain obligations:
-- binder, macro/item and enumeration sites are not point-confirmation requests.
SELECT DISTINCT gap.reason_key,gap.host,
       CASE WHEN gap.origin=?3 AND EXISTS (
         SELECT 1 FROM main.resolution_sites AS reference_site
         WHERE reference_site.blob_id=gap.blob_id
           AND reference_site.site=gap.source_site
           AND reference_site.role=0
       ) THEN gap.source_site END AS source_site,
       gap.source_site,
       gap.origin
FROM effective_gaps AS gap"#,
        )
    })
}

/// Qualified routes and exact callee applicability gaps nominate point requests.
/// Require primary source and exact argument eligibility for callee placeholders:
/// transcribers and incomplete argument lists are not exact authored calls.
/// Declaration, argument-inventory and broad source gaps remain obligations.
/// Keep the certificate's exclusions, but neither decode its reasons nor run
/// macro reason filtering: the full helper appends locators before that filter.
pub(crate) fn initial_reference_inventory_gap_locators_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        target_scoped_reference_inventory_gap_predicates_sql()
            .replace(
                "{projection}",
                "SELECT DISTINCT gap.host,gap.source_site
                 FROM effective_gaps AS gap
                 WHERE EXISTS (
                   SELECT 1 FROM main.resolution_sites AS reference_site
                   WHERE reference_site.blob_id=gap.blob_id
                     AND reference_site.site=gap.source_site
                     AND reference_site.role=0
                     AND (
                       gap.origin=?3 OR (
                         gap.origin=?10
                         AND reference_site.site_kind IN (?13,?7)
                         AND EXISTS (
                           SELECT 1 FROM main.resolution_semantic_sites AS reference
                           JOIN main.resolution_call_obligations AS obligation
                             ON obligation.blob_id=reference.blob_id
                            AND obligation.callee_reference=reference.semantic_key
                           JOIN main.resolution_rust_reference_contexts AS context
                             ON context.blob_id=reference.blob_id
                            AND context.semantic_key=reference.semantic_key
                           JOIN main.source_occurrence_arenas AS arena
                             ON arena.blob_id=reference.blob_id
                           WHERE reference.blob_id=gap.blob_id
                             AND reference.source_site=gap.source_site
                             AND reference.semantic_role='reference'
                             AND json_extract(arena.spans,'$[' || context.source_occurrence || '][4]')=?12
                             AND EXISTS (
                               SELECT 1 FROM json_each(obligation.eligible_rules) AS rule
                               WHERE rule.value=?11
                             )
                         )
                         AND EXISTS (
                           SELECT 1 FROM main.resolution_gaps AS applicability
                             INDEXED BY resolution_gaps_reason_covers
                           WHERE applicability.blob_id=gap.blob_id
                             AND applicability.reason=gap.reason_key-(?4+(gap.host<<32))
                             AND applicability.covers=4
                         )
                       )
                     )
                 )",
            )
    })
}

/// A target's candidate gap sites. The rows live in
/// `temp.selected_rust_reverse_gap_sites`; this holds the key that names them
/// and the target names both gap queries bind.
struct GapCandidateSites {
    key: i64,
    names_json: String,
    /// The request admits no fragment, so there is no inventory to enumerate
    /// and no row was written.
    admits_nothing: bool,
}

/// Enumerate the sites a target's gap queries examine, once. They depend only
/// on the target and the request's admission, not on the references that
/// confirmation later accounts for, and the gap query is asked twice per
/// target. The caller releases them when the target is done.
pub(crate) const GAP_CANDIDATE_REASONS_SQL: &str = "
SELECT DISTINCT candidate.host, reason.reason, reason.origin
FROM temp.selected_rust_reverse_gap_sites AS candidate
CROSS JOIN main.resolution_gap_reasons AS reason
  INDEXED BY resolution_gap_reasons_site
  ON reason.blob_id=candidate.blob_id AND reason.site=candidate.site
WHERE candidate.target_key=?1
  AND (reason.origin IN (?2, ?3, ?4) OR EXISTS (
    SELECT 1 FROM main.source_rust_macro_inputs AS input
      INDEXED BY source_rust_macro_inputs_conditional_frontier
    WHERE input.blob_id=reason.blob_id AND input.native_gap_site=reason.site
      AND input.cfg_condition<>'always' AND input.native_gap_site IS NOT NULL
  ))";

/// Reverse reads consult reason closure before any forward lookup has run.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn decide_gap_candidate_helpers(
    selected: &SelectedResolutionOperation<'_, '_>,
    sites: &GapCandidateSites,
    target: &CodeUnit,
    cancellation: &CancellationToken,
) -> Result<Option<String>> {
    use crate::analyzer::resolution::LoweringGapOrigin;
    use brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOriginKind;
    let origin = |kind| gap_origin_code(LoweringGapOrigin::from_kind(kind));
    let placement_origin = origin(ResolutionGapOriginKind::UnsupportedPlacementBoundary);
    let inventory = &selected.ready.inventory;
    if cancellation.is_cancelled() || inventory.selected_read_cancellation().is_cancelled() {
        return Ok(None);
    }
    let connection = inventory.connection();
    let Some(rows) = crate::analyzer::store::resolution::read_resolution_statement(
        connection,
        cancellation,
        |connection| {
            let rows = connection
                .prepare_cached(GAP_CANDIDATE_REASONS_SQL)?
                .query_map(
                    params![
                        sites.key,
                        origin(ResolutionGapOriginKind::UnsupportedScopeOrBinder),
                        origin(ResolutionGapOriginKind::GeneratedItemSurface),
                        placement_origin
                    ],
                    |row| {
                        Ok((
                            row.get::<_, u32>(0)?,
                            row.get::<_, u32>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Some(rows))
        },
    )?
    else {
        return Ok(None);
    };
    if cancellation.is_cancelled() || inventory.selected_read_cancellation().is_cancelled() {
        return Ok(None);
    }
    let Some(()) = crate::analyzer::store::resolution::read_resolution_statement(
        connection,
        cancellation,
        |_| {
            Ok(inventory
                .decide_derive_helpers_of_semantics(
                    rows.iter()
                        .map(|&(host, reason, _)| SemanticId::local(host, reason)),
                    cancellation,
                )?
                .then_some(()))
        },
    )?
    else {
        return Ok(None);
    };
    let mounts = rows
        .into_iter()
        .filter_map(|(host, _, origin)| (origin == placement_origin).then_some(host));
    // Keep this exhaustive: each new target kind needs an explicit namespace
    // decision before it can consume a non-Macro placement proof (#15855).
    match target.kind() {
        brokk_bifrost_core::analyzer::model::CodeUnitType::Class
        | brokk_bifrost_core::analyzer::model::CodeUnitType::Module
        | brokk_bifrost_core::analyzer::model::CodeUnitType::Function
        | brokk_bifrost_core::analyzer::model::CodeUnitType::Field => {}
        brokk_bifrost_core::analyzer::model::CodeUnitType::Macro
        | brokk_bifrost_core::analyzer::model::CodeUnitType::FileScope => {
            return Ok(Some("[]".to_owned()));
        }
    }
    let Some(proofs) = selected
        .ready
        .inventory
        .active_placed_module_boundaries_of_mounts(mounts, cancellation)?
    else {
        return Ok(None);
    };
    let keys = proofs
        .into_iter()
        .map(|proof| {
            crate::analyzer::store::resolution_stage::codec::encode_semantic(SemanticId::local(
                proof.mount,
                proof.reason,
            ))
        })
        .collect::<Vec<_>>();
    Ok(Some(
        serde_json::to_string(&keys).expect("non-macro placement reasons serialize"),
    ))
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn materialize_gap_candidate_sites(
    selected: &SelectedResolutionOperation<'_, '_>,
    definition: SemanticId,
    target: &CodeUnit,
    target_names: &[(i64, String, String)],
    inventory_fragments: &[u32],
    admitted: bool,
    cancellation: &CancellationToken,
) -> Result<GapCandidateSites> {
    // A definition is unique to its target within the operation, so it names
    // the target's rows.
    let key = crate::analyzer::store::resolution_stage::codec::encode_semantic(definition);
    if admitted && inventory_fragments.is_empty() {
        return Ok(GapCandidateSites {
            key,
            names_json: String::new(),
            admits_nothing: true,
        });
    }

    let namespaces: &[&str] = match target.kind() {
        brokk_bifrost_core::analyzer::model::CodeUnitType::Class
        | brokk_bifrost_core::analyzer::model::CodeUnitType::Module => &["type"],
        brokk_bifrost_core::analyzer::model::CodeUnitType::Function => &["callable"],
        brokk_bifrost_core::analyzer::model::CodeUnitType::Field => &["value", "constant"],
        brokk_bifrost_core::analyzer::model::CodeUnitType::Macro => &["macro"],
        brokk_bifrost_core::analyzer::model::CodeUnitType::FileScope => &[
            "type",
            "value",
            "callable",
            "constructor",
            "macro",
            "constant",
        ],
    };
    // Associated-method candidates are keyed by the method spelling. The
    // reverse locator set also carries owner type aliases so it can find
    // routed files, but those names cannot make a different method a
    // candidate for this answer (for example, `Tensor::from_slice` is not a
    // possible `Tensor::from_shape` reference).
    let mut names = namespaces
        .iter()
        .map(|namespace| serde_json::json!([target.identifier(), namespace]))
        .chain(
            target
                .owner_is_type_scope()
                .then(|| serde_json::json!([target.identifier(), "type"])),
        )
        .chain(
            (target.kind() == brokk_bifrost_core::analyzer::model::CodeUnitType::Class)
                .then(|| serde_json::json!(["Self", "type"])),
        )
        .collect::<Vec<_>>();
    if !target.owner_is_type_scope() {
        names.extend(
            target_names
                .iter()
                .flat_map(|(crate_summary, module, name)| {
                    namespaces.iter().map(move |namespace| {
                        serde_json::json!([name, namespace, crate_summary, module])
                    })
                }),
        );
    }
    names.sort_by_key(|name| name.to_string());
    names.dedup();
    let names_json = serde_json::to_string(&names).expect("target name keys serialize as JSON");
    let fragments_json = serde_json::to_string(inventory_fragments)
        .expect("target inventory fragments serialize as JSON");
    let member_reference = site_kind_code(ResolutionSiteKind::MemberReference);
    let callable_reference = site_kind_code(ResolutionSiteKind::CallableReference);
    let connection = selected.ready.inventory.connection();
    let result = super::super::resolution::with_resolution_read_progress_handler(
        connection,
        cancellation,
        |_| {
            // The retained selection survives only while every write to its
            // connection is accounted, so the target's rows are an owned write.
            selected
                .ready
                .inventory
                .with_owned_gap_candidate_write(|connection| {
                    // Rows left by an earlier execution for this target must not mix
                    // with this one.
                    connection
                        .prepare_cached(RELEASE_GAP_CANDIDATE_SITES_SQL)?
                        .execute([key])?;
                    connection
                        .prepare_cached(GAP_CANDIDATE_SITES_SQL)?
                        .execute(params![
                            definition.ordinal().map(i64::from),
                            names_json,
                            admitted,
                            fragments_json,
                            member_reference,
                            target.owner_is_type_scope(),
                            callable_reference,
                            gap_origin_code(
                                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                    ResolutionGapKind::MacroArgument,
                                )
                            ),
                            gap_origin_code(
                                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                    ResolutionGapKind::UnexpandedItemMacro,
                                )
                            ),
                            gap_origin_code(
                                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                    ResolutionGapKind::UnexpandedImplMacro,
                                )
                            ),
                            gap_origin_code(
                                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                    ResolutionGapKind::UnsupportedScopeOrBinder,
                                )
                            ),
                            gap_origin_code(
                                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                    ResolutionGapKind::UnsupportedExpression,
                                )
                            ),
                            key,
                            gap_origin_code(
                                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                    ResolutionGapKind::MalformedSyntax,
                                )
                            ),
                        ])?;
                    Ok(())
                })
        },
    );
    match result {
        // The query was cancelled; the caller sees the cancellation and
        // discards whatever the gap queries read from the partial rows.
        Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {}
        Err(error) => return Err(error),
        Ok(()) => {}
    }
    Ok(GapCandidateSites {
        key,
        names_json,
        admits_nothing: false,
    })
}

/// Delete a target's candidate gap sites.
fn release_gap_candidate_sites(
    selected: &SelectedResolutionOperation<'_, '_>,
    sites: GapCandidateSites,
) -> Result<()> {
    if !sites.admits_nothing {
        selected
            .ready
            .inventory
            .with_owned_gap_candidate_write(|connection| {
                connection
                    .prepare_cached(RELEASE_GAP_CANDIDATE_SITES_SQL)?
                    .execute([sites.key])?;
                Ok(())
            })?;
    }
    Ok(())
}

/// Built-in macros whose expansion cannot invent an identifier. Their input
/// is already name-checked, so a frontier that does not spell a target name
/// cannot become a reference to it. This is the subset of the built-in list in
/// `rust_crate_item_macro_decisions.sql` whose expansion cannot capture an
/// identifier from a format string or included file.
const NON_SYNTHESIZING_BUILTIN_MACROS: &[&str] = &[
    "asm",
    "cfg",
    "column",
    "compile_error",
    "concat",
    "concat_bytes",
    "env",
    "file",
    "global_asm",
    "include_bytes",
    "include_str",
    "line",
    "log_syntax",
    "matches",
    "module_path",
    "naked_asm",
    "offset_of",
    "option_env",
    "stringify",
    "thread_local",
    "trace_macros",
    "vec",
];

/// Whether an unexpanded macro frontier is proven unable to synthesize any
/// name in the target's closure. A known local `macro_rules!` definition
/// bounds the names its transcriber can write; its input tokens bound the
/// names a metavariable can replay.
///
/// An expression-position macro that is not a known identifier synthesizer is
/// bounded by its input: an input identifier, a format-string capture, or a
/// nested macro that produces one of those. For a definitionless external
/// macro that bound is an accepted residual under #5205, not a claim that the
/// expansion receives no name it was not handed; under mixed-site hygiene that
/// claim is false (#16588). Reviewed emitted-name records (#16117) replace the
/// residual, and the census route below uses them where a reviewed record
/// exists. A `mod` in the input can mount a file whose names the input never
/// spells, so it stays open. Item and attribute position macros stay open
/// because their expansion can introduce items of its own. Identifier-
/// synthesizing macros and a target name present in the input or transcriber
/// remain open.
// This memo is owned by one pinned read only. Its rows depend on every selected
// mount, so it must never be retained in a selected-read receipt or across
// snapshots.
struct MacroDefinitionReadCache {
    rows: HashMap<String, Vec<(i64, i64)>>,
    bytes: usize,
    limit: usize,
}

impl MacroDefinitionReadCache {
    fn new(limit: usize) -> Self {
        Self {
            rows: HashMap::default(),
            bytes: 0,
            limit,
        }
    }

    fn read(
        &mut self,
        connection: &rusqlite::Connection,
        terminal: &str,
    ) -> Result<Vec<(i64, i64)>> {
        if let Some(rows) = self.rows.get(terminal) {
            return Ok(rows.clone());
        }
        let mut statement = connection.prepare_cached(MACRO_FRONTIER_NAMED_DEFINITIONS_SQL)?;
        let rows = statement
            .query_map([terminal], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<(i64, i64)>>>()?;
        let bytes = std::mem::size_of::<(String, Vec<(i64, i64)>)>()
            .saturating_add(terminal.len())
            .saturating_add(
                rows.capacity()
                    .saturating_mul(std::mem::size_of::<(i64, i64)>()),
            )
            .saturating_add(64);
        if bytes <= self.limit.saturating_sub(self.bytes) {
            self.rows.insert(terminal.to_owned(), rows.clone());
            self.bytes += bytes;
        }
        Ok(rows)
    }
}

fn macro_frontier_cannot_name_target(
    connection: &rusqlite::Connection,
    definitions_cache: &mut MacroDefinitionReadCache,
    host: u32,
    source_site: u32,
    origin: i64,
    target_names_json: &str,
) -> Result<bool> {
    let expression_origin =
        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            ResolutionGapKind::UnsupportedExpression,
        ));
    let macro_origins = [
        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            ResolutionGapKind::MacroArgument,
        )),
        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            ResolutionGapKind::UnexpandedItemMacro,
        )),
        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            ResolutionGapKind::UnexpandedImplMacro,
        )),
        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            ResolutionGapKind::UnsupportedScopeOrBinder,
        )),
        expression_origin,
    ];
    if !macro_origins.contains(&origin) {
        return Ok(false);
    }
    let blob_id = connection
        .prepare_cached(
            "SELECT blob_id
             FROM temp.selected_resolution_mounts
             WHERE mount_ordinal=?1",
        )?
        .query_row([i64::from(host)], |row| row.get::<_, i64>(0))?;
    let Some((invocation, input_start, input_source, input_macro_name)) = connection
        .prepare_cached(
            "SELECT invocation_occurrence_id,start_byte,source,macro_name
             FROM source_rust_macro_inputs
             WHERE blob_id=?1 AND native_gap_site=?2",
        )?
        .query_row(params![blob_id, source_site], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .optional()?
    else {
        return Ok(false);
    };
    // Rows published before migration 0191 have no macro name of their own.
    // The item-macro table still names any unqualified invocation it owns.
    let macro_name = match input_macro_name {
        Some(name) => name,
        None => {
            let Some(name) = connection
                .prepare_cached(
                    "SELECT macro_name
                     FROM source_rust_macro_invocations
                     WHERE blob_id=?1 AND occurrence_id=?2",
                )?
                .query_row(params![blob_id, invocation], |row| row.get::<_, String>(0))
                .optional()?
            else {
                return Ok(false);
            };
            name
        }
    };
    let terminal = macro_name.rsplit("::").next().unwrap_or(&macro_name);
    if macro_import_synthesizes_identifiers(connection, blob_id, terminal)? {
        return Ok(false);
    }
    // The gap origin says how lowering classified the boundary, not where the
    // invocation sits. An expression-position invocation is bounded by its
    // input. An item-position invocation is bounded only when its written
    // path is qualified: an unqualified definitionless item macro may be a
    // textual-scope `macro_rules!` this store could not name, and an
    // unparseable input group there leaves reference enumeration open
    // (#5517). Treating a qualified definitionless macro as one that cannot
    // write a call-site binding is an accepted residual under #5205, not a
    // fact about macro expansion: under mixed-site hygiene an expansion can
    // name call-site bindings it was never handed (#16588). #16117 replaces
    // that residual with reviewed emitted-name records, and the reviewed
    // census route below already states them for proptest. An unqualified
    // name is that qualified path when it is proven to resolve to one named
    // import: no textual-scope macro can stand between them (#6140).
    let expression_position: Option<i64> = connection
        .prepare_cached(
            "SELECT source_position
             FROM source_rust_item_macro_expansions
             WHERE blob_id=?1 AND invocation_occurrence_id=?2",
        )?
        .query_row(params![blob_id, invocation], |row| {
            row.get::<_, Option<i64>>(0)
        })
        .optional()?
        .flatten();
    use crate::analyzer::store::source_facts::rust_items::{
        RUST_MACRO_CONTEXTS_VERSION, RUST_MACRO_FACTS_VERSION,
    };
    let all_target_names = serde_json::from_str::<Vec<Vec<serde_json::Value>>>(target_names_json)
        .expect("target names JSON")
        .into_iter()
        .filter_map(|entry| {
            entry
                .first()
                .and_then(|name| name.as_str())
                .map(str::to_owned)
        })
        .filter(|name| *name != "*")
        .collect::<std::collections::BTreeSet<_>>();
    let non_self_names = all_target_names
        .iter()
        .filter(|name| name.as_str() != "Self")
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let non_self_names_json =
        serde_json::to_string(&non_self_names).expect("target names serialize");
    let self_is_target = connection
        .prepare_cached(
            "SELECT EXISTS (
               SELECT 1
               FROM source_rust_impl_items AS impl
               JOIN source_rust_types AS typ
                 ON typ.blob_id=impl.blob_id
                AND typ.occurrence_id=impl.target_type_occurrence_id
               JOIN source_rust_type_segments AS segment
                 ON segment.blob_id=typ.blob_id
                AND segment.type_occurrence_id=typ.occurrence_id
               WHERE impl.blob_id=?1
                 AND ?2>=impl.body_start_byte
                 AND ?2<impl.body_end_byte
                 AND segment.name IN (SELECT value FROM json_each(?3))
                 AND segment.ordinal=(
                   SELECT max(terminal.ordinal)
                   FROM source_rust_type_segments AS terminal
                   WHERE terminal.blob_id=segment.blob_id
                     AND terminal.type_occurrence_id=segment.type_occurrence_id
                 )
             )",
        )?
        .query_row(params![blob_id, input_start, non_self_names_json], |row| {
            row.get::<_, bool>(0)
        })?;
    let target_names = if self_is_target {
        all_target_names
    } else {
        non_self_names
    };
    let mut input_names = std::collections::BTreeSet::new();
    let mut literal_texts = Vec::new();
    let mut nested_name_producer = false;
    let mut mounts_module = false;
    let mut nested_decisions = std::collections::HashMap::new();
    let mut tokens = Vec::new();
    {
        let mut statement = connection.prepare_cached(
            "SELECT syntax_kind,start_byte,end_byte,parent_ordinal,ordinal
             FROM source_rust_macro_input_tokens
             WHERE blob_id=?1 AND invocation_occurrence_id=?2
             ORDER BY ordinal",
        )?;
        let mut rows = statement.query(params![blob_id, invocation])?;
        while let Some(token) = rows.next()? {
            let syntax_kind: String = token.get(0)?;
            let start: i64 = token.get(1)?;
            let end: i64 = token.get(2)?;
            let parent: Option<i64> = token.get(3)?;
            let ordinal: i64 = token.get(4)?;
            let (Ok(start), Ok(end), Ok(ordinal)) = (
                usize::try_from(start - input_start),
                usize::try_from(end - input_start),
                u32::try_from(ordinal),
            ) else {
                continue;
            };
            tokens.push((
                syntax_kind,
                start,
                end,
                parent.and_then(|parent| u32::try_from(parent).ok()),
                ordinal,
            ));
        }
    }
    let comment_tokens = macro_input_comment_mask(&tokens, &input_source);
    // Parent links name stored ordinals, never vector positions. Index the
    // children by their stored parent ordinal so comments and any other
    // intervening rows cannot shift the association.
    let mut children_by_parent = std::collections::HashMap::<Option<u32>, Vec<usize>>::new();
    for (position, token) in tokens.iter().enumerate() {
        children_by_parent
            .entry(token.3)
            .or_default()
            .push(position);
    }
    let mut previous_token: Option<(String, usize, usize)> = None;
    // Whether the token before `previous_token` is the `$` of a metavariable.
    let mut previous_is_dollar_named = false;
    for (index, (syntax_kind, start, end, _, _)) in tokens.iter().enumerate() {
        // A comment is a token but not a syntax node: it must not replace the
        // previous token or the dollar-metavariable state.
        if comment_tokens[index] {
            continue;
        }
        let (start, end) = (*start, *end);
        if syntax_kind == "!" {
            match previous_token.as_ref() {
                // A token tree outside a `macro_rules!` body spells a
                // metavariable as `$` followed by an identifier.
                Some((kind, _, _)) if kind == "metavariable" || previous_is_dollar_named => {
                    nested_name_producer = true
                }
                Some((kind, start, end))
                    if matches!(
                        kind.as_str(),
                        "identifier" | "type_identifier" | "field_identifier"
                    ) =>
                {
                    let terminal = input_source
                        .get(*start..*end)
                        .map(|spelling| {
                            brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                                spelling,
                            )
                        })
                        .unwrap_or_default();
                    let can_produce = match nested_decisions.get(terminal) {
                        Some(&decision) => decision,
                        None => {
                            let decision =
                                nested_macro_can_produce_a_name(connection, blob_id, terminal)?;
                            nested_decisions.insert(terminal, decision);
                            decision
                        }
                    };
                    if can_produce {
                        nested_name_producer = true;
                    }
                }
                // Any other `!` is the prefix operator (or the never
                // type): a macro bang follows the identifier that names the
                // macro.
                Some(_) | None => {}
            }
        }
        let Some(spelling) = input_source.get(start..end) else {
            continue;
        };
        match syntax_kind.as_str() {
            "identifier" | "type_identifier" | "field_identifier" | "primitive_type" => {
                input_names.insert(
                    brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                        spelling,
                    )
                    .to_owned(),
                );
            }
            "string_literal" | "raw_string_literal" => literal_texts.push(spelling),
            "mod" => mounts_module = true,
            _ => {}
        }
        previous_is_dollar_named = syntax_kind == "identifier"
            && previous_token
                .as_ref()
                .is_some_and(|(kind, _, _)| kind == "$");
        previous_token = Some((syntax_kind.clone(), start, end));
    }
    // Attributes inside the input are token-level constructs the invoked
    // macro may copy onto what it expands (proptest copies every fn arm's
    // attributes). Read them from the published token tree, never by scanning
    // source text: each `#` is a token, its optional `!` makes it inner, and
    // the bracket token tree's direct children spell the path. Comments are
    // tokens too, so they are skipped between `#`, `!`, and the group. A `#`
    // this code cannot classify keeps the frontier open.
    let mut input_attributes = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index].0 != "#" || comment_tokens[index] {
            index += 1;
            continue;
        }
        let mut next = index + 1;
        while next < tokens.len() && comment_tokens[next] {
            next += 1;
        }
        let inner = tokens.get(next).is_some_and(|token| token.0 == "!");
        if inner {
            next += 1;
            while next < tokens.len() && comment_tokens[next] {
                next += 1;
            }
        }
        let Some((group_kind, group_start, group_end, _, group_ordinal)) = tokens.get(next) else {
            return Ok(false);
        };
        if group_kind != "token_tree" {
            return Ok(false);
        }
        let Some(spelling) = input_source.get(*group_start..*group_end) else {
            return Ok(false);
        };
        if !spelling.starts_with('[') {
            return Ok(false);
        }
        let mut segments = Vec::new();
        let mut scoped = false;
        let mut expecting_segment = true;
        let mut path_ok = true;
        let Some(children) = children_by_parent.get(&Some(*group_ordinal)) else {
            return Ok(false);
        };
        for &child in children {
            let (child_kind, child_start, child_end, _, _) = &tokens[child];
            if comment_tokens[child] {
                continue;
            }
            match child_kind.as_str() {
                "identifier" | "type_identifier" | "field_identifier" if expecting_segment => {
                    let Some(spelling) = input_source.get(*child_start..*child_end) else {
                        path_ok = false;
                        break;
                    };
                    segments.push(
                        brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                            spelling,
                        )
                        .to_owned(),
                    );
                    expecting_segment = false;
                }
                "::" if !expecting_segment && !segments.is_empty() => {
                    scoped = true;
                    expecting_segment = true;
                }
                "[" => {}
                // The path ends at the first argument group, `= value` or
                // the closing bracket.
                _ => break,
            }
        }
        if !path_ok || segments.is_empty() || expecting_segment {
            return Ok(false);
        }
        if scoped {
            return Ok(false);
        }
        let path = segments[0].clone();
        let inert_builtin = brokk_bifrost_rust::item_free::rust_builtin_attribute_effects(&path)
            .is_some_and(|effects| !effects.rewrites_tokens);
        input_attributes.push(MacroInputAttribute {
            path,
            inner,
            inert_builtin,
        });
        index = next + 1;
    }
    if target_names
        .iter()
        .any(|target| input_names.contains(target))
    {
        return Ok(false);
    }
    // A same-named selected definition can only veto. Nothing here proves
    // that the invocation resolves to it (#22998), so the definitionless
    // proofs below decide, and only while no namesake, whichever binding
    // wins, can write a target name. This holds for qualified paths too.
    let namesakes = definitions_cache.read(connection, terminal)?;
    for &(blob, declaration) in &namesakes {
        if !macro_definition_cannot_name_target(connection, blob, declaration, &target_names)? {
            return Ok(false);
        }
    }
    // An expression macro can only reach a name it was given. A format
    // capture is text rather than an identifier token, so the literal's
    // decoded value decides whether it spells a target. An escape form this
    // decoder rejects keeps the frontier open.
    let literal_names_target = literal_texts.iter().any(|text| {
        rust_string_literal_value(text).is_none_or(|value| {
            target_names
                .iter()
                .any(|target| value.contains(target.as_str()))
        })
    });

    // An expression-position invocation is bounded by its input and does
    // not consume the textual witness at all (#5517), so the recursive
    // closure query is not run for it. That bound assumes no selected
    // workspace macro supplies the call: with a namesake, only a path-proven
    // route below may close the frontier.
    if namesakes.is_empty() && origin == expression_origin && expression_position == Some(2) {
        return Ok(!(nested_name_producer || literal_names_target || mounts_module));
    }
    // A reviewed census macro resolves unqualified names at the call site,
    // so every such name is the same textual-scope hazard the invocation
    // name is. The witness resolves the whole set once and both routes
    // read it. Only routes that consume the witness reach this point.
    let resolve_macro_names_json = macro_frontier_resolve_macro_names_json(terminal);
    let macro_closure = if macro_name.contains("::") {
        Vec::new()
    } else {
        // The caller only closes a frontier after establishing the
        // non-expanded modular binding that justifies discharging
        // macro-expanded hazards, so the witness is taken in that mode and
        // each route checks its own binding below.
        macro_textual_closure_rows(
            connection,
            blob_id,
            invocation,
            &macro_name,
            host,
            RUST_MACRO_FACTS_VERSION,
            RUST_MACRO_CONTEXTS_VERSION,
            &resolve_macro_names_json,
            true,
        )?
    };
    // The #6140 named-import route needs an authored (non-expanded) named
    // import of the invocation name; `named_import_primary` states that.
    let mut named_import_route = !macro_closure.is_empty();
    for row in &macro_closure {
        if !row.named_import_closed
            || !import_declaration_is_primary(connection, blob_id, row.named_import_declaration)?
        {
            named_import_route = false;
            break;
        }
    }
    if named_import_route {
        let (call_site_macros, _) = reviewed_macro_call_site_names();
        let include_test = input_attributes.iter().any(|attribute| {
            attribute.path == "test" && !attribute.inner && !attribute.inert_builtin
        });
        for row in &macro_closure {
            let mut authored_names = vec![terminal];
            authored_names.extend(call_site_macros.iter().copied());
            if include_test {
                authored_names.push("test");
            }
            if crate_authored_macro_definition_hazard(connection, row.summary_id, &authored_names)?
            {
                named_import_route = false;
                break;
            }
        }
    }
    let bounds_by_input =
        origin == expression_origin && (macro_name.contains("::") || named_import_route);
    if bounds_by_input {
        return Ok(!(nested_name_producer || literal_names_target || mounts_module));
    }
    // The reviewed census and the built-in allowlist each assume what the
    // name binds. A selected namesake can shadow either one, and nothing here
    // proves which binding wins.
    if !namesakes.is_empty() {
        return Ok(false);
    }
    if !nested_name_producer
        && !literal_names_target
        && !mounts_module
        && reviewed_external_macro_cannot_name_target(
            connection,
            blob_id,
            invocation,
            &macro_closure,
            terminal,
            &target_names,
            &input_attributes,
        )?
    {
        return Ok(true);
    }

    Ok(NON_SYNTHESIZING_BUILTIN_MACROS.contains(&terminal))
}

/// Whether every arm of one stored `macro_rules!` definition has known
/// transcriber identifiers that spell no target name and no identifier
/// synthesizer. A definition without arms is unknown and fails.
fn macro_definition_cannot_name_target(
    connection: &rusqlite::Connection,
    definition_blob: i64,
    declaration_id: i64,
    target_names: &std::collections::BTreeSet<String>,
) -> Result<bool> {
    let mut saw_arm = false;
    let mut statement = connection.prepare_cached(
        "SELECT transcriber_identifiers
             FROM source_rust_macro_arms
             WHERE blob_id=?1 AND declaration_id=?2",
    )?;
    let mut rows = statement.query(params![definition_blob, declaration_id])?;
    while let Some(row) = rows.next()? {
        saw_arm = true;
        let Some(identifiers) =
            crate::analyzer::store::stored_json_column::<_, Option<String>>(row, 0)?
        else {
            return Ok(false);
        };
        let identifiers = decode_macro_transcriber_identifiers(&identifiers)?;
        if identifiers
            .iter()
            .any(|name| matches!(name.as_str(), "paste" | "concat_idents" | "format_ident"))
        {
            return Ok(false);
        }
        if identifiers
            .iter()
            .any(|name| target_names.contains(name.as_str()))
        {
            return Ok(false);
        }
    }

    Ok(saw_arm)
}

pub(super) fn decode_macro_transcriber_identifiers(encoded: &str) -> Result<Vec<String>> {
    serde_json::from_str(encoded).map_err(|error| StoreError::corrupt(error.to_string()))
}

/// Every definition of one macro name in the files this read selected. The
/// cache database also holds other workspaces and replaced file revisions,
/// which must not decide a frontier (#21220). The whole selection is read, not
/// the request's narrower mount scope: a macro can come from any member crate.
pub(crate) const MACRO_FRONTIER_NAMED_DEFINITIONS_SQL: &str = "\
SELECT definition.blob_id,definition.declaration_id
FROM rust_item_macros AS definition
WHERE definition.macro_name=?1
  AND EXISTS (
    SELECT 1 FROM temp.selected_resolution_mounts AS mount
    WHERE mount.blob_id=definition.blob_id)";
pub(crate) const MACRO_FRONTIER_BINDINGS_SQL: &str =
    include_str!("rust_reverse_macro_frontier_bindings.sql");
pub(crate) const MACRO_FRONTIER_DECLARATIONS_SQL: &str =
    include_str!("rust_reverse_macro_frontier_declarations.sql");
pub(crate) const MACRO_FRONTIER_DEPENDENCY_IDENTITY_SQL: &str =
    include_str!("rust_reverse_macro_dependency_identity.sql");
/// One named authored `macro_rules!` definition of this crate's member blobs.
/// Name lookup per resolved name; a macro-expanded definition (context
/// provenance not primary) is not authored and is not a hazard here.
pub(crate) const MACRO_FRONTIER_CRATE_NAMED_DEFINITION_SQL: &str = "\
SELECT EXISTS(
  SELECT 1
  FROM temp.selected_unit_member_blobs AS member
  CROSS JOIN main.source_rust_item_macros AS macro
    ON macro.blob_id=member.blob_id
  CROSS JOIN main.source_rust_macro_definitions AS definition
    ON definition.blob_id=macro.blob_id
   AND definition.declaration_id=macro.declaration_id
  LEFT JOIN main.source_rust_item_contexts AS context
    ON context.blob_id=definition.blob_id
   AND context.occurrence_id=definition.context_occurrence_id
  LEFT JOIN main.source_rust_declaration_properties AS property
    ON property.blob_id=definition.blob_id
   AND property.declaration_id=definition.declaration_id
  LEFT JOIN main.source_rust_item_contexts AS parent_context
    ON parent_context.blob_id=context.blob_id
   AND parent_context.occurrence_id=context.parent_occurrence_id
  WHERE member.summary_id=?1
    AND macro.macro_name=?2
    AND definition.is_macro_rules=1
    AND (context.provenance IS NULL OR context.provenance=0)
    -- A macro_rules lexically inside a function body, without an expanding
    -- attribute and without #[macro_export], is visible only inside that
    -- function; the chain check covers those invocations. The ancestor walk
    -- stops at the first file root, module, or module-owned declaration body,
    -- so module-level definitions (inline or out of line) stay hazards.
    AND NOT COALESCE(
      context.provenance=0
      AND EXISTS (
        WITH RECURSIVE definition_ancestors(
          occurrence_id, parent_occurrence_id, context_kind,
          owner_declaration_id, depth) AS (
          SELECT occurrence_id, parent_occurrence_id, context_kind,
                 owner_declaration_id, 0
          FROM main.source_rust_item_contexts
          WHERE blob_id=definition.blob_id
            AND occurrence_id=definition.context_occurrence_id
          UNION ALL
          SELECT ancestor.occurrence_id, ancestor.parent_occurrence_id,
                 ancestor.context_kind, ancestor.owner_declaration_id,
                 chain.depth+1
          FROM definition_ancestors AS chain
          CROSS JOIN main.source_rust_item_contexts AS ancestor
            ON ancestor.blob_id=definition.blob_id
           AND ancestor.occurrence_id=chain.parent_occurrence_id
          WHERE chain.depth<64
            AND NOT (
              chain.context_kind=4
              OR chain.context_kind IN (0, 1)
              OR (chain.context_kind=6
                  AND (chain.owner_declaration_id IS NULL
                       OR EXISTS (
                         SELECT 1
                         FROM main.source_rust_module_declarations AS module
                         WHERE module.blob_id=definition.blob_id
                           AND module.declaration_id=chain.owner_declaration_id)))
            )
        )
        SELECT 1 FROM definition_ancestors WHERE context_kind=4)
      AND property.macro_exported=0
      AND context.expanding_attribute_starts IS NOT NULL
      AND json_array_length(context.expanding_attribute_starts)=0
      AND parent_context.expanding_attribute_starts IS NOT NULL
      AND json_array_length(parent_context.expanding_attribute_starts)=0,
      0))";
/// One authored `macro_rules!` definition without a recorded name anywhere in
/// this crate's member blobs.
pub(crate) const MACRO_FRONTIER_CRATE_UNNAMED_DEFINITION_SQL: &str = "\
SELECT EXISTS(
  SELECT 1
  FROM temp.selected_unit_member_blobs AS member
  CROSS JOIN main.source_rust_macro_definitions AS definition
    ON definition.blob_id=member.blob_id
  LEFT JOIN main.source_rust_item_macros AS named
    ON named.blob_id=definition.blob_id
   AND named.declaration_id=definition.declaration_id
  LEFT JOIN main.source_rust_item_contexts AS context
    ON context.blob_id=definition.blob_id
   AND context.occurrence_id=definition.context_occurrence_id
  LEFT JOIN main.source_rust_declaration_properties AS property
    ON property.blob_id=definition.blob_id
   AND property.declaration_id=definition.declaration_id
  LEFT JOIN main.source_rust_item_contexts AS parent_context
    ON parent_context.blob_id=context.blob_id
   AND parent_context.occurrence_id=context.parent_occurrence_id
  WHERE member.summary_id=?1
    AND definition.is_macro_rules=1
    AND named.declaration_id IS NULL
    AND (context.provenance IS NULL OR context.provenance=0)
    -- Same function-body exclusion as the named lookup. NULL/exported/
    -- attributed/module-owned rows stay hazards.
    AND NOT COALESCE(
      context.provenance=0
      AND EXISTS (
        WITH RECURSIVE definition_ancestors(
          occurrence_id, parent_occurrence_id, context_kind,
          owner_declaration_id, depth) AS (
          SELECT occurrence_id, parent_occurrence_id, context_kind,
                 owner_declaration_id, 0
          FROM main.source_rust_item_contexts
          WHERE blob_id=definition.blob_id
            AND occurrence_id=definition.context_occurrence_id
          UNION ALL
          SELECT ancestor.occurrence_id, ancestor.parent_occurrence_id,
                 ancestor.context_kind, ancestor.owner_declaration_id,
                 chain.depth+1
          FROM definition_ancestors AS chain
          CROSS JOIN main.source_rust_item_contexts AS ancestor
            ON ancestor.blob_id=definition.blob_id
           AND ancestor.occurrence_id=chain.parent_occurrence_id
          WHERE chain.depth<64
            AND NOT (
              chain.context_kind=4
              OR chain.context_kind IN (0, 1)
              OR (chain.context_kind=6
                  AND (chain.owner_declaration_id IS NULL
                       OR EXISTS (
                         SELECT 1
                         FROM main.source_rust_module_declarations AS module
                         WHERE module.blob_id=definition.blob_id
                           AND module.declaration_id=chain.owner_declaration_id)))
            )
        )
        SELECT 1 FROM definition_ancestors WHERE context_kind=4)
      AND property.macro_exported=0
      AND context.expanding_attribute_starts IS NOT NULL
      AND json_array_length(context.expanding_attribute_starts)=0
      AND parent_context.expanding_attribute_starts IS NOT NULL
      AND json_array_length(parent_context.expanding_attribute_starts)=0,
      0))";

/// Which published macro-input tokens belong to comments. Macro token trees
/// publish a block comment as a `/*`/`*/` token pair, and line or doc comments
/// as comment nodes; a lone `//` delimiter covers the rest of its line. Both
/// the attribute scan and the nested-macro bang scan use this one mask, so a
/// comment never stands in for a syntax token.
fn macro_input_comment_mask(
    tokens: &[(String, usize, usize, Option<u32>, u32)],
    source: &str,
) -> Vec<bool> {
    let mut comments = vec![false; tokens.len()];
    let mut block = false;
    let mut line_until: Option<usize> = None;
    for (index, (kind, start, end, _, _)) in tokens.iter().enumerate() {
        if let Some(until) = line_until {
            if *start < until {
                comments[index] = true;
                continue;
            }
            line_until = None;
        }
        if block {
            comments[index] = true;
            if kind == "*/" {
                block = false;
            }
            continue;
        }
        if kind == "/*" {
            comments[index] = true;
            block = true;
            continue;
        }
        if kind.contains("comment") {
            comments[index] = true;
            continue;
        }
        if kind == "//" {
            comments[index] = true;
            line_until = source
                .get(*end..)
                .and_then(|rest| rest.find('\n'))
                .map(|offset| *end + offset);
        }
    }
    comments
}

/// Whether an import declaration's own occurrence is primary source. The
/// declaration occurrence lives in the shared source-occurrence arena; a
/// macro-generated import has an embedded occurrence even when the scope that
/// receives it is primary.
fn import_declaration_is_primary(
    connection: &rusqlite::Connection,
    blob_id: i64,
    declaration_occurrence: Option<i64>,
) -> Result<bool> {
    let Some(occurrence) = declaration_occurrence else {
        return Ok(false);
    };
    Ok(connection
        .prepare_cached(
            "SELECT EXISTS (
               SELECT 1 FROM source_occurrences
               WHERE blob_id=?1 AND occurrence_id=?2 AND provenance='primary_node')",
        )?
        .query_row(params![blob_id, occurrence], |row| row.get(0))?)
}

/// One attribute written inside the invocation's input token tree.
#[derive(Debug)]
struct MacroInputAttribute {
    path: String,
    inner: bool,
    inert_builtin: bool,
}

/// One import leaf in the invocation's path scope.
struct MacroFrontierImport {
    name: Option<String>,
    module_path: String,
    is_glob: bool,
    cfg_condition: String,
    target_unit_key: Option<Vec<u8>>,
    target_module_path: Option<String>,
    /// The import declaration's own occurrence, whose provenance the shared
    /// helper reads from the source-occurrence arena.
    declaration_occurrence: Option<i64>,
}

/// The path-scope facts the reviewed-macro route composes.
struct MacroFrontierBindings {
    scope_start: i64,
    scope_end: i64,
    imports: Vec<MacroFrontierImport>,
}

/// One placement's textual-closure verdict, read from
/// `rust_reverse_macro_textual_closure.sql`.
#[derive(Debug)]
struct MacroTextualClosureRow {
    summary_id: i64,
    member_ordinal: i64,
    textual_closed: bool,
    named_import_closed: bool,
    named_import_declaration: Option<i64>,
}

/// The textual closure witness for one invocation: one row per placement of the
/// host file.
#[allow(clippy::too_many_arguments)]
fn macro_textual_closure_rows(
    connection: &rusqlite::Connection,
    blob_id: i64,
    invocation: i64,
    macro_name: &str,
    host: u32,
    macro_facts_version: i64,
    macro_contexts_version: i64,
    resolve_macro_names_json: &str,
    discharge_expanded_hazards: bool,
) -> Result<Vec<MacroTextualClosureRow>> {
    let mut statement = connection.prepare_cached(MACRO_TEXTUAL_CLOSURE_SQL)?;
    let rows = statement.query_map(
        params![
            blob_id,
            invocation,
            macro_name,
            i64::from(host),
            macro_facts_version,
            macro_contexts_version,
            resolve_macro_names_json,
            discharge_expanded_hazards,
        ],
        |row| {
            Ok(MacroTextualClosureRow {
                summary_id: row.get(0)?,
                member_ordinal: row.get(1)?,
                textual_closed: row.get(16)?,
                named_import_closed: row.get(17)?,
                named_import_declaration: row.get(18)?,
            })
        },
    )?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// JSON array of the invocation name plus every call-site macro name a
/// reviewed record states. An earlier `macro_rules!` of any of them can change
/// what the expansion reaches.
fn macro_frontier_resolve_macro_names_json(terminal: &str) -> String {
    use brokk_bifrost_rust::macro_matcher::{REVIEWED_MACROS, ReviewedCallSiteNamespace};
    let mut names = std::collections::BTreeSet::from([terminal]);
    for record in REVIEWED_MACROS {
        for call_site in record.call_site_names.into_iter().flatten() {
            if call_site.namespace == ReviewedCallSiteNamespace::Macro {
                names.insert(call_site.name);
            }
        }
    }
    serde_json::to_string(&names).expect("macro names serialize")
}

/// Reviewed call-site names, split into macro and value namespaces.
fn reviewed_macro_call_site_names() -> (Vec<&'static str>, Vec<&'static str>) {
    use brokk_bifrost_rust::macro_matcher::{REVIEWED_MACROS, ReviewedCallSiteNamespace};
    let mut macros = Vec::new();
    let mut values = Vec::new();
    for record in REVIEWED_MACROS {
        for call_site in record.call_site_names.into_iter().flatten() {
            match call_site.namespace {
                ReviewedCallSiteNamespace::Macro => macros.push(call_site.name),
                ReviewedCallSiteNamespace::Value => values.push(call_site.name),
            }
        }
    }
    macros.sort_unstable();
    macros.dedup();
    values.sort_unstable();
    values.dedup();
    (macros, values)
}

/// Read the invocation's path scope and every import leaf declared in it.
fn read_macro_frontier_bindings(
    connection: &rusqlite::Connection,
    blob_id: i64,
    summary_id: i64,
    member_ordinal: i64,
    invocation: i64,
) -> Result<Option<MacroFrontierBindings>> {
    let mut statement = connection.prepare_cached(MACRO_FRONTIER_BINDINGS_SQL)?;
    let mut rows = statement.query(params![blob_id, summary_id, invocation, member_ordinal])?;
    let mut scope: Option<(i64, i64)> = None;
    let mut imports = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: String = row.get(0)?;
        match kind.as_str() {
            "scope" => scope = Some((row.get(11)?, row.get(12)?)),
            "import" => imports.push(MacroFrontierImport {
                name: row.get(1)?,
                module_path: row.get(2)?,
                is_glob: row.get(3)?,
                cfg_condition: row.get(6)?,
                target_unit_key: row.get(9)?,
                target_module_path: row.get(10)?,
                declaration_occurrence: row.get(13)?,
            }),
            _ => return Ok(None),
        }
    }
    let Some((scope_start, scope_end)) = scope else {
        return Ok(None);
    };
    Ok(Some(MacroFrontierBindings {
        scope_start,
        scope_end,
        imports,
    }))
}

/// Declaration and macro names bound by an item in the invocation's module.
fn read_macro_frontier_declarations(
    connection: &rusqlite::Connection,
    blob_id: i64,
    invocation: i64,
    names_json: &str,
) -> Result<Vec<(String, i64)>> {
    let mut statement = connection.prepare_cached(MACRO_FRONTIER_DECLARATIONS_SQL)?;
    let rows = statement.query_map(params![blob_id, invocation, names_json], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Whether a local declaration of the given `CodeUnitType` kind (`None` is an
/// unclassified declaration) binds `namespace` (`macro`, `value`, or `type`).
/// A class/struct also binds the value namespace through its unit/tuple
/// constructor; an unknown kind is a refusal in every namespace.
fn declaration_binds_macro_frontier_namespace(kind: i64, namespace: &str) -> bool {
    match kind {
        0 => namespace == "type" || namespace == "value",
        1 | 2 => namespace == "value",
        3 => namespace == "type",
        4 => namespace == "macro",
        _ => true,
    }
}

/// Whether no crate-root `#[macro_use] extern crate` can bind `name`.
fn macro_prelude_cannot_bind(
    connection: &rusqlite::Connection,
    summary_id: i64,
    name: &str,
) -> Result<bool> {
    Ok(connection
        .prepare_cached(super::rust_crate_context::PUBLISHED_MACRO_PRELUDE_COMPLETE)?
        .query_row(params![summary_id, name], |row| row.get::<_, bool>(0))
        .optional()?
        .unwrap_or(false))
}

/// Whether every selected compilation of `unit_key` certifies that
/// `target_module` binds no `name` in `namespace`.
fn workspace_glob_certifies_absent(
    connection: &rusqlite::Connection,
    unit_key: &[u8],
    target_module: &str,
    typed_names: &[(&str, &str)],
) -> Result<bool> {
    let summaries = connection
        .prepare_cached(
            "SELECT summary_id FROM temp.selected_rust_unit_summaries WHERE unit_key=?1",
        )?
        .query_map([unit_key], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if summaries.is_empty() {
        return Ok(false);
    }
    let mut statement =
        connection.prepare_cached(super::rust_crate_context::PUBLISHED_OWN_BINDING_ABSENT)?;
    for summary_id in summaries {
        for (namespace, name) in typed_names {
            let closed = statement
                .query_row(params![summary_id, target_module, name, namespace], |row| {
                    row.get::<_, bool>(0)
                })
                .optional()?;
            if closed != Some(true) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Whether the summary's extern `package` is the reviewed Cargo package at one
/// of the reviewed exact versions, from the crates.io source with the audited
/// checksum, declared under the same Cargo key in its own manifest, and locked
/// by that manifest's own Cargo workspace.
/// The dependency-identity row: the boolean guards plus the declaration
/// requirements and the single locked version the semver check needs.
struct ReviewedPackageIdentityRow {
    external: bool,
    manifest: bool,
    declared: bool,
    keys_known: bool,
    no_alias_swap: bool,
    lock_resolved: bool,
    locked: bool,
    no_other_lock: bool,
    requirements: Vec<Option<String>>,
    declared_sources_ok: bool,
    single_lock: bool,
    locked_version: Option<String>,
}

fn reviewed_macro_package_identity(
    connection: &rusqlite::Connection,
    summary_id: i64,
    package: &str,
    versions_json: &str,
    checksum: &str,
) -> Result<bool> {
    let row = connection
        .prepare_cached(MACRO_FRONTIER_DEPENDENCY_IDENTITY_SQL)?
        .query_row(
            params![summary_id, package, versions_json, checksum],
            |row| {
                let requirements_json: String = row.get(8)?;
                Ok(ReviewedPackageIdentityRow {
                    external: row.get(0)?,
                    manifest: row.get(1)?,
                    declared: row.get(2)?,
                    keys_known: row.get(3)?,
                    no_alias_swap: row.get(4)?,
                    lock_resolved: row.get(5)?,
                    locked: row.get(6)?,
                    no_other_lock: row.get(7)?,
                    requirements: serde_json::from_str(&requirements_json).unwrap_or_default(),
                    declared_sources_ok: row.get(9)?,
                    single_lock: row.get(10)?,
                    locked_version: row.get(11)?,
                })
            },
        )
        .optional()?;
    let Some(row) = row else {
        return Ok(false);
    };
    // Every declaration of the reviewed package in the importing manifest
    // must state a requirement that the single audited locked version
    // satisfies. A missing or unparseable requirement, or a version the
    // requirement rejects, keeps the frontier open.
    let requirement_ok = !row.requirements.is_empty()
        && row.locked_version.as_deref().is_some_and(|version| {
            row.requirements.iter().all(|requirement| {
                requirement
                    .as_deref()
                    .and_then(|requirement| {
                        brokk_bifrost_rust::cargo_routes::cargo_requirement_matches_version(
                            requirement,
                            version,
                        )
                    })
                    .unwrap_or(false)
            })
        });
    let closed = row.external
        && row.manifest
        && row.declared
        && row.keys_known
        && row.no_alias_swap
        && row.lock_resolved
        && row.locked
        && row.no_other_lock
        && row.declared_sources_ok
        && row.single_lock
        && requirement_ok;
    Ok(closed)
}

/// Whether every placement of the host file resolves the unqualified macro
/// name to exactly one reviewed glob-exported macro whose expansion cannot
/// write any target name (#16577).
fn reviewed_external_macro_cannot_name_target(
    connection: &rusqlite::Connection,
    blob_id: i64,
    invocation: i64,
    closure_rows: &[MacroTextualClosureRow],
    terminal: &str,
    target_names: &std::collections::BTreeSet<String>,
    input_attributes: &[MacroInputAttribute],
) -> Result<bool> {
    if closure_rows.is_empty() || !closure_rows.iter().all(|row| row.textual_closed) {
        return Ok(false);
    }
    for row in closure_rows {
        if !reviewed_macro_glob_closes(
            connection,
            blob_id,
            row.summary_id,
            row.member_ordinal,
            invocation,
            terminal,
            target_names,
            input_attributes,
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the reviewed package's glob route names its synthetic external
/// unit. `None` is an unresolved route, which the head-binding checks below
/// still have to clear; any other target is a workspace unit and is never
/// classified as a reviewed external glob.
fn macro_glob_route_is_external(head: &str, import: &MacroFrontierImport) -> bool {
    match import.target_unit_key.as_deref() {
        Some(unit_key) => {
            unit_key == crate::analyzer::store::rust_unit_summaries::rust_external_unit_key(head)
        }
        None => true,
    }
}

/// Whether the selected Cargo configuration preserves the reviewed package's
/// registry identity for the importing crate. A `paths` override or a
/// config-level `[patch]` can substitute a local package while the lock row
/// and its crates.io checksum stay unchanged, so the proof reads the same
/// recorded configuration the item-free census reads. A missing receipt,
/// directory or configuration, or an incomplete acquisition, keeps the
/// frontier open.
fn reviewed_macro_registry_package_is_preserved(
    connection: &rusqlite::Connection,
    summary_id: i64,
    package: &str,
) -> Result<bool> {
    let Some((workspace_id, lang, generation, revision, directory)) = connection
        .prepare_cached(
            "SELECT unit.workspace_id,unit.lang,unit.generation,unit.revision,
                    walk.configuration_directory
             FROM temp.selected_rust_unit_summaries AS unit
             CROSS JOIN main.rust_resolution_unit_summary_walk_receipts AS walk
               ON walk.summary_id=unit.summary_id
             WHERE unit.summary_id=?1",
        )?
        .query_row([summary_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })
        .optional()?
    else {
        return Ok(false);
    };
    let Some(directory) = directory else {
        return Ok(false);
    };
    let snapshot = super::super::WorkspaceSnapshotId {
        workspace_id: super::super::WorkspaceId(workspace_id),
        lang,
        generation: super::super::GenerationId::from_persisted(generation),
        revision,
    };
    let directory = std::path::Path::new(&directory);
    let Some(configuration) = super::super::rust_acquired_cargo_config::configuration_at_directory(
        connection,
        &snapshot,
        &super::super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
        directory,
    )?
    else {
        return Ok(false);
    };
    Ok(configuration.preserves_registry_package(directory, package))
}

/// Whether this crate's member blobs contain an authored `macro_rules!`
/// definition bound to any name in `names` (or an authored definition with no
/// recorded name). Authored definitions reach an invocation textually from
/// anywhere in the same crate, so under the compile-premise discharge they are
/// the crate-wide hazard. Macro-expanded definitions keep that discharge.
fn crate_authored_macro_definition_hazard(
    connection: &rusqlite::Connection,
    summary_id: i64,
    names: &[&str],
) -> Result<bool> {
    let mut named = connection.prepare_cached(MACRO_FRONTIER_CRATE_NAMED_DEFINITION_SQL)?;
    for name in names {
        if named.query_row(params![summary_id, name], |row| row.get::<_, bool>(0))? {
            return Ok(true);
        }
    }
    connection
        .prepare_cached(MACRO_FRONTIER_CRATE_UNNAMED_DEFINITION_SQL)?
        .query_row([summary_id], |row| row.get::<_, bool>(0))
        .map_err(Into::into)
}

/// Whether the built-in attribute macro `name` cannot be shadowed in the
/// invocation's path scope: no explicit import, local item or module, no
/// `#[macro_use]` binding, no unreviewed external glob, no reviewed glob
/// exporting that macro, and every workspace glob certifies the name absent in
/// the macro namespace.
fn macro_builtin_attribute_name_is_free(
    connection: &rusqlite::Connection,
    blob_id: i64,
    summary_id: i64,
    invocation: i64,
    bindings: &MacroFrontierBindings,
    name: &str,
) -> Result<bool> {
    use brokk_bifrost_core::analyzer::symbol_path::symbol_path_segments;
    use brokk_bifrost_rust::macro_matcher::{reviewed_package_module, reviewed_package_versions};

    for import in &bindings.imports {
        if !import.is_glob && import.name.as_deref() == Some(name) {
            return Ok(false);
        }
    }
    if !macro_prelude_cannot_bind(connection, summary_id, name)? {
        return Ok(false);
    }
    let names_json = serde_json::to_string(&[name]).expect("attribute name serializes");
    if read_macro_frontier_declarations(connection, blob_id, invocation, &names_json)?
        .iter()
        .any(|(_, kind)| declaration_binds_macro_frontier_namespace(*kind, "macro"))
    {
        return Ok(false);
    }
    for import in bindings.imports.iter().filter(|import| import.is_glob) {
        let segments = symbol_path_segments(
            brokk_bifrost_core::analyzer::Language::Rust,
            &import.module_path,
        );
        let Some((head, rest)) = segments.split_first() else {
            return Ok(false);
        };
        if matches!(*head, "crate" | "self" | "super")
            || !macro_glob_route_is_external(head, import)
        {
            let (Some(unit_key), Some(target_module)) =
                (&import.target_unit_key, &import.target_module_path)
            else {
                return Ok(false);
            };
            if !workspace_glob_certifies_absent(
                connection,
                unit_key,
                target_module,
                &[("macro", name)],
            )? {
                return Ok(false);
            }
            continue;
        }
        if reviewed_package_versions(head).is_none() {
            return Ok(false);
        }
        let Some(module) = reviewed_package_module(head, &rest.join("::")) else {
            return Ok(false);
        };
        if module.macros.contains(&name) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn reviewed_macro_glob_closes(
    connection: &rusqlite::Connection,
    blob_id: i64,
    summary_id: i64,
    member_ordinal: i64,
    invocation: i64,
    terminal: &str,
    target_names: &std::collections::BTreeSet<String>,
    input_attributes: &[MacroInputAttribute],
) -> Result<bool> {
    use brokk_bifrost_core::analyzer::symbol_path::symbol_path_segments;
    use brokk_bifrost_rust::macro_matcher::{
        ReviewedCallSiteNamespace, reviewed_package_checksum, reviewed_package_macro,
        reviewed_package_module, reviewed_package_versions,
    };

    let Some(bindings) =
        read_macro_frontier_bindings(connection, blob_id, summary_id, member_ordinal, invocation)?
    else {
        return Ok(false);
    };
    if bindings.scope_start > bindings.scope_end {
        return Ok(false);
    }
    let (call_site_macros, call_site_values) = reviewed_macro_call_site_names();
    let mut explicit_names = std::collections::BTreeSet::new();
    explicit_names.insert(terminal.to_owned());
    explicit_names.extend(call_site_macros.iter().map(|name| (*name).to_owned()));
    explicit_names.extend(call_site_values.iter().map(|name| (*name).to_owned()));

    // Partition every glob in path scope before accepting any reviewed glob.
    // A glob whose route names a workspace unit is a workspace glob whatever
    // its spelling; a reviewed package spelling only stays a census candidate
    // when its route is that package's synthetic external unit or unresolved.
    let mut reviewed_candidates: Vec<(&MacroFrontierImport, &str, String)> = Vec::new();
    let mut workspace_globs: Vec<&MacroFrontierImport> = Vec::new();
    for import in bindings.imports.iter().filter(|import| import.is_glob) {
        let segments = symbol_path_segments(
            brokk_bifrost_core::analyzer::Language::Rust,
            &import.module_path,
        );
        let Some((head, rest)) = segments.split_first() else {
            return Ok(false);
        };
        let head = *head;
        if matches!(head, "crate" | "self" | "super") || !macro_glob_route_is_external(head, import)
        {
            workspace_globs.push(import);
            continue;
        }
        if reviewed_package_versions(head).is_none() {
            // Any other external glob may bind any name.
            return Ok(false);
        }
        reviewed_candidates.push((import, head, rest.join("::")));
    }

    let candidate_heads = reviewed_candidates
        .iter()
        .map(|(_, head, _)| (*head).to_owned())
        .collect::<std::collections::BTreeSet<_>>();

    // An explicit binding shadows every glob. A local binding of a glob head
    // redirects that glob away from the extern crate, so it also keeps the
    // frontier open. An explicit binding of the invocation name stays with the
    // #6140 named-import route.
    for import in &bindings.imports {
        if import.is_glob {
            continue;
        }
        let Some(name) = import.name.as_deref() else {
            continue;
        };
        if explicit_names.contains(name) || candidate_heads.contains(name) {
            return Ok(false);
        }
    }
    // A crate-root `#[macro_use] extern crate` can bind the invocation name or
    // a call-site macro name.
    for name in std::iter::once(terminal).chain(call_site_macros.iter().copied()) {
        if !macro_prelude_cannot_bind(connection, summary_id, name)? {
            return Ok(false);
        }
    }
    // A local item, `mod`, or macro-generated item with a glob head's name
    // rebinds that head before the glob can reach the extern crate. Read the
    // invoking module's declarations once for both the resolved names and the
    // candidate heads.
    let mut declared_names = explicit_names.clone();
    declared_names.extend(candidate_heads.iter().cloned());
    let names_json = serde_json::to_string(&declared_names).expect("declared names serialize");
    let declarations =
        read_macro_frontier_declarations(connection, blob_id, invocation, &names_json)?;
    let mut requested_namespaces = std::collections::BTreeMap::<String, Vec<&str>>::new();
    for name in std::iter::once(terminal).chain(call_site_macros.iter().copied()) {
        requested_namespaces
            .entry(name.to_owned())
            .or_default()
            .push("macro");
    }
    for name in &call_site_values {
        requested_namespaces
            .entry((*name).to_owned())
            .or_default()
            .push("value");
    }
    for head in &candidate_heads {
        requested_namespaces
            .entry(head.clone())
            .or_default()
            .push("type");
    }
    if declarations.iter().any(|(name, kind)| {
        requested_namespaces.get(name).is_some_and(|namespaces| {
            namespaces
                .iter()
                .any(|namespace| declaration_binds_macro_frontier_namespace(*kind, namespace))
        })
    }) {
        return Ok(false);
    }

    let mut census_heads = std::collections::BTreeSet::new();
    let mut census_modules = Vec::new();
    let mut suppliers: Vec<(&'static str, &'static str, &'static [&'static str])> = Vec::new();
    for (import, head, module_path) in reviewed_candidates {
        let Some(module) = reviewed_package_module(head, &module_path) else {
            // A reviewed package outside the reviewed module is still an
            // external glob whose exports this store cannot name.
            return Ok(false);
        };
        census_heads.insert(module.package);
        census_modules.push((module.package, module));
        if module.types.contains(&head) {
            return Ok(false);
        }
        for name in &call_site_values {
            if module.values.contains(name) || module.types.contains(name) {
                return Ok(false);
            }
        }
        for name in &call_site_macros {
            if module.types.contains(name) || module.macros.contains(name) {
                return Ok(false);
            }
        }
        if module.macros.contains(&terminal) {
            // The supplier binding must itself be authored (non-expanded)
            // source; an expanded import is not a non-expanded modular
            // binding. The declaration's own occurrence decides, not the
            // enclosing scope's context.
            if import.cfg_condition != "always"
                || !import_declaration_is_primary(
                    connection,
                    blob_id,
                    import.declaration_occurrence,
                )?
            {
                return Ok(false);
            }
            suppliers.push((module.package, module.module, module.versions));
        }
    }
    // A census module that exports another glob head in its type namespace
    // could shadow that head.
    for (_, module) in &census_modules {
        for head in &census_heads {
            if module.types.contains(head) {
                return Ok(false);
            }
        }
    }
    if suppliers.is_empty() || suppliers.iter().any(|supplier| *supplier != suppliers[0]) {
        return Ok(false);
    }
    let (package, module, versions) = suppliers[0];

    // Each consumer reads only the fields the reviewed record states. A
    // missing record, synthesizes flag, emitted list or call-site list keeps
    // the frontier open.
    let Some(capability) = reviewed_package_macro(package, module, terminal) else {
        return Ok(false);
    };
    if capability.synthesizes != Some(false) {
        return Ok(false);
    }
    let Some(emitted_identifiers) = capability.emitted_identifiers else {
        return Ok(false);
    };
    let Some(call_sites) = capability.call_site_names else {
        return Ok(false);
    };
    // Attributes inside the input are replayed by the expansion onto what it
    // generates (proptest copies every fn arm's attributes). Only an inert
    // builtin, the built-in `test` resolving without a shadow, or an inner
    // directive this record states may stay.
    for attribute in input_attributes {
        if attribute.inert_builtin {
            continue;
        }
        if attribute.path == "test" && !attribute.inner {
            if !macro_builtin_attribute_name_is_free(
                connection, blob_id, summary_id, invocation, &bindings, "test",
            )? {
                return Ok(false);
            }
            continue;
        }
        let allowed = capability.input_directives.is_some_and(|directives| {
            directives.iter().any(|directive| {
                directive.name == attribute.path && directive.inner == attribute.inner
            })
        });
        if !allowed {
            return Ok(false);
        }
    }
    if emitted_identifiers
        .iter()
        .any(|identifier| target_names.contains(*identifier))
    {
        return Ok(false);
    }
    let call_site_macros = call_sites
        .iter()
        .filter(|name| name.namespace == ReviewedCallSiteNamespace::Macro)
        .map(|name| name.name)
        .collect::<Vec<_>>();
    let call_site_values = call_sites
        .iter()
        .filter(|name| name.namespace == ReviewedCallSiteNamespace::Value)
        .map(|name| name.name)
        .collect::<Vec<_>>();

    // Authored macro_rules definitions anywhere in this crate reach the
    // invocation textually, so under the compile-premise discharge the
    // authored-definition hazard is a crate-wide name check.
    let mut authored_names = vec![terminal];
    authored_names.extend(call_site_macros.iter().copied());
    if input_attributes
        .iter()
        .any(|attribute| attribute.path == "test" && !attribute.inner && !attribute.inert_builtin)
    {
        authored_names.push("test");
    }
    if crate_authored_macro_definition_hazard(connection, summary_id, &authored_names)? {
        return Ok(false);
    }

    // Call-site names resolve at the invocation site; each must be absent from
    // every glob in scope, from explicit bindings and from module declarations,
    // or be the reviewed builtin the record states.
    let mut typed_names: Vec<(&str, &str)> = Vec::new();
    typed_names.push(("macro", terminal));
    for name in &call_site_macros {
        typed_names.push(("macro", name));
    }
    for name in &call_site_values {
        typed_names.push(("value", name));
    }
    for head in &census_heads {
        typed_names.push(("type", *head));
    }
    for import in workspace_globs {
        let (Some(unit_key), Some(target_module)) =
            (&import.target_unit_key, &import.target_module_path)
        else {
            return Ok(false);
        };
        if !workspace_glob_certifies_absent(connection, unit_key, target_module, &typed_names)? {
            return Ok(false);
        }
    }

    let versions_json = serde_json::to_string(&versions).expect("versions serialize");
    let Some(checksum) = reviewed_package_checksum(package) else {
        return Ok(false);
    };
    if !reviewed_macro_package_identity(connection, summary_id, package, &versions_json, checksum)?
    {
        return Ok(false);
    }
    if !reviewed_macro_registry_package_is_preserved(connection, summary_id, package)? {
        return Ok(false);
    }
    Ok(true)
}

/// Reviewed macros whose expansion can invent an identifier. `include!` can
/// import a file that names the target without naming it in the invocation.
///
/// A unique import may bind one of these spellings under another local name,
/// so `use paste::paste as p; p! { ... }` stays open as well.
fn macro_import_synthesizes_identifiers(
    connection: &rusqlite::Connection,
    blob_id: i64,
    terminal: &str,
) -> Result<bool> {
    const SYNTHESIZING: &[&str] = &["paste", "concat_idents", "format_ident", "include"];
    macro_name_is_in_reviewed_family(connection, blob_id, terminal, SYNTHESIZING)
}

/// A nested macro can feed a spelling to an outer expression macro without
/// writing it as one identifier. Besides identifier synthesizers, `stringify!`
/// and `option_env!` can compose a format string, so they stay open as well.
fn nested_macro_can_produce_a_name(
    connection: &rusqlite::Connection,
    blob_id: i64,
    terminal: &str,
) -> Result<bool> {
    // `env!` and `concat!` produce a name only as the argument of `include!`,
    // which is itself reviewed above and keeps every enclosing frontier open.
    // `include_str!` yields a string, and a standalone `env!` never spells a
    // callable. An outer macro wrapping one of them is its own frontier.
    const NAME_PRODUCERS: &[&str] = &[
        "paste",
        "concat_idents",
        "format_ident",
        "include",
        "stringify",
        "option_env",
    ];
    macro_name_is_in_reviewed_family(connection, blob_id, terminal, NAME_PRODUCERS)
}

fn macro_name_is_in_reviewed_family(
    connection: &rusqlite::Connection,
    blob_id: i64,
    terminal: &str,
    family: &[&str],
) -> Result<bool> {
    if family.contains(&terminal) {
        return Ok(true);
    }
    let imported = connection
        .prepare_cached(
            "SELECT DISTINCT imported_name
             FROM source_rust_import_targets
             WHERE blob_id=?1 AND bound_name=?2 AND imported_name IS NOT NULL",
        )?
        .query_map(params![blob_id, terminal], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(imported.len() == 1 && family.contains(&imported[0].as_str()))
}

/// The value of one Rust string literal token, with its escapes decoded.
///
/// A macro input is inspected at the value level: `\x00` cannot become part of
/// an identifier, while `\x66inalize_message` spells one. Returns `None` for an
/// escape form this decoder does not understand, so the caller keeps the
/// frontier open rather than claiming a name is absent.
fn rust_string_literal_value(literal: &str) -> Option<String> {
    let literal = literal.trim();
    let raw = literal.starts_with('r') || literal.starts_with("br") || literal.starts_with("cr");
    let start = literal.find('"')? + 1;
    let end = literal.rfind('"')?;
    if start > end {
        return None;
    }
    let body = &literal[start..end];
    if raw {
        return Some(body.to_owned());
    }
    let mut value = Vec::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            let mut buffer = [0_u8; 4];
            value.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
            continue;
        }
        match chars.next()? {
            '\\' => value.push(b'\\'),
            '"' => value.push(b'"'),
            '\'' => value.push(b'\''),
            '0' => value.push(0),
            'n' => value.push(b'\n'),
            'r' => value.push(b'\r'),
            't' => value.push(b'\t'),
            'x' => {
                let high = chars.next()?.to_digit(16)?;
                let low = chars.next()?.to_digit(16)?;
                value.push(u8::try_from(high * 16 + low).ok()?);
            }
            'u' => {
                if chars.next()? != '{' {
                    return None;
                }
                let mut hex = String::new();
                loop {
                    match chars.next()? {
                        '}' => break,
                        '_' => {}
                        ch if ch.is_ascii_hexdigit() => hex.push(ch),
                        _ => return None,
                    }
                }
                let scalar = u32::from_str_radix(&hex, 16).ok()?;
                let ch = char::from_u32(scalar)?;
                let mut buffer = [0_u8; 4];
                value.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
            }
            '\n' => {
                while chars.peek().is_some_and(|ch| ch.is_whitespace()) {
                    chars.next();
                }
            }
            '\r' => {
                if chars.next()? != '\n' {
                    return None;
                }
                while chars.peek().is_some_and(|ch| ch.is_whitespace()) {
                    chars.next();
                }
            }
            _ => return None,
        }
    }
    Some(String::from_utf8_lossy(&value).into_owned())
}

/// Drop contract-completion reasons from macro frontiers that cannot name any
/// target name. Contract evaluation propagates an implementation's file-wide
/// macro gaps into the target's inventory even when the macro's input and
/// transcriber cannot produce the target.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn filter_macro_frontier_completion(
    selected: &SelectedResolutionOperation<'_, '_>,
    completion: crate::analyzer::resolution::ResolutionCompletion,
    target_names_json: &str,
) -> Result<crate::analyzer::resolution::ResolutionCompletion> {
    use crate::analyzer::resolution::{ResolutionCompletion, ResolutionIncompleteReason};
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok(completion);
    };
    let _lease = selected.ready.inventory.source_fact_read_lease()?;
    let connection = selected.ready.inventory.connection();
    let mut definitions_cache = MacroDefinitionReadCache::new(64 * 1024);
    let mut retained = Vec::new();
    for reason in reasons.iter() {
        let ResolutionIncompleteReason::UnsupportedSemantic(semantic) = reason else {
            retained.push(*reason);
            continue;
        };
        let (Some(host), Some(reason_key)) = (semantic.ordinal(), semantic.local_key()) else {
            retained.push(*reason);
            continue;
        };
        let Some(blob_id) = connection
            .prepare_cached(
                "SELECT blob_id
                 FROM temp.selected_resolution_mounts
                 WHERE mount_ordinal=?1",
            )?
            .query_row([i64::from(host)], |row| row.get::<_, i64>(0))
            .optional()?
        else {
            retained.push(*reason);
            continue;
        };
        let Some((site, origin)) = connection
            .prepare_cached(
                "SELECT site,origin
                 FROM resolution_gap_reasons
                 WHERE blob_id=?1 AND reason=?2",
            )?
            .query_row(params![blob_id, reason_key], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, i64>(1)?))
            })
            .optional()?
        else {
            retained.push(*reason);
            continue;
        };
        if macro_frontier_cannot_name_target(
            connection,
            &mut definitions_cache,
            host,
            site,
            origin,
            target_names_json,
        )? {
            continue;
        }
        retained.push(*reason);
    }
    Ok(if retained.is_empty() {
        ResolutionCompletion::Complete
    } else {
        ResolutionCompletion::incomplete(retained)
    })
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn initial_reference_inventory_gap_locators(
    selected: &SelectedResolutionOperation<'_, '_>,
    sites: &GapCandidateSites,
    target: &CodeUnit,
    cancellation: &CancellationToken,
) -> Result<Option<Vec<SelectedSemanticLocator>>> {
    if cancellation.is_cancelled()
        || selected
            .ready
            .inventory
            .selected_read_cancellation()
            .is_cancelled()
    {
        return Ok(None);
    }
    if sites.admits_nothing {
        return Ok(Some(Vec::new()));
    }
    let Some(nonmacro_placements) =
        decide_gap_candidate_helpers(selected, sites, target, cancellation)?
    else {
        return Ok(None);
    };
    let mut locators = Vec::new();
    let connection = selected.ready.inventory.connection();
    let result = super::super::resolution::with_resolution_read_progress_handler(
        connection,
        cancellation,
        |connection| {
            let mut statement =
                connection.prepare_cached(initial_reference_inventory_gap_locators_sql())?;
            let mut rows = statement.query(params![
                sites.key,
                sites.names_json,
                gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference),
                crate::analyzer::store::resolution_stage::codec::encode_semantic(
                    SemanticId::local(0, 0)
                ),
                "[]",
                target.owner_is_type_scope(),
                site_kind_code(ResolutionSiteKind::CallableReference),
                "[]",
                gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                    ResolutionGapKind::GeneratedItemSurface,
                )),
                gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                    ResolutionGapKind::UnsupportedCallApplicability,
                )),
                super::super::resolution_prepare::resolution_rows::code(
                    brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_ENGINE_RULE_KINDS,
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionEngineRuleKind::ArgumentCoercionFilter,
                ),
                super::super::source_facts::provenance_code(
                    brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::PrimaryNode,
                ),
                site_kind_code(ResolutionSiteKind::MemberReference),
                nonmacro_placements,
            ])?;
            while let Some(row) = rows.next()? {
                let host = row.get::<_, u32>(0)?;
                let site = row.get::<_, u32>(1)?;
                let mount = selected
                    .mount_table()
                    .mount_by_ordinal(SelectedResolutionMountOrdinal::new(host))?;
                locators.push(SelectedSemanticLocator::new(
                    "rust",
                    mount.persisted_relative_path(),
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(site),
                    LoweredSemanticRole::Reference,
                ));
                if cancellation.is_cancelled()
                    || selected
                        .ready
                        .inventory
                        .selected_read_cancellation()
                        .is_cancelled()
                {
                    return Ok(());
                }
            }
            Ok(())
        },
    );
    match result {
        Err(error)
            if error.is_sqlite_interrupted()
                && (cancellation.is_cancelled()
                    || selected
                        .ready
                        .inventory
                        .selected_read_cancellation()
                        .is_cancelled()) => {}
        Err(error) => return Err(error),
        Ok(()) => {}
    }
    if cancellation.is_cancelled()
        || selected
            .ready
            .inventory
            .selected_read_cancellation()
            .is_cancelled()
    {
        return Ok(None);
    }
    locators.sort();
    locators.dedup();
    Ok(Some(locators))
}

/// The reference-inventory gaps of a target's candidate sites that remain
/// open for it.
struct TargetScopedInventoryGaps {
    completion: ResolutionCompletion,
    open_sites: Vec<crate::analyzer::resolution::reference_vocabulary::OpenInventorySite>,
    /// The relative paths of the files that hold an open gap, sorted.
    open_paths: Vec<String>,
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn target_scoped_reference_inventory_gaps(
    selected: &SelectedResolutionOperation<'_, '_>,
    sites: &GapCandidateSites,
    target: &CodeUnit,
    accounted_reference_sites: &[(u32, u32)],
    qualified_reference_sites: &[(u32, u32)],
    cancellation: &CancellationToken,
) -> Result<TargetScopedInventoryGaps> {
    if sites.admits_nothing {
        return Ok(TargetScopedInventoryGaps {
            completion: ResolutionCompletion::Complete,
            open_sites: Vec::new(),
            open_paths: Vec::new(),
        });
    }

    let Some(nonmacro_placements) =
        decide_gap_candidate_helpers(selected, sites, target, cancellation)?
    else {
        return Ok(TargetScopedInventoryGaps {
            completion: ResolutionCompletion::incomplete(vec![
                crate::analyzer::resolution::ResolutionIncompleteReason::Cancelled,
            ]),
            open_sites: Vec::new(),
            open_paths: Vec::new(),
        });
    };
    let accounted_reference_sites_json = serde_json::to_string(accounted_reference_sites)
        .expect("confirmed reverse reference sites serialize as JSON");
    let qualified_reference_sites_json = serde_json::to_string(qualified_reference_sites)
        .expect("closed reverse qualified routes serialize as JSON");
    let qualified_origin =
        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference);
    let local_base =
        crate::analyzer::store::resolution_stage::codec::encode_semantic(SemanticId::local(0, 0));
    let callable_reference = site_kind_code(ResolutionSiteKind::CallableReference);
    let mut reasons = Vec::new();
    let mut open_sites = Vec::new();
    let mut open_paths = Vec::new();
    let mut sources = HashMap::<u32, Option<(String, Vec<usize>)>>::default();
    let connection = selected.ready.inventory.connection();
    let result = super::super::resolution::with_resolution_read_progress_handler(
        connection,
        cancellation,
        |connection| {
            let mut statement =
                connection.prepare_cached(target_scoped_reference_inventory_gaps_sql())?;
            let mut rows = statement.query(params![
                sites.key,
                sites.names_json,
                qualified_origin,
                local_base,
                accounted_reference_sites_json,
                target.owner_is_type_scope(),
                callable_reference,
                qualified_reference_sites_json,
                gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                    ResolutionGapKind::GeneratedItemSurface,
                )),
                gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                    ResolutionGapKind::UnsupportedCallApplicability,
                )),
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                nonmacro_placements,
            ])?;
            let mut definitions_cache = MacroDefinitionReadCache::new(64 * 1024);
            while let Some(row) = rows.next()? {
                // Column 2, the qualified placeholder's reference site, is
                // read only by the initial locator query.
                let host = row.get::<_, u32>(1)?;
                let raw_site = row.get::<_, u32>(3)?;
                let origin = row.get::<_, i64>(4)?;
                let mount = selected
                    .mount_table()
                    .mount_by_ordinal(SelectedResolutionMountOrdinal::new(host))?;
                let semantic =
                    crate::analyzer::store::resolution_stage::codec::decode_semantic(row.get(0)?);
                if macro_frontier_cannot_name_target(
                    connection,
                    &mut definitions_cache,
                    host,
                    raw_site,
                    origin,
                    &sites.names_json,
                )? {
                    continue;
                }
                reasons.push(
                    crate::analyzer::resolution::ResolutionIncompleteReason::UnsupportedSemantic(
                        semantic,
                    ),
                );
                open_paths.push(mount.persisted_relative_path().to_owned());
                let blob_id = selected
                    .ready
                    .inventory
                    .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(host))?
                    .blob_id();
                if let Some((start, macro_name)) =
                    open_gap_site_position(connection, blob_id, raw_site)?
                {
                    // A bystander file may be unreadable while its blob is pinned. The
                    // reason above already keeps the inventory incomplete, so only the
                    // line number of the diagnostic is dropped. The read must not
                    // record a project read onto an enclosing policy unit.
                    let entry = sources.entry(host).or_insert_with(|| {
                        let file = ProjectFile::new(
                            selected.ready.project.root(),
                            mount.persisted_relative_path(),
                        );
                        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                            selected.ready.project.read_source(&file)
                        })
                        .ok()
                        .map(|source| {
                            let starts =
                                brokk_bifrost_core::text_utils::compute_line_starts(&source);
                            (source, starts)
                        })
                    });
                    if let Some((source, starts)) =
                        entry.as_ref().filter(|(source, _)| start <= source.len())
                    {
                        let (line, _) = brokk_bifrost_core::text_utils::line_column_for_offset(
                            source, starts, start,
                        );
                        open_sites.push(
                            crate::analyzer::resolution::reference_vocabulary::OpenInventorySite {
                                reason_kind: gap_origin_from_code(origin)?
                                    .kind()
                                    .label()
                                    .to_owned(),
                                file: mount.persisted_relative_path().to_owned(),
                                line: u32::try_from(line).expect("source line fits u32"),
                                macro_name,
                            },
                        );
                    }
                }
                if cancellation.is_cancelled()
                    || selected
                        .ready
                        .inventory
                        .selected_read_cancellation()
                        .is_cancelled()
                {
                    return Ok(());
                }
            }
            Ok(())
        },
    );
    match result {
        Err(error)
            if error.is_sqlite_interrupted()
                && (cancellation.is_cancelled()
                    || selected
                        .ready
                        .inventory
                        .selected_read_cancellation()
                        .is_cancelled()) => {}
        Err(error) => return Err(error),
        Ok(()) => {}
    }
    if cancellation.is_cancelled()
        || selected
            .ready
            .inventory
            .selected_read_cancellation()
            .is_cancelled()
    {
        reasons.push(crate::analyzer::resolution::ResolutionIncompleteReason::Cancelled);
    }
    let completion = if reasons.is_empty() {
        ResolutionCompletion::Complete
    } else {
        ResolutionCompletion::incomplete(reasons)
    };
    open_sites.sort();
    open_sites.dedup();
    open_paths.sort();
    open_paths.dedup();
    Ok(TargetScopedInventoryGaps {
        completion,
        open_sites,
        open_paths,
    })
}

/// Where one open gap site is: the start byte of its macro invocation (or of
/// the site itself when it is no macro input) and the invocation's name.
/// Rows published before migration 0191 carry no macro name of their own; the
/// item-macro table still names any unqualified invocation it owns.
fn open_gap_site_position(
    connection: &rusqlite::Connection,
    blob_id: i64,
    source_site: u32,
) -> Result<Option<(usize, Option<String>)>> {
    let macro_input = connection
        .prepare_cached(
            "SELECT input.invocation_start_byte,
                    COALESCE(input.macro_name,
                             (SELECT invocation.macro_name
                              FROM source_rust_macro_invocations AS invocation
                              WHERE invocation.blob_id=input.blob_id
                                AND invocation.occurrence_id=input.invocation_occurrence_id))
             FROM source_rust_macro_inputs AS input
             WHERE input.blob_id=?1 AND input.native_gap_site=?2",
        )?
        .query_row(params![blob_id, source_site], |row| {
            Ok((row.get::<_, usize>(0)?, row.get::<_, Option<String>>(1)?))
        })
        .optional()?;
    if macro_input.is_some() {
        return Ok(macro_input);
    }
    let site_start = connection
        .prepare_cached("SELECT start_byte FROM resolution_sites WHERE blob_id=?1 AND site=?2")?
        .query_row(params![blob_id, source_site], |row| {
            row.get::<_, Option<usize>>(0)
        })
        .optional()?
        .flatten();
    Ok(site_start.map(|start| (start, None)))
}

pub(crate) const MASKED_BLOB_SQL: &str = "SELECT mask.masked_file_version_id,blob.id FROM temp.selected_resolution_overlay_masks AS mask LEFT JOIN workspace_file_versions AS version ON version.file_version_id=mask.masked_file_version_id LEFT JOIN blobs AS blob ON blob.blob_oid=version.blob_oid AND blob.lang=version.lang AND blob.parse_variant=x'' AND blob.generation=version.generation WHERE mask.storage_language='rust' AND mask.persisted_relative_path=?1";

fn masked_base_blob(
    conn: &rusqlite::Connection,
    path: &str,
) -> Result<
    std::result::Result<Option<i64>, super::super::resolution_selection::MissingDefinitionReason>,
> {
    let row: Option<(Option<i64>, Option<i64>)> = conn
        .prepare_cached(MASKED_BLOB_SQL)?
        .query_row([path], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    Ok(match row {
        None | Some((None, _)) => Ok(None),
        Some((Some(_), Some(blob))) => Ok(Some(blob)),
        Some((Some(_), None)) => {
            Err(super::super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition)
        }
    })
}
pub(crate) const BLOB_DEFINITION_SITE_SQL: &str = "SELECT resolution_semantic_sites.source_site FROM resolution_semantic_sites JOIN resolution_fragment_interiors interior ON interior.blob_id=resolution_semantic_sites.blob_id AND interior.publication_state='complete' AND interior.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang=interior.lang) WHERE resolution_semantic_sites.blob_id=?1 AND resolution_semantic_sites.semantic_key=?2 AND resolution_semantic_sites.semantic_role='definition'";

/// Read an authored member site's source provenance without expanding its
/// occurrence arena. A field (`value.name`, namespace ?3) cannot name a
/// function, and a method call (`value.name()`, namespace ?7, NULL unless the
/// target has no `self` receiver) cannot name a function without one. Only a
/// primary source node in well-formed syntax excludes the site. Embedded
/// occurrences include guessed macro arguments: even a successful binding
/// cannot prove what an unknown expansion will do with them.
pub(crate) const MEMBER_REFERENCE_PROVENANCE_SQL: &str = "SELECT
         json_extract(arena.spans, '$[' || context.source_occurrence || '][4]')=?6,
         NOT EXISTS(
           SELECT 1 FROM resolution_gaps AS gap
           CROSS JOIN resolution_gap_reasons AS reason
             ON reason.blob_id=gap.blob_id AND reason.reason=gap.reason
           WHERE gap.blob_id=site.blob_id AND gap.covers=1 AND gap.subject=0
             AND gap.lookup=0 AND reason.origin=?5
         )
       FROM temp.selected_resolution_mounts AS mount
       CROSS JOIN resolution_sites AS site
         ON site.blob_id=mount.blob_id AND site.site=?2
       CROSS JOIN resolution_rust_reference_contexts AS context
         ON context.blob_id=site.blob_id AND context.semantic_key=site.site
       CROSS JOIN source_occurrence_arenas AS arena ON arena.blob_id=site.blob_id
       WHERE mount.storage_language='rust' AND mount.persisted_relative_path=?1
         AND site.role=0 AND site.namespace IN (?3,?7) AND site.site_kind=?4
         AND site.unqualified=0 AND context.source_site=site.site";

/// Read a reference site's persisted cfg condition: the condition of the
/// innermost declaration that encloses it.
pub(crate) const SITE_CFG_SQL: &str = "SELECT json(context.cfg_condition)
       FROM temp.selected_resolution_mounts AS mount
       CROSS JOIN resolution_rust_reference_contexts AS context
         ON context.blob_id=mount.blob_id AND context.semantic_key=?2
       WHERE mount.storage_language='rust' AND mount.persisted_relative_path=?1
         AND context.source_site=?2";

pub(crate) const MACRO_TEXTUAL_CLOSURE_SQL: &str = concat!(
    include_str!("rust_reverse_macro_textual_closure_prefix.sql"),
    include_str!("rust_textual_macro_hazards.sql"),
    include_str!("rust_reverse_macro_textual_closure.sql")
);
pub(crate) const CALL_ARITY_SQL: &str = include_str!("rust_reverse_call_arity.sql");
pub(crate) const CALL_SHAPE_SQL: &str = include_str!("rust_reverse_call_shape.sql");

enum RustReverseTargetActivation {
    Cancelled,
    Active,
    Unknown,
    Inactive {
        satisfiable_condition: Option<brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition>,
        blob: i64,
        site: i64,
    },
}

impl SelectedResolutionOperation<'_, '_> {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn resolve_site_line(
        &self,
        sources: &mut HashMap<ProjectFile, Option<(String, Vec<usize>)>>,
        file: &ProjectFile,
        blob_id: i64,
        source_site: i64,
    ) -> Result<Option<u32>> {
        let conn = self.ready.inventory.connection();
        let start_byte = conn
            .prepare_cached("SELECT start_byte FROM resolution_sites WHERE blob_id=?1 AND site=?2")?
            .query_row(params![blob_id, source_site], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .optional()?
            .flatten();
        let start_byte = match start_byte {
            Some(byte) => Some(byte),
            None => conn
                .prepare_cached(
                    "SELECT r.start_byte \
                     FROM source_native_declaration_bridges AS b \
                     JOIN source_declaration_units AS u \
                       ON u.blob_id = b.blob_id AND u.declaration_id = b.declaration_id \
                     JOIN unit_ranges AS r \
                       ON r.blob_id = u.blob_id AND r.unit_key = u.unit_key \
                     WHERE b.blob_id = ?1 AND b.source_site = ?2 \
                     ORDER BY r.ordinal \
                     LIMIT 1",
                )?
                .query_row(params![blob_id, source_site], |row| row.get::<_, i64>(0))
                .optional()?,
        };
        let Some(start_byte) = start_byte else {
            return Ok(None);
        };
        let Ok(start) = usize::try_from(start_byte) else {
            return Ok(None);
        };
        let entry = sources.entry(file.clone()).or_insert_with(|| {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                self.ready.project.read_source(file)
            })
            .ok()
            .map(|source| {
                let starts = brokk_bifrost_core::text_utils::compute_line_starts(&source);
                (source, starts)
            })
        });
        let Some((source, starts)) = entry.as_ref().filter(|(source, _)| start <= source.len())
        else {
            return Ok(None);
        };
        let (line, _) =
            brokk_bifrost_core::text_utils::line_column_for_offset(source, starts, start);
        Ok(u32::try_from(line).ok())
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn reverse_target_activation(
        &self,
        definition: SemanticId,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<RustReverseTargetActivation> {
        use brokk_bifrost_rust::selected_context::RustSelectedActivation;
        if cancellation.is_cancelled() {
            return Ok(RustReverseTargetActivation::Cancelled);
        }
        let _snapshot = self.ready.inventory.source_fact_read_lease()?;
        let lexical = self.ready.lexical_source();
        let Some(SelectedSemanticProvenance::FragmentLocal(local)) =
            lexical.semantic_provenance(definition, cancellation)?
        else {
            // Absent provenance and an interior this reader could not produce
            // both leave the activation undecided.
            return Ok(if cancellation.is_cancelled() {
                RustReverseTargetActivation::Cancelled
            } else {
                RustReverseTargetActivation::Unknown
            });
        };
        let conn = self.ready.inventory.connection();
        let mount = self
            .mount_table()
            .mount_by_ordinal(local.mount().ordinal())?;
        let Some((blob, site)) = (if self.is_overlay_mount(&mount) {
            let target = match self.project_rust_definitions(&[definition], cancellation)? {
                SelectedRustDefinitionProjection::Complete(mut units) => {
                    units.pop().expect("one overlay target")
                }
                SelectedRustDefinitionProjection::Cancelled => {
                    return Ok(RustReverseTargetActivation::Cancelled);
                }
                SelectedRustDefinitionProjection::Unavailable => {
                    return Ok(RustReverseTargetActivation::Unknown);
                }
            };
            match self.persisted_reverse_target(&mount, &target, cancellation)? {
                PersistedTargetOutcome::Ready(coordinate) => coordinate,
                PersistedTargetOutcome::Unavailable(_) => {
                    return Ok(RustReverseTargetActivation::Unknown);
                }
                PersistedTargetOutcome::Cancelled => {
                    return Ok(RustReverseTargetActivation::Cancelled);
                }
            }
        } else {
            Some(conn.prepare_cached(DEFINITION_SITE_SQL)?.query_row(
                params![local.mount().ordinal().get(), local.local_key().get()],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )?)
        }) else {
            return Ok(RustReverseTargetActivation::Unknown);
        };
        let mut statement = conn.prepare_cached(BASE_TARGET_ACTIVATION_SQL)?;
        let mut activation = RustSelectedActivation::Inactive;
        let mut found = false;
        let mut refuted_conditions = Vec::new();
        for row in statement.query_map(params![blob, site], |row| {
            Ok((
                crate::analyzer::store::stored_json_column::<_, String>(row, 0),
                crate::analyzer::store::stored_json_column::<_, String>(row, 1),
                row.get::<_, String>(2)?,
            ))
        })? {
            let (condition, atoms, kind) = row?;
            let condition = condition?;
            let atoms = atoms?;
            let condition =
                brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition(&condition)
                    .ok_or_else(|| {
                        StoreError::corrupt(format!("invalid persisted cfg condition: {condition}"))
                    })?;
            let atoms = serde_json::from_str(&atoms).map_err(|error| {
                StoreError::corrupt(format!("selected crate cfg atoms: {error}"))
            })?;
            found = true;
            // Reverse absence authority, so a detached root's absent feature
            // atoms stay unknown; see `detached_activation`.
            let selected = if kind == "detached" {
                brokk_bifrost_rust::cfg::detached_activation(&atoms, &condition)
            } else {
                brokk_bifrost_rust::cfg::crate_activation(&atoms, &condition)
            };
            match selected {
                RustSelectedActivation::Active => return Ok(RustReverseTargetActivation::Active),
                RustSelectedActivation::Unknown => activation = selected,
                RustSelectedActivation::Inactive => {
                    refuted_conditions.push(condition);
                }
            }
        }
        let activation = if found {
            activation
        } else {
            RustSelectedActivation::Unknown
        };
        if activation == RustSelectedActivation::Inactive
            && target.kind() == brokk_bifrost_core::analyzer::model::CodeUnitType::Class
        {
            let alternatives = conn
                .prepare_cached(SAME_BLOB_TYPE_EXPORT_KEYS_SQL)?
                .query_map(
                    params![
                        blob,
                        target.identifier(),
                        site,
                        crate::path_utils::rel_path_string(target.source())
                    ],
                    |row| row.get::<_, i64>(0),
                )?
                .map(|row| {
                    let local_key = u32::try_from(row?)
                        .expect("a semantic site key fits the local identity payload");
                    Ok(SemanticId::local(local.mount().ordinal().get(), local_key))
                })
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if !alternatives.is_empty() {
                match self.project_rust_definitions(&alternatives, cancellation)? {
                    SelectedRustDefinitionProjection::Complete(units)
                        if units.iter().any(|unit| unit == target) =>
                    {
                        return Ok(RustReverseTargetActivation::Active);
                    }
                    SelectedRustDefinitionProjection::Complete(_) => {}
                    SelectedRustDefinitionProjection::Unavailable => {
                        return Ok(RustReverseTargetActivation::Unknown);
                    }
                    SelectedRustDefinitionProjection::Cancelled => {
                        return Ok(RustReverseTargetActivation::Cancelled);
                    }
                }
            }
        }
        if cancellation.is_cancelled() {
            return Ok(RustReverseTargetActivation::Cancelled);
        }
        match activation {
            RustSelectedActivation::Active => Ok(RustReverseTargetActivation::Active),
            RustSelectedActivation::Unknown => Ok(RustReverseTargetActivation::Unknown),
            RustSelectedActivation::Inactive => {
                let satisfiable_condition = refuted_conditions
                    .into_iter()
                    .filter(|c| !brokk_bifrost_rust::cfg::is_unsatisfiable(c))
                    .min_by_key(|c| c.to_string());
                Ok(RustReverseTargetActivation::Inactive {
                    satisfiable_condition,
                    blob,
                    site,
                })
            }
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn persisted_reverse_target(
        &self,
        mount: &SelectedResolutionOperationMount,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<PersistedTargetOutcome> {
        if cancellation.is_cancelled() {
            return Ok(PersistedTargetOutcome::Cancelled);
        }
        let _snapshot = self.ready.inventory.source_fact_read_lease()?;
        let conn = self.ready.inventory.connection();
        let base = match masked_base_blob(conn, mount.persisted_relative_path())? {
            Ok(base) => base,
            Err(reason) => {
                self.ready.refuse_selected_read_reuse();
                return Ok(PersistedTargetOutcome::Unavailable(reason));
            }
        };
        let target_key = target.physical_declaration_key();
        let mut coordinate = None;
        if let Some(blob) = base {
            if !super::super::surface_relations::surface_set_current(conn, blob, "rust")? {
                self.ready.refuse_selected_read_reuse();
                return Ok(PersistedTargetOutcome::Unavailable(super::super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition));
            }
            #[cfg(any(test, feature = "test-support"))]
            BEFORE_MASKED_INVENTORY_FOR_TEST.with(|slot| {
                if let Some(hook) = slot.borrow_mut().take() {
                    hook();
                }
            });
            let rows = match self
                .ready
                .inventory
                .definition_semantics_for_blob(blob, cancellation)?
            {
                SelectedDefinitionSemanticReadOutcome::Ready(rows) => rows,
                SelectedDefinitionSemanticReadOutcome::Cancelled => {
                    return Ok(PersistedTargetOutcome::Cancelled);
                }
                SelectedDefinitionSemanticReadOutcome::Unavailable => {
                    self.ready.refuse_selected_read_reuse();
                    return Ok(PersistedTargetOutcome::Unavailable(super::super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition));
                }
            };
            let units = RustMountUnits::new(&self.ready, mount)?;
            for (definition, row) in rows {
                if cancellation.is_cancelled() {
                    return Ok(PersistedTargetOutcome::Cancelled);
                }
                if units.unit(&row)?.physical_declaration_key() == target_key {
                    assert!(
                        coordinate.is_none(),
                        "one target has one persisted base declaration"
                    );
                    let Some(site) = conn
                        .prepare_cached(BLOB_DEFINITION_SITE_SQL)?
                        .query_row(params![blob, definition.get()], |row| row.get::<_, i64>(0))
                        .optional()?
                    else {
                        self.ready.refuse_selected_read_reuse();
                        return Ok(PersistedTargetOutcome::Unavailable(super::super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition));
                    };
                    coordinate = Some((blob, site));
                }
            }
        }
        if cancellation.is_cancelled() {
            return Ok(PersistedTargetOutcome::Cancelled);
        }
        Ok(PersistedTargetOutcome::Ready(coordinate))
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_row_binding_candidates(
        &self,
        target: &SelectedRustBindingDefinition,
        extra_names: &[String],
        seeds: &[SelectedSemanticLocator],
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustRowBindingCandidatesOutcome> {
        use SelectedRustRowBindingCandidatesOutcome as Outcome;
        if cancellation.is_cancelled() {
            return Ok(Outcome::Cancelled);
        }
        let unit = match target {
            SelectedRustBindingDefinition::Stable(semantic) => {
                match project_rust_source_definitions_in_context(
                    &self.ready,
                    self.mount_table(),
                    &[*semantic],
                    cancellation,
                    &ResolutionSession::unbounded(),
                    RustDeclarationProjectionContext::PhysicalProof,
                )? {
                    SelectedRustSourceDefinitionProjection::Complete(mut rows) => {
                        match rows.pop().map(|(_, definition)| definition) {
                            Some(Ok(SelectedRustSourceDefinition::Unit(unit, _))) => Some(unit),
                            Some(Ok(
                                SelectedRustSourceDefinition::Lexical(_)
                                | SelectedRustSourceDefinition::UniverseEntry
                                | SelectedRustSourceDefinition::WithoutUnit { .. },
                            ))
                            | None => None,
                            Some(Err(reason)) => return Ok(Outcome::Unavailable(reason)),
                        }
                    }
                    SelectedRustSourceDefinitionProjection::Cancelled => {
                        return Ok(Outcome::Cancelled);
                    }
                }
            }
        };
        let Some(unit) = unit else {
            return Ok(if cancellation.is_cancelled() {
                Outcome::Cancelled
            } else {
                Outcome::Missing
            });
        };
        let candidate_set =
            match self.rust_reverse_candidate_set_with_reason(&unit, extra_names, cancellation)? {
                RustReverseCandidateOutcome::Ready((set, _)) => set,
                RustReverseCandidateOutcome::Unavailable(reason) => {
                    return Ok(Outcome::Unavailable(reason));
                }
                RustReverseCandidateOutcome::Cancelled => return Ok(Outcome::Cancelled),
            };
        // The candidate set's frontier completion (for example an overlay-added
        // module edge, #12203) must reach the binding world: the enumerated
        // sites alone cannot show references in an ownership frontier the
        // selection does not place.
        let frontier = candidate_set.completion().clone();
        let locators = candidate_set.into_seeded_locators(seeds);
        let mut candidates = Vec::new();
        for locator in locators {
            let roots = self
                .ready
                .inventory
                .connection()
                .prepare_cached(CALLER_ROOTS_SQL)?
                .query_map([locator.relative_path()], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if roots.is_empty() {
                return Ok(if cancellation.is_cancelled() {
                    Outcome::Cancelled
                } else {
                    Outcome::Missing
                });
            }
            candidates.extend(
                roots
                    .into_iter()
                    .map(|root| (PathBuf::from(root), locator.clone())),
            );
        }
        if cancellation.is_cancelled() {
            return Ok(Outcome::Cancelled);
        }
        Ok(Outcome::Ready((candidates, frontier)))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn overlay_reverse_locators(
        &self,
        mount: &SelectedResolutionOperationMount,
        name: &str,
        include_root_demands: bool,
        cancellation: &CancellationToken,
    ) -> Result<Vec<SelectedSemanticLocator>> {
        let conn = self.ready.inventory.connection();
        let blob: i64 = conn
            .prepare_cached(super::super::selected_definition::SELECTED_DEFINITION_BLOB_SQL)?
            .query_row([i64::from(mount.ordinal().get())], |row| row.get(0))?;
        // A dirty buffer's own references are candidates whether they look the
        // name up lexically or route to it through the crate root; the base
        // blob's rows cannot answer for the buffer's current text.
        let keys = self.rust_reverse_lookup_keys(blob, name)?;
        let Some(groups) = read_reverse_candidates(self, &keys, cancellation)? else {
            return Ok(Vec::new());
        };
        let root_sites = if include_root_demands {
            self.blob_root_demand_reference_sites(blob, name, cancellation)?
        } else {
            Vec::new()
        };
        let mut locators = Vec::new();
        for site in groups
            .into_iter()
            .flatten()
            .map(|candidate| candidate.site)
            .chain(root_sites)
        {
            locators.push(SelectedSemanticLocator::new(
                "rust",
                mount.persisted_relative_path(),
                site,
                LoweredSemanticRole::Reference,
            ));
        }
        Ok(locators)
    }

    /// Every reference in one blob whose own lookup names one spelling, in
    /// every namespace the reverse route admits.
    ///
    /// `binder_scope` narrows the answer to the scope chain a named import
    /// binds, which is what a bound name means in the importing file.
    fn scoped_reverse_lookup_sites(
        &self,
        blob: i64,
        name: &str,
        binder_scope: u32,
        cancellation: &CancellationToken,
    ) -> Result<Vec<ResolutionSiteId>> {
        let lexical = self.ready.lexical_source();
        let binder_scope = Some(ResolutionScopeId::new(binder_scope));
        let mut sites = Vec::new();
        for namespace in REVERSE_LOOKUP_NAMESPACES {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let lookup = ResolutionLookupSemanticRecipe::new(Language::Rust, namespace, name)
                .semantic(&self.ready.shared_names());
            let Some(found) =
                lexical.lookup_reference_sites(blob, lookup, binder_scope, cancellation)?
            else {
                return Ok(Vec::new());
            };
            sites.extend(found);
        }
        Ok(sites)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn rust_reverse_candidate_context(&self, blob: i64) -> Result<Option<ReverseContextWitness>> {
        let ordinal = self
            .ready
            .inventory
            .connection()
            .prepare_cached(super::super::resolution_lexical::SELECTED_MOUNT_OF_BLOB_SQL)?
            .query_row([blob], |row| row.get::<_, u32>(0))
            .optional()?;
        Ok(ordinal.map(|ordinal| ReverseContextWitness::new(self, ordinal, blob)))
    }

    fn rust_reverse_lookup_keys(&self, blob: i64, name: &str) -> Result<Vec<ReverseCandidateKey>> {
        let Some(context) = self.rust_reverse_candidate_context(blob)? else {
            return Ok(Vec::new());
        };
        Ok(REVERSE_LOOKUP_NAMESPACES
            .into_iter()
            .map(|namespace| ReverseCandidateKey {
                input_ordinal: 0,
                context: context.clone(),
                lookup: ResolutionLookupSemanticRecipe::new(Language::Rust, namespace, name)
                    .semantic(&self.ready.shared_names()),
                lexical: true,
                root: false,
                qualified: false,
            })
            .collect())
    }

    /// Every reference in one blob whose route to the crate root ends in one
    /// spelling, in every namespace the reverse route admits.
    fn blob_root_demand_reference_sites(
        &self,
        blob: i64,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<ResolutionSiteId>> {
        let lexical = self.ready.lexical_source();
        let mut sites = Vec::new();
        for namespace in REVERSE_LOOKUP_NAMESPACES {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let lookup = ResolutionLookupSemanticRecipe::new(Language::Rust, namespace, name)
                .semantic(&self.ready.shared_names());
            let Some(found) = lexical.root_demand_reference_sites(blob, lookup, cancellation)?
            else {
                return Ok(Vec::new());
            };
            sites.extend(found);
        }
        Ok(sites)
    }

    /// Discovery is shared; existing forward confirmation remains authoritative.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn rust_reverse_candidate_reason_for_test(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            std::result::Result<(), super::super::resolution_selection::MissingDefinitionReason>,
        >,
    > {
        Ok(
            match self.rust_reverse_candidate_set_with_reason(target, &[], cancellation)? {
                RustReverseCandidateOutcome::Ready(_) => Some(Ok(())),
                RustReverseCandidateOutcome::Unavailable(reason) => Some(Err(reason)),
                RustReverseCandidateOutcome::Cancelled => None,
            },
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn rust_reverse_candidate_set_with_reason(
        &self,
        target: &CodeUnit,
        extra_names: &[String],
        cancellation: &CancellationToken,
    ) -> Result<RustReverseCandidateOutcome> {
        if cancellation.is_cancelled() {
            return Ok(RustReverseCandidateOutcome::Cancelled);
        }
        #[cfg(any(test, feature = "test-support"))]
        CANDIDATE_SET_ENUMERATIONS.with(|count| count.set(count.get() + 1));
        let _read = self.ready.inventory.derivation_read()?;
        let conn = self.ready.inventory.connection();
        let has_rust_mounts = self
            .ready
            .content_mounts
            .iter()
            .any(|mount| mount.storage_language() == "rust");
        let (disk, overlay) = if has_rust_mounts {
            (None, self.overlay_root_routes(extra_names, cancellation)?)
        } else {
            (rust_root_route_coverage(conn)?, None)
        };
        let (persisted_roots, mounted_roots) = match overlay {
            Some(OverlayRootCoverage::Disk(base)) => (Some(*base), None),
            Some(OverlayRootCoverage::Matching { base, routes }) => (Some(*base), Some(routes)),
            Some(OverlayRootCoverage::Changed(_)) => (None, None),
            None => (disk, None),
        };
        let rename_spellings = if mounted_roots.is_some()
            && matches!(
                self.rust_overlay_root_routes.get(),
                Some(Some(OverlayRootCoverage::Changed(_)))
            ) {
            <&[String; 2]>::try_from(extra_names).ok()
        } else {
            None
        };
        let hooks = RustReverseNominationHooks {
            operation: self,
            cancellation,
            persisted_roots,
            mounted_roots,
            compare_spellings: !extra_names.is_empty(),
            rename_spellings,
            renamed_target: Cell::new(false),
            rename_exposures: RefCell::default(),
            definition: Cell::new(None),
            unmapped_target: Cell::new(false),
            mounted_sites: RefCell::default(),
            inherent_target: Cell::new(false),
        };
        let mut result = super::reverse_nomination::nominate_reverse_target_with_reason(
            self,
            &hooks,
            target,
            extra_names,
            cancellation,
        )?;
        if let (Some(routes), ReverseNominationOutcome::Ready(candidates), Some(definition)) =
            (mounted_roots, &mut result, hooks.definition.get())
            && std::iter::once(target.identifier())
                .chain(extra_names.iter().map(String::as_str))
                .chain(candidates.names.iter().map(|(_, _, name)| name.as_str()))
                .any(|name| routes.can_reach_open_prefix(name))
        {
            candidates.completion =
                candidates
                    .completion
                    .combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::Unclassified(definition),
                    ]));
        }
        if let (Some(spellings), ReverseNominationOutcome::Ready(candidates), Some(definition)) =
            (rename_spellings, &mut result, hooks.definition.get())
            && candidates.completion == ResolutionCompletion::Complete
            && !edited_imports_stay_in_rename_frontier(
                self,
                spellings,
                &hooks.rename_exposures.borrow(),
                cancellation,
            )?
        {
            candidates.completion =
                candidates
                    .completion
                    .combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::Unclassified(definition),
                    ]));
        }
        if let ReverseNominationOutcome::Ready(candidates) = &mut result {
            for (path, blob, site) in hooks.mounted_sites.into_inner() {
                let Some(observations) = hooks
                    .operation
                    .ready
                    .lexical_source()
                    .type_identity_observation_sites(
                        blob,
                        ResolutionSiteId::new(site),
                        cancellation,
                    )?
                else {
                    return Ok(if cancellation.is_cancelled() {
                        RustReverseCandidateOutcome::Cancelled
                    } else {
                        RustReverseCandidateOutcome::Unavailable(crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition)
                    });
                };
                for site in std::iter::once(ResolutionSiteId::new(site)).chain(observations) {
                    candidates.locators.push(SelectedSemanticLocator::new(
                        "rust",
                        &path,
                        site,
                        LoweredSemanticRole::Reference,
                    ));
                }
            }
            if mounted_roots.is_some() {
                candidates.locators.sort_unstable();
                candidates.locators.dedup();
            }
        }
        if self.has_inactive_rust_placements()?
            && let ReverseNominationOutcome::Ready(candidates) = &mut result
        {
            let inactive = self.inactive_rust_paths(
                candidates
                    .locators
                    .iter()
                    .map(|locator| locator.relative_path()),
            )?;
            candidates
                .locators
                .retain(|locator| !inactive.contains(locator.relative_path()));
        }
        if cancellation.is_cancelled() {
            return Ok(RustReverseCandidateOutcome::Cancelled);
        }
        Ok(match result {
            ReverseNominationOutcome::Ready(set) => {
                RustReverseCandidateOutcome::Ready((set, hooks.inherent_target.get()))
            }
            ReverseNominationOutcome::Unavailable(reason) => {
                RustReverseCandidateOutcome::Unavailable(reason)
            }
            ReverseNominationOutcome::Cancelled => RustReverseCandidateOutcome::Cancelled,
        })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn overlay_root_routes(
        &self,
        extra_names: &[String],
        cancellation: &CancellationToken,
    ) -> Result<Option<&OverlayRootCoverage>> {
        let conn = self.ready.inventory.connection();
        // Content admission can retain a persisted mount for identical bytes.
        // In that case this operation still has ordinary disk coverage.
        if self.rust_overlay_root_routes.get().is_none() {
            let coverage = if let Some(base) = rust_root_route_coverage(conn)? {
                Some(OverlayRootCoverage::Disk(base))
            } else {
                match rust_overlay_root_coverage(conn)? {
                    Some((base, true)) => {
                        super::super::rust_placement_root_routes::resolve_overlay_routes(
                            conn,
                            &base.0,
                            cancellation,
                            self.ready.store.retention_budget(),
                        )?
                        .map(|routes| OverlayRootCoverage::Matching { base, routes })
                    }
                    Some((base, false)) => Some(OverlayRootCoverage::Changed(base)),
                    None => None,
                }
            };
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            self.rust_overlay_root_routes.get_or_init(|| coverage);
        }
        let coverage = self.rust_overlay_root_routes.get().and_then(Option::as_ref);
        let (Some(OverlayRootCoverage::Changed(base)), Ok(names)) =
            (coverage, <&[String; 2]>::try_from(extra_names))
        else {
            return Ok(coverage);
        };
        if names[0] == names[1] {
            return Ok(coverage);
        }
        if let Some(cached) = self.rust_rename_root_routes.get() {
            return Ok(if cached.names == *names {
                cached.coverage.as_ref().or(coverage)
            } else {
                coverage
            });
        }
        let routes = if rust_overlay_is_spelling_edit(conn, names, cancellation)? {
            super::super::rust_placement_root_routes::resolve_overlay_routes(
                conn,
                &base.0,
                cancellation,
                self.ready.store.retention_budget(),
            )?
            .map(|routes| OverlayRootCoverage::Matching {
                base: *base,
                routes,
            })
        } else {
            None
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        Ok(self
            .rust_rename_root_routes
            .get_or_init(|| RenameRootCoverage {
                names: names.clone(),
                coverage: routes,
            })
            .coverage
            .as_ref()
            .or(coverage))
    }

    /// The relative paths of the files whose reference-inventory gaps may
    /// name `target`, over every file that can reach it; `None` when
    /// cancelled.
    ///
    /// Name discovery finds only enumerated references. A file whose only
    /// possible reference sits in a region the producer could not enumerate,
    /// such as a `tokio::select!` arm that does not parse as an expression
    /// list, has no name row for the target and is never nominated. An answer
    /// admitted to the nominated files would then never examine that file's
    /// gap and would certify absence (#13858). These are the same gap
    /// predicates the answer applies to its admitted files, so a frontier
    /// proven unable to name the target nominates nothing. The gap rows live
    /// in the reverse-query operation's temp table.
    fn rust_reverse_open_frontier_paths(
        &self,
        target: &CodeUnit,
        target_names: &[(i64, String, String)],
        cancellation: &CancellationToken,
    ) -> Result<
        std::result::Result<
            Option<Vec<String>>,
            super::super::resolution_selection::MissingDefinitionReason,
        >,
    > {
        if cancellation.is_cancelled()
            || self
                .ready
                .inventory
                .selected_read_cancellation()
                .is_cancelled()
        {
            return Ok(Ok(None));
        }
        let definition = match self.locate_rust_definition(target, cancellation)? {
            SelectedRustDefinitionSemanticOutcome::Found(definition) => definition,
            SelectedRustDefinitionSemanticOutcome::Cancelled => return Ok(Ok(None)),
            SelectedRustDefinitionSemanticOutcome::Unavailable => {
                return Ok(Err(super::super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition));
            }
            SelectedRustDefinitionSemanticOutcome::Missing => {
                panic!("a nominated target keeps its definition within one operation: {target:?}")
            }
        };
        let sites = materialize_gap_candidate_sites(
            self,
            definition,
            target,
            target_names,
            &[],
            false,
            cancellation,
        )?;
        let gaps =
            target_scoped_reference_inventory_gaps(self, &sites, target, &[], &[], cancellation);
        release_gap_candidate_sites(self, sites)?;
        let gaps = gaps?;
        if cancellation.is_cancelled()
            || self
                .ready
                .inventory
                .selected_read_cancellation()
                .is_cancelled()
            || gaps
                .completion
                .contains_reason(crate::analyzer::resolution::ResolutionIncompleteReason::Cancelled)
        {
            return Ok(Ok(None));
        }
        Ok(Ok(Some(gaps.open_paths)))
    }
}

type RootRouteCoverage = ([u8; 32], [u8; 32]);

/// Validate once before the target loop. A certificate counts file groups,
/// including empty products. Missing placements, mounts or seals invalidate it.
#[doc(hidden)]
pub const ROOT_ROUTE_COVERAGE_SQL: &str = r#"
SELECT coverage.authority_digest,coverage.derivation_identity
FROM temp.selected_rust_root_route_coverage coverage
WHERE coverage.expected_file_count = (
 SELECT CASE WHEN COUNT(*)=COUNT(verified) THEN COUNT(*) ELSE -1 END
 FROM (
  SELECT CASE
   WHEN COUNT(*)=COUNT(attributes.placement) AND COUNT(*)=seal.placement_count
   THEN 1 END AS verified
  FROM temp.selected_rust_unit_summaries unit
  CROSS JOIN main.resolution_unit_summary_placements placed ON placed.summary_id=unit.summary_id
  CROSS JOIN main.resolution_unit_summary_members member USING(summary_id,member_ordinal)
  LEFT JOIN main.rust_resolution_unit_summary_placement_attributes_surface attributes
   USING(summary_id,container_path,member_ordinal)
  LEFT JOIN temp.selected_resolution_mounts mount ON mount.storage_language='rust'
   AND mount.persisted_relative_path=member.rel_path
  LEFT JOIN main.rust_placement_root_route_selections selection ON selection.workspace_id=coverage.workspace_id AND selection.lang='rust'
   AND selection.generation=coverage.generation AND selection.unit_key=unit.unit_key
   AND selection.rel_path=member.rel_path AND selection.summary_id=unit.summary_id
   AND selection.blob_id=mount.blob_id AND selection.valid_from<=coverage.revision
   AND (selection.valid_until IS NULL OR coverage.revision<selection.valid_until)
  LEFT JOIN main.rust_placement_root_route_seals seal
   ON seal.summary_id=unit.summary_id AND seal.rel_path=member.rel_path AND seal.blob_id=mount.blob_id
   AND seal.authority_digest=selection.product_digest AND seal.derivation_identity=coverage.derivation_identity
  WHERE attributes.placement IS NULL OR attributes.placement<>'enum_declaration'
  GROUP BY unit.summary_id,member.rel_path,mount.blob_id
 ))
"#;

// The retained revision still needs every seal. A replacement can stand in
// for an exact masked file only after admission has mounted its complete
// interior. Matching surfaces let unchanged files keep their indexed
// endpoints. A changed surface leaves ordinary reverse coverage open.
const OVERLAY_ROOT_ROUTE_COVERAGE_SQL: &str = r#"
SELECT coverage.authority_digest, coverage.derivation_identity, NOT EXISTS (
 SELECT 1 FROM temp.selected_resolution_overlay_masks mask
 JOIN temp.selected_resolution_mounts mount ON mount.storage_language=mask.storage_language
  AND mount.persisted_relative_path=mask.persisted_relative_path
 LEFT JOIN main.blobs base ON base.blob_oid=mask.masked_blob_oid AND base.lang='rust'
  AND base.generation=mount.generation AND base.parse_variant=x''
 LEFT JOIN main.surface_sets prior ON prior.blob_id=base.id AND prior.list_digest=?1
 LEFT JOIN main.surface_sets current ON current.blob_id=mount.blob_id AND current.list_digest=?1
 WHERE mask.storage_language='rust' AND (base.id IS NULL OR (
  base.id<>mount.blob_id AND (
   prior.fingerprint IS NULL OR current.fingerprint IS NULL OR prior.fingerprint<>current.fingerprint
  )))
)
FROM temp.selected_rust_base_root_route_coverage coverage
WHERE coverage.expected_file_count = (
 SELECT CASE WHEN COUNT(*)=COUNT(verified) THEN COUNT(*) ELSE -1 END
 FROM (
  SELECT CASE WHEN COUNT(*)=COUNT(attributes.placement)
   AND COUNT(*)=seal.placement_count AND (
    (mount.file_version_id IS NOT NULL AND mount.blob_id=attachment.id)
    OR (mount.file_version_id IS NULL AND mask.masked_blob_oid=attachment.blob_oid)
   ) THEN 1 END AS verified
  FROM temp.selected_rust_unit_summaries unit
  CROSS JOIN main.resolution_unit_summary_placements placed ON placed.summary_id=unit.summary_id
  CROSS JOIN main.resolution_unit_summary_members member USING(summary_id,member_ordinal)
  LEFT JOIN main.rust_resolution_unit_summary_placement_attributes_surface attributes
   USING(summary_id,container_path,member_ordinal)
  LEFT JOIN main.workspace_file_versions file INDEXED BY idx_workspace_file_versions_snapshot_kind
   ON file.workspace_id=coverage.workspace_id AND file.lang='rust' AND file.generation=coverage.generation
   AND file.input_kind='source' AND file.rel_path=member.rel_path AND file.valid_from<=coverage.revision
   AND (file.valid_until IS NULL OR coverage.revision<file.valid_until)
  LEFT JOIN main.blobs attachment ON attachment.blob_oid=file.blob_oid
   AND attachment.lang=file.lang AND attachment.generation=file.generation AND attachment.parse_variant=x''
  LEFT JOIN temp.selected_resolution_mounts mount ON mount.storage_language='rust'
   AND mount.persisted_relative_path=member.rel_path
  LEFT JOIN temp.selected_resolution_overlay_masks mask ON mask.storage_language='rust'
   AND mask.persisted_relative_path=member.rel_path
  LEFT JOIN main.rust_placement_root_route_selections selection ON selection.workspace_id=coverage.workspace_id AND selection.lang='rust'
   AND selection.generation=coverage.generation AND selection.unit_key=unit.unit_key
   AND selection.rel_path=member.rel_path AND selection.summary_id=unit.summary_id
   AND selection.blob_id=attachment.id AND selection.valid_from<=coverage.revision
   AND (selection.valid_until IS NULL OR coverage.revision<selection.valid_until)
  LEFT JOIN main.rust_placement_root_route_seals seal
   ON seal.summary_id=unit.summary_id AND seal.rel_path=member.rel_path AND seal.blob_id=attachment.id
   AND seal.authority_digest=selection.product_digest AND seal.derivation_identity=coverage.derivation_identity
  WHERE attributes.placement IS NULL OR attributes.placement<>'enum_declaration'
  GROUP BY unit.summary_id,member.rel_path,attachment.id
 ))
 AND NOT EXISTS (
  SELECT 1 FROM temp.selected_resolution_overlay_masks mask
  LEFT JOIN main.workspace_file_versions base ON base.file_version_id=mask.masked_file_version_id
   AND base.workspace_id=coverage.workspace_id AND base.generation=coverage.generation
   AND base.lang=mask.storage_language AND base.input_kind='source' AND base.rel_path=mask.persisted_relative_path
   AND base.valid_from<=coverage.revision AND (base.valid_until IS NULL OR coverage.revision<base.valid_until)
   AND base.blob_oid=mask.masked_blob_oid AND unhex(base.projection_digest)=mask.masked_projection_digest
  LEFT JOIN temp.selected_resolution_mounts mount ON mount.storage_language=mask.storage_language
   AND mount.persisted_relative_path=mask.persisted_relative_path
  WHERE mask.storage_language='rust' AND (mask.intent<>'replacement'
   OR base.file_version_id IS NULL OR mount.mount_ordinal IS NULL OR mount.file_version_id IS NOT NULL)
 )
 AND NOT EXISTS (
  SELECT 1 FROM temp.selected_resolution_mounts mount
  LEFT JOIN temp.selected_resolution_overlay_masks mask
   ON mask.storage_language=mount.storage_language AND mask.persisted_relative_path=mount.persisted_relative_path
  LEFT JOIN main.resolution_fragment_interiors interior ON interior.blob_id=mount.blob_id
   AND interior.interior_digest=mount.interior_digest AND interior.publication_state='complete'
  WHERE mount.storage_language='rust' AND mount.file_version_id IS NULL AND (
   mask.masked_file_version_id IS NULL
   OR interior.expected_root_route_segment_count IS NOT (
    SELECT COUNT(*) FROM main.resolution_root_route_segments segment WHERE segment.blob_id=mount.blob_id)
   OR interior.expected_semantic_site_count IS NOT (
    SELECT COUNT(*) FROM main.resolution_semantic_sites site WHERE site.blob_id=mount.blob_id))
 )
"#;

// Surface equality is authority only for publications from this binary's
// structural format. A missing or stale side takes the existing changed path.
fn current_overlay_surfaces_sql(sql: &str) -> String {
    let prior = crate::analyzer::store::surface_relations::current_surface_sql("prior", "base");
    let current =
        crate::analyzer::store::surface_relations::current_surface_sql("current", "mounted_blob");
    sql.replace(
        "LEFT JOIN main.surface_sets prior ON prior.blob_id=base.id AND prior.list_digest=?1",
        &format!("LEFT JOIN main.blobs mounted_blob ON mounted_blob.id=mount.blob_id\n LEFT JOIN main.surface_sets prior ON prior.blob_id=base.id AND prior.list_digest=?1 AND {prior}"),
    ).replace(
        "LEFT JOIN main.surface_sets current ON current.blob_id=mount.blob_id AND current.list_digest=?1",
        &format!("LEFT JOIN main.surface_sets current ON current.blob_id=mount.blob_id AND current.list_digest=?1 AND {current}"),
    )
}

fn rust_overlay_root_coverage(
    conn: &rusqlite::Connection,
) -> Result<Option<(RootRouteCoverage, bool)>> {
    use rusqlite::OptionalExtension;

    Ok(conn
        .prepare_cached(&current_overlay_surfaces_sql(
            OVERLAY_ROOT_ROUTE_COVERAGE_SQL,
        ))?
        .query_row(
            [super::super::surface_relations::surface_list_digest("rust")],
            |row| Ok(((row.get(0)?, row.get(1)?), row.get(2)?)),
        )
        .optional()?)
}

fn rust_root_route_coverage(conn: &rusqlite::Connection) -> Result<Option<RootRouteCoverage>> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .prepare_cached(ROOT_ROUTE_COVERAGE_SQL)?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?)
}

pub(super) enum OverlayRootCoverage {
    Disk(RootRouteCoverage),
    Matching {
        base: RootRouteCoverage,
        routes: super::super::rust_placement_root_routes::OverlayRoutes,
    },
    Changed(RootRouteCoverage),
}

pub(super) struct RenameRootCoverage {
    names: [String; 2],
    coverage: Option<OverlayRootCoverage>,
}

const CHANGED_RENAME_MOUNTS: &str = r#"
SELECT base.id,mount.blob_id,mount.persisted_relative_path
FROM temp.selected_resolution_overlay_masks mask
CROSS JOIN temp.selected_resolution_mounts mount ON mount.storage_language=mask.storage_language
 AND mount.persisted_relative_path=mask.persisted_relative_path
CROSS JOIN main.blobs base ON base.blob_oid=mask.masked_blob_oid
 AND base.lang='rust' AND base.generation=mount.generation AND base.parse_variant=x''
LEFT JOIN main.surface_sets prior ON prior.blob_id=base.id AND prior.list_digest=?1
LEFT JOIN main.surface_sets current ON current.blob_id=mount.blob_id AND current.list_digest=?1
WHERE mask.storage_language='rust' AND base.id<>mount.blob_id
 AND (prior.fingerprint IS NULL OR current.fingerprint IS NULL OR prior.fingerprint<>current.fingerprint)
"#;

// A named import of the new spelling can acquire the renamed declaration
// even when its old route was unresolved or led to a different target.
// Inspect the base imports so a counterfactual's own edited imports of the
// renamed declaration do not trigger this guard.
const BASE_IMPORT_OF_RENAME_SPELLING: &str = r#"
SELECT 1
FROM main.source_imports AS imports INDEXED BY idx_source_imports_identifier
CROSS JOIN temp.selected_resolution_mounts AS mount
 INDEXED BY selected_resolution_mounts_blob_ordinal
 ON mount.blob_id=imports.blob_id AND mount.storage_language='rust'
 AND mount.file_version_id IS NOT NULL
WHERE imports.identifier=?1 AND NOT imports.is_wildcard
 AND imports.path_kind='namespace'
UNION ALL
SELECT 1
FROM temp.selected_resolution_overlay_masks AS mask
CROSS JOIN temp.selected_resolution_mounts AS mount
 ON mount.storage_language=mask.storage_language
 AND mount.persisted_relative_path=mask.persisted_relative_path
CROSS JOIN main.blobs AS blob ON blob.blob_oid=mask.masked_blob_oid
 AND blob.lang='rust' AND blob.generation=mount.generation AND blob.parse_variant=x''
CROSS JOIN main.source_imports AS imports INDEXED BY idx_source_imports_identifier
 ON imports.blob_id=blob.id
WHERE mask.storage_language='rust' AND imports.identifier=?1
 AND NOT imports.is_wildcard AND imports.path_kind='namespace'
LIMIT 1
"#;

// A new spelling can acquire a binding in a namespace the base route
// publisher rejected. The source terminal headers find those qualified
// demands without consulting the old binding authority.
const RENAME_ROOT_DEMANDS_SQL: &str = r#"
SELECT mount.blob_id, route.reference_source_site
FROM main.resolution_identities AS identity INDEXED BY resolution_identities_spelling
CROSS JOIN main.resolution_path_terminal_headers AS header
 INDEXED BY resolution_path_terminal_headers_search
 ON header.direction='reverse' AND header.identity_id=identity.id
 AND header.symbol_fixed_count>=3
CROSS JOIN temp.selected_resolution_mounts AS mount
 INDEXED BY selected_resolution_mounts_blob_ordinal
 ON mount.blob_id=header.blob_id AND mount.storage_language='rust'
CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_root_terminal
 ON path.blob_id=header.blob_id AND path.root_terminal=identity.id
CROSS JOIN main.resolution_root_route_segments AS route
 ON route.blob_id=path.blob_id AND route.path_key=path.path
 AND route.terminal_spelling=identity.spelling
WHERE identity.spelling=?1 AND identity.semantic_language=?2
"#;

// Join the source import through its stable surface coordinate. Dense import
// ids belong to one blob and can differ even when a summary is carried.
const EDITED_RENAME_IMPORTS_SQL: &str = r#"
SELECT base_id.surface_ordinal,replacement.identifier
FROM main.source_imports AS original INDEXED BY idx_source_imports_identifier
LEFT JOIN main.surface_sets AS base ON base.blob_id=original.blob_id AND base.list_digest=?3
LEFT JOIN main.surface_ids AS base_id ON base_id.set_id=base.set_id AND base_id.id_space=4
 AND base_id.dense_id=original.import_id
LEFT JOIN main.surface_sets AS edited ON edited.blob_id=?2 AND edited.list_digest=?3
LEFT JOIN main.surface_ids AS edited_id INDEXED BY sqlite_autoindex_surface_ids_2 ON edited_id.set_id=edited.set_id AND edited_id.id_space=4
 AND edited_id.surface_ordinal=base_id.surface_ordinal
LEFT JOIN main.source_imports AS replacement ON replacement.blob_id=?2
 AND replacement.import_id=edited_id.dense_id
WHERE original.blob_id=?1 AND original.identifier=?4
 AND NOT original.is_wildcard AND original.path_kind='namespace'
 AND replacement.identifier IS NOT ?4
"#;

// Preserve each selected member even when it has no translation or route.
// Such a row has no target unit key and leaves the rename frontier open.
const EDITED_RENAME_BASE_ROUTES_SQL: &str = r#"
SELECT route.target_unit_key,route.target_module_path,route.target_name,route.namespace,
       target.unit_key IS NULL OR container.summary_id IS NOT NULL OR route.target_name IS 'self'
FROM main.resolution_unit_summary_members AS member
LEFT JOIN main.surface_sets AS surface ON surface.blob_id=member.blob_id AND surface.list_digest=?3
LEFT JOIN main.surface_ids AS import INDEXED BY sqlite_autoindex_surface_ids_2 ON import.set_id=surface.set_id AND import.id_space=4
 AND import.surface_ordinal=?4
LEFT JOIN main.rust_resolution_unit_summary_import_routes AS route
 INDEXED BY rust_resolution_unit_summary_import_routes_site
 ON route.summary_id=member.summary_id AND route.member_ordinal=member.member_ordinal
 AND route.import_id=import.dense_id
LEFT JOIN temp.selected_rust_unit_summaries AS target INDEXED BY selected_rust_unit_summaries_key
 ON target.unit_key=route.target_unit_key
LEFT JOIN main.rust_resolution_unit_summary_container_attributes AS container
 ON container.summary_id=target.summary_id AND container.kind='module'
 AND container.container_path=route.target_module_path || '::' || route.target_name
WHERE member.summary_id=?1 AND member.member_ordinal=?2
"#;

// Check base declarations, exports, generated names, and Cargo extern names
// across namespaces. The source inventory includes inactive items and uses
// the masked original for each replacement.
const BASE_RENAME_NAME_SQL: &str = r#"
SELECT 1
FROM main.rust_resolution_unit_summary_exports_surface AS export
 INDEXED BY rust_resolution_unit_summary_exports_surface_name
CROSS JOIN temp.selected_rust_unit_summaries AS unit
 INDEXED BY selected_rust_unit_summaries_summary ON unit.summary_id=export.summary_id
WHERE export.name=?1
UNION ALL
SELECT 1
FROM main.rust_resolution_unit_summary_generated_names AS generated
 INDEXED BY rust_resolution_unit_summary_generated_names_name
CROSS JOIN temp.selected_rust_unit_summaries AS unit
 INDEXED BY selected_rust_unit_summaries_summary ON unit.summary_id=generated.summary_id
WHERE generated.name=?1
UNION ALL
SELECT 1
FROM main.resolution_unit_summary_dependency_names AS dependency
 INDEXED BY resolution_unit_summary_dependency_names_name
CROSS JOIN temp.selected_rust_unit_summaries AS unit
 INDEXED BY selected_rust_unit_summaries_summary ON unit.summary_id=dependency.summary_id
WHERE dependency.name=?1
UNION ALL
SELECT 1
FROM main.code_units AS declaration INDEXED BY idx_code_units_lang_identifier
CROSS JOIN temp.selected_resolution_mounts AS mount
 INDEXED BY selected_resolution_mounts_blob_ordinal
 ON mount.blob_id=declaration.blob_id AND mount.storage_language='rust'
 AND mount.file_version_id IS NOT NULL
WHERE declaration.lang='rust' AND declaration.identifier=?1
UNION ALL
SELECT 1
FROM main.code_units AS declaration INDEXED BY idx_code_units_lang_identifier
CROSS JOIN main.blobs AS blob ON blob.id=declaration.blob_id
CROSS JOIN main.workspace_file_versions AS version INDEXED BY idx_workspace_file_versions_blob_root
 ON version.blob_oid=blob.blob_oid AND version.lang=blob.lang
 AND version.generation=blob.generation AND version.input_kind='source'
CROSS JOIN temp.selected_resolution_overlay_masks AS mask
 ON mask.storage_language=version.lang AND mask.persisted_relative_path=version.rel_path
 AND mask.masked_file_version_id=version.file_version_id
WHERE declaration.lang='rust' AND declaration.identifier=?1 AND blob.parse_variant=x''
LIMIT 1
"#;

// Imports can traverse any selected dependency of their caller, including
// private bindings and globs. An open inventory cannot prove the new name
// absent, even when no known base declaration uses it.
const OPEN_RENAME_IMPORT_DOMAIN_SQL: &str = r#"
SELECT 1
FROM temp.selected_rust_unit_closure AS unit INDEXED BY selected_rust_unit_closure_summary
CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap ON gap.summary_id=unit.summary_id
WHERE unit.root_unit_key=?1 AND gap.gap_kind IN (
 'external_dependency','unsupported_manifest','open_export_inventory','unknown_activation',
 'unplaced_module','duplicate_placement','unresolved_visibility','unresolved_import','unresolved_reexport')
UNION ALL
SELECT 1
FROM temp.selected_rust_unit_closure AS unit INDEXED BY selected_rust_unit_closure_summary
CROSS JOIN main.rust_resolution_unit_summary_public_surface_gaps AS gap ON gap.summary_id=unit.summary_id
WHERE unit.root_unit_key=?1 AND gap.gap_kind IN (
 'external_dependency','unsupported_manifest','open_export_inventory','unknown_activation',
 'unplaced_module','duplicate_placement','unresolved_visibility','unresolved_import','unresolved_reexport')
UNION ALL
SELECT 1
FROM temp.selected_rust_unit_closure AS unit INDEXED BY selected_rust_unit_closure_summary
CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
 ON owner.summary_id=unit.summary_id
CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS binding
 INDEXED BY rust_summary_alternatives_owner
 ON binding.summary_id=owner.summary_id AND binding.owner_handle=owner.owner_handle
WHERE unit.root_unit_key=?1 AND binding.namespace IN ('type','value','macro') AND binding.name=?2
UNION ALL
SELECT 1
FROM temp.selected_rust_unit_closure AS unit INDEXED BY selected_rust_unit_closure_summary
CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
 ON owner.summary_id=unit.summary_id
CROSS JOIN main.rust_resolution_unit_summary_binding_blockers AS blocker
 ON blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
WHERE unit.root_unit_key=?1 AND blocker.namespace IN ('type','value','macro')
 AND blocker.name IN ('',?2)
LIMIT 1
"#;

// The persisted walk can explain edits to imports already reaching the
// renamed declaration. An import retargeting any other item, especially
// a module alias used by unchanged globs, needs a newly derived frontier.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn edited_imports_stay_in_rename_frontier(
    operation: &SelectedResolutionOperation<'_, '_>,
    [old_name, new_name]: &[String; 2],
    exposures: &BTreeSet<RustRenameExposure>,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let conn = operation.ready.inventory.connection();
    let digest = super::super::surface_relations::surface_list_digest("rust");
    let sql = current_overlay_surfaces_sql(CHANGED_RENAME_MOUNTS);
    let mut mounts = conn.prepare_cached(&sql)?;
    let mut imports = conn.prepare_cached(EDITED_RENAME_IMPORTS_SQL)?;
    let mut routes = conn.prepare_cached(EDITED_RENAME_BASE_ROUTES_SQL)?;
    let mut checked_base_names = false;
    let mut checked_units = BTreeSet::new();
    let mut mounts = mounts.query([digest])?;
    while let Some(mount) = mounts.next()? {
        let base: i64 = mount.get(0)?;
        let edited: i64 = mount.get(1)?;
        let path: String = mount.get(2)?;
        for blob in [base, edited] {
            if super::super::surface_relations::admitted_surface_fingerprint(conn, blob, &digest)?
                .is_none()
            {
                return Ok(false);
            }
        }
        let edits = imports
            .query_map(params![base, edited, digest, old_name], |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if edits.is_empty() {
            continue;
        }
        if !checked_base_names
            && (super::rust_crate_context::STANDARD_CRATES.contains(&new_name.as_str())
                || conn
                    .prepare_cached(BASE_RENAME_NAME_SQL)?
                    .exists([new_name])?)
        {
            return Ok(false);
        }
        checked_base_names = true;
        // Check the same callers that forward confirmation will use. A
        // nested detached module also has a standalone summary, but that
        // fallback's crate-relative bindings belong to a different world.
        let members: BTreeSet<_> = required_reverse_domain(operation, &path)?
            .into_iter()
            .flat_map(|context| context.view.owners)
            .map(|owner| (owner.summary_id, owner.source_member, owner.unit_key))
            .collect();
        if members.is_empty() {
            return Ok(false);
        }
        for (_, _, unit) in &members {
            if cancellation.is_cancelled()
                || (checked_units.insert(*unit)
                    && conn
                        .prepare_cached(OPEN_RENAME_IMPORT_DOMAIN_SQL)?
                        .exists(params![unit, new_name])?)
            {
                return Ok(false);
            }
        }
        for (ordinal, spelling) in edits {
            let Some(ordinal) = ordinal else {
                return Ok(false);
            };
            if spelling.as_ref() != Some(new_name) {
                return Ok(false);
            }
            for &(summary, member, _) in &members {
                let mut routes = routes.query(params![summary, member, digest, ordinal])?;
                let mut found = false;
                while let Some(route) = routes.next()? {
                    let Some(unit): Option<[u8; 32]> = route.get(0)? else {
                        return Ok(false);
                    };
                    if cancellation.is_cancelled()
                        || route.get::<_, bool>(4)?
                        || !exposures.contains(&(unit, route.get(1)?, route.get(2)?, route.get(3)?))
                    {
                        return Ok(false);
                    }
                    found = true;
                }
                if !found {
                    return Ok(false);
                }
            }
        }
    }
    Ok(!cancellation.is_cancelled())
}

fn rust_overlay_is_spelling_edit(
    conn: &rusqlite::Connection,
    names: &[String; 2],
    cancellation: &CancellationToken,
) -> Result<bool> {
    let sql = current_overlay_surfaces_sql(CHANGED_RENAME_MOUNTS);
    let mut statement = conn.prepare_cached(&sql)?;
    let mut rows =
        statement.query([super::super::surface_relations::surface_list_digest("rust")])?;
    let mut changed = false;
    while let Some(row) = rows.next()? {
        changed = true;
        if cancellation.is_cancelled()
            || !super::super::surface_relations::rust_surface_is_spelling_edit(
                conn,
                row.get(0)?,
                row.get(1)?,
                names,
            )?
        {
            return Ok(false);
        }
    }
    Ok(changed)
}

type RustRenameExposure = ([u8; 32], String, String, String);

struct RustReverseNominationHooks<'a, 'store, 'input> {
    operation: &'a SelectedResolutionOperation<'store, 'input>,
    cancellation: &'a CancellationToken,
    persisted_roots: Option<RootRouteCoverage>,
    mounted_roots: Option<&'a super::super::rust_placement_root_routes::OverlayRoutes>,
    compare_spellings: bool,
    rename_spellings: Option<&'a [String; 2]>,
    renamed_target: Cell<bool>,
    rename_exposures: RefCell<BTreeSet<RustRenameExposure>>,
    definition: Cell<Option<SemanticId>>,
    unmapped_target: Cell<bool>,
    mounted_sites: RefCell<BTreeSet<(String, i64, u32)>>,
    inherent_target: Cell<bool>,
}

impl ReverseNominationHooks for RustReverseNominationHooks<'_, '_, '_> {
    fn locate_reverse_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        let definition = match self
            .operation
            .locate_rust_definition(target, cancellation)?
        {
            SelectedRustDefinitionSemanticOutcome::Found(definition) => Some(definition),
            SelectedRustDefinitionSemanticOutcome::Missing
            | SelectedRustDefinitionSemanticOutcome::Unavailable
            | SelectedRustDefinitionSemanticOutcome::Cancelled => None,
        };
        self.definition.set(definition);
        Ok(definition)
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn persisted_target(
        &self,
        mount: &SelectedResolutionOperationMount,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<PersistedTargetOutcome> {
        if cancellation.is_cancelled() {
            return Ok(PersistedTargetOutcome::Cancelled);
        }
        let _snapshot = self.operation.ready.inventory.source_fact_read_lease()?;
        #[cfg(any(test, feature = "test-support"))]
        let force_inventory = BEFORE_MASKED_INVENTORY_FOR_TEST.with(|slot| slot.borrow().is_some());
        #[cfg(not(any(test, feature = "test-support")))]
        let force_inventory = false;
        if !force_inventory
            && self.mounted_roots.is_some()
            && let Some(definition) = self.definition.get()
            && let (Some(ordinal), Some(local)) = (definition.ordinal(), definition.local_key())
        {
            let conn = self.operation.ready.inventory.connection();
            let base = match masked_base_blob(conn, mount.persisted_relative_path())? {
                Ok(base) => base,
                Err(reason) => {
                    self.operation.ready.refuse_selected_read_reuse();
                    return Ok(PersistedTargetOutcome::Unavailable(reason));
                }
            };
            if let Some(base) = base {
                let mounted_blob: i64 = conn
                    .prepare_cached(
                        "SELECT blob_id FROM temp.selected_resolution_mounts WHERE mount_ordinal=?1",
                    )?
                    .query_row([ordinal], |row| row.get(0))?;
                if !super::super::selected_definition::masked_blob_has_complete_interior(
                    conn, base,
                )? || !super::super::surface_relations::surface_set_current(conn, base, "rust")?
                    || !super::super::surface_relations::surface_set_current(
                        conn,
                        mounted_blob,
                        "rust",
                    )?
                {
                    self.operation.ready.refuse_selected_read_reuse();
                    return Ok(PersistedTargetOutcome::Unavailable(super::super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition));
                }
                let coordinate = conn.prepare_cached(
                    "SELECT prior.blob_id, previous.dense_id
                     FROM temp.selected_resolution_mounts mount
                     CROSS JOIN main.resolution_semantic_sites site ON site.blob_id=mount.blob_id
                       AND site.semantic_key=?2 AND site.semantic_role='definition'
                     CROSS JOIN main.surface_sets current ON current.blob_id=mount.blob_id
                       AND current.list_digest=?4
                     CROSS JOIN main.surface_ids rank ON rank.set_id=current.set_id AND rank.id_space=0
                       AND rank.dense_id=site.source_site
                     CROSS JOIN main.surface_sets prior ON prior.blob_id=?3 AND prior.list_digest=?4
                     CROSS JOIN main.surface_ids previous ON previous.set_id=prior.set_id
                       AND previous.id_space=0 AND previous.surface_ordinal=rank.surface_ordinal
                     WHERE mount.mount_ordinal=?1",
                )?.query_row(params![ordinal, local, base, super::super::surface_relations::surface_list_digest("rust")],
                    |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
                self.unmapped_target.set(coordinate.is_none());
                if let (Some((blob, site)), Some([old_name, new_name])) =
                    (coordinate, self.rename_spellings)
                    && target.identifier() == new_name.as_str()
                {
                    self.renamed_target.set(
                        conn.prepare_cached(
                            "SELECT 1 FROM main.source_native_declaration_bridges bridge
                             CROSS JOIN main.source_declaration_units unit
                               USING(blob_id,declaration_id)
                             CROSS JOIN main.code_units declaration USING(blob_id,unit_key)
                             WHERE bridge.blob_id=?1 AND bridge.source_site=?2
                               AND declaration.identifier=?3",
                        )?
                        .exists(params![blob, site, old_name])?,
                    );
                }
                return Ok(PersistedTargetOutcome::Ready(coordinate));
            }
        }
        let coordinate = self
            .operation
            .persisted_reverse_target(mount, target, cancellation)?;
        if let PersistedTargetOutcome::Ready(coordinate) = &coordinate {
            self.unmapped_target.set(coordinate.is_none());
        }
        Ok(coordinate)
    }
    fn overlay_routes(
        &self,
        mount: &SelectedResolutionOperationMount,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<SelectedSemanticLocator>> {
        self.operation.overlay_reverse_locators(
            mount,
            name,
            self.mounted_roots.is_none() || self.compare_spellings,
            cancellation,
        )
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn target_frontier(
        &self,
        target: &CodeUnit,
        definition: SemanticId,
    ) -> Result<super::reverse_nomination::ReverseTargetFrontier> {
        use super::reverse_nomination::ReverseTargetFrontier;
        use crate::analyzer::store::rust_crates::declaration_placements::{
            RustFilePlacementRead, placement_read_key, placements_for_file,
            placements_render_one_name,
        };
        let conn = self.operation.ready.inventory.connection();
        // The reverse search is keyed by the physical definition, so it
        // answers every placement at once. That is the target's answer only
        // when every placement renders the target's name (#15517); otherwise
        // a site in a differently named placement would count as a hit.
        if target.has_multiple_rust_placements() {
            // Unsaved mount edits are not in the saved placements; leave the
            // answer to a fresh analysis instead of guessing from stale ones.
            let overlay_may_move = self
                .operation
                .ready
                .inventory
                .rust_overlay_placement_delta()?
                .is_some_and(|delta| {
                    delta.may_change_placements_of(
                        &crate::analyzer::store::rust_crates::stable_path(
                            target.source().rel_path(),
                        ),
                    )
                });
            if overlay_may_move {
                self.operation.ready.refuse_selected_read_reuse();
                return Ok(ReverseTargetFrontier::Unavailable(
                    crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition,
                ));
            }
            let Some(RustFilePlacementRead::Complete(placements)) =
                placements_for_file(conn, target.source().rel_path())?
            else {
                // An undecided placement can settle later; do not let this
                // refusal be reused past it.
                self.operation.ready.refuse_selected_read_reuse();
                return Ok(ReverseTargetFrontier::Unavailable(
                    crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition,
                ));
            };
            self.operation
                .ready
                .record_declaration_placement_read(placement_read_key(
                    target.source().rel_path(),
                    &placements,
                ));
            if !placements_render_one_name(&placements, target) {
                return Ok(ReverseTargetFrontier::Unavailable(
                    crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition,
                ));
            }
        }
        if conn
            .prepare_cached(UNPLACED_DECLARING_FILE_SQL)?
            .exists([crate::path_utils::rel_path_string(target.source())])?
        {
            return Ok(ReverseTargetFrontier::Unavailable(
                crate::analyzer::store::resolution_selection::MissingDefinitionReason::UnplacedDefinition,
            ));
        }
        // Normalized spelling alone can retarget an existing alias to a
        // different declaration. Only a translated old declaration can use
        // its persisted import frontier to certify the changed spelling.
        let completion = if conn.prepare_cached(OVERLAY_FRONTIER_SQL)?.exists([])? {
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::OverlayFrontierUnknown(
                definition,
            )])
        } else if self.persisted_roots.is_none()
            || self.unmapped_target.get()
            || match self.rename_spellings {
                Some([_, new_name]) => {
                    !self.renamed_target.get()
                        || conn
                            .prepare_cached(BASE_IMPORT_OF_RENAME_SPELLING)?
                            .exists([new_name])?
                }
                None => false,
            }
        {
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::Unclassified(definition)])
        } else {
            ResolutionCompletion::Complete
        };
        Ok(ReverseTargetFrontier::Placed(completion))
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn exposure_seeds(
        &self,
        target: &CodeUnit,
        blob: i64,
        site: i64,
    ) -> Result<ReverseExposureSeeds> {
        let conn = self.operation.ready.inventory.connection();
        // A member declaration has no export row of its own: a trait's
        // associated type is exported by nothing, while the trait that owns it
        // is exported and imported under every route Rust allows. A reference
        // to the member is nameable exactly where its owner is, so the
        // exposure closure runs on the owner's declaration site as well and
        // the blobs it names are then scanned for the member's own name below.
        // Candidates stay provisional: forward confirmation decides which
        // same-named trait each site meant.
        let owner_sites = conn
            .prepare_cached(MEMBER_OWNER_SITE_SQL)?
            .query_map(params![blob, site], |row| {
                Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, bool>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let unoverlaid = if let Some(ordinal) = self
            .definition
            .get()
            .and_then(|definition| definition.ordinal())
        {
            let mount = self
                .operation
                .mount_table()
                .mount_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
            !self.operation.is_overlay_mount(&mount)
        } else {
            false
        };
        self.inherent_target
            .set(unoverlaid && matches!(owner_sites.as_slice(), [(_, true)]));
        let member_of_an_owner = owner_sites.iter().any(|(site, _)| site.is_some());
        let owner_sites = owner_sites.into_iter().filter_map(|(site, _)| site);
        let mut exposures = conn.prepare_cached(EXPORTS_SQL)?;
        let mut exports = Vec::new();
        for exposed_site in std::iter::once(site).chain(owner_sites) {
            exports.extend(
                exposures
                    .query_map(
                        params![
                            blob,
                            exposed_site,
                            crate::path_utils::rel_path_string(target.source())
                        ],
                        ReverseExposure::from_row,
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            );
        }
        if target.kind() == brokk_bifrost_core::analyzer::model::CodeUnitType::Class {
            let spelling = self
                .rename_spellings
                .filter(|_| self.renamed_target.get())
                .map_or(target.identifier(), |[old, _]| old.as_str());
            exports.extend(
                conn.prepare_cached(SAME_BLOB_TYPE_EXPORTS_SQL)?
                    .query_map(
                        params![
                            blob,
                            spelling,
                            site,
                            crate::path_utils::rel_path_string(target.source())
                        ],
                        ReverseExposure::from_row,
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            );
        }
        let mut sources = HashSet::from_iter([(blob, target.identifier().to_owned(), None)]);
        if target.is_macro() {
            for member in conn
                .prepare_cached(TEXTUAL_MACRO_SOURCES_SQL)?
                .query_map([blob], |row| row.get::<_, i64>(0))?
            {
                sources.insert((member?, target.identifier().to_owned(), None));
            }
        }
        Ok(ReverseExposureSeeds {
            exposures: exports,
            sources,
            unbound_spelling: member_of_an_owner.then(|| target.identifier().to_owned()),
        })
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn exposure_successors(
        &self,
        exposure: &ReverseExposure,
        extra_names: &[String],
    ) -> Result<ReverseExposureStep> {
        let conn = self.operation.ready.inventory.connection();
        let ReverseExposure {
            key,
            module,
            name,
            namespace,
            depth,
            ..
        } = exposure;
        if self.rename_spellings.is_some() {
            self.rename_exposures.borrow_mut().insert((
                key.as_slice()
                    .try_into()
                    .expect("Rust unit keys are 32 bytes"),
                module.clone(),
                name.clone(),
                namespace.clone(),
            ));
        }
        let mut candidates = Vec::new();
        let mut sources = Vec::new();
        let mut successors = Vec::new();
        // A blob that routes to the exposure by a qualified path also
        // binds the name it ends on when the path is a `use`, and the
        // blob's later lexical uses of that binding are references to the
        // same target. The route rows name the blob; the lexical half
        // below finds those uses. Forward confirmation proves each.
        if let Some((authority, derivation)) = &self.persisted_roots {
            for spelling in std::iter::once(name).chain(extra_names.iter()) {
                let rows = read_root_references(
                    conn,
                    key,
                    module,
                    spelling,
                    authority,
                    derivation,
                    self.cancellation,
                )?;
                let Some(rows) = rows else {
                    return Ok(ReverseExposureStep {
                        candidates: Vec::new(),
                        sources: Vec::new(),
                        successors: Vec::new(),
                    });
                };
                for (route_blob, site) in rows {
                    candidates.push((route_blob, site));
                    sources.push((route_blob, spelling.clone(), None));
                }
            }
        }
        if let Some(routes) = self.mounted_roots {
            for spelling in std::iter::once(name).chain(extra_names.iter()) {
                for route in routes.candidates(
                    key.as_slice()
                        .try_into()
                        .expect("Rust unit keys are 32 bytes"),
                    module,
                    spelling,
                ) {
                    // A blob may be mounted at several paths. The exposure
                    // certified this particular placement, so retain its path.
                    self.mounted_sites.borrow_mut().insert(route.clone());
                    sources.push((route.1, spelling.clone(), None));
                }
            }
        }
        for row in conn
            .prepare_cached(MODULE_SOURCES_SQL)?
            .query_map(params![key, module], |row| row.get::<_, i64>(0))?
        {
            sources.push((row?, name.clone(), None));
        }
        for row in conn.prepare_cached(IMPORTS_SQL)?.query_map(
            params![key, module, name, namespace],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<u32>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )? {
            let (source, bound, scope, crate_summary, key, module) = row?;
            sources.push((source, bound.clone(), scope));
            successors.push(ReverseExposure {
                summary_id: crate_summary,
                key,
                module,
                name: bound,
                namespace: namespace.clone(),
                scope: None,
                depth: depth + 1,
            });
        }
        // A glob import binds every name its target exposes under the
        // importing module's own path, which is a further exposure for the
        // same reason a named import is: `use super::*;` in a child module
        // reaches the name only through the parent's own glob, and the
        // export fixpoint records neither, because a private `use` is not
        // an export row. Adding the importing blob as a scan source alone
        // stopped the chase after one hop, so a name two globs deep had no
        // candidate at all.
        for row in conn
            .prepare_cached(GLOBS_SQL)?
            .query_map(params![key, module], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<u32>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?
        {
            let (blob, scope, glob_crate_summary, glob_key, glob_module) = row?;
            sources.push((blob, name.clone(), scope));
            successors.push(ReverseExposure {
                summary_id: glob_crate_summary,
                key: glob_key,
                module: glob_module,
                name: name.clone(),
                namespace: namespace.clone(),
                scope: None,
                depth: depth + 1,
            });
        }
        Ok(ReverseExposureStep {
            candidates,
            sources,
            successors,
        })
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn source_ranges(
        &self,
        target: &CodeUnit,
        sources: &HashSet<ReverseLookupSource>,
    ) -> Result<Vec<SelectedSemanticLocator>> {
        let conn = self.operation.ready.inventory.connection();
        let mut macro_invocation_locators = Vec::new();
        if target.is_macro() {
            let mut invocations = conn.prepare_cached(TEXTUAL_MACRO_INVOCATION_RANGES_SQL)?;
            for (blob, name, _) in sources {
                for row in invocations.query_map(params![blob, name], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, usize>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })? {
                    let (path, start, spelling) = row?;
                    macro_invocation_locators.push(SelectedSemanticLocator::for_reference_range(
                        "rust",
                        path,
                        start,
                        start + spelling.len(),
                    ));
                }
            }
        }
        Ok(macro_invocation_locators)
    }
    fn source_lookup(
        &self,
        blob: i64,
        name: &str,
        scope: Option<u32>,
        cancellation: &CancellationToken,
    ) -> Result<ReverseSourceLookup> {
        let mut candidates = Vec::new();
        let mut lookup_keys = Vec::new();
        // A bound name is visible only inside the binder's own scope
        // chain; an unbound one is visible to every lookup in the blob.
        if let Some(scope) = scope {
            for site in
                self.operation
                    .scoped_reverse_lookup_sites(blob, name, scope, cancellation)?
            {
                candidates.push((blob, site.get()));
            }
        } else {
            lookup_keys.extend(self.operation.rust_reverse_lookup_keys(blob, name)?);
        }
        Ok(ReverseSourceLookup {
            candidates,
            keys: lookup_keys,
        })
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn root_lookup(
        &self,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<ReverseSourceLookup>> {
        let conn = self.operation.ready.inventory.connection();
        let lexical = self.operation.ready.lexical_source();
        let mut candidates = Vec::new();
        let mut root_keys = Vec::new();
        if self
            .rename_spellings
            .is_some_and(|[_, new_name]| name == new_name.as_str())
        {
            let mut query = conn.prepare_cached(RENAME_ROOT_DEMANDS_SQL)?;
            let mut rows = query.query(params![name, language_code(Language::Rust)])?;
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                candidates.push((row.get(0)?, row.get(1)?));
            }
        }
        for namespace in REVERSE_LOOKUP_NAMESPACES {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let symbol = ResolutionLookupSemanticRecipe::new(Language::Rust, namespace, name)
                .semantic(&self.operation.ready.shared_names());
            for blob in conn.prepare_cached(REFERENCE_LOOKUP_BLOBS_SQL)?.query_map(
                [i64::from(
                    symbol
                        .shared_name_id()
                        .expect("a reverse lookup symbol is a shared name")
                        .get(),
                )],
                |row| row.get::<_, i64>(0),
            )? {
                let blob = blob?;
                let Some(imported) =
                    lexical.imported_root_demand_reference_sites(blob, symbol, cancellation)?
                else {
                    return Ok(None);
                };
                if let Some(context) = self.operation.rust_reverse_candidate_context(blob)? {
                    root_keys.push(ReverseCandidateKey {
                        input_ordinal: 0,
                        context,
                        lookup: symbol,
                        lexical: false,
                        root: true,
                        qualified: true,
                    });
                }
                for site in imported {
                    candidates.push((blob, site.get()));
                }
            }
        }
        Ok(Some(ReverseSourceLookup {
            candidates,
            keys: root_keys,
        }))
    }
    fn observation_sites(
        &self,
        blob: i64,
        site: u32,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<ResolutionSiteId>>> {
        self.operation
            .ready
            .lexical_source()
            .type_identity_observation_sites(blob, ResolutionSiteId::new(site), cancellation)
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn site_locators(&self, blob: i64, site: u32) -> Result<Vec<SelectedSemanticLocator>> {
        super::reverse_nomination::selected_site_locators(
            self.operation.ready.inventory.connection(),
            LOCATORS_SQL,
            "rust",
            blob,
            site,
        )
    }
}

/// Authority carried by one selected source/root placement, never a path hash.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "test-support"), derive(serde::Serialize))]
struct RustReverseOwner {
    workspace_id: String,
    generation: i64,
    unit_key: [u8; 32],
    summary_id: i64,
    summary_digest: [u8; 32],
    output_digest: [u8; 32],
    producer_epoch: String,
    derivation_identity: [u8; 32],
    source_member: i64,
    source_module: String,
    source_kind: String,
    source_scope: Option<i64>,
    root_member: i64,
    root_module: String,
    root_kind: String,
    root_scope: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
// Native summaries still collapse test/non-test profiles (#6029). Owners are
// authority for the existing caller-root view, not additional solve sessions.
#[cfg_attr(any(test, feature = "test-support"), derive(serde::Serialize))]
struct RustReverseView {
    caller: PathBuf,
    owners: Vec<RustReverseOwner>,
}

type RustRequiredContext = reverse::ReverseContextId<RustReverseView>;
type RustConfirmedContextBatch =
    reverse::ReverseContextBatch<RustRequiredContext, SelectedRustReferenceAnswer>;

/// A consumer that needs an answer for every requested site, such as a
/// recheck or a contract probe, treats one site stopped by its receiver budget
/// as a budget stop of the whole batch. Only the candidate scan, which
/// publishes each finished site on its own, keeps the partial batch.
fn require_every_site_attempted(
    batch: reverse::ReverseBatch<
        RustConfirmedContextBatch,
        brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit,
    >,
) -> reverse::ReverseBatch<
    RustConfirmedContextBatch,
    brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit,
> {
    match batch {
        reverse::ReverseBatch::Ready(confirmed) => {
            match confirmed.sites.iter().find_map(|site| site.stopped) {
                Some(limit) => reverse::ReverseBatch::Bounded(limit),
                None => reverse::ReverseBatch::Ready(confirmed),
            }
        }
        other => other,
    }
}

/// One identity arena and file-domain index for the enclosing target query.
struct RustReverseDomains {
    proof: reverse::ReverseProofBatch<RustReverseView>,
    files: HashMap<String, Vec<usize>>,
}
impl RustReverseDomains {
    fn new(target: SemanticId) -> Self {
        Self {
            proof: reverse::ReverseProofBatch::new(target, Vec::new()),
            files: HashMap::default(),
        }
    }
    fn admit(&mut self, selected: &SelectedResolutionOperation<'_, '_>, path: &str) -> Result<()> {
        if !self.files.contains_key(path) {
            let indices = self
                .proof
                .extend_contexts(required_reverse_domain(selected, path)?);
            self.files.insert(path.to_owned(), indices);
        }
        Ok(())
    }
    /// The caller roots whose contexts confirm the sites of `path`.
    fn callers_of<'a>(&'a self, path: &str) -> impl Iterator<Item = &'a Path> + 'a {
        self.files
            .get(path)
            .expect("file domain precedes nomination filtering")
            .iter()
            .map(|&index| self.proof.required[index].view.caller.as_path())
    }
    fn contexts(
        &self,
        selected: &SelectedResolutionOperation<'_, '_>,
        path: &str,
    ) -> Result<Vec<RustRequiredContext>> {
        let mount = selected
            .ready
            .inventory
            .mount_record_for_path("rust", path)?
            .expect("an admitted reverse file has a selected mount");
        let witness = ReverseContextWitness::new(selected, mount.ordinal().get(), mount.blob_id());
        Ok(self
            .files
            .get(path)
            .expect("file domain precedes nomination filtering")
            .iter()
            .map(|&index| reverse::ReverseContextId {
                selected: witness.clone(),
                view: self.proof.required[index].view.clone(),
            })
            .collect())
    }
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn required_reverse_domain(
    selected: &SelectedResolutionOperation<'_, '_>,
    path: &str,
) -> Result<Vec<RustRequiredContext>> {
    let Some(mount) = selected
        .ready
        .inventory
        .mount_record_for_path("rust", path)?
    else {
        return Ok(Vec::new());
    };
    let witness = ReverseContextWitness::new(selected, mount.ordinal().get(), mount.blob_id());
    let mut statement = selected
        .ready
        .inventory
        .connection()
        .prepare_cached(CALLER_ROOTS_SQL)?;
    let mut rows = statement.query([path])?;
    let mut contexts = Vec::<RustRequiredContext>::new();
    while let Some(row) = rows.next()? {
        let root = row.get::<_, String>(0)?;
        let owner = RustReverseOwner {
            workspace_id: row.get(1)?,
            generation: row.get(2)?,
            unit_key: row.get(3)?,
            summary_id: row.get(4)?,
            summary_digest: row.get(5)?,
            output_digest: row.get(6)?,
            producer_epoch: row.get(7)?,
            derivation_identity: row.get(8)?,
            source_member: row.get(9)?,
            source_module: row.get(10)?,
            source_kind: row.get(11)?,
            source_scope: row.get(12)?,
            root_member: row.get(13)?,
            root_module: row.get(14)?,
            root_kind: row.get(15)?,
            root_scope: row.get(16)?,
        };
        if let Some(context) = contexts
            .last_mut()
            .filter(|context| context.view.caller == Path::new(&root))
        {
            context.view.owners.push(owner);
        } else {
            contexts.push(reverse::ReverseContextId {
                selected: witness.clone(),
                view: RustReverseView {
                    caller: PathBuf::from(root),
                    owners: vec![owner],
                },
            });
        }
    }
    Ok(contexts)
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug)]
enum RustCheapExclusion {
    CallShapeOrArity,
    AuthoredMember,
    InactiveCfg,
}

fn record_cheap_exclusion(
    selected: &SelectedResolutionOperation<'_, '_>,
    locator: &SelectedSemanticLocator,
    domains: &mut RustReverseDomains,
    excluded_sites: &mut Vec<(u32, u32)>,
) -> Result<()> {
    let site = locator
        .source_site()
        .expect("a structural exclusion has a source site");
    let mount = selected
        .mount_table()
        .mount_for_path("rust", locator.relative_path())?
        .expect("a selected candidate has a mount");
    // The shared proof and the final target-scoped gap query must both retain
    // this exact exclusion. Independent macro and enumeration gaps stay open.
    excluded_sites.push((mount.ordinal().get(), site.get()));
    reverse::exclude_reverse_site(
        &mut domains.proof,
        locator,
        domains
            .files
            .get(locator.relative_path())
            .expect("admitted file domain"),
        ResolutionCompletion::Complete,
    );
    Ok(())
}

/// A diagnostic sink belongs to one target request, including its zero-hit domain.
#[cfg(any(test, feature = "test-support"))]
struct RustReverseObserver {
    output: Option<PathBuf>,
    rows: Vec<serde_json::Value>,
}
#[cfg(any(test, feature = "test-support"))]
impl RustReverseObserver {
    fn new() -> Self {
        Self {
            output: std::env::var_os("BIFROST_REVERSE_OBSERVER").map(PathBuf::from),
            rows: Vec::new(),
        }
    }
    fn domain(
        &mut self,
        path: &str,
        domain: &[usize],
        arena: &reverse::ReverseProofBatch<RustReverseView>,
        activation: &str,
    ) {
        if self.output.is_none() {
            return;
        }
        self.rows.push(
            serde_json::json!({"stage":"domain","path":path,"activation":activation,
            "contexts":domain.iter().map(|&index| { let row = &arena.required[index]; serde_json::json!({
                "selected":format!("{:?}",row.selected),"view":row.view }) }).collect::<Vec<_>>() }),
        );
    }
    fn cheap_exclusion(&mut self, locator: &SelectedSemanticLocator, proof: RustCheapExclusion) {
        if self.output.is_some() {
            self.rows.push(serde_json::json!({"stage":"cheap_exclusion","locator":format!("{locator:?}"),"proof":format!("{proof:?}")}));
        }
    }
    fn finish(
        self,
        selected: &SelectedResolutionOperation<'_, '_>,
        target: &CodeUnit,
        proof: Option<&reverse::ReverseProofBatch<RustReverseView>>,
        completion: &ResolutionCompletion,
    ) -> Result<()> {
        let Some(output) = self.output else {
            return Ok(());
        };
        let proof = proof
            .map(|proof| {
                reverse::observe_reverse_proof(
                    proof,
                    |view| serde_json::json!(view),
                    |completion| {
                        Ok(serde_json::json!(
                            named_reason_facts(&selected.ready, completion,)?
                                .named
                                .into_details()
                        ))
                    },
                )
            })
            .transpose()?;
        let value = serde_json::json!({"root":selected.ready.project.root(),"target":target.fq_name().as_str(),
            "rows":self.rows,"proof":proof,"completion":format!("{completion:?}")});
        let mut bytes = serde_json::to_vec(&value).expect("JSON observation values serialize");
        bytes.push(b'\n');
        use std::io::Write;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(output)?
            .write_all(&bytes)?;
        Ok(())
    }
}

#[derive(Clone)]
struct RustReverseClosure {
    qualified: bool,
    concrete_prefix: bool,
    local_type_prefix: bool,
}
impl reverse::ReverseClosure for RustReverseClosure {
    fn meet(&mut self, other: Self) {
        self.qualified &= other.qualified;
        self.concrete_prefix &= other.concrete_prefix;
        self.local_type_prefix &= other.local_type_prefix;
    }
}

struct RustClassifiedAnswer {
    binding: Option<crate::analyzer::resolution::FactReverseReferenceBinding>,
    targets: BTreeSet<SemanticId>,
    binding_completion: ResolutionCompletion,
    rejection: ResolutionCompletion,
    contract_inventory: ResolutionCompletion,
}

#[doc(hidden)]
pub fn confirm_rust_reverse_references(
    operation: &mut SelectedResolutionOperation<'_, '_>,
    root: &std::path::Path,
    locators: &[&crate::analyzer::resolution::SelectedSemanticLocator],
    cancellation: &CancellationToken,
) -> Result<crate::analyzer::store::resolution_operation::RustReverseConfirmation> {
    let _timing = crate::profiling::scope("rust_selected::reverse_confirm_blob");
    #[cfg(any(test, feature = "test-support"))]
    operation.attach_active_reverse_sql_work_trace();
    let budget =
        brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget::default();
    let confirmed = operation.confirm_rust_references_for_caller_bounded(
        root,
        locators,
        budget,
        cancellation,
        &mut SelectedResolutionContextMetrics,
        &mut crate::analyzer::resolution::ResolutionBatchMetrics::default(),
    )?;
    #[cfg(any(test, feature = "test-support"))]
    if let Some(output) = std::env::var_os("BIFROST_REVERSE_OBSERVER") {
        // Observe the existing bounded result without finishing or polling the
        // session again. Stopped blobs still leave a charge/outcome receipt.
        let outcome = match &confirmed.session {
            PartialReverseSession::Resolved(reverse::ReverseBatch::Unavailable(_)) => "unavailable",
            PartialReverseSession::Resolved(_) => "complete",
            PartialReverseSession::BudgetStopped { .. } => "bounded",
            PartialReverseSession::Cancelled => "cancelled",
        };
        let value = serde_json::json!({"stage":"session","root":operation.ready.project.root(),
            "caller":root,"locators":format!("{locators:?}"),"outcome":outcome,"work":format!("{:?}",confirmed.work)});
        let mut bytes = serde_json::to_vec(&value).expect("JSON observation values serialize");
        bytes.push(b'\n');
        use std::io::Write;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(output)?
            .write_all(&bytes)?;
    }
    let outcome = match confirmed.session {
        PartialReverseSession::Cancelled => {
            reverse::ReverseBatch::cancelled(reverse::ReverseCancellationStage::Context)
        }
        PartialReverseSession::Resolved(batch) => batch,
        // The locators that finished keep their reports. The in-flight locator
        // and every later one are unattempted, never absent.
        PartialReverseSession::BudgetStopped { finished, limit } => {
            let attempted = finished.len();
            match operation.finish_budget_stopped_reverse_reports(finished, cancellation)? {
                reverse::ReverseBatch::Ready(mut reports) => {
                    reports.extend(locators[attempted..].iter().map(|&locator| {
                        reverse::ReverseSessionReport::Unattempted {
                            locator: locator.clone(),
                            limit,
                        }
                    }));
                    reverse::ReverseBatch::Ready(reports)
                }
                stopped => stopped,
            }
        }
    };
    // Keep the existing consumer mapping; internal lifecycle outcomes stay typed.
    if let reverse::ReverseBatch::Ready(reports) = &outcome
        && reports
            .iter()
            .any(|report| matches!(report, reverse::ReverseSessionReport::Missing { .. }))
    {
        return Err(StoreError::new(
            "reverse candidate has no forward reference",
        ));
    }
    Ok(outcome.map_limit(|never| match never {}))
}

fn rust_reverse_preparation_error<T, L>(outcome: reverse::ReverseBatch<T, L>) -> StoreError {
    match outcome {
        reverse::ReverseBatch::Stale(reason) => {
            StoreError::new(format!("reverse confirmation stale: {reason:?}"))
        }
        reverse::ReverseBatch::Unavailable(reason) => {
            StoreError::new(format!("reverse confirmation unavailable: {reason:?}"))
        }
        _ => unreachable!("only a preparation failure reaches its Rust consumer mapping"),
    }
}

enum RustContractCompletion {
    Confirmed(Option<ResolutionCompletion>),
    Incomplete(ResolutionCompletion),
    Cancelled,
    TimeBudgetExceeded,
}

/// Confirm every named site of one caller file in one request. The sites of a
/// candidate blob share everything a point request prepares, so the reverse
/// asks about all of them at once.
type ConfirmReferences<'a> = dyn for<'store, 'input> Fn(
        &mut SelectedResolutionOperation<'store, 'input>,
        &Path,
        &[&SelectedSemanticLocator],
    ) -> Result<RustReverseConfirmation>
    + Sync
    + 'a;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static REVERSE_SQL_WORK: RefCell<Option<(usize, usize)>> = const { RefCell::new(None) };
    /// Candidate sets enumerated on this thread.
    static CANDIDATE_SET_ENUMERATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_candidate_set_enumerations_for_test() {
    CANDIDATE_SET_ENUMERATIONS.with(|count| count.set(0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn candidate_set_enumerations_for_test() -> usize {
    CANDIDATE_SET_ENUMERATIONS.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static REVERSE_SQL_GUARD: RefCell<Vec<(brokk_bifrost_core::attribution::ConnectionTag, brokk_bifrost_core::cache_db::sql_profile::ListenerGuard)>> = const { RefCell::new(Vec::new()) };
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn reverse_sql_work_trace_active() -> bool {
    REVERSE_SQL_WORK.with(|work| work.borrow().is_some())
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn attach_reverse_sql_work_trace(connection: &rusqlite::Connection) {
    use brokk_bifrost_core::cache_db::sql_profile::{
        ListenerEvent, attach_listener, connection_tag,
    };
    if connection_tag(connection).is_some_and(|tag| {
        REVERSE_SQL_GUARD.with(|slot| slot.borrow().iter().any(|(known, _)| *known == tag))
    }) {
        return;
    }
    let guard = attach_listener(
        connection,
        std::sync::Arc::new(|event| {
            let (sql, is_row) = match event {
                ListenerEvent::Statement { sql, .. } => (sql, false),
                ListenerEvent::Row { sql, .. } => (sql, true),
                ListenerEvent::Profile { .. } => return,
            };
            if sql.is_some_and(|sql| sql.contains("resolution_fragment_interiors")) {
                return;
            }
            REVERSE_SQL_WORK.with(|work| {
                if let Some(work) = work.borrow_mut().as_mut() {
                    if is_row {
                        work.1 += 1;
                    } else {
                        work.0 += 1;
                    }
                }
            });
        }),
    );
    let tag = connection_tag(connection).expect("reverse SQL trace connection tag");
    REVERSE_SQL_GUARD.with(|slot| slot.borrow_mut().push((tag, guard)));
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn detach_reverse_sql_work_trace(connection: &rusqlite::Connection) {
    // Only this connection's listener: another attached reader keeps counting.
    let tag = brokk_bifrost_core::cache_db::sql_profile::connection_tag(connection)
        .expect("reverse SQL trace connection tag");
    REVERSE_SQL_GUARD.with(|slot| slot.borrow_mut().retain(|(known, _)| *known != tag));
}

/// Whether `semantics` names every reason this completion is incomplete.
fn incomplete_only_for(completion: &ResolutionCompletion, semantics: &HashSet<SemanticId>) -> bool {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return false;
    };
    reasons.iter().all(|reason| {
        matches!(
            reason,
            ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                if semantics.contains(semantic)
        )
    })
}

fn retain_owned_reverse_rejection(
    selected: &SelectedResolutionOperation<'_, '_>,
    completion: ResolutionCompletion,
) -> ResolutionCompletion {
    let ResolutionCompletion::Incomplete(reasons) = &completion else {
        return completion;
    };
    let rebaser = selected.ready.inventory.mount_rebaser().borrow();
    let unowned = reasons
        .iter()
        .copied()
        .filter(|reason| {
            matches!(
                reason,
                ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                    if !rebaser.issued_semantic(*semantic)
                        || matches!(
                            rebaser.registered_semantic_provenance(*semantic),
                            Some(crate::analyzer::resolution::SelectedSemanticProvenance::Shared(identity))
                                if identity
                                    .shared_name()
                                    .is_some_and(|name| !name.is_interned())
                        )
            )
        })
        .collect::<Vec<_>>();
    if unowned.is_empty() {
        return completion;
    }
    reasons.without_reasons(unowned).map_or(
        ResolutionCompletion::Complete,
        ResolutionCompletion::Incomplete,
    )
}

fn call_qualifier_has_explicit_type_arguments(
    selected: &SelectedResolutionOperation<'_, '_>,
    reference: SemanticId,
    cancellation: &CancellationToken,
) -> Result<Option<bool>> {
    use crate::analyzer::resolution::{
        FactPageVisitor, LoweredCallApplicabilityObligation, SelectedTypedFactSource,
        SelectedTypedRow, TypedFactRequest,
    };
    let typed = selected.ready.typed_source();
    let mut owner_argument_counts = Vec::new();
    let mut collect = |rows: &[SelectedTypedRow<LoweredCallApplicabilityObligation>]| {
        owner_argument_counts.extend(
            rows.iter()
                .map(|row| row.row().owner_type_argument_slots().len()),
        );
        Ok(!cancellation.is_cancelled())
    };
    let outcome = match typed.visit_call_applicability_pages_for_callee_references(
        TypedFactRequest::new(&[reference]),
        cancellation,
        &mut FactPageVisitor::new(&mut collect),
    ) {
        Ok(outcome) => outcome,
        Err(_error) if cancellation.is_cancelled() => return Ok(None),
        Err(error) => return Err(error),
    };
    if outcome.is_cancelled() || owner_argument_counts.is_empty() {
        return Ok(Some(true));
    }
    Ok(Some(owner_argument_counts.iter().any(|count| *count > 0)))
}

/// Whether a rejected site's unresolved Type path root is a Cargo dependency
/// alias unavailable to this target. Cargo target kinds have different
/// dependency sets: a `build.rs` may name a normal dependency that exists on
/// the package's library target, and a library may name a build dependency.
/// The manifest-file version ties sibling targets to the package without
/// confusing identically named dependencies in other workspace packages.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn wrong_target_workspace_dependency(
    selected: &SelectedResolutionOperation<'_, '_>,
    locator: &SelectedSemanticLocator,
    reference: SemanticId,
    resolution: &FactResolutionAnswer,
    cancellation: &CancellationToken,
) -> Result<bool> {
    if !resolution.binding().targets().is_empty() {
        return Ok(false);
    }
    let ResolutionCompletion::Incomplete(reasons) = resolution.binding().completion() else {
        return Ok(false);
    };
    let root_semantics = reasons
        .iter()
        .map(|reason| match reason {
            ResolutionIncompleteReason::OpenBoundary {
                semantic,
                status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                ..
            } => Some(*semantic),
            _ => None,
        })
        .collect::<Option<BTreeSet<_>>>();
    let Some(root_semantics) = root_semantics.filter(|roots| roots.len() == 1) else {
        return Ok(false);
    };
    let root_semantic = *root_semantics.iter().next().expect("one root semantic");
    let Some(ordinal) = reference.ordinal() else {
        return Ok(false);
    };
    if root_semantic.ordinal() != Some(ordinal) {
        return Ok(false);
    }
    let mount = SelectedResolutionMountOrdinal::new(ordinal);
    assert_eq!(
        selected
            .mount_table()
            .mount_by_ordinal(mount)?
            .persisted_relative_path(),
        locator.relative_path(),
        "reverse candidate reference belongs to its locator mount"
    );
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    let spelling = selected
        .ready
        .inventory
        .connection()
        .prepare_cached(REFERENCE_ROOT_LOOKUP_SQL)?
        .query_row(
            params![
                i64::from(ordinal),
                i64::from(
                    reference
                        .local_key()
                        .expect("a rejected route names a local qualified reference")
                )
            ],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let Some(spelling) = spelling else {
        return Ok(false);
    };
    let (current_has_alias, sibling_has_workspace_alias): (bool, bool) = selected
        .ready
        .inventory
        .connection()
        .prepare_cached(OTHER_TARGET_WORKSPACE_DEPENDENCY_SQL)?
        .query_row(params![i64::from(ordinal), spelling], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    Ok(!current_has_alias && sibling_has_workspace_alias)
}

/// The syntax that can name a field which a value of its owner supplies.
#[derive(Clone, Copy)]
enum RustInstanceField {
    /// A struct or union field: a dot access can select it.
    DotSelectable,
    /// A field of an enum variant: only a pattern or a variant expression names
    /// it, never a dot access.
    VariantOnly,
}

/// Classify a field target, or return `None` when no receiver value supplies it.
///
/// `CodeUnit::is_field` also covers associated constants, statics and enum
/// variants. A field of an enum variant has the same member row as a struct
/// field, but its owner is itself a constructor member of the enum.
///
/// Owner rows that were not read completely disprove nothing.
fn rust_instance_field(
    selected: &SelectedResolutionOperation<'_, '_>,
    definition: SemanticId,
    cancellation: &CancellationToken,
) -> Result<Option<RustInstanceField>> {
    use crate::analyzer::resolution::{
        FactPageVisitor, LoweredMemberOwnerProperty, SelectedTypedFactSource, SelectedTypedRow,
        TypedFactRequest,
    };
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionMemberAccess, ResolutionMemberKind,
    };

    let typed = selected.ready.typed_source();
    // A field declaration has one owner, repeated for each selected mount.
    let mut owner = None;
    let mut read_owner = |rows: &[SelectedTypedRow<LoweredMemberOwnerProperty>]| {
        owner = rows
            .iter()
            .map(|row| row.row())
            .find(|row| row.access() == ResolutionMemberAccess::Instance)
            .map(|row| row.owner_definition())
            .or(owner);
        Ok(!cancellation.is_cancelled())
    };
    let outcome = typed.visit_member_owner_pages_for_definitions(
        TypedFactRequest::new(&[definition]),
        cancellation,
        &mut FactPageVisitor::new(&mut read_owner),
    )?;
    let Some(owner) = owner else {
        let complete =
            outcome.is_exhausted() && outcome.evidence() == &ResolutionCompletion::Complete;
        return Ok((!complete).then_some(RustInstanceField::DotSelectable));
    };
    let mut variant_owner = false;
    let mut read_variant = |rows: &[SelectedTypedRow<LoweredMemberOwnerProperty>]| {
        variant_owner |= rows
            .iter()
            .any(|row| row.row().kind() == ResolutionMemberKind::Constructor);
        Ok(!cancellation.is_cancelled())
    };
    typed.visit_member_owner_pages_for_definitions(
        TypedFactRequest::new(&[owner]),
        cancellation,
        &mut FactPageVisitor::new(&mut read_variant),
    )?;
    Ok(Some(if variant_owner {
        RustInstanceField::VariantOnly
    } else {
        RustInstanceField::DotSelectable
    }))
}

/// Whether `reference` spells `field`.
///
/// Nomination also returns sites that spell the owner or an alias.
fn reference_spells_field(
    selected: &SelectedResolutionOperation<'_, '_>,
    reference: SemanticId,
    field: &str,
    cancellation: &CancellationToken,
) -> Result<bool> {
    use crate::analyzer::resolution::{
        FactPageVisitor, ResolutionLookupSemanticRecipe, SelectedQualifiedRoute,
        SelectedTypedFactSource, TypedFactRequest,
    };

    let lookup =
        ResolutionLookupSemanticRecipe::new(Language::Rust, ResolutionNamespace::Value, field)
            .semantic(&selected.ready.shared_names());
    let mut spelled = false;
    let mut read_route = |routes: &[SelectedQualifiedRoute]| {
        spelled |= routes
            .iter()
            .any(|route| route.row().source_lookup() == lookup);
        Ok(!cancellation.is_cancelled())
    };
    selected
        .ready
        .typed_source()
        .visit_qualified_route_pages_for_references(
            TypedFactRequest::new(&[reference]),
            cancellation,
            &mut FactPageVisitor::new(&mut read_route),
        )?;
    Ok(spelled)
}

/// Whether an unbound site whose receiver was not decided can name the target.
///
/// The resolver closes such a site as a negative, which is not proof that the
/// target is unused. A field target needs its own rule: a call does not name a
/// field, and a record literal's owner was looked up by name.
fn undecided_receiver_can_name_target(
    selected: &SelectedResolutionOperation<'_, '_>,
    locator: &SelectedSemanticLocator,
    reference: SemanticId,
    input: &RustReverseRetentionInput<'_>,
    answer: &FactResolutionAnswer,
    cancellation: &CancellationToken,
) -> Result<bool> {
    use crate::analyzer::resolution::DeclarationAccessDecision;

    match input.instance_field {
        None => Ok(crate::analyzer::resolution::undecided_callable_receiver(
            answer,
        )),
        Some(RustInstanceField::VariantOnly) => Ok(false),
        Some(RustInstanceField::DotSelectable) => Ok(
            crate::analyzer::resolution::undecided_field_receiver(answer)
                && reference_spells_field(
                    selected,
                    reference,
                    input.target.identifier(),
                    cancellation,
                )?
                && target_access_decision_at(
                    selected,
                    locator,
                    input.definition,
                    reference,
                    cancellation,
                )? != Some(DeclarationAccessDecision::Denied),
        ),
    }
}

/// Whether a trait member target's owner is not nameable at a rejected site.
///
/// A rejected `Foo::f()` whose lookup found no `f` keeps the open member
/// surface (`open_callable_member_surfaces`: an unindexed trait, a blanket
/// impl or a `Deref` chain could supply `f`). None of them can make the site
/// the member of a trait that is not in scope there: rustc looks a method or
/// associated function up only in inherent impls and in the traits in scope
/// (E0599), and a blanket impl or `Deref` step still needs the trait in
/// scope. A member-owner row can also describe a field or another non-trait
/// owner, where that rule does not exclude the target and the open surface
/// must remain.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn member_owner_unnameable_at(
    selected: &SelectedResolutionOperation<'_, '_>,
    definition: SemanticId,
    reference: SemanticId,
    cancellation: &CancellationToken,
) -> Result<bool> {
    use crate::analyzer::resolution::{
        FactPageVisitor, LoweredMemberOwnerProperty, RustImplementedTraits,
        SelectedTypedFactSource, SelectedTypedRow, TypedFactRequest,
    };
    let typed = selected.ready.typed_source();
    let mut owners = Vec::new();
    let mut collect = |rows: &[SelectedTypedRow<LoweredMemberOwnerProperty>]| {
        owners.extend(rows.iter().map(|row| row.row().owner_definition()));
        Ok(!cancellation.is_cancelled())
    };
    let outcome = typed.visit_member_owner_pages_for_definitions(
        TypedFactRequest::new(&[definition]),
        cancellation,
        &mut FactPageVisitor::new(&mut collect),
    )?;
    if outcome.is_cancelled() {
        return Ok(false);
    }
    if let [owner] = owners.as_slice() {
        let (Some(owner_mount), Some(owner_key)) = (owner.ordinal(), owner.local_key()) else {
            return Ok(false);
        };
        let owner_is_trait = selected
            .ready
            .inventory
            .connection()
            .prepare_cached(MEMBER_OWNER_IS_TRAIT_SQL)?
            .query_row(
                params![i64::from(owner_mount), i64::from(owner_key)],
                |row| row.get::<_, bool>(0),
            )?;
        if !owner_is_trait {
            return Ok(false);
        }
        return Ok(matches!(
            typed.rust_trait_nameable_at(*owner, reference, cancellation)?,
            RustImplementedTraits::Traits(traits) if traits.is_empty()
        ));
    }
    if !owners.is_empty() {
        return Ok(false);
    }
    // A dependency's local trait can close its associated-member surface at
    // this boundary even when its private impl trait was not exported. Query
    // impl-item traits only when the indexed owner rows have no answer.
    let RustImplementedTraits::Traits(traits) =
        typed.rust_impl_item_traits(definition, cancellation)?
    else {
        return Ok(false);
    };
    if traits.is_empty() {
        return Ok(false);
    }
    for trait_definition in traits {
        match typed.rust_trait_nameable_at(trait_definition, reference, cancellation)? {
            RustImplementedTraits::Traits(nameable) if nameable.is_empty() => {}
            RustImplementedTraits::Traits(_)
            | RustImplementedTraits::Undecided(_)
            | RustImplementedTraits::Unplaced => {
                return Ok(false);
            }
            RustImplementedTraits::Cancelled => return Ok(false),
        }
    }
    Ok(true)
}

/// The canonical access policy's decision for this exact endpoint, or `None`
/// when the policy could not be read to completion. A caller that closes a
/// site needs the decision its conclusion rests on: `Denied` excludes the
/// target, `Allowed` proves it usable, and everything else proves neither.
fn target_access_decision_at(
    selected: &SelectedResolutionOperation<'_, '_>,
    locator: &SelectedSemanticLocator,
    definition: SemanticId,
    reference: SemanticId,
    cancellation: &CancellationToken,
) -> Result<Option<crate::analyzer::resolution::DeclarationAccessDecision>> {
    use crate::analyzer::resolution::{
        DeclarationAccessRequest, DeclarationAccessRow, FactPageVisitor,
        SelectedDeclarationAccessSource, TypedFactRequest,
    };
    let keys =
        selected.rust_crate_keys_for_file(Path::new(locator.relative_path()), cancellation)?;
    if keys.is_empty() || cancellation.is_cancelled() {
        return Ok(None);
    }
    let policy = selected.crate_set_access_policy(keys)?;
    let request = DeclarationAccessRequest {
        reference,
        definition,
    };
    let mut decision = None;
    let mut collect = |rows: &[DeclarationAccessRow]| {
        for row in rows {
            assert_eq!(row.request, request);
            assert!(decision.replace(row.decision).is_none());
        }
        Ok(!cancellation.is_cancelled())
    };
    let outcome = policy.visit_access_pages(
        &selected.ready.typed_source(),
        TypedFactRequest::new(&[request]),
        cancellation,
        &mut FactPageVisitor::new(&mut collect),
    )?;
    if super::rust_privacy::complete_access_source_read(
        outcome,
        cancellation,
        "Rust inverse endpoint exclusion",
    )?
    .is_some()
    {
        return Ok(None);
    }
    Ok(decision)
}

struct RustReverseQueries<'a, 'store, 'input> {
    selected: &'a mut SelectedResolutionOperation<'store, 'input>,
    cancellation: &'a CancellationToken,
    admitted: Option<&'a HashSet<ProjectFile>>,
    advisory_admitted: Option<&'a HashSet<ProjectFile>>,
    confirm: &'a ConfirmReferences<'a>,
    unavailable: Option<SelectedResolutionUnavailable>,
    stale: Option<SelectedResolutionStale>,
    cancelled: bool,
    inherent_targets: HashMap<CodeUnit, bool>,
    #[cfg(any(test, feature = "test-support"))]
    definition_mounts: HashSet<SelectedResolutionMountOrdinal>,
}

impl RustReverseQueries<'_, '_, '_> {
    /// Record why a target has no selected definition, and return it. The
    /// enclosing operation reports it as its outcome.
    fn missing_definition_unit(
        &mut self,
        target: &CodeUnit,
        reason: crate::analyzer::store::resolution_selection::MissingDefinitionReason,
    ) -> SelectedResolutionUnavailable {
        let reason = SelectedResolutionUnavailable::MissingDefinitionUnit {
            reason,
            storage_language: "rust".into(),
            persisted_relative_path: crate::path_utils::rel_path_string(target.source()),
        };
        self.unavailable = Some(reason.clone());
        reason
    }

    /// Confirm every candidate site of one file. The sites share the file's
    /// crate roots, so the whole group is one point request per root instead
    /// of one per site.
    fn confirm_locators(
        selected: &mut SelectedResolutionOperation<'_, '_>,
        cancellation: &CancellationToken,
        confirm: &ConfirmReferences<'_>,
        locators: &[&SelectedSemanticLocator],
        auxiliary_locators: &HashSet<&SelectedSemanticLocator>,
        evaluations: &mut usize,
        domain: Vec<RustRequiredContext>,
    ) -> Result<
        reverse::ReverseBatch<
            RustConfirmedContextBatch,
            brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit,
        >,
    > {
        use reverse::ReverseBatch;
        let Some(first) = locators.first() else {
            return Ok(ReverseBatch::Ready(reverse::ReverseContextBatch {
                required: Vec::new(),
                sites: Vec::new(),
            }));
        };
        assert!(
            locators
                .iter()
                .all(|locator| locator.relative_path() == first.relative_path()),
            "one confirmation group is one candidate blob: {locators:?}"
        );
        if domain.is_empty() {
            let caller = Path::new(first.relative_path());
            let caller_mount = selected
                .mount_table()
                .path_selected("rust", &super::selected_path_key(caller));
            if caller_mount.is_err() && selected.ready.inventory.selected_read_cancelled() {
                return Ok(ReverseBatch::cancelled(
                    reverse::ReverseCancellationStage::Prepare,
                ));
            }
            if !caller_mount? {
                return Ok(ReverseBatch::UnsupportedContext);
            }
            match selected.rust_demand_preparation_for_caller_in_session(
                caller,
                cancellation,
                None,
            )? {
                super::SelectedRustCallerDemandOutcome::Unavailable => {
                    return Ok(ReverseBatch::UnsupportedContext);
                }
                super::SelectedRustCallerDemandOutcome::Cancelled => {
                    return Ok(ReverseBatch::cancelled(
                        reverse::ReverseCancellationStage::Prepare,
                    ));
                }
                super::SelectedRustCallerDemandOutcome::Ready(_) => {}
            }
            return Err(StoreError::new(format!(
                "reverse reference has no selected crate root: {first:?}"
            )));
        }
        let answers =
            match reverse::confirm_reverse_contexts(domain, locators, cancellation, |context| {
                context.selected.assert_selected(selected);
                *evaluations += 1;
                confirm(selected, &context.view.caller, locators)
            })? {
                ReverseBatch::Ready(answers) => answers,
                other => return Ok(other),
            };
        // Published candidates need source units in this reader before their
        // targets can support implementation/trait-contract discovery. An
        // auxiliary prefix is only a proof input: its normal point answer may
        // name a staged macro owner that this reverse reader did not stage.
        // Its own certificate can block terminal closure, but its owner does
        // not become an independent reverse target or operational rejection.
        let units = answers
            .sites
            .iter()
            .zip(locators)
            .filter(|(_, locator)| !auxiliary_locators.contains(*locator))
            .flat_map(|(site, _)| {
                site.reports
                    .iter()
                    .flat_map(|(_, answers)| answers)
                    .map(|answer| &answer.answer)
            })
            .flat_map(|answer| &answer.definitions)
            .collect::<HashSet<_>>();
        if !selected.all_rust_definitions_located(&units, cancellation)? {
            if cancellation.is_cancelled() {
                return Ok(ReverseBatch::cancelled(
                    reverse::ReverseCancellationStage::Projection,
                ));
            }
            return Err(StoreError::new(format!(
                "confirmed reverse targets have no selected definitions: {units:?}"
            )));
        }
        Ok(ReverseBatch::Ready(answers))
    }

    /// A concrete implementation is an inverse usage of its trait contract.
    /// Confirm the implementation's declared trait reference through the same
    /// point entry; a matching spelling alone cannot establish this relation.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn contract_completion(
        selected: &mut SelectedResolutionOperation<'_, '_>,
        cancellation: &CancellationToken,
        confirm: &ConfirmReferences<'_>,
        definition: SemanticId,
        implementation: SemanticId,
        evaluations: &mut usize,
    ) -> Result<RustContractCompletion> {
        // The owner half is a declaration property, persisted per blob; the
        // relation that carries the trait reference is interior detail of the
        // implementing blob.
        let (owners, member_mount, member_path) = {
            let lexical = selected.ready.lexical_source();
            let (
                Some(SelectedSemanticProvenance::FragmentLocal(target)),
                Some(SelectedSemanticProvenance::FragmentLocal(member)),
            ) = (
                lexical.semantic_provenance(definition, cancellation)?,
                lexical.semantic_provenance(implementation, cancellation)?,
            )
            else {
                // Either the pair is not both fragment-local or an interior
                // could not be produced; neither states a contract owner.
                return Ok(RustContractCompletion::Confirmed(None));
            };
            let member_mount = member.mount().ordinal();
            let member_path = selected
                .mount_table()
                .mount_by_ordinal(member_mount)?
                .persisted_relative_path()
                .to_owned();
            let connection = selected.ready.inventory.connection();
            let owners = connection
                .prepare_cached(CONTRACT_OWNER_SQL)?
                .query_map(
                    params![target.mount().ordinal().get(), target.local_key().get()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, u32>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            (owners, member_mount, member_path)
        };
        let mut rows = Vec::new();
        for (owner_path, owner_site, member_kind) in owners {
            let member_kind = ResolutionMemberKind::from_label(&member_kind)
                .expect("a persisted member owner property names a member kind");
            let Some(references) = selected.ready.lexical_source().contract_reference_sites(
                member_mount,
                implementation,
                member_kind,
                cancellation,
            )?
            else {
                return Ok(RustContractCompletion::Confirmed(None));
            };
            for reference_site in references {
                rows.push((
                    owner_path.clone(),
                    owner_site,
                    member_path.clone(),
                    reference_site,
                ));
            }
        }
        for (owner_path, owner_site, reference_path, reference_site) in rows {
            let lexical = selected.ready.lexical_source();
            let owner = SelectedSemanticLocator::new(
                "rust",
                owner_path,
                ResolutionSiteId::new(owner_site),
                LoweredSemanticRole::Definition,
            );
            let LocatedSemantic::Found(owner) =
                selected
                    .ready
                    .lookup_locator(&lexical, &owner, cancellation)?
            else {
                return Ok(RustContractCompletion::Confirmed(None));
            };
            let reference = SelectedSemanticLocator::new(
                "rust",
                reference_path,
                reference_site,
                LoweredSemanticRole::Reference,
            );
            // A receiver-analysis budget still means no contract provenance.
            // The request time budget is different: the caller must retain an
            // explicit inventory gap instead of treating the missing proof as
            // a negative contract answer.
            let domain = required_reverse_domain(selected, reference.relative_path())?;
            let confirmation = require_every_site_attempted(Self::confirm_locators(
                selected,
                cancellation,
                confirm,
                &[&reference],
                &HashSet::default(),
                evaluations,
                domain,
            )?);
            let mut answers = match confirmation {
                reverse::ReverseBatch::Ready(answers) => answers,
                reverse::ReverseBatch::TimeStopped => {
                    return Ok(RustContractCompletion::TimeBudgetExceeded);
                }
                reverse::ReverseBatch::Cancelled { .. } => {
                    return Ok(RustContractCompletion::Cancelled);
                }
                reverse::ReverseBatch::Bounded(_) => {
                    return Ok(RustContractCompletion::Incomplete(
                        ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::ReceiverBudgetExhausted(definition),
                        ]),
                    ));
                }
                reverse::ReverseBatch::UnsupportedContext => {
                    return Ok(RustContractCompletion::Incomplete(
                        ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::RustUnownedReverseCaller(definition),
                        ]),
                    ));
                }
                other @ (reverse::ReverseBatch::Stale(_)
                | reverse::ReverseBatch::Unavailable(_)) => {
                    return Err(rust_reverse_preparation_error(other));
                }
            };
            for answer in answers
                .sites
                .remove(0)
                .reports
                .into_iter()
                .flat_map(|(_, answers)| answers)
            {
                let answer = answer.answer.resolution;
                if answer.binding().targets().contains(&owner) {
                    let mut completion = answer.binding().completion().clone();
                    if answer.binding().targets().len() != 1 {
                        completion = completion.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(definition),
                        ]));
                    }
                    return Ok(RustContractCompletion::Confirmed(Some(completion)));
                }
            }
        }
        Ok(RustContractCompletion::Confirmed(None))
    }
}

/// Evidence retained by one candidate partition after all reader-dependent
/// checks. Nothing in this value outlives the enclosing reverse query.
#[derive(Default)]
struct RustReverseRetained {
    proof: Option<reverse::ReverseProofBatch<RustReverseView>>,
    references: Vec<SemanticId>,
    witnesses: Vec<crate::analyzer::resolution::ResolutionWitness>,
    bindings: Vec<crate::analyzer::resolution::FactReverseReferenceBinding>,
    accounted_references: Vec<SemanticId>,
    qualified_references: Vec<SemanticId>,
    inventory: ResolutionCompletionAccumulator,
    confirmed_enumeration: HashMap<ProjectFile, ResolutionCompletionAccumulator>,
    evaluated_type_terminals: Vec<SemanticId>,
    type_terminal_rejections: Vec<(SemanticId, ResolutionCompletion)>,
    proven_prefixes: HashSet<SemanticId>,
    proven_local_type_prefixes: HashSet<SemanticId>,
    local_prefix_reasons: HashMap<SemanticId, HashSet<ResolutionIncompleteReason>>,
    time_budget_exceeded: bool,
    evaluation_count: usize,
}

/// Target and structured prefix evidence that one partition must check.
struct RustReverseRetentionInput<'a> {
    instance_field: Option<RustInstanceField>,
    target: &'a CodeUnit,
    definition: SemanticId,
    inherent_target: bool,
    type_terminal_references: &'a HashSet<SemanticId>,
    type_prefix_references: &'a HashSet<SemanticId>,
    auxiliary_type_prefix_references: &'a HashSet<SemanticId>,
    domains: &'a RustReverseDomains,
}

/// Confirm and retain one fixed group of candidate blobs on its own reader.
/// The reader is opened, validated, and dropped on this worker thread.
fn prepare_reference_partition(
    selected: &mut SelectedResolutionOperation<'_, '_>,
    cancellation: &CancellationToken,
    confirm: &ConfirmReferences<'_>,
    retention: &RustReverseRetentionInput<'_>,
    parent_sites: &[(&SelectedSemanticLocator, SemanticId)],
    range: std::ops::Range<usize>,
) -> Result<SelectedResolutionOperationOutcome<retained::RetainedPartition>> {
    let definition = match selected.locate_rust_definition(retention.target, cancellation)? {
        SelectedRustDefinitionSemanticOutcome::Found(definition) => definition,
        SelectedRustDefinitionSemanticOutcome::Missing
        | SelectedRustDefinitionSemanticOutcome::Unavailable => {
            return Ok(SelectedResolutionOperationOutcome::Unavailable(
                SelectedResolutionUnavailable::MissingDefinitionUnit {
            reason: crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition,
                    storage_language: "rust".to_owned(),
                    persisted_relative_path: crate::path_utils::rel_path_string(
                        retention.target.source(),
                    ),
                },
            ));
        }
        SelectedRustDefinitionSemanticOutcome::Cancelled => {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
    };
    let mut sites = Vec::with_capacity(range.len());
    let mut admitted = Vec::with_capacity(range.len());
    let mut type_terminals = HashSet::default();
    let mut type_prefixes = HashSet::default();
    let mut auxiliary_prefixes = HashSet::default();
    for index in range {
        let (locator, parent_reference) = parent_sites[index];
        let reference = match selected.ready.lookup_locator(
            &selected.ready.lexical_source(),
            locator,
            cancellation,
        )? {
            LocatedSemantic::Found(reference) => reference,
            LocatedSemantic::Missing => {
                return Err(StoreError::new(format!(
                    "worker has no selected source locator: {locator:?}"
                )));
            }
            LocatedSemantic::Cancelled => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        if retention
            .type_terminal_references
            .contains(&parent_reference)
        {
            type_terminals.insert(reference);
        }
        if retention.type_prefix_references.contains(&parent_reference) {
            type_prefixes.insert(reference);
        }
        if retention
            .auxiliary_type_prefix_references
            .contains(&parent_reference)
        {
            auxiliary_prefixes.insert(reference);
        }
        sites.push((index, reference));
        admitted.push((locator, reference));
    }
    let outcome = run_reference_files(
        selected,
        cancellation,
        confirm,
        &RustReverseRetentionInput {
            target: retention.target,
            definition,
            inherent_target: retention.inherent_target,
            instance_field: retention.instance_field,
            type_terminal_references: &type_terminals,
            type_prefix_references: &type_prefixes,
            auxiliary_type_prefix_references: &auxiliary_prefixes,
            domains: retention.domains,
        },
        &admitted,
    )?;
    Ok(match outcome {
        SelectedResolutionOperationOutcome::Native(mut partition) => {
            partition.sites = sites;
            SelectedResolutionOperationOutcome::Native(partition)
        }
        SelectedResolutionOperationOutcome::Unavailable(reason) => {
            SelectedResolutionOperationOutcome::Unavailable(reason)
        }
        SelectedResolutionOperationOutcome::Stale(reason) => {
            SelectedResolutionOperationOutcome::Stale(reason)
        }
        SelectedResolutionOperationOutcome::Cancelled(completion) => {
            SelectedResolutionOperationOutcome::Cancelled(completion)
        }
    })
}

struct RustReferenceFiles<'a, 'store, 'input, 'request> {
    selected: &'a mut SelectedResolutionOperation<'store, 'input>,
    cancellation: &'a CancellationToken,
    confirm: &'a ConfirmReferences<'a>,
    retention: &'a RustReverseRetentionInput<'request>,
    admitted: &'a [(&'a SelectedSemanticLocator, SemanticId)],
    retained: RustReverseRetained,
}

impl reverse::ReverseFileHooks<()> for RustReferenceFiles<'_, '_, '_, '_> {
    type Session = RustConfirmedContextBatch;
    type Limit = brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    fn cancellation(&self) -> &CancellationToken {
        self.cancellation
    }
    fn confirm(
        &mut self,
        file: &mut reverse::ReverseFile<()>,
    ) -> Result<reverse::ReverseBatch<Self::Session, Self::Limit>> {
        let admitted = &self.admitted[file.range.clone()];
        let group = admitted
            .iter()
            .map(|&(locator, _)| locator)
            .collect::<Vec<_>>();
        let auxiliary = admitted
            .iter()
            .filter(|(_, reference)| {
                self.retention
                    .auxiliary_type_prefix_references
                    .contains(reference)
            })
            .map(|&(locator, _)| locator)
            .collect::<HashSet<_>>();
        let domain = self
            .retention
            .domains
            .contexts(self.selected, group[0].relative_path())?;
        RustReverseQueries::confirm_locators(
            self.selected,
            self.cancellation,
            self.confirm,
            &group,
            &auxiliary,
            &mut self.retained.evaluation_count,
            domain,
        )
    }
    fn commit(
        &mut self,
        file: reverse::ReverseFile<()>,
        answers: Self::Session,
    ) -> Result<ReverseBlobControl> {
        let Some(retained) = RustReverseQueries::retain_confirmed_sites(
            self.selected,
            self.cancellation,
            self.confirm,
            RustReverseRetentionInput {
                target: self.retention.target,
                definition: self.retention.definition,
                inherent_target: self.retention.inherent_target,
                instance_field: self.retention.instance_field,
                type_terminal_references: self.retention.type_terminal_references,
                type_prefix_references: self.retention.type_prefix_references,
                auxiliary_type_prefix_references: self.retention.auxiliary_type_prefix_references,
                domains: self.retention.domains,
            },
            self.admitted[file.range].to_vec(),
            answers,
            std::mem::take(&mut self.retained),
        )?
        else {
            return Ok(ReverseBlobControl::Cancelled);
        };
        self.retained = retained;
        Ok(ReverseBlobControl::Continue)
    }
    fn stopped(
        &mut self,
        _file: reverse::ReverseFile<()>,
        outcome: reverse::ReverseBatch<std::convert::Infallible, Self::Limit>,
    ) -> Result<ReverseBlobControl> {
        use reverse::ReverseBatch;
        match outcome {
            ReverseBatch::Ready(never) => match never {},
            ReverseBatch::Bounded(_) => {
                self.retained
                    .inventory
                    .include(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::ReceiverBudgetExhausted(
                            self.retention.definition,
                        ),
                    ]));
                Ok(ReverseBlobControl::Continue)
            }
            ReverseBatch::UnsupportedContext => {
                self.retained
                    .inventory
                    .include(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::RustUnownedReverseCaller(
                            self.retention.definition,
                        ),
                    ]));
                Ok(ReverseBlobControl::Continue)
            }
            ReverseBatch::Cancelled { .. } => Ok(ReverseBlobControl::Cancelled),
            ReverseBatch::TimeStopped => Ok(ReverseBlobControl::TimeBudgetExceeded),
            other @ (ReverseBatch::Stale(_) | ReverseBatch::Unavailable(_)) => {
                Err(rust_reverse_preparation_error(other))
            }
        }
    }
}

fn run_reference_files(
    selected: &mut SelectedResolutionOperation<'_, '_>,
    cancellation: &CancellationToken,
    confirm: &ConfirmReferences<'_>,
    retention: &RustReverseRetentionInput<'_>,
    admitted: &[(&SelectedSemanticLocator, SemanticId)],
) -> Result<SelectedResolutionOperationOutcome<retained::RetainedPartition>> {
    // One frontier preparation for every admitted blob file and the caller
    // root of each blob's contexts, which is what a blob's confirmation
    // prepares. The retained macro-front cache keys the exact requested file
    // set, so a single stable set per request lets repeated requests hit it;
    // the per-blob frontier calls in the confirm loop then find every file
    // already checked.
    let mut frontier_files = Vec::new();
    let mut previous = None;
    for (locator, _) in admitted {
        // Admitted sites are grouped by file: collect each file's roots once.
        let path = locator.relative_path();
        if previous.replace(path) == Some(path) {
            continue;
        }
        frontier_files.push(Path::new(path));
        frontier_files.extend(retention.domains.callers_of(path));
    }
    frontier_files.sort_unstable();
    frontier_files.dedup();
    if !frontier_files.is_empty() {
        // The preparation is optional work ahead of the per-file boundaries, so
        // it stops at the soft deadline instead of running the whole range past
        // it. Its stopped build rolls back and is not retained, and the first
        // boundary below then ends the partition as a time-budget stop.
        let prefetch_cancellation = cancellation.child_stopping_at_soft_deadline();
        match selected.with_prepared_rust_macro_frontiers(
            &frontier_files,
            &prefetch_cancellation,
            || Ok(SelectedResolutionOperationOutcome::Native(())),
        )? {
            SelectedResolutionOperationOutcome::Native(()) => {}
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Stale(reason));
            }
            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                // Only the soft deadline stops the prefetch without cancelling
                // the request. Anything else falls through to the per-file
                // preparation, which is the pre-prefetch behavior.
                if cancellation.is_cancelled() {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(completion));
                }
            }
        }
    }
    let mut hooks = RustReferenceFiles {
        selected,
        cancellation,
        confirm,
        retention,
        admitted,
        retained: RustReverseRetained::default(),
    };
    let progress = execute_reverse_blobs(admitted, 0..admitted.len(), &mut hooks)?;
    let mut retained = hooks.retained;
    match progress.stopped {
        ReverseBlobControl::Continue => {}
        ReverseBlobControl::Cancelled => {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        ReverseBlobControl::TimeBudgetExceeded => {
            retained
                .inventory
                .include(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::TimeBudgetExceeded(retention.definition),
                ]));
            retained.time_budget_exceeded = true;
        }
    }
    let mut unattempted_blobs = admitted[progress.next..]
        .iter()
        .map(|(locator, _)| PathBuf::from(locator.relative_path()))
        .collect::<Vec<_>>();
    unattempted_blobs.dedup();
    Ok(SelectedResolutionOperationOutcome::Native(
        retained::RetainedPartition {
            retained,
            definition: retention.definition,
            sites: Vec::new(),
            unattempted_blobs,
        },
    ))
}
/// Forward evidence for the rich incoming projection, with parent source anchors.
struct RecheckedPartition {
    answers: Vec<(usize, SemanticId, ReferenceResolution)>,
}

impl crate::analyzer::store::worker_transport::WorkerAnswer for RecheckedPartition {
    fn translate(
        self,
        translation: &impl crate::analyzer::resolution::ResolutionIdentityTranslation,
    ) -> Self {
        Self {
            answers: self
                .answers
                .into_iter()
                .map(|(index, reference, answer)| {
                    let answer = match answer {
                        ReferenceResolution::Answered(answers) => ReferenceResolution::Answered(
                            answers
                                .into_iter()
                                .map(|answer| super::rust_reverse::SelectedRustCallAnswer {
                                    resolution: answer.resolution.translate(translation),
                                    reasons: answer
                                        .reasons
                                        .into_iter()
                                        .map(|reason| reason.translate(translation))
                                        .collect(),
                                })
                                .collect(),
                        ),
                        ReferenceResolution::Omitted(reason) => {
                            ReferenceResolution::Omitted(reason)
                        }
                    };
                    (index, translation.semantic(reference), answer)
                })
                .collect(),
        }
    }
}

struct RustRecheckFiles<'a, 'store, 'input> {
    selected: &'a mut SelectedResolutionOperation<'store, 'input>,
    cancellation: &'a CancellationToken,
    confirm: &'a ConfirmReferences<'a>,
    admitted: &'a [(&'a SelectedSemanticLocator, SemanticId)],
    domains: HashMap<String, Vec<RustRequiredContext>>,
    answers: Vec<(usize, SemanticId, ReferenceResolution)>,
    evaluations: usize,
}

impl RustRecheckFiles<'_, '_, '_> {
    /// Source-anchor projection is Rust policy, independent of file scheduling.
    fn append_answers(
        &mut self,
        range: std::ops::Range<usize>,
        answers: Vec<ReferenceResolution>,
    ) -> Result<ReverseBlobControl> {
        assert_eq!(answers.len(), range.len());
        for (index, answer) in range.zip(answers) {
            let reference = match self.selected.ready.lookup_locator(
                &self.selected.ready.lexical_source(),
                self.admitted[index].0,
                self.cancellation,
            )? {
                LocatedSemantic::Found(reference) => reference,
                LocatedSemantic::Missing => {
                    return Err(StoreError::new(format!(
                        "recheck has no selected source locator: {:?}",
                        self.admitted[index].0
                    )));
                }
                LocatedSemantic::Cancelled => return Ok(ReverseBlobControl::Cancelled),
            };
            self.answers.push((index, reference, answer));
        }
        Ok(ReverseBlobControl::Continue)
    }
}

impl reverse::ReverseFileHooks<()> for RustRecheckFiles<'_, '_, '_> {
    type Session = RustConfirmedContextBatch;
    type Limit = brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    fn cancellation(&self) -> &CancellationToken {
        self.cancellation
    }
    fn confirm(
        &mut self,
        file: &mut reverse::ReverseFile<()>,
    ) -> Result<reverse::ReverseBatch<Self::Session, Self::Limit>> {
        let locators = self.admitted[file.range.clone()]
            .iter()
            .map(|&(locator, _)| locator)
            .collect::<Vec<_>>();
        let domain = self
            .domains
            .remove(locators[0].relative_path())
            .expect("recheck domain precedes file confirmation");
        Ok(require_every_site_attempted(
            RustReverseQueries::confirm_locators(
                self.selected,
                self.cancellation,
                self.confirm,
                &locators,
                &HashSet::default(),
                &mut self.evaluations,
                domain,
            )?,
        ))
    }
    fn commit(
        &mut self,
        file: reverse::ReverseFile<()>,
        batch: Self::Session,
    ) -> Result<ReverseBlobControl> {
        let required = (0..batch.required.len()).collect::<Vec<_>>();
        let answers = batch
            .sites
            .into_iter()
            .map(|site| {
                let reduced = reverse::project_reverse_context_site(&required, site, |answer| {
                    super::rust_reverse::SelectedRustCallAnswer {
                        resolution: answer.resolution,
                        reasons: answer.call_target_reasons,
                    }
                });
                ReferenceResolution::Answered(reduced.undecided)
            })
            .collect();
        self.append_answers(file.range, answers)
    }
    fn stopped(
        &mut self,
        file: reverse::ReverseFile<()>,
        outcome: reverse::ReverseBatch<std::convert::Infallible, Self::Limit>,
    ) -> Result<ReverseBlobControl> {
        use reverse::ReverseBatch;
        match outcome {
            ReverseBatch::Ready(never) => match never {},
            ReverseBatch::Bounded(limit) => {
                let answers = std::iter::repeat_with(|| {
                    ReferenceResolution::Omitted(ReferenceOmission::ReceiverBudget(limit))
                })
                .take(file.range.len())
                .collect();
                self.append_answers(file.range, answers)
            }
            ReverseBatch::UnsupportedContext => {
                let answers = std::iter::repeat_with(|| {
                    ReferenceResolution::Omitted(ReferenceOmission::UnsupportedContext)
                })
                .take(file.range.len())
                .collect();
                self.append_answers(file.range, answers)
            }
            ReverseBatch::Cancelled { .. } => Ok(ReverseBlobControl::Cancelled),
            ReverseBatch::TimeStopped => Ok(ReverseBlobControl::TimeBudgetExceeded),
            other @ (ReverseBatch::Stale(_) | ReverseBatch::Unavailable(_)) => {
                Err(rust_reverse_preparation_error(other))
            }
        }
    }
}

fn project_recheck_files(
    selected: &mut SelectedResolutionOperation<'_, '_>,
    cancellation: &CancellationToken,
    confirm: &ConfirmReferences<'_>,
    admitted: &[(&SelectedSemanticLocator, SemanticId)],
    range: std::ops::Range<usize>,
) -> Result<Option<RecheckedPartition>> {
    let _timing = crate::profiling::scope("rust_selected::incoming_recheck_partition");
    let mut domains = HashMap::default();
    for (locator, _) in &admitted[range.clone()] {
        if !domains.contains_key(locator.relative_path()) {
            domains.insert(
                locator.relative_path().to_owned(),
                required_reverse_domain(selected, locator.relative_path())?,
            );
        }
    }
    let mut hooks = RustRecheckFiles {
        selected,
        cancellation,
        confirm,
        admitted,
        domains,
        answers: Vec::with_capacity(range.len()),
        evaluations: 0,
    };
    let progress = execute_reverse_blobs(admitted, range, &mut hooks)?;
    if matches!(progress.stopped, ReverseBlobControl::Cancelled) {
        return Ok(None);
    }
    Ok(Some(RecheckedPartition {
        answers: hooks.answers,
    }))
}

impl RustReverseQueries<'_, '_, '_> {
    fn project_reference_partitions(
        &mut self,
        admitted: &[(&SelectedSemanticLocator, SemanticId)],
        retention: RustReverseRetentionInput<'_>,
    ) -> Result<Option<RustReverseRetained>> {
        let cancellation = self.cancellation;
        let confirm = self.confirm;
        let results = execute_reverse_partitions(
            self.selected,
            admitted,
            cancellation,
            |selected, range| {
                prepare_reference_partition(
                    selected,
                    cancellation,
                    confirm,
                    &retention,
                    admitted,
                    range,
                )
            },
            |selected| run_reference_files(selected, cancellation, confirm, &retention, admitted),
            |answer| {
                std::iter::once((answer.definition.into(), retention.definition.into()))
                    .chain(
                        answer.sites.iter().map(|&(index, reference)| {
                            (reference.into(), admitted[index].1.into())
                        }),
                    )
                    .collect()
            },
        )?;
        let outcome = reverse::fold_reverse_partitions(
            results,
            RustReverseRetained::default(),
            |retained, partition| retained.append(partition.merge()),
            |retained, range| {
                retained
                    .inventory
                    .include(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::TimeBudgetExceeded(retention.definition),
                    ]));
                retained.time_budget_exceeded = true;
                let mut unattempted_blobs = admitted[range]
                    .iter()
                    .map(|(locator, _)| locator.relative_path())
                    .collect::<Vec<_>>();
                unattempted_blobs.dedup();
                brokk_bifrost_core::profiling::note_with(|| {
                    format!("rust reverse undispatched blobs: {unattempted_blobs:?}")
                });
            },
        );
        match outcome {
            SelectedResolutionOperationOutcome::Native(retained) => Ok(Some(retained)),
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                self.unavailable = Some(reason);
                Ok(None)
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                self.stale = Some(reason);
                Ok(None)
            }
            SelectedResolutionOperationOutcome::Cancelled(_) => Ok(None),
        }
    }

    /// Whether a type-prefix answer's only remaining doubt is a request-minted
    /// external member boundary. A built-in derive's trait item lives in
    /// unindexed `core`, but the derive proves the item and the prefix's
    /// binding to the target type. The member body is the terminal's own
    /// binding doubt, not a gap in which type references this file can name.
    fn type_prefix_has_only_external_member_boundaries(
        selected: &SelectedResolutionOperation<'_, '_>,
        completion: &ResolutionCompletion,
    ) -> bool {
        let ResolutionCompletion::Incomplete(reasons) = completion else {
            return false;
        };
        !reasons.is_empty()
            && reasons.iter().all(|reason| {
                matches!(
                    reason,
                    ResolutionIncompleteReason::OpenBoundary {
                        semantic,
                        status:
                            crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                     ..} if selected
                        .ready
                        .context_identities
                        .named_reason(*semantic)
                        .is_some_and(|(kind, _)| kind == "rust_builtin_derive_member")
                )
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn classify_confirmed_answer(
        selected: &mut SelectedResolutionOperation<'_, '_>,
        cancellation: &CancellationToken,
        confirm: &ConfirmReferences<'_>,
        input: &RustReverseRetentionInput<'_>,
        locator: &SelectedSemanticLocator,
        reference: SemanticId,
        answer: SelectedRustReferenceAnswer,
        retained: &mut RustReverseRetained,
        contract_time_budget_exceeded: &mut bool,
    ) -> Result<Option<reverse::ReverseViewVerdict<RustClassifiedAnswer, RustReverseClosure>>> {
        use crate::analyzer::resolution::{DeclarationAccessDecision, FactReverseReferenceBinding};
        let target = input.target;
        let definition = input.definition;
        let type_prefix_references = input.type_prefix_references;
        let auxiliary_type_prefix_references = input.auxiliary_type_prefix_references;
        let mut binding = None;
        let mut site_contract_inventory = ResolutionCompletionAccumulator::default();
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "rust reverse confirmation: locator={locator:?}, definitions={:?}, binding={:?}, enumeration={:?}, inventory_details={:?}",
                answer.definitions,
                answer.resolution.binding(),
                answer.enumeration,
                answer.inventory_details
            )
        });
        // Reasons that name a candidate the access policy refused here. Whether
        // they leave this site open depends on the queried target's own access.
        let access_denied_semantics = answer
            .frozen_reasons
            .iter()
            .filter(|reason| {
                reason.label
                    == brokk_bifrost_store_api::resolution::SemanticLabel::Frozen(
                        brokk_bifrost_store_api::resolution::FrozenLabel::CandidateAccessDenied,
                    )
            })
            .map(|reason| reason.semantic)
            .collect::<HashSet<_>>();
        // Source-fragment enumeration must be complete. The exact
        // target-linked binder gaps are the only binding reasons
        // this Cargo view may discharge; activation stays intact.
        let local_type_prefix = type_prefix_references.contains(&reference)
            && locator.role() == LoweredSemanticRole::Reference
            && answer.resolution.site_metadata().is_some_and(|metadata| {
                metadata.namespace() == ResolutionNamespace::Type
                    && metadata.site_kind() == ResolutionSiteKind::TypeReference
            })
            && answer
                .enumeration
                .as_ref()
                .is_some_and(|(_, completion)| *completion == ResolutionCompletion::Complete)
            && super::rust_crate_context::block_local_type_prefix_binding_is_decided(
                &selected.ready,
                answer.resolution.binding().targets(),
                answer.resolution.binding().completion(),
            )?;
        if local_type_prefix
            && let ResolutionCompletion::Incomplete(reasons) =
                answer.resolution.binding().completion()
        {
            retained
                .local_prefix_reasons
                .entry(reference)
                .or_default()
                .extend(reasons.iter().copied());
        }
        if let Some((file, completion)) = answer.enumeration {
            retained
                .confirmed_enumeration
                .entry(file)
                .or_default()
                .include(&completion);
        }
        if auxiliary_type_prefix_references.contains(&reference) {
            return Ok(Some(reverse::ReverseViewVerdict {
                relation: reverse::ReverseTargetRelation::Undecided,
                closes_site: false,
                closure: RustReverseClosure {
                    qualified: false,
                    concrete_prefix: false,
                    local_type_prefix,
                },
                answer: RustClassifiedAnswer {
                    binding: None,
                    targets: BTreeSet::new(),
                    binding_completion: ResolutionCompletion::Complete,
                    rejection: ResolutionCompletion::Complete,
                    contract_inventory: ResolutionCompletion::Complete,
                },
            }));
        }
        // Alternatives are published to a caller that speaks
        // `CodeUnit`s, so targets that project to the one unit this
        // scan is about are not alternatives to it. Two `pub fn
        // value` in one `impl`, or one item declared under two
        // `cfg`s, are one overload set and every use of the name
        // would otherwise be ambiguous against itself. `names`
        // keeps a row per target, so the two counts agreeing is
        // what says every target projected to a unit rather than
        // one of them having no `CodeUnit` at all.
        let every_target_is_this_unit = answer.definitions.as_slice()
            == std::slice::from_ref(target)
            && answer.lexical_definitions.is_empty()
            && (answer.definition_names.len() == answer.resolution.binding().targets().len()
                || (answer.resolution.binding().targets().is_empty()
                    && !answer.definition_names.is_empty()
                    && answer
                        .definition_names
                        .iter()
                        .all(|(_, name)| name == target.fq_name().as_str())));
        // Cfg alternatives of one declaration project to one
        // CodeUnit. The selected target may be one alternative
        // while this site's active binding names its sibling.
        // Macro-use lookup can project an exact target without
        // listing it in the binding's target set. Its retained.witnesses
        // still control whether that candidate closes retained.inventory.
        let binds_target_unit = every_target_is_this_unit;
        // A site that reached a block-local item names that item,
        // which is never this target: it has no `CodeUnit`.
        let block_local = super::rust_block_local_binding_is_decided(
            &answer.definitions,
            &answer.lexical_definitions,
            answer.resolution.binding().completion(),
        );
        let answer = answer.resolution;
        // One answer is one Cargo target's view of this site. Its
        // alternatives and its completion belong to that view:
        // another target's answer is a different compilation of the
        // same file, not an alternative reading of this one. They
        // are merged below, and only the views that bound the
        // definition are published with it.
        let mut answer_targets = BTreeSet::new();
        let mut answer_completion = ResolutionCompletionAccumulator::default();
        let mut answer_bound = false;
        if every_target_is_this_unit {
            answer_targets.insert(definition);
        } else {
            answer_targets.extend(answer.binding().targets().iter().copied());
        }
        answer_completion.include(
            if (block_local && !type_prefix_references.contains(&reference)) || local_type_prefix {
                &ResolutionCompletion::Complete
            } else {
                answer.binding().completion()
            },
        );
        retained.witnesses.extend(
            answer
                .binding()
                .witnesses()
                .iter()
                .filter(|witness| witness.target() == definition)
                .cloned(),
        );
        let candidate_binding = FactReverseReferenceBinding::from_forward(reference, &answer);
        if answer.binding().targets().contains(&definition) || binds_target_unit {
            answer_bound = true;
            binding = Some(candidate_binding);
        } else if !answer.external_unindexed_receiver()
            && undecided_receiver_can_name_target(
                selected,
                locator,
                reference,
                input,
                &answer,
                cancellation,
            )?
        {
            let completion =
                candidate_binding
                    .completion()
                    .combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(definition),
                    ]));
            answer_completion.include(&completion);
            retained
                .witnesses
                .push(crate::analyzer::resolution::ResolutionWitness::new(
                    reference,
                    definition,
                    Vec::new(),
                    completion,
                ));
            answer_bound = true;
            binding = Some(candidate_binding);
        } else {
            for &implementation in answer.binding().targets() {
                if *contract_time_budget_exceeded {
                    continue;
                }
                match Self::contract_completion(
                    selected,
                    cancellation,
                    confirm,
                    definition,
                    implementation,
                    &mut retained.evaluation_count,
                )? {
                    RustContractCompletion::TimeBudgetExceeded => {
                        *contract_time_budget_exceeded = true;
                        retained.time_budget_exceeded = true;
                        retained
                            .inventory
                            .include(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::TimeBudgetExceeded(definition),
                            ]));
                    }
                    RustContractCompletion::Incomplete(completion) => {
                        site_contract_inventory.include(&completion);
                    }
                    RustContractCompletion::Cancelled => {
                        return Ok(None);
                    }
                    RustContractCompletion::Confirmed(Some(provenance)) => {
                        answer_completion.include(&provenance);
                        for witness in answer
                            .binding()
                            .witnesses()
                            .iter()
                            .filter(|witness| witness.target() == implementation)
                        {
                            let source = witness.reference();
                            let completion = witness.completion();
                            let mut steps = witness.steps().to_vec();
                            steps.push(crate::analyzer::resolution::WitnessStep::Candidate {
                                semantic: definition,
                                outcome: crate::analyzer::structural::CandidateOutcome::Selected,
                            });
                            retained.witnesses.push(
                                crate::analyzer::resolution::ResolutionWitness::new(
                                    source,
                                    definition,
                                    steps,
                                    completion.combine(&provenance),
                                ),
                            );
                        }
                        answer_bound = true;
                        binding = Some(candidate_binding.clone());
                    }
                    RustContractCompletion::Confirmed(None) => {}
                }
            }
        }
        // A retained binding accounts for this view's source site
        // even when its receiver remains unproven. Other views
        // must independently bind or prove exclusion; publishing
        // one view never discards another root's unresolved route.
        let mut answer_completion = answer_completion.finish();
        // Point evaluation can emit an operation-local reason
        // while rejecting a concrete unrelated member. It is not
        // a source retained.inventory gap in this selected reader. Apply
        // the same ownership check before per-root closure, while
        // keeping the original binding evidence for retained hits.
        let proven_other_binding = !answer_bound
            && !answer.binding().targets().is_empty()
            && answer.binding().targets().iter().all(|target| {
                answer.binding().witnesses().iter().any(|witness| {
                    witness.reference() == reference
                        && witness.target() == *target
                        && *witness.completion() == ResolutionCompletion::Complete
                })
            });
        let mut completion = if proven_other_binding {
            retain_owned_reverse_rejection(selected, answer_completion.clone())
        } else {
            answer_completion.clone()
        };
        // #20646: the refused candidate may be a same-name decoy in another
        // physical root. It is no alternative to a queried target this site
        // binds and may access, so it must not demote the hit to unproven.
        if answer_bound
            && answer_targets.contains(&definition)
            && incomplete_only_for(&completion, &access_denied_semantics)
            && target_access_decision_at(selected, locator, definition, reference, cancellation)?
                == Some(DeclarationAccessDecision::Allowed)
        {
            answer_completion = ResolutionCompletion::Complete;
            completion = ResolutionCompletion::Complete;
        }
        let wrong_target_dependency =
            wrong_target_workspace_dependency(selected, locator, reference, &answer, cancellation)?;
        let standard_qualified_call = input.inherent_target
            && !answer_bound
            && answer_targets.is_empty()
            && answer.binding().targets().is_empty()
            && answer.site_metadata().is_some_and(|metadata| {
                metadata.site_kind() == ResolutionSiteKind::CallableReference
                    && !metadata.unqualified()
            })
            && matches!(&completion, ResolutionCompletion::Incomplete(reasons)
            if !reasons.is_empty() && reasons.iter().all(|reason|
                matches!(reason, ResolutionIncompleteReason::OpenBoundary {
                    status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                    provenance: Some(_), ..
                })));
        let sysroot_excluded = if standard_qualified_call {
            let Some(has_arguments) =
                call_qualifier_has_explicit_type_arguments(selected, reference, cancellation)?
            else {
                return Ok(None);
            };
            !has_arguments
        } else {
            false
        };
        if sysroot_excluded {
            completion = ResolutionCompletion::Complete;
        }
        // An empty point answer closes the target's qualified route only when
        // the access policy independently excludes that exact endpoint. A
        // refused candidate is the same evidence, not an open inventory.
        let target_inaccessible = !answer_bound
            && answer_targets.is_empty()
            && (completion == ResolutionCompletion::Complete
                || incomplete_only_for(&completion, &access_denied_semantics))
            && target_access_decision_at(selected, locator, definition, reference, cancellation)?
                == Some(DeclarationAccessDecision::Denied);
        if target_inaccessible {
            completion = ResolutionCompletion::Complete;
        }
        let mut owner_excluded = false;
        if !answer_bound
            && let ResolutionCompletion::Incomplete(reasons) = &completion
            && reasons.iter().any(|reason| {
                matches!(reason,
                ResolutionIncompleteReason::OpenBoundary {
                    semantic,
                    status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                    ..
                } if *semantic == reference)
            })
            && member_owner_unnameable_at(selected, definition, reference, cancellation)?
        {
            let open_surfaces = reasons.iter().copied().filter(|reason| {
                matches!(reason,
                ResolutionIncompleteReason::OpenBoundary {
                    semantic,
                    status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                    ..
                } if *semantic == reference)
            });
            completion = reasons.without_reasons(open_surfaces).map_or(
                ResolutionCompletion::Complete,
                ResolutionCompletion::Incomplete,
            );
            // This exact trait cannot supply the call even though
            // another unindexed trait may. Its absence is scoped
            // to this target and leaves point uncertainty intact.
            owner_excluded = completion == ResolutionCompletion::Complete;
        }
        if wrong_target_dependency {
            completion = ResolutionCompletion::Complete;
        }
        // `x.f()` names a method whatever type `x` has. Calling a field needs
        // `(x.f)()`, which does not lower to a member call.
        let method_call_excludes_field = !answer_bound
            && input.instance_field.is_some()
            && answer.site_metadata().is_some_and(|metadata| {
                metadata.site_kind() == ResolutionSiteKind::MemberReference
                    && metadata.namespace() == ResolutionNamespace::Callable
            });
        if method_call_excludes_field {
            completion = ResolutionCompletion::Complete;
        }
        let concrete_prefix = (wrong_target_dependency || !answer_targets.is_empty())
            && (completion == ResolutionCompletion::Complete
                || (answer_bound
                    && type_prefix_references.contains(&reference)
                    && Self::type_prefix_has_only_external_member_boundaries(
                        selected,
                        &completion,
                    )));
        // A complete empty binding can close local applicability,
        // but does not prove an unresolved qualified route absent.
        // Require evidence in every root before closing that
        // independent retained.inventory placeholder.
        let qualified = answer_bound
            || !answer_targets.is_empty()
            || wrong_target_dependency
            || target_inaccessible
            || owner_excluded
            || sysroot_excluded
            || method_call_excludes_field;
        // Inventory completion tracks whether this source site
        // was accounted for. The retained binding carries its
        // own forward uncertainty and does not make the scan
        // incomplete.
        Ok(Some(reverse::ReverseViewVerdict {
            relation: if answer_bound {
                reverse::ReverseTargetRelation::Matches
            } else {
                reverse::ReverseTargetRelation::Excluded
            },
            closes_site: answer_bound || completion == ResolutionCompletion::Complete,
            closure: RustReverseClosure {
                qualified,
                concrete_prefix,
                local_type_prefix,
            },
            answer: RustClassifiedAnswer {
                binding,
                targets: answer_targets,
                binding_completion: answer_completion,
                rejection: completion,
                contract_inventory: site_contract_inventory.finish(),
            },
        }))
    }

    fn retain_confirmed_sites(
        selected: &mut SelectedResolutionOperation<'_, '_>,
        cancellation: &CancellationToken,
        confirm: &ConfirmReferences<'_>,
        input: RustReverseRetentionInput<'_>,
        admitted_sites: Vec<(&SelectedSemanticLocator, SemanticId)>,
        confirmed: RustConfirmedContextBatch,
        mut retained: RustReverseRetained,
    ) -> Result<Option<RustReverseRetained>> {
        let mut proof = reverse::ReverseProofBatch::new(input.definition, confirmed.required);
        let required = (0..proof.required.len()).collect::<Vec<_>>();
        for context in &proof.required {
            context.selected.assert_selected(selected);
        }
        let mut contract_time_budget_exceeded = retained.time_budget_exceeded;
        for ((locator, reference), site) in admitted_sites.into_iter().zip(confirmed.sites) {
            if site.stopped.is_some() {
                // Its session ran out of receiver budget before it finished
                // this site. Nothing was proved or refuted, so the site is
                // neither classified nor accounted, and the inventory says it
                // is incomplete. Sites the session finished are unaffected.
                retained
                    .inventory
                    .include(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::ReceiverBudgetExhausted(input.definition),
                    ]));
                continue;
            }
            if !site.reports.is_empty() && input.type_terminal_references.contains(&reference) {
                retained.evaluated_type_terminals.push(reference);
            }
            let Some(reduced) = reverse::classify_reverse_context_site(
                &mut proof,
                locator,
                &required,
                site,
                |answer| {
                    let Some(verdict) = Self::classify_confirmed_answer(
                        selected,
                        cancellation,
                        confirm,
                        &input,
                        locator,
                        reference,
                        answer,
                        &mut retained,
                        &mut contract_time_budget_exceeded,
                    )?
                    else {
                        return Ok(None);
                    };
                    let applicability = if verdict.closes_site {
                        ResolutionCompletion::Complete
                    } else {
                        verdict.answer.rejection.clone()
                    };
                    let binding = verdict.answer.binding_completion.clone();
                    Ok(Some(reverse::ReverseClassifiedView {
                        verdict,
                        applicability,
                        binding,
                    }))
                },
            )?
            else {
                return Ok(None);
            };
            let closure = reduced.closure;
            if input.auxiliary_type_prefix_references.contains(&reference) {
                if closure
                    .as_ref()
                    .is_some_and(|closure| closure.local_type_prefix)
                {
                    retained.proven_prefixes.insert(reference);
                    retained.proven_local_type_prefixes.insert(reference);
                }
                continue;
            }
            if reduced.every_context_closed {
                retained.accounted_references.push(reference);
                if closure.as_ref().is_some_and(|closure| closure.qualified) {
                    retained.qualified_references.push(reference);
                }
            }
            if closure
                .as_ref()
                .is_some_and(|closure| closure.concrete_prefix)
            {
                retained.proven_prefixes.insert(reference);
            }
            if closure
                .as_ref()
                .is_some_and(|closure| closure.local_type_prefix)
            {
                retained.proven_local_type_prefixes.insert(reference);
            }
            if reduced.binding.is_empty() {
                let mut contracts = ResolutionCompletionAccumulator::default();
                let mut rejections = ResolutionCompletionAccumulator::default();
                for answer in reduced.rejecting.into_iter().chain(reduced.undecided) {
                    contracts.include(&answer.contract_inventory);
                    rejections.include(&answer.rejection);
                }
                retained.inventory.include(&contracts.finish());
                let mut rejected = retain_owned_reverse_rejection(selected, rejections.finish());
                if input.type_terminal_references.contains(&reference) {
                    retained
                        .type_terminal_rejections
                        .push((reference, rejected));
                    continue;
                }
                if let ResolutionCompletion::Incomplete(reasons) = &rejected
                    && reasons.iter().any(|reason| matches!(reason,
                        ResolutionIncompleteReason::OpenBoundary {
                            semantic,
                            status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                            ..
                        } if *semantic == reference))
                    && member_owner_unnameable_at(
                        selected,
                        input.definition,
                        reference,
                        cancellation,
                    )?
                {
                    let open_surfaces = reasons.iter().copied().filter(|reason| matches!(reason,
                        ResolutionIncompleteReason::OpenBoundary {
                            semantic,
                            status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                            ..
                        } if *semantic == reference));
                    rejected = reasons.without_reasons(open_surfaces).map_or(
                        ResolutionCompletion::Complete,
                        ResolutionCompletion::Incomplete,
                    );
                }
                retained.inventory.include(&rejected);
                continue;
            }
            let mut targets = BTreeSet::new();
            let mut completion = ResolutionCompletionAccumulator::default();
            let mut binding = None;
            for answer in reduced.binding {
                targets.extend(answer.targets);
                completion.include(&answer.binding_completion);
                if answer.binding.is_some() {
                    binding = answer.binding;
                }
            }
            if let Some(binding) = binding {
                retained.bindings.push(
                    binding.with_alternatives(targets.into_iter().collect(), completion.finish()),
                );
                retained.references.push(reference);
            }
        }
        match retained.proof.as_mut() {
            Some(into) => reverse::append_reverse_proof(into, proof),
            None => retained.proof = Some(proof),
        }
        Ok(Some(retained))
    }
}

/// The answers, on the operation's own connection. The callback reaches them
/// through the trait implementation below.
impl RustReverseQueries<'_, '_, '_> {
    fn held_candidate_sets(
        &mut self,
        targets: &[CodeUnit],
    ) -> Result<Option<Vec<RustReverseCandidateSet>>> {
        if self.cancellation.is_cancelled()
            || self
                .selected
                .ready
                .inventory
                .selected_read_cancellation()
                .is_cancelled()
        {
            self.cancelled = true;
            return Ok(None);
        }
        let mut missing_reason = crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition;
        match group_reverse_inputs(targets, |target| {
            Ok(
                match self.selected.rust_reverse_candidate_set_with_reason(
                    target,
                    &[],
                    self.cancellation,
                )? {
                    RustReverseCandidateOutcome::Ready((mut set, inherent)) => {
                        self.inherent_targets.insert(target.clone(), inherent);
                        match self.selected.rust_reverse_open_frontier_paths(
                            target,
                            &set.names,
                            self.cancellation,
                        )? {
                            Ok(Some(paths)) => {
                                set.open_frontier_paths = paths;
                                Some(set)
                            }
                            Ok(None) => {
                                self.cancelled = true;
                                None
                            }
                            Err(reason) => {
                                missing_reason = reason;
                                None
                            }
                        }
                    }
                    RustReverseCandidateOutcome::Unavailable(reason) => {
                        missing_reason = reason;
                        None
                    }
                    RustReverseCandidateOutcome::Cancelled => {
                        self.cancelled = true;
                        None
                    }
                },
            )
        })? {
            std::ops::ControlFlow::Continue(sets) => Ok(Some(sets)),
            std::ops::ControlFlow::Break(ordinal) => {
                if !self.cancelled && !self.cancellation.is_cancelled() {
                    self.missing_definition_unit(&targets[ordinal], missing_reason);
                }
                Ok(None)
            }
        }
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn held_references_to(
        &mut self,
        targets: &[CodeUnit],
        candidates: &[RustReverseCandidateSet],
        request: RustReverseRequest,
    ) -> Result<SelectedRustReverseBatchOutcome> {
        use crate::analyzer::resolution::MAX_REVERSE_TARGETS_PER_BATCH;
        assert!(targets.len() <= MAX_REVERSE_TARGETS_PER_BATCH);
        assert_eq!(
            targets.len(),
            candidates.len(),
            "every reverse target arrives with its candidate set: {targets:?}"
        );
        assert_eq!(
            targets.iter().collect::<HashSet<_>>().len(),
            targets.len(),
            "reverse targets must be unique: {targets:?}"
        );
        if self.cancellation.is_cancelled()
            || self
                .selected
                .ready
                .inventory
                .selected_read_cancellation()
                .is_cancelled()
        {
            return Ok(SelectedRustReverseBatchOutcome::Cancelled);
        }
        if let Some(reason) = &self.unavailable {
            return Ok(SelectedRustReverseBatchOutcome::Unavailable(reason.clone()));
        }
        #[cfg(any(test, feature = "test-support"))]
        if reverse_store_fault::active(self.selected.ready.project.root(), targets) {
            return Err(StoreError::new("injected raw reverse failure #22903"));
        }
        let mut site_line_sources: HashMap<ProjectFile, Option<(String, Vec<usize>)>> =
            HashMap::default();
        let mut results = Vec::with_capacity(targets.len());
        for (target, candidate_set) in targets.iter().zip(candidates) {
            let target_names = candidate_set.names.as_slice();
            // The set may have been enumerated by an earlier selected
            // operation; this operation's own selection decides whether the
            // target still has a definition here.
            let definition = match self
                .selected
                .locate_rust_definition(target, self.cancellation)?
            {
                SelectedRustDefinitionSemanticOutcome::Found(definition) => definition,
                SelectedRustDefinitionSemanticOutcome::Cancelled => {
                    return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                }
                SelectedRustDefinitionSemanticOutcome::Missing
                | SelectedRustDefinitionSemanticOutcome::Unavailable => {
                    return Ok(SelectedRustReverseBatchOutcome::Unavailable(
                        self.missing_definition_unit(target, crate::analyzer::store::resolution_selection::MissingDefinitionReason::UncertifiedDefinition),
                    ));
                }
            };
            #[cfg(any(test, feature = "test-support"))]
            self.definition_mounts.insert(
                self.selected
                    .rust_definition_mount_for_target(target)?
                    .expect("located target has a mount"),
            );
            // The inventory's completeness is relative to the files this
            // request may list a site from. A file the admission excludes
            // cannot hide a site from this answer, so its enumeration gap is
            // not this answer's gap. Without an admission the target's own
            // file is in scope even when no locator nominated it, because a
            // gap there can hide a self-reference the answer would list.
            let mut inventory_files = match self.admitted {
                Some(admitted) => admitted.clone(),
                None => candidate_set
                    .files(self.selected.ready.project.root(), target)
                    .collect::<HashSet<_>>(),
            };
            let inactive_paths = self.selected.inactive_rust_paths(
                inventory_files
                    .iter()
                    .map(crate::path_utils::rel_path_string)
                    .collect::<Vec<_>>()
                    .iter()
                    .map(String::as_str),
            )?;
            inventory_files
                .retain(|file| !inactive_paths.contains(&crate::path_utils::rel_path_string(file)));
            let mut domain_paths = inventory_files
                .iter()
                .map(crate::path_utils::rel_path_string)
                .collect::<Vec<_>>();
            domain_paths.sort();
            let mut domains = RustReverseDomains::new(definition);
            for path in domain_paths {
                domains.admit(self.selected, &path)?;
            }
            #[cfg(any(test, feature = "test-support"))]
            let mut observer = RustReverseObserver::new();
            let lexical = self.selected.ready.lexical_source();
            let mut inventory = ResolutionCompletionAccumulator::default();
            let mut open_sites = Vec::new();
            let mut inactive_cfg_target = None;
            let target_activation =
                self.selected
                    .reverse_target_activation(definition, target, self.cancellation)?;
            if matches!(target_activation, RustReverseTargetActivation::Cancelled) {
                return Ok(SelectedRustReverseBatchOutcome::Cancelled);
            }
            let mut inactive_cfg_sites =
                if matches!(target_activation, RustReverseTargetActivation::Active) {
                    match self.inactive_module_sites(
                        target,
                        definition,
                        candidate_set,
                        request,
                        &mut site_line_sources,
                    )? {
                        Some(sites) => sites,
                        None => return Ok(SelectedRustReverseBatchOutcome::Cancelled),
                    }
                } else {
                    Vec::new()
                };
            // An inactive or unknown target nominates no site; the prepared
            // set is borrowed either way, never edited.
            let nominated: &[SelectedSemanticLocator] = match &target_activation {
                RustReverseTargetActivation::Active => &candidate_set.locators,
                RustReverseTargetActivation::Inactive {
                    satisfiable_condition,
                    blob,
                    site,
                } => {
                    if let Some(condition) = satisfiable_condition {
                        inventory.include(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::InactiveCfgTarget(definition),
                        ]));
                        let line = self.selected.resolve_site_line(
                            &mut site_line_sources,
                            target.source(),
                            *blob,
                            *site,
                        )?;
                        inactive_cfg_target = Some(
                            crate::analyzer::resolution::reference_vocabulary::InactiveCfgSite {
                                file: crate::path_utils::rel_path_string(target.source()),
                                line,
                                cfg_predicate: condition.to_string(),
                            },
                        );
                    }
                    &[]
                }
                RustReverseTargetActivation::Cancelled => {
                    unreachable!("cancelled activation returned above")
                }
                RustReverseTargetActivation::Unknown => {
                    inventory.include(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(definition),
                    ]));
                    &[]
                }
            };

            let mut inventory_fragments = Vec::new();
            for file in &inventory_files {
                let relative_path = crate::path_utils::rel_path_string(file);
                if let Some(mount) = self
                    .selected
                    .mount_table()
                    .mount_for_path("rust", &relative_path)?
                {
                    inventory_fragments.push(mount.fragment().ordinal());
                }
            }
            inventory_fragments.sort_unstable();
            inventory_fragments.dedup();
            // An active or unknown target uses the shared gap predicates here to
            // nominate sites, and after confirmation to report what is left.
            // The sites it examines do not depend on the confirmation, so they
            // are enumerated once and both executions read them.
            let (gap_sites, gap_locators) = match target_activation {
                RustReverseTargetActivation::Inactive { .. } => (None, Vec::new()),
                RustReverseTargetActivation::Cancelled => {
                    unreachable!("cancelled activation returned above")
                }
                RustReverseTargetActivation::Unknown => (
                    Some(materialize_gap_candidate_sites(
                        self.selected,
                        definition,
                        target,
                        target_names,
                        &inventory_fragments,
                        self.admitted.is_some(),
                        self.cancellation,
                    )?),
                    Vec::new(),
                ),
                RustReverseTargetActivation::Active => {
                    let sites = materialize_gap_candidate_sites(
                        self.selected,
                        definition,
                        target,
                        target_names,
                        &inventory_fragments,
                        self.admitted.is_some(),
                        self.cancellation,
                    )?;
                    // Exact route discovery and gap discovery are separate
                    // indexes. Confirm every named gap candidate too: a
                    // same-spelled decoy must be excluded by its own binding,
                    // not left unexamined.
                    let locators = initial_reference_inventory_gap_locators(
                        self.selected,
                        &sites,
                        target,
                        self.cancellation,
                    );
                    match locators {
                        Ok(Some(locators)) => (Some(sites), locators),
                        Ok(None) => {
                            release_gap_candidate_sites(self.selected, sites)?;
                            return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                        }
                        Err(error) => {
                            release_gap_candidate_sites(self.selected, sites)?;
                            return Err(error);
                        }
                    }
                }
            };
            let mut locators = merged_locators([nominated, &gap_locators, &[]]);
            let inactive = self
                .selected
                .inactive_rust_paths(locators.iter().map(|locator| locator.relative_path()))?;
            locators.retain(|locator| !inactive.contains(locator.relative_path()));
            let mut prefix_locators = Vec::new();

            let mut type_terminal_prefixes = HashMap::default();
            let mut local_type_terminal_prefixes = HashMap::default();
            let mut auxiliary_type_prefix_references = HashSet::default();
            if matches!(
                target.kind(),
                brokk_bifrost_core::analyzer::model::CodeUnitType::Class
                    | brokk_bifrost_core::analyzer::model::CodeUnitType::Module
            ) {
                // A type-prefix use also nominates its own qualified terminal.
                // A call's member can be unindexed while its authored type
                // prefix is exact. Retain the structured connection so a type
                // question can close that terminal's inventory placeholder
                // from the prefix, independently of method applicability.
                let mut prefixes = HashSet::default();
                let mut type_reference_nodes = HashSet::default();
                let mut paths = HashSet::default();
                for &locator in &locators {
                    if self.cancellation.is_cancelled() {
                        return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                    }
                    let file = ProjectFile::new(
                        self.selected.ready.project.root(),
                        locator.relative_path(),
                    );
                    if self.admitted.is_some_and(|files| !files.contains(&file)) {
                        continue;
                    }
                    match lexical.lookup_semantic_sites(
                        locator,
                        self.cancellation,
                        &ResolutionSession::unbounded(),
                    )? {
                        SelectedSemanticLookupOutcome::Found(sites) => {
                            for site in sites
                                .into_iter()
                                .filter(|site| site.namespace() == ResolutionNamespace::Type)
                            {
                                prefixes.insert(site.semantic());
                                if locator.role() == LoweredSemanticRole::Reference {
                                    type_reference_nodes.insert(site.node());
                                }
                            }
                            paths.insert(locator.relative_path());
                        }
                        SelectedSemanticLookupOutcome::Missing => {}
                        SelectedSemanticLookupOutcome::Cancelled => {
                            return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                        }
                    }
                }
                let mounts = paths
                    .into_iter()
                    .map(|path| {
                        self.selected
                            .mount_table()
                            .mount_for_path("rust", path)
                            .map(|mount| mount.expect("a selected candidate has a mount"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let scope = RustRootHalfScope::new(
                    mounts.iter(),
                    std::iter::empty::<&SelectedResolutionOperationMount>(),
                );
                let Some((halves, _)) =
                    self.selected
                        .rust_root_halves(&scope, self.cancellation, None)?
                else {
                    return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                };
                let terminal_nodes = halves
                    .into_iter()
                    .filter_map(|half| match half {
                        SelectedRootPathHalf::Reference {
                            source_reference,
                            prefix_reference: Some(prefix),
                            anchor,
                            ..
                        } if prefixes.contains(&prefix)
                            || (anchor == ResolutionRootImportAnchor::Lexical
                                && type_reference_nodes.contains(&source_reference)) =>
                        {
                            Some((source_reference, prefix))
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let nodes = terminal_nodes
                    .iter()
                    .map(|(node, _)| *node)
                    .collect::<Vec<_>>();
                let terminal_references = lexical
                    .classify_endpoint_nodes(&nodes, self.cancellation)?
                    .into_iter()
                    .filter_map(|endpoint| Some((endpoint.node(), endpoint.reference()?)))
                    .collect::<HashMap<_, _>>();
                let mut source_references = Vec::new();
                for (node, prefix) in terminal_nodes {
                    if let Some(&reference) = terminal_references.get(&node) {
                        type_terminal_prefixes
                            .entry(reference)
                            .or_insert_with(Vec::new)
                            .push(prefix);
                        if !prefixes.contains(&prefix) {
                            // Terminal-directed discovery may not close a
                            // module's unresolved export. Its new root must
                            // prove the narrow local-type certificate in
                            // every required view.
                            local_type_terminal_prefixes
                                .entry(reference)
                                .or_insert_with(Vec::new)
                                .push(prefix);
                            auxiliary_type_prefix_references.insert(prefix);
                        }
                        // A target-name query may nominate the terminal of
                        // `local_type::Target` without its differently named
                        // root. Confirm both authored references in every
                        // normal Cargo view before using prefix closure.
                        source_references.extend([reference, prefix]);
                    }
                }
                source_references.sort_unstable();
                source_references.dedup();
                let Some(sites) = selected_reference_source_sites(
                    &lexical,
                    self.selected.mount_table(),
                    self.selected.ready.project.root(),
                    &source_references,
                    self.cancellation,
                )?
                else {
                    return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                };
                for site in &sites {
                    if let Some(metadata) = site.metadata() {
                        prefix_locators.push(SelectedSemanticLocator::new(
                            "rust",
                            crate::path_utils::rel_path_string(site.file()),
                            metadata.site(),
                            LoweredSemanticRole::Reference,
                        ));
                    }
                }
                locators = merged_locators([nominated, &gap_locators, &prefix_locators]);
            }

            let type_prefix_references = type_terminal_prefixes
                .values()
                .flatten()
                .copied()
                .collect::<HashSet<_>>();
            let mut examined = HashSet::default();
            let nominated_site_count = locators.len();
            let mut candidate_count = 0;
            // Admit and locate every candidate site first, then confirm them
            // one blob at a time. A site's confirmation is a point request on
            // its own file, and every site of a file asks for the same
            // preparation; grouping them is what makes the reverse pay for a
            // candidate blob once instead of once per site.
            let mut admitted_sites = Vec::new();
            let mut member_provenance = self
                .selected
                .ready
                .inventory
                .connection()
                .prepare_cached(MEMBER_REFERENCE_PROVENANCE_SQL)?;
            let connection = self.selected.ready.inventory.connection();
            let mut site_cfg = connection.prepare_cached(SITE_CFG_SQL)?;
            let mut call_shape = (request == RustReverseRequest::CallSites)
                .then(|| connection.prepare_cached(CALL_SHAPE_SQL))
                .transpose()?;
            let mut excluded_sites = Vec::new();
            let arities = if request == RustReverseRequest::CallSites
                || (target.is_function() && target.owner_is_type_scope())
            {
                connection
                    .prepare_cached(CALL_ARITY_SQL)?
                    .query_map(
                        params![
                            definition.ordinal().map(i64::from),
                            definition.local_key().map(i64::from)
                        ],
                        |row| Ok((row.get::<_, Option<usize>>(0)?, row.get::<_, bool>(1)?)),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            // Rust method-call syntax names only an associated function with
            // a `self` receiver. A free function never has one. An associated
            // function lacks one only when every cfg alternative has a known
            // formal list without it: a missing or unknown inventory proves
            // nothing.
            let receiverless = target.is_function()
                && (!target.owner_is_type_scope()
                    || (!arities.is_empty()
                        && arities
                            .iter()
                            .all(|(arity, receiver)| arity.is_some() && !receiver)));
            let formal_arities = if request == RustReverseRequest::CallSites {
                if arities.is_empty() || arities.iter().any(|(arity, _)| arity.is_none()) {
                    None
                } else {
                    Some(
                        serde_json::to_string(
                            &arities
                                .iter()
                                .map(|(arity, receiver)| {
                                    (
                                        arity.expect("known formal inventory"),
                                        usize::from(*receiver),
                                    )
                                })
                                .collect::<Vec<_>>(),
                        )
                        .expect("arity pairs serialize as JSON"),
                    )
                }
            } else {
                None
            };
            for locator in locators {
                if self.cancellation.is_cancelled() {
                    return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                }
                let file =
                    ProjectFile::new(self.selected.ready.project.root(), locator.relative_path());
                if self.admitted.is_some_and(|files| !files.contains(&file)) {
                    continue;
                }
                domains.admit(self.selected, locator.relative_path())?;
                // A site whose cfg every Cargo view of its file refutes is not
                // compiled, so it names nothing. The usage projection already
                // drops such a site when it binds; its unbound forward doubt
                // must not hold the inventory open either. The exclusion
                // closes this exact site's gap rows like a call-shape
                // rejection; other gaps of its file stay obligations.
                if let Some(site) = locator.source_site()
                    && let Some(condition) = site_cfg
                        .query_row(params![locator.relative_path(), site.get()], |row| {
                            row.get::<_, String>(0)
                        })
                        .optional()?
                {
                    let condition =
                        super::super::resolution_prepare::rust_authority::decode_cfg(&condition)?;
                    if condition
                        != brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always
                    {
                        match self.selected.rust_cfg_activation_for_caller_under_site_cfg(
                            std::path::Path::new(locator.relative_path()),
                            &condition,
                            self.cancellation,
                        )? {
                            None => return Ok(SelectedRustReverseBatchOutcome::Cancelled),
                            Some((
                                brokk_bifrost_rust::selected_context::RustSelectedActivation::Inactive,
                                _,
                            )) => {
                                record_cheap_exclusion(
                                    self.selected,
                                    locator,
                                    &mut domains,
                                    &mut excluded_sites,
                                )?;
                                if !brokk_bifrost_rust::cfg::is_unsatisfiable(&condition) {
                                    let line = if let Some(mount) = self
                                        .selected
                                        .mount_table()
                                        .mount_for_path("rust", locator.relative_path())?
                                    {
                                        let blob_id = self
                                            .selected
                                            .ready
                                            .inventory
                                            .mount_record_by_ordinal(mount.ordinal())?
                                            .blob_id();
                                        self.selected.resolve_site_line(
                                            &mut site_line_sources,
                                            &file,
                                            blob_id,
                                            i64::from(site.get()),
                                        )?
                                    } else {
                                        None
                                    };
                                    inactive_cfg_sites.push(
                                        crate::analyzer::resolution::reference_vocabulary::InactiveCfgSite {
                                            file: locator.relative_path().to_owned(),
                                            line,
                                            cfg_predicate: condition.to_string(),
                                        },
                                    );
                                }
                                #[cfg(any(test, feature = "test-support"))]
                                observer.cheap_exclusion(locator, RustCheapExclusion::InactiveCfg);
                                continue;
                            }
                            Some(_) => {}
                        }
                    }
                }
                if request == RustReverseRequest::CallSites
                    && target.is_callable()
                    && let Some(site) = locator.source_site()
                    && call_shape.as_mut().expect("call-site request has its statement").query_row(params![
                        locator.relative_path(), site.get(), formal_arities,
                        site_kind_code(ResolutionSiteKind::CallableReference),
                        site_kind_code(ResolutionSiteKind::MemberReference),
                        namespace_code(ResolutionNamespace::Callable),
                        super::super::resolution_prepare::resolution_rows::code(
                            brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_ENGINE_RULE_KINDS,
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionEngineRuleKind::ArgumentCoercionFilter,
                        ),
                        super::super::source_facts::provenance_code(
                            brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::PrimaryNode,
                        ),
                        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference),
                        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            ResolutionGapKind::UnsupportedCallApplicability,
                        )),
                        site_kind_code(ResolutionSiteKind::ValueReference),
                        site_kind_code(ResolutionSiteKind::UnsupportedExpression),
                        site_kind_code(ResolutionSiteKind::UnsupportedRoute),
                        site_kind_code(ResolutionSiteKind::SyntheticReference),
                    ], |row| row.get::<_, bool>(0)).optional()? == Some(false)
                {
                    // This structural rejection closes only the exact site's
                    // coarse lookup/applicability placeholders for this target.
                    // Macro, binder and enumeration gaps stay independent.
                    record_cheap_exclusion(
                        self.selected,
                        locator,
                        &mut domains,
                        &mut excluded_sites,
                    )?;
                    #[cfg(any(test, feature = "test-support"))]
                    observer.cheap_exclusion(locator, RustCheapExclusion::CallShapeOrArity);
                    continue;
                }
                // Keep inventory_files from before this exclusion: a file
                // with no remaining candidate can still hide a reference in
                // an unexpanded macro or another enumeration gap. Only the
                // irrelevant field's or method call's binding doubt is
                // discharged here.
                let mut speculative_member = false;
                if target.is_function()
                    && let Some(site) = locator.source_site()
                    && let Some((primary, well_formed)) = member_provenance.query_row(
                        params![
                            locator.relative_path(),
                            i64::from(site.get()),
                            namespace_code(ResolutionNamespace::Value),
                            site_kind_code(ResolutionSiteKind::MemberReference),
                            gap_origin_code(
                                crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                                    ResolutionGapKind::MalformedSyntax,
                                ),
                            ),
                            super::super::source_facts::provenance_code(
                                brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::PrimaryNode,
                            ),
                            receiverless.then(|| namespace_code(ResolutionNamespace::Callable)),
                        ],
                        |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?)),
                    ).optional()?
                {
                    if primary && well_formed {
                        record_cheap_exclusion(
                            self.selected,
                            locator,
                            &mut domains,
                            &mut excluded_sites,
                        )?;
                        #[cfg(any(test, feature = "test-support"))]
                        observer.cheap_exclusion(locator, RustCheapExclusion::AuthoredMember);
                        continue;
                    }
                    speculative_member = !primary;
                }
                let reference = match self.selected.ready.lookup_locator(
                    &lexical,
                    locator,
                    self.cancellation,
                )? {
                    LocatedSemantic::Found(reference) => reference,
                    LocatedSemantic::Missing => {
                        return Err(StoreError::new(format!(
                            "selected reverse candidate has no canonical source site: {locator:?}"
                        )));
                    }
                    LocatedSemantic::Cancelled => {
                        return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                    }
                };
                if speculative_member {
                    // Confirmation resolves the guessed member expression,
                    // not the unrepresented macro expansion. Keep that source
                    // uncertainty even when the guess binds a real member.
                    inventory.include(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(reference),
                    ]));
                }
                if !examined.insert(reference) {
                    continue;
                }
                candidate_count += 1;
                admitted_sites.push((locator, reference));
            }
            drop(member_provenance);
            drop(site_cfg);
            drop(call_shape);
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "rust reverse nominations: target={}, request={request:?}, nominated_sites={nominated_site_count}, confirmed_sites={candidate_count}, confirmed_blobs={}",
                    target.fq_name(),
                    admitted_sites
                        .iter()
                        .map(|(locator, _)| locator.relative_path())
                        .collect::<HashSet<_>>()
                        .len(),
                )
            });
            admitted_sites.sort_unstable_by_key(|(locator, _)| *locator);
            #[cfg(any(test, feature = "test-support"))]
            let domain_rows = {
                let mut sink = RustReverseObserver {
                    output: observer.output.clone(),
                    rows: Vec::new(),
                };
                let activation = match target_activation {
                    RustReverseTargetActivation::Active => "active",
                    RustReverseTargetActivation::Inactive { .. } => "inactive",
                    RustReverseTargetActivation::Unknown => "unknown",
                    RustReverseTargetActivation::Cancelled => "cancelled",
                };
                let mut files = domains.files.iter().collect::<Vec<_>>();
                files.sort_by_key(|(path, _)| *path);
                for (path, domain) in files {
                    sink.domain(path, domain, &domains.proof, activation);
                }
                sink.rows
            };
            let instance_field = if target.is_field() {
                rust_instance_field(self.selected, definition, self.cancellation)?
            } else {
                None
            };
            let Some(retained) = self.project_reference_partitions(
                &admitted_sites,
                RustReverseRetentionInput {
                    target,
                    definition,
                    inherent_target: self.inherent_targets.get(target).copied().unwrap_or(false),
                    instance_field,
                    type_terminal_references: &type_terminal_prefixes.keys().copied().collect(),
                    type_prefix_references: &type_prefix_references,
                    auxiliary_type_prefix_references: &auxiliary_type_prefix_references,
                    domains: &domains,
                },
            )?
            else {
                return Ok(SelectedRustReverseBatchOutcome::Cancelled);
            };
            let RustReverseRetained {
                mut proof,
                references,
                witnesses,
                bindings,
                accounted_references,
                qualified_references,
                inventory: retained_inventory,
                mut confirmed_enumeration,
                evaluated_type_terminals,
                type_terminal_rejections,
                proven_prefixes,
                proven_local_type_prefixes,
                local_prefix_reasons,
                time_budget_exceeded,
                evaluation_count,
            } = retained;
            {
                let cheap = domains.proof;
                match proof.as_mut() {
                    Some(into) => reverse::append_reverse_proof(into, cheap),
                    None => proof = Some(cheap),
                }
            }
            if let Some(proof) = &proof {
                for site in &proof.sites {
                    proof.required[site.context]
                        .selected
                        .assert_selected(self.selected);
                }
            }
            let retained_inventory = retained_inventory.finish();
            let retained_inventory = if let Some(sites) = &gap_sites {
                filter_macro_frontier_completion(
                    self.selected,
                    retained_inventory,
                    &sites.names_json,
                )?
            } else {
                retained_inventory
            };
            inventory.include(&retained_inventory);
            let mut accounted_references = accounted_references.into_iter().collect::<HashSet<_>>();
            let mut qualified_references = qualified_references.into_iter().collect::<HashSet<_>>();
            let mut dependency_evidence = reverse::ReverseEvidence::new(definition);
            let dependencies = evaluated_type_terminals
                .into_iter()
                .map(|terminal| {
                    let mut handles = Vec::new();
                    for (_, rejection) in type_terminal_rejections
                        .iter()
                        .filter(|(key, _)| *key == terminal)
                    {
                        if let ResolutionCompletion::Incomplete(reasons) = rejection {
                            for reason in reasons.iter().copied() {
                                let handle = dependency_evidence.enumeration.record(
                                    reverse::ReverseSubject::Target(definition),
                                    reverse::ReverseEvidenceOrigin::Binding,
                                    ResolutionCompletion::incomplete([reason]),
                                );
                                handles.push((reason, handle));
                            }
                        }
                    }
                    reverse::ReverseDependency {
                        dependent: terminal,
                        prerequisites: type_terminal_prefixes[&terminal].clone(),
                        proof: handles,
                    }
                })
                .collect::<Vec<_>>();
            let proven_type_terminals = reverse::close_reverse_dependencies(
                &dependencies,
                &proven_prefixes,
                &mut dependency_evidence,
                |dependency| {
                    if !local_type_terminal_prefixes
                        .get(&dependency.dependent)
                        .into_iter()
                        .flatten()
                        .all(|prefix| proven_local_type_prefixes.contains(prefix))
                    {
                        return Ok(None);
                    }
                    let local_reasons = dependency
                        .prerequisites
                        .iter()
                        .flat_map(|prefix| local_prefix_reasons.get(prefix).into_iter().flatten())
                        .copied()
                        .collect::<HashSet<_>>();
                    // A proven prerequisite proves the terminal's prefix is
                    // the target. The terminal's external member boundaries
                    // describe the member's unindexed body, not a gap in the
                    // type-reference inventory; the site's binding row keeps
                    // that doubt.
                    Ok(Some(
                        dependency
                            .proof
                            .iter()
                            .filter(|(reason, _)| {
                                matches!(
                                    reason,
                                    ResolutionIncompleteReason::OpenBoundary {
                                        status: crate::analyzer::structural::BoundaryStatus::
                                            ExternalDeclaredUnindexed,
                                        ..
                                    }
                                ) || local_reasons.contains(reason)
                            })
                            .map(|(_, handle)| handle.clone())
                            .collect(),
                    ))
                },
            )?;
            accounted_references.extend(proven_type_terminals.iter().copied());
            qualified_references.extend(proven_type_terminals.iter().copied());
            for (terminal, original_rejection) in type_terminal_rejections {
                let dependency = dependencies
                    .iter()
                    .find(|dependency| dependency.dependent == terminal)
                    .expect("an evaluated terminal retains its dependency obligations");
                let handles = dependency
                    .proof
                    .iter()
                    .map(|(_, handle)| handle.clone())
                    .collect::<Vec<_>>();
                let Some(rejected) = reverse::reverse_completion_for_obligations(
                    &dependency_evidence,
                    &handles,
                    &mut || self.cancellation.is_cancelled(),
                ) else {
                    return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                };
                debug_assert!(
                    original_rejection == ResolutionCompletion::Complete || !handles.is_empty()
                );
                let rejected = if let Some(sites) = &gap_sites {
                    filter_macro_frontier_completion(self.selected, rejected, &sites.names_json)?
                } else {
                    rejected
                };
                inventory.include(&rejected);
            }
            let _dependency_handles = reverse::append_reverse_evidence(
                &mut proof
                    .as_mut()
                    .expect("a target retains its independent file domain")
                    .evidence,
                dependency_evidence,
            );
            #[cfg(any(test, feature = "test-support"))]
            if observer.output.is_some() {
                for dependency in &dependencies {
                    let links = dependency.proof.iter().map(|(reason, handle)| {
                        let handle = if _dependency_handles.is_empty() { handle } else {
                            _dependency_handles.get(handle)
                                .expect("dependency link was imported with its obligation")
                        };
                        serde_json::json!({"reason":format!("{reason:?}"),"obligation":format!("{handle:?}")})
                    }).collect::<Vec<_>>();
                    observer.rows.push(serde_json::json!({"stage":"dependency","terminal":format!("{:?}",dependency.dependent),
                        "prerequisites":format!("{:?}",dependency.prerequisites),"links":links}));
                }
            }
            let mut observed_references = references
                .iter()
                .copied()
                .chain(accounted_references.iter().copied())
                .collect::<Vec<_>>();
            observed_references.sort_unstable();
            observed_references.dedup();
            let source_sites = {
                let lexical = self.selected.ready.lexical_source();
                let observed_lexical = SeamProfiled::observing(&lexical);
                selected_reference_source_sites(
                    &observed_lexical,
                    self.selected.mount_table(),
                    self.selected.ready.project.root(),
                    &observed_references,
                    self.cancellation,
                )?
            };
            let Some(mut source_sites) = source_sites else {
                return Ok(SelectedRustReverseBatchOutcome::Cancelled);
            };
            let mut accounted_reference_sites = source_sites
                .iter()
                .filter(|site| accounted_references.contains(&site.reference()))
                .filter_map(|source_site| {
                    Some((
                        source_site.reference().ordinal()?,
                        source_site.metadata()?.site().get(),
                    ))
                })
                .collect::<Vec<_>>();
            accounted_reference_sites.extend(excluded_sites.iter().copied());
            let mut qualified_reference_sites = source_sites
                .iter()
                .filter(|site| qualified_references.contains(&site.reference()))
                .filter_map(|source_site| {
                    Some((
                        source_site.reference().ordinal()?,
                        source_site.metadata()?.site().get(),
                    ))
                })
                .collect::<Vec<_>>();
            qualified_reference_sites.extend(excluded_sites);
            let published_references = references.iter().copied().collect::<HashSet<_>>();
            source_sites = source_sites
                .into_vec()
                .into_iter()
                .filter(|site| published_references.contains(&site.reference()))
                .collect();
            if time_budget_exceeded {
                // The already confirmed blobs may have supplied useful
                // enumeration completions. Keep those facts while skipping
                // the per-file completion reads that remain after the stop.
                for completion in confirmed_enumeration.into_values() {
                    let completion = completion.finish();
                    let completion = if let Some(sites) = &gap_sites {
                        filter_macro_frontier_completion(
                            self.selected,
                            completion,
                            &sites.names_json,
                        )?
                    } else {
                        completion
                    };
                    inventory.include(&completion);
                }
            } else if let Some(sites) = &gap_sites {
                // The scoped SQL rereads the persisted gap rows it names so a
                // qualified route can be dismissed only after an exact
                // complete forward answer or a proven external root. Per-file
                // completion
                // would reintroduce unrelated names from those same blobs.
                confirmed_enumeration.clear();
                let scoped = target_scoped_reference_inventory_gaps(
                    self.selected,
                    sites,
                    target,
                    &accounted_reference_sites,
                    &qualified_reference_sites,
                    self.cancellation,
                )?;
                inventory.include(&scoped.completion);
                open_sites = scoped.open_sites;
            }
            if let Some(sites) = gap_sites {
                release_gap_candidate_sites(self.selected, sites)?;
            }
            let inventory_completion = inventory.finish();
            if inventory_completion.contains_reason(ResolutionIncompleteReason::Cancelled)
                || self.cancellation.is_cancelled()
                || self
                    .selected
                    .ready
                    .inventory
                    .selected_read_cancellation()
                    .is_cancelled()
            {
                return Ok(SelectedRustReverseBatchOutcome::Cancelled);
            }
            let inventory_completion = crate::analyzer::resolution::FactResolutionOperation::refine_reference_inventory_from_sources(
                &self.selected.ready.lexical_source(),
                &self.selected.ready.typed_source(),
                definition,
                &inventory_completion,
                self.cancellation,
            )?;
            if candidate_set
                .completion
                .contains_reason(ResolutionIncompleteReason::Cancelled)
                || inventory_completion.contains_reason(ResolutionIncompleteReason::Cancelled)
            {
                return Ok(SelectedRustReverseBatchOutcome::Cancelled);
            }
            let inventory_completion = if self.admitted.is_some_and(HashSet::is_empty) {
                inventory_completion
            } else {
                inventory_completion.combine(&candidate_set.completion)
            };
            #[cfg(any(test, feature = "test-support"))]
            {
                observer.rows.extend(domain_rows);
                observer.finish(self.selected, target, proof.as_ref(), &inventory_completion)?;
            }
            let confirming_placements = {
                type PlacementSet = BTreeSet<([u8; 32], String)>;
                type SiteIdKey<'a> = (&'a str, ResolutionSiteId);
                type RangeKey<'a> = (&'a str, usize, usize);
                let mut by_site_id: HashMap<SiteIdKey<'_>, PlacementSet> = HashMap::default();
                let mut by_range: HashMap<RangeKey<'_>, PlacementSet> = HashMap::default();
                if let Some(proof) = proof.as_ref() {
                    let view_by_selected = proof
                        .required
                        .iter()
                        .map(|context| (&context.selected, &context.view))
                        .collect::<HashMap<_, _>>();
                    for confirmation in &proof.evidence.confirmations {
                        if let reverse::ReverseConfirmation::Answered {
                            locator,
                            context,
                            relation: reverse::ReverseTargetRelation::Matches,
                            ..
                        } = confirmation
                            && let Some(view) = view_by_selected.get(context)
                        {
                            let placements = view
                                .owners
                                .iter()
                                .map(|owner| (owner.unit_key, owner.source_module.clone()));
                            if let Some(site_id) = locator.source_site() {
                                by_site_id
                                    .entry((locator.relative_path(), site_id))
                                    .or_default()
                                    .extend(placements);
                            } else if let Some((start, end)) = locator.reference_range() {
                                by_range
                                    .entry((locator.relative_path(), start, end))
                                    .or_default()
                                    .extend(placements);
                            }
                        }
                    }
                }
                let mut by_reference: HashMap<SemanticId, Vec<([u8; 32], String)>> =
                    HashMap::default();
                for site in source_sites.iter() {
                    let Some(metadata) = site.metadata() else {
                        continue;
                    };
                    let rel_path = crate::path_utils::rel_path_string(site.file());
                    let mut combined = BTreeSet::new();
                    if let Some(entries) = by_site_id.get(&(rel_path.as_str(), metadata.site())) {
                        combined.extend(entries.iter().cloned());
                    }
                    if let Some(entries) = by_range.get(&(
                        rel_path.as_str(),
                        metadata.start_byte(),
                        metadata.end_byte(),
                    )) {
                        combined.extend(entries.iter().cloned());
                    }
                    if !combined.is_empty() {
                        by_reference.insert(site.reference(), combined.into_iter().collect());
                    }
                }
                by_reference
            };
            let mut inventory_completion = inventory_completion;
            match project_rust_reference_owners(
                &self.selected.ready,
                self.selected.mount_table(),
                &mut source_sites,
                &confirming_placements,
                self.cancellation,
            )? {
                SelectedRustReferenceOwnerProjection::Complete { uncertified_sites } => {
                    if !uncertified_sites.is_empty() {
                        inventory_completion =
                            inventory_completion.combine(&ResolutionCompletion::incomplete(
                                uncertified_sites
                                    .into_iter()
                                    .map(ResolutionIncompleteReason::UnsupportedSemantic),
                            ));
                    }
                }
                SelectedRustReferenceOwnerProjection::Cancelled => {
                    return Ok(SelectedRustReverseBatchOutcome::Cancelled);
                }
                SelectedRustReferenceOwnerProjection::Unavailable(reason) => {
                    // Every owner that the `CodeUnit` model simply has no node
                    // for is projected as "no enclosing unit", so reaching here
                    // means a persisted owner semantic has no source row or
                    // unpublished/unplaced placement: a store inconsistency,
                    // not a shape of the language.
                    return Err(StoreError::new(format!(
                        "reverse reference owner is unavailable ({reason:?}) for target {:?} among sites {:?}",
                        target,
                        source_sites
                            .iter()
                            .map(SelectedReferenceSourceSite::reference)
                            .collect::<Vec<_>>()
                    )));
                }
            }
            let answer = ReferenceSearchAnswer::new(references, witnesses, inventory_completion);
            inactive_cfg_sites.sort();
            inactive_cfg_sites.dedup();
            results.push(SelectedRustTargetReferences {
                target: target.clone(),
                metrics: FactReverseResolutionMetrics::for_row_candidates(
                    candidate_count,
                    evaluation_count,
                    source_sites.len(),
                ),
                search: SelectedReferenceSearchAnswer {
                    answer,
                    source_sites,
                },
                bindings: bindings.into_boxed_slice(),
                open_sites: open_sites.into_boxed_slice(),
                inactive_cfg_target,
                inactive_cfg_sites: inactive_cfg_sites.into_boxed_slice(),
            });
        }
        Ok(SelectedRustReverseBatchOutcome::Ready(results))
    }

    fn held_resolve_references(
        &mut self,
        references: &[SemanticId],
    ) -> Result<Option<Vec<ReferenceResolution>>> {
        let _timing = crate::profiling::scope("rust_selected::incoming_recheck");
        let lexical = self.selected.ready.lexical_source();
        let observed_lexical = SeamProfiled::observing(&lexical);
        let Some(sites) = selected_reference_source_sites(
            &observed_lexical,
            self.selected.mount_table(),
            self.selected.ready.project.root(),
            references,
            self.cancellation,
        )?
        else {
            return Ok(None);
        };
        let reference_indices = references
            .iter()
            .enumerate()
            .map(|(index, &reference)| (reference, index))
            .collect::<HashMap<_, _>>();
        assert_eq!(reference_indices.len(), references.len());
        let mut locators_by_file =
            HashMap::<ProjectFile, Vec<(usize, SelectedSemanticLocator)>>::default();
        for site in sites {
            let metadata = site
                .metadata
                .ok_or_else(|| StoreError::new("reverse reference metadata is unavailable"))?;
            let index = *reference_indices
                .get(&site.reference())
                .expect("selected source projection preserves each requested reference");
            let locator = SelectedSemanticLocator::new(
                "rust",
                crate::path_utils::rel_path_string(&site.file),
                metadata.site(),
                LoweredSemanticRole::Reference,
            );
            locators_by_file
                .entry(site.file.clone())
                .or_default()
                .push((index, locator));
        }
        let mut file_locators = locators_by_file.into_values().flatten().collect::<Vec<_>>();
        file_locators.sort_unstable_by(|(_, left), (_, right)| left.cmp(right));
        let admitted = file_locators
            .iter()
            .map(|(index, locator)| (locator, references[*index]))
            .collect::<Vec<_>>();
        let answers_by_reference = std::iter::repeat_with(|| {
            ReferenceResolution::Omitted(ReferenceOmission::TimeBudgetExceeded)
        })
        .take(references.len())
        .collect::<Vec<_>>();
        let cancellation = self.cancellation;
        let confirm = self.confirm;
        let evaluate = |selected: &mut SelectedResolutionOperation<'_, '_>, range| {
            match project_recheck_files(selected, cancellation, confirm, &admitted, range)? {
                Some(answer) => Ok(SelectedResolutionOperationOutcome::Native(answer)),
                None => Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                )),
            }
        };
        let results = execute_reverse_partitions(
            self.selected,
            &admitted,
            cancellation,
            evaluate,
            |selected| evaluate(selected, 0..admitted.len()),
            |answer| {
                answer
                    .answers
                    .iter()
                    .map(|(index, reference, _)| ((*reference).into(), admitted[*index].1.into()))
                    .collect()
            },
        )?;
        let outcome = reverse::fold_reverse_partitions(
            results,
            answers_by_reference,
            |answers, partition| {
                for (index, _, answer) in partition.answers {
                    answers[file_locators[index].0] = answer;
                }
            },
            |_, _| {},
        );
        match outcome {
            SelectedResolutionOperationOutcome::Native(answers) => Ok(Some(answers)),
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                self.unavailable = Some(reason);
                Ok(None)
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                self.stale = Some(reason);
                Ok(None)
            }
            SelectedResolutionOperationOutcome::Cancelled(_) => Ok(None),
        }
    }
}

/// The callback reads through the operation's reader while holding its read
/// frame. Product stores supply independent pooled readers for ordinary reads.
impl SelectedRustReverseQueries for RustReverseQueries<'_, '_, '_> {
    fn diagnostic_read_causes(
        &mut self,
        reasons: &[native_units::SelectedCallReason],
        sources: &dyn native_units::SelectedCallDiagnosticSources,
    ) -> Result<
        Option<
            Vec<(
                SemanticId,
                brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete,
            )>,
        >,
    > {
        native_units::call_target_read_causes(
            &self.selected.ready,
            reasons,
            sources,
            self.cancellation,
        )
    }

    fn diagnostic_definitions(
        &mut self,
        definitions: &[SemanticId],
    ) -> Result<Option<Vec<native_units::SelectedDiagnosticIdentity>>> {
        native_units::diagnostic_definition_units(
            &self.selected.ready,
            definitions,
            self.cancellation,
        )
    }

    fn unenumerable_member_dispatch(&mut self, target: &CodeUnit) -> Result<Option<bool>> {
        let definition = match self
            .selected
            .locate_rust_definition(target, self.cancellation)?
        {
            SelectedRustDefinitionSemanticOutcome::Found(definition) => definition,
            SelectedRustDefinitionSemanticOutcome::Cancelled => return Ok(None),
            SelectedRustDefinitionSemanticOutcome::Unavailable => {
                return Err(StoreError::stale_resolution(
                    "selected Rust definition interior unavailable",
                ));
            }
            // Without the definition nothing proves the target is outside
            // every trait impl, so the inventory stays open.
            SelectedRustDefinitionSemanticOutcome::Missing => return Ok(Some(true)),
        };
        let Some(ordinal) = definition.ordinal() else {
            return Ok(Some(true));
        };
        self.selected
            .ready
            .lexical_source()
            .rust_unenumerable_member_dispatch(
                SelectedResolutionMountOrdinal::new(ordinal),
                definition,
                self.cancellation,
            )
    }

    fn analysis_generation(&self) -> u64 {
        self.selected.ready.analysis_generation
    }

    fn candidate_sets(
        &mut self,
        targets: &[CodeUnit],
    ) -> Result<Option<Vec<RustReverseCandidateSet>>> {
        self.held_candidate_sets(targets)
    }

    fn rust_cfg_activation_for_caller_under_site_cfg(
        &mut self,
        caller: &std::path::Path,
        condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            brokk_bifrost_rust::selected_context::RustSelectedActivation,
            bool,
        )>,
    > {
        self.selected
            .rust_cfg_activation_for_caller_under_site_cfg(caller, condition, cancellation)
    }

    fn references_to(
        &mut self,
        targets: &[CodeUnit],
        candidates: &[RustReverseCandidateSet],
        request: RustReverseRequest,
    ) -> Result<SelectedRustReverseBatchOutcome> {
        self.held_references_to(targets, candidates, request)
    }

    fn call_reference_in_file(
        &mut self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<Option<SemanticId>> {
        // A tuple-struct constructor's callee token also has a type
        // reference; the call is the value one.
        let locator = SelectedSemanticLocator::for_reference_range_in_namespace(
            "rust",
            crate::path_utils::rel_path_string(file),
            start_byte,
            end_byte,
            ResolutionNamespace::Value,
        );
        let lexical = self.selected.ready.lexical_source();
        match self
            .selected
            .ready
            .lookup_locator(&lexical, &locator, self.cancellation)?
        {
            LocatedSemantic::Found(reference) => Ok(Some(reference)),
            LocatedSemantic::Cancelled => Ok(None),
            LocatedSemantic::Missing => Err(StoreError::new(format!(
                "forward reference has no canonical source site: {locator:?}"
            ))),
        }
    }

    fn resolve_references(
        &mut self,
        references: &[SemanticId],
    ) -> Result<Option<Vec<ReferenceResolution>>> {
        self.held_resolve_references(references)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn definition_mount_read_count(&self) -> usize {
        self.definition_mounts.len()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn begin_sql_work_trace(&self) {
        REVERSE_SQL_WORK.with(|work| {
            assert!(work.borrow().is_none(), "reverse SQL trace cannot nest");
            work.replace(Some((0, 0)));
        });
        attach_reverse_sql_work_trace(self.selected.ready.inventory.connection());
    }

    #[cfg(any(test, feature = "test-support"))]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn finish_sql_work_trace(&self) -> (usize, usize) {
        detach_reverse_sql_work_trace(self.selected.ready.inventory.connection());
        REVERSE_SQL_WORK.with(|work| {
            work.borrow_mut()
                .take()
                .expect("reverse SQL trace must be active")
        })
    }
}

impl<'store, 'input> SelectedResolutionOperation<'store, 'input> {
    #[doc(hidden)]
    pub fn with_rust_row_reverse_queries<'a, T, Frame>(
        mut self,
        admitted: Option<&'a HashSet<ProjectFile>>,
        advisory_admitted: Option<&'a HashSet<ProjectFile>>,
        cancellation: &'a CancellationToken,
        confirm: impl for<'confirm_store, 'confirm_input> Fn(
            &mut SelectedResolutionOperation<'confirm_store, 'confirm_input>,
            &Path,
            &[&SelectedSemanticLocator],
        ) -> Result<RustReverseConfirmation>
        + Sync,
        frame: impl FnOnce(&SelectedResolutionOperation<'store, 'input>) -> Result<Frame>,
        run: impl FnOnce(&mut dyn SelectedRustReverseQueries) -> Result<T>,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        let outcome = self.run_rust_row_reverse_queries(
            admitted,
            advisory_admitted,
            cancellation,
            confirm,
            frame,
            run,
        );
        // The operation requests macro frontiers through the retained cache, so
        // it reports whether its consumer was answered.
        self.observe_macro_retention_result(matches!(
            outcome,
            Ok(SelectedResolutionOperationOutcome::Native(_))
        ));
        outcome
    }

    fn run_rust_row_reverse_queries<'a, T, Frame>(
        &mut self,
        admitted: Option<&'a HashSet<ProjectFile>>,
        advisory_admitted: Option<&'a HashSet<ProjectFile>>,
        cancellation: &'a CancellationToken,
        confirm: impl for<'confirm_store, 'confirm_input> Fn(
            &mut SelectedResolutionOperation<'confirm_store, 'confirm_input>,
            &Path,
            &[&SelectedSemanticLocator],
        ) -> Result<RustReverseConfirmation>
        + Sync,
        frame: impl FnOnce(&SelectedResolutionOperation<'store, 'input>) -> Result<Frame>,
        run: impl FnOnce(&mut dyn SelectedRustReverseQueries) -> Result<T>,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        self.ready.inventory.with_schema_mutation(|connection| {
            Ok(connection.execute_batch(GAP_CANDIDATE_SITES_SCHEMA_SQL)?)
        })?;
        // Enter only after self has reached its final address. The guard is
        // dropped before cleanup consumes the operation or touches writer loans.
        let frame = frame(self)?;
        let mut queries = RustReverseQueries {
            selected: self,
            cancellation,
            admitted,
            advisory_admitted,
            confirm: &confirm,
            unavailable: None,
            stale: None,
            cancelled: false,
            inherent_targets: HashMap::default(),
            #[cfg(any(test, feature = "test-support"))]
            definition_mounts: HashSet::default(),
        };
        let result = run(&mut queries)?;
        let cancelled = queries.cancelled;
        let unavailable = queries.unavailable.take();
        let stale = queries.stale.take();
        drop(queries);
        drop(frame);
        self.ready
            .inventory
            .with_owned_gap_candidate_write(|connection| {
                connection
                    .prepare_cached(CLEAR_GAP_CANDIDATE_SITES_SQL)?
                    .execute([])?;
                Ok(())
            })?;
        drop(self.ready.rust_caller_context.get_mut().take());
        drop(self.ready.rust_caller_demand.get_mut().take());
        debug_assert!(
            self.ready.rust_caller_context.borrow().is_none()
                && self.ready.rust_caller_demand.borrow().is_none(),
            "row discovery must not construct or retain a profile context"
        );
        if cancelled {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        if let Some(reason) = unavailable {
            return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
        }
        if let Some(reason) = stale {
            return Ok(SelectedResolutionOperationOutcome::Stale(
                self.ready.latch_stale(reason),
            ));
        }
        self.ready
            .finish(result, &ResolutionCompletion::Complete, cancellation)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_shared_reverse_domain_for_test(operation: &SelectedResolutionOperation<'_, '_>) {
    let cancellation = CancellationToken::new();
    assert!(
        operation
            .ensure_selected_rust_inputs(&cancellation)
            .unwrap()
    );
    let domain = required_reverse_domain(operation, "src/unused.rs").unwrap();
    assert_eq!(domain.len(), 1, "one evaluation per existing caller root");
    assert_eq!(domain[0].view.caller, Path::new("src/shared.rs"));
    let units = domain[0]
        .view
        .owners
        .iter()
        .map(|owner| owner.unit_key)
        .collect::<HashSet<_>>();
    assert_eq!(
        units.len(),
        2,
        "both selected Cargo authorities survive with no nominated hits"
    );
}

#[cfg(test)]
#[path = "rust_reverse_rows/gap_sql_tests.rs"]
mod gap_sql_tests;

#[cfg(test)]
mod tests {
    use super::*;

    use crate::analyzer::store::planner_statistics::pinned_plans::{
        explain_pin, pinned, prepare_pin_context,
    };

    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_test_macros::hardwon;

    #[expect(
        clippy::disallowed_methods,
        reason = "test fixture setup and assertions inspect selected rows"
    )]
    fn with_gap_candidate_fixture(
        bridge_required: bool,
        setup: impl FnOnce(&rusqlite::Connection) + Send + 'static,
        run: impl FnOnce(&mut SelectedResolutionOperation<'_, '_>, &CodeUnit, &GapCandidateSites),
    ) {
        use crate::analyzer::store::resolution_selection::{SelectedResolutionLanguage, tests};
        use brokk_bifrost_core::analyzer::model::{CodeUnitType, ProjectFile};

        let (store, workspace, snapshots) = tests::qualifier_completion_gap_fixture_in_language(
            crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            Language::Rust,
        );
        store.conn.execute_fixture(move |conn| {
            let blob: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
            let origin = gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                ResolutionGapKind::GeneratedItemSurface,
            ));
            conn.execute("UPDATE resolution_gap_reasons SET origin=?1 WHERE blob_id=?2 AND reason=2", params![origin, blob]).unwrap();
            conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state,native_bridge_count) VALUES(?1,1,4,0,0,0,0,0,0,1,0,'building',?2)", params![blob,bridge_required.then_some(1)]).unwrap();
            conn.execute("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,4,0,2,4,0,1,1,1,1,0,0,1)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_module_scopes VALUES(?1,0,NULL,NULL,'',1,NULL)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_module_inventory VALUES(?1,0,0,NULL,'')", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_item_syntax VALUES(?1,0,0)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_item_contexts VALUES(?1,0,0,NULL,NULL,0,0,4,0,NULL)", [blob]).unwrap();
            setup(conn);
            conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob]).unwrap();
        });
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Rust);
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let cancellation = CancellationToken::new();
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture opens")
        };
        let inventory = &operation.ready.inventory;
        inventory.enable_derive_helper_decisions();
        let conn = inventory.connection();
        conn.execute_batch(GAP_CANDIDATE_SITES_SCHEMA_SQL).unwrap();
        let (host, blob): (u32, i64) = conn
            .query_row(
                "SELECT mount_ordinal,blob_id FROM selected_resolution_mounts WHERE persisted_relative_path='fixture.rust' LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO selected_rust_reverse_gap_sites VALUES(1,?1,?2,0)",
            params![host, blob],
        )
        .unwrap();
        let target = CodeUnit::new(
            ProjectFile::new(root.path(), "fixture.rs"),
            CodeUnitType::Function,
            "",
            "target",
        );
        let sites = GapCandidateSites {
            key: 1,
            names_json: "[]".into(),
            admits_nothing: false,
        };
        run(&mut operation, &target, &sites);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test fixture setup and assertions inspect selected rows"
    )]
    fn cancelled_candidate_reason_read_does_not_decide_helpers() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        with_gap_candidate_fixture(
            false,
            |_| {},
            |operation, target, sites| {
                let conn = operation.ready.inventory.connection();
                let cancel_during = CancellationToken::new();
                let trigger = cancel_during.clone();
                let seen = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&seen);
                let subscription =
                    brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
                        conn,
                        Arc::new(move |sql| {
                            if sql.contains(
                                "SELECT DISTINCT candidate.host, reason.reason, reason.origin",
                            ) {
                                observed.fetch_add(1, Ordering::SeqCst);
                                trigger.cancel();
                            }
                        }),
                    );
                assert!(
                    decide_gap_candidate_helpers(operation, sites, target, &cancel_during)
                        .unwrap()
                        .is_none()
                );
                assert_eq!(seen.load(Ordering::SeqCst), 1);
                drop(subscription);
                let probes = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&probes);
                let subscription =
                    brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
                        conn,
                        Arc::new(move |sql| {
                            if sql.contains(
                                crate::analyzer::store::resolution_operation::rust_crate_context::DERIVE_HELPER_CONDITIONS,
                            ) {
                                observed.fetch_add(1, Ordering::SeqCst);
                            }
                        }),
                    );
                assert!(
                    decide_gap_candidate_helpers(
                        operation,
                        sites,
                        target,
                        &CancellationToken::new()
                    )
                    .unwrap()
                    .is_some()
                );
                assert_eq!(
                    probes.load(Ordering::SeqCst),
                    1,
                    "the candidate was not marked decided"
                );
                drop(subscription);
            },
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test observes selected SQL and closure rows"
    )]
    fn cancelled_selected_read_skips_candidate_and_helper_decisions() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        with_gap_candidate_fixture(
            false,
            |_| {},
            |operation, target, sites| {
                let inventory = &operation.ready.inventory;
                let conn = inventory.connection();
                let seen = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&seen);
                let subscription =
                    brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
                        conn,
                        Arc::new(move |sql| {
                            if sql.contains(
                                "SELECT DISTINCT candidate.host, reason.reason, reason.origin",
                            ) || sql.contains(
                                crate::analyzer::store::resolution_operation::rust_crate_context::DERIVE_HELPER_CONDITIONS,
                            ) {
                                observed.fetch_add(1, Ordering::SeqCst);
                            }
                        }),
                    );
                inventory.selected_read_cancellation().cancel();
                assert!(
                    decide_gap_candidate_helpers(
                        operation,
                        sites,
                        target,
                        &CancellationToken::new()
                    )
                    .unwrap()
                    .is_none()
                );
                assert_eq!(seen.load(Ordering::SeqCst), 0);
                drop(subscription);
                let closed: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM selected_resolution_stage_closed_reasons",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(closed, 0);
                let host: u32 = conn
                    .query_row(
                        "SELECT host FROM selected_rust_reverse_gap_sites WHERE target_key=1",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let probes = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&probes);
                let retry = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
                    conn,
                    Arc::new(move |sql| {
                        if sql.contains(
                            crate::analyzer::store::resolution_operation::rust_crate_context::DERIVE_HELPER_CONDITIONS,
                        ) {
                            observed.fetch_add(1, Ordering::SeqCst);
                        }
                    }),
                );
                assert!(
                    inventory
                        .decide_derive_helpers_of_semantics(
                            [SemanticId::local(host, 2)],
                            &CancellationToken::new()
                        )
                        .unwrap()
                );
                assert_eq!(
                    probes.load(Ordering::SeqCst),
                    1,
                    "the cancelled read did not mark the reason decided"
                );
                drop(retry);
            },
        );
    }

    #[test]
    fn selected_read_cancellation_propagates_to_reverse_callers() {
        with_gap_candidate_fixture(
            false,
            |_| {},
            |operation, target, sites| {
                let cancellation = CancellationToken::new();
                operation
                    .ready
                    .inventory
                    .selected_read_cancellation()
                    .cancel();
                assert!(!cancellation.is_cancelled());
                assert!(
                    initial_reference_inventory_gap_locators(
                        operation,
                        sites,
                        target,
                        &cancellation
                    )
                    .unwrap()
                    .is_none()
                );
                assert!(matches!(
                    operation
                        .rust_reverse_open_frontier_paths(target, &[], &cancellation)
                        .unwrap(),
                    Ok(None)
                ));
                let confirm =
                    |_: &mut SelectedResolutionOperation<'_, '_>,
                     _: &Path,
                     _: &[&SelectedSemanticLocator]|
                     -> Result<RustReverseConfirmation> { unreachable!() };
                let mut queries = RustReverseQueries {
                    selected: operation,
                    cancellation: &cancellation,
                    admitted: None,
                    advisory_admitted: None,
                    confirm: &confirm,
                    unavailable: None,
                    stale: None,
                    cancelled: false,
                    inherent_targets: HashMap::default(),
                    definition_mounts: HashSet::default(),
                };
                assert!(
                    queries
                        .held_candidate_sets(std::slice::from_ref(target))
                        .unwrap()
                        .is_none()
                );
                assert!(queries.cancelled);
                assert!(queries.unavailable.is_none());
            },
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test fixture setup and assertions inspect selected rows"
    )]
    fn nonstandard_macro_reason_closes_only_when_every_membership_is_inactive() {
        for state in ["inactive", "active", "unknown"] {
            with_gap_candidate_fixture(
                false,
                move |conn| {
                    let blob: i64 = conn
                        .query_row("SELECT id FROM blobs WHERE lang='rust'", [], |r| r.get(0))
                        .unwrap();
                    let origin =
                        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            ResolutionGapKind::UnsupportedExpression,
                        ));
                    conn.execute(
                        "UPDATE resolution_gap_reasons SET origin=?1 WHERE blob_id=?2 AND reason=2",
                        params![origin, blob],
                    )
                    .unwrap();
                    conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
                    conn.execute("INSERT INTO source_rust_macro_inputs(blob_id,invocation_occurrence_id,start_byte,source,native_gap_site,native_scope,invocation_start_byte,cfg_condition) VALUES(?1,1,0,'m!()',0,0,0,'atom windows')", [blob]).unwrap();
                    conn.execute_batch("
                    INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,member_count,output_digest,publication_state)
                    VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,1,zeroblob(32),'complete'),
                          (2,'rust','rust_crate',CAST(zeroblob(31)||X'01' AS BLOB),CAST(zeroblob(31)||X'02' AS BLOB),'test',zeroblob(32),1,1,zeroblob(32),'complete');").unwrap();
                    conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,?1,'fixture.rust','source'),(2,0,?1,'fixture.rust','source')", [blob]).unwrap();
                    conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable) VALUES(1,'lib','fixture','2024','std',jsonb('[\"unix\",\"target_endian = \\\"little\\\"\"]'),1,0)", []).unwrap();
                    if state != "unknown" {
                        let atoms = if state == "active" {
                            "[\"windows\"]"
                        } else {
                            r#"["unix","target_endian = \"little\""]"#
                        };
                        conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable) VALUES(2,'lib','fixture','2024','std',jsonb(?1),1,0)", [atoms]).unwrap();
                    }
                    conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
                },
                |operation, target, sites| {
                    let inventory = &operation.ready.inventory;
                    let conn = inventory.connection();
                    crate::analyzer::store::rust_crates::register_functions(conn).unwrap();
                    crate::analyzer::store::insert_reverse_gap_selected_summaries_fixture(conn)
                        .unwrap();
                    let members: i64 = conn.query_row("SELECT count(*) FROM selected_unit_member_blobs WHERE summary_id IN (1,2)", [], |r| r.get(0)).unwrap();
                    assert_eq!(members, 2);
                    assert!(
                        decide_gap_candidate_helpers(
                            operation,
                            sites,
                            target,
                            &CancellationToken::new()
                        )
                        .unwrap()
                        .is_some()
                    );
                    let closed: i64 = conn
                        .query_row(
                            "SELECT count(*) FROM selected_resolution_stage_closed_reasons",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(closed, i64::from(state == "inactive"), "{state}");
                },
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test fixture setup and assertions inspect selected rows"
    )]
    fn reverse_candidate_then_whole_mount_preserves_unrelated_builtin_reason() {
        use crate::analyzer::store::resolution_lexical::CandidateDirection;
        let mut answers = Vec::new();
        for reverse_first in [false, true] {
            let answer = std::cell::RefCell::new(None);
            with_gap_candidate_fixture(
                true,
                |conn| {
                    let blob: i64 = conn
                        .query_row("SELECT id FROM blobs WHERE lang='rust'", [], |r| r.get(0))
                        .unwrap();
                    let origin =
                        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            ResolutionGapKind::GeneratedItemSurface,
                        ));
                    conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
                    conn.execute("INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(?1,3,1,?2)", params![blob,origin]).unwrap();
                    conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(?1,2,0,0,0,3)", [blob]).unwrap();
                    conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(?1,4,0,0,1,2)", [blob]).unwrap();
                    conn.execute("INSERT INTO source_native_declaration_bridges(blob_id,source_site,declaration_id) VALUES(?1,1,1)", [blob]).unwrap();
                    conn.execute("INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition,declaration_kind,macro_exported,trait_impl_member,has_impl_or_trait_ancestor,nearest_declaration_boundary,builtin_derives) VALUES(?1,1,'public','always',1,0,0,0,0,jsonb('[\"Clone\"]'))", [blob]).unwrap();
                    conn.execute("INSERT INTO resolution_rust_declaration_authorities(blob_id,semantic_key,source_site,declaration,module_context,module_declaration,cfg_condition) VALUES(?1,1,1,1,0,NULL,jsonb('[]'))", [blob]).unwrap();
                    conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,member_count,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,1,zeroblob(32),'complete')", []).unwrap();
                    conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
                },
                |operation, target, sites| {
                    let inventory = &operation.ready.inventory;
                    let conn = inventory.connection();
                    let (host, blob): (u32, i64) = conn
                        .query_row(
                            "SELECT mount_ordinal,blob_id FROM selected_resolution_mounts WHERE persisted_relative_path='fixture.rust' LIMIT 1",
                            [],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .unwrap();
                    conn.execute_batch("DROP VIEW selected_rust_container_placements; CREATE TEMP TABLE selected_rust_container_placements(mount_ordinal INTEGER,blob_id INTEGER,scope_ordinal INTEGER,module_declaration INTEGER,unit_key BLOB,summary_id INTEGER,member_ordinal INTEGER,container_path TEXT,placement_blob INTEGER);").unwrap();
                    conn.execute("INSERT INTO selected_rust_container_placements VALUES(?1,?2,0,NULL,zeroblob(32),1,0,'crate',?2)", params![host,blob]).unwrap();
                    if reverse_first {
                        let reverse = target_scoped_reference_inventory_gaps(
                            operation,
                            sites,
                            target,
                            &[],
                            &[],
                            &CancellationToken::new(),
                        )
                        .unwrap();
                        assert!(matches!(
                            reverse.completion,
                            ResolutionCompletion::Incomplete(_)
                        ));

                        let key = crate::analyzer::store::resolution_stage::codec::encode_semantic(
                            SemanticId::local(host, 3),
                        );
                        let closed: i64 = conn.query_row("SELECT count(*) FROM selected_resolution_stage_closed_reasons WHERE semantic_key=?1", [key], |r| r.get(0)).unwrap();
                        assert_eq!(
                            closed, 0,
                            "unrelated builtin reason is not closed by the reverse demand"
                        );
                    }
                    let lexical = operation.ready.lexical_source();
                    let (before, cancelled) = lexical
                        .lazy_candidate_completion(
                            CandidateDirection::Forward,
                            &[],
                            None,
                            None,
                            &CancellationToken::new(),
                        )
                        .unwrap();
                    assert!(!cancelled);
                    assert!(
                        matches!(
                            before.unconditional_completion(),
                            ResolutionCompletion::Incomplete(_)
                        ),
                        "fixture must exercise unconditional evidence"
                    );
                    assert!(
                        inventory
                            .decide_derive_helpers_of_mounts([host], &CancellationToken::new())
                            .unwrap()
                    );
                    let key = crate::analyzer::store::resolution_stage::codec::encode_semantic(
                        SemanticId::local(host, 3),
                    );
                    let closed: i64 = conn.query_row("SELECT count(*) FROM selected_resolution_stage_closed_reasons WHERE semantic_key=?1", [key], |r| r.get(0)).unwrap();
                    assert_eq!(
                        closed, 1,
                        "whole-mount demand closes the unrelated builtin reason"
                    );
                    let (completion, cancelled) = lexical
                        .lazy_candidate_completion(
                            CandidateDirection::Forward,
                            &[],
                            None,
                            None,
                            &CancellationToken::new(),
                        )
                        .unwrap();
                    assert!(!cancelled);
                    *answer.borrow_mut() = Some(completion);
                },
            );
            answers.push(answer.into_inner().unwrap());
        }
        assert_eq!(
            answers[0], answers[1],
            "unconditional forward completion matches a fresh inventory"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test fixture setup and assertions inspect selected rows"
    )]
    fn nonmacro_placement_proof_does_not_close_later_macro_lookup() {
        use brokk_bifrost_core::analyzer::model::CodeUnitType;
        with_gap_candidate_fixture(
            true,
            |conn| {
                let blob: i64 = conn
                    .query_row("SELECT id FROM blobs WHERE lang='rust'", [], |r| r.get(0))
                    .unwrap();
                let origin =
                    gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                        ResolutionGapKind::UnsupportedPlacementBoundary,
                    ));
                let identity =
                    crate::analyzer::resolution::fact_lowering::placement_terminal_node_identity(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(0),
                    );
                conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
                conn.execute(
                    "UPDATE resolution_gap_reasons SET origin=?1 WHERE blob_id=?2 AND reason=2",
                    params![origin, blob],
                )
                .unwrap();
                conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(?1,3,0,0,0,2)", [blob]).unwrap();
                conn.execute(
                    "INSERT INTO source_native_declaration_bridges VALUES(?1,0,1)",
                    [blob],
                )
                .unwrap();
                conn.execute("INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition,declaration_kind,macro_exported,trait_impl_member,has_impl_or_trait_ancestor,nearest_declaration_boundary) VALUES(?1,1,'public','always',5,0,0,0,0)", [blob]).unwrap();
                conn.execute("INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest) VALUES(?1,42,?2)", params![blob,identity.digest().as_slice()]).unwrap();
                conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,member_count,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,1,zeroblob(32),'complete')", []).unwrap();
                conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,?1,'fixture.rust','source')", [blob]).unwrap();
                conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable) VALUES(1,'lib','fixture','2024','std',jsonb('[]'),1,0)", []).unwrap();
                conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) SELECT workspace_id,lang,generation,'child.rust',blob_oid,projection_digest,valid_from FROM workspace_file_versions WHERE lang='rust' AND rel_path='fixture.rust'", []).unwrap();
                conn.execute("INSERT INTO rust_resolution_unit_summary_walk_rows(summary_id,walk_ordinal,module_path,rel_path,placement,activation,frontier,depth_capped,source_oid,parse_variant,attachment,multiplicity) SELECT 1,0,'crate','fixture.rust','root',1,0,0,blob_oid,parse_variant,'complete',1 FROM blobs WHERE id=?1", [blob]).unwrap();
                conn.execute("INSERT INTO rust_resolution_unit_summary_walk_rows(summary_id,walk_ordinal,module_path,rel_path,parent_module_path,placement,activation,frontier,depth_capped,source_oid,parse_variant,attachment,multiplicity) SELECT 1,1,'crate::child','child.rust','crate','mod_declaration',1,0,0,blob_oid,parse_variant,'complete',1 FROM blobs WHERE id=?1", [blob]).unwrap();
                conn.execute("INSERT INTO rust_resolution_unit_summary_walk_occurrences(summary_id,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,path_role,source_site_kind,declaring_path,declaring_role,source_site_surface_ordinal,depth,activation) VALUES(1,0,0,NULL,'fixture.rust','declared','root',NULL,NULL,NULL,0,1),(1,1,1,0,'child.rust','declared','module_declaration','fixture.rust','declared',0,1,1)", []).unwrap();
                conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
            },
            |operation, target, sites| {
                let inventory = &operation.ready.inventory;
                let conn = inventory.connection();
                crate::analyzer::store::rust_crates::register_functions(conn).unwrap();
                let (host, blob): (u32, i64) = conn
                    .query_row(
                        "SELECT mount_ordinal,blob_id FROM selected_resolution_mounts WHERE persisted_relative_path='fixture.rust' LIMIT 1",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                crate::analyzer::store::insert_selected_rust_census_fixture(conn).unwrap();
                conn.execute_batch("DROP VIEW surface_dense; CREATE TEMP TABLE surface_dense(blob_id INTEGER,id_space INTEGER,dense_id INTEGER,surface_ordinal INTEGER); DROP VIEW selected_rust_container_placements; CREATE TEMP TABLE selected_rust_container_placements(mount_ordinal INTEGER,blob_id INTEGER,scope_ordinal INTEGER,module_declaration INTEGER,unit_key BLOB,summary_id INTEGER,member_ordinal INTEGER,container_path TEXT,placement_blob INTEGER);").unwrap();
                conn.execute("INSERT INTO surface_dense VALUES(?1,2,1,0)", [blob])
                    .unwrap();
                conn.execute("INSERT INTO selected_rust_container_placements VALUES(?1,?2,0,NULL,zeroblob(32),1,0,'crate::child',?2)", params![host,blob]).unwrap();
                let token = CancellationToken::new();
                let members: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM selected_unit_member_blobs WHERE summary_id=1",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(members, 1, "selected membership");
                let origin =
                    gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                        ResolutionGapKind::UnsupportedPlacementBoundary,
                    ));
                let reached = format!("[[{host},null]]");
                let candidates = conn
                    .prepare(super::super::rust_crate_context::ACTIVE_PLACED_MODULES)
                    .unwrap()
                    .query_map(params![origin, reached], |r| {
                        Ok((
                            r.get::<_, u32>(0)?,
                            r.get::<_, u32>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, u32>(3)?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(candidates.len(), 1, "the active placement is proven");
                let nonmacro = target_scoped_reference_inventory_gaps(
                    operation,
                    sites,
                    target,
                    &[],
                    &[],
                    &token,
                )
                .unwrap();
                assert_eq!(nonmacro.completion, ResolutionCompletion::Complete);
                let closed: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM selected_resolution_stage_closed_reasons",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(closed, 0, "placement proof is not a global closure");
                let macro_target =
                    CodeUnit::new(target.source().clone(), CodeUnitType::Macro, "", "target");
                let macro_result = target_scoped_reference_inventory_gaps(
                    operation,
                    sites,
                    &macro_target,
                    &[],
                    &[],
                    &token,
                )
                .unwrap();
                assert!(
                    matches!(macro_result.completion, ResolutionCompletion::Incomplete(_)),
                    "macro lookup retains the boundary"
                );
                let closed: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM selected_resolution_stage_closed_reasons",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(closed, 0);
            },
        );
    }

    #[test]
    fn candidate_reason_selection_includes_conditional_macro_of_any_origin() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(GAP_CANDIDATE_SITES_SCHEMA_SQL).unwrap();
        conn.execute_batch(
            "CREATE TABLE resolution_gap_reasons(blob_id INTEGER, site INTEGER, reason INTEGER, origin INTEGER);
             CREATE INDEX resolution_gap_reasons_site ON resolution_gap_reasons(blob_id, site, reason, origin);
             CREATE TABLE source_rust_macro_inputs(blob_id INTEGER, native_gap_site INTEGER, cfg_condition TEXT);
             CREATE INDEX source_rust_macro_inputs_conditional_frontier ON source_rust_macro_inputs(blob_id, native_gap_site, cfg_condition);
             INSERT INTO selected_rust_reverse_gap_sites VALUES(1, 7, 8, 10), (1, 7, 8, 11), (1, 7, 8, 12), (2, 7, 8, 13);
             INSERT INTO resolution_gap_reasons VALUES(8, 10, 20, 1), (8, 11, 21, 9), (8, 12, 22, 9), (8, 13, 23, 1), (8, 14, 24, 1);
             INSERT INTO source_rust_macro_inputs VALUES(8, 11, 'cfg(test)'), (8, 12, 'always');",
        ).unwrap();
        let mut rows = conn
            .prepare(GAP_CANDIDATE_REASONS_SQL)
            .unwrap()
            .query_map(params![1, 1, 2, 3], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        rows.sort_unstable();
        assert_eq!(rows, vec![(7, 20), (7, 21)]);
    }

    #[test]
    fn macro_definition_read_cache_reuses_rows_and_refuses_over_budget() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch("CREATE TABLE rust_item_macros(blob_id INTEGER, declaration_id INTEGER, exported BOOLEAN, macro_name TEXT); INSERT INTO rust_item_macros VALUES(1, 2, 1, 'foo'), (5, 6, 1, 'foo'); CREATE TEMP TABLE selected_resolution_mounts(blob_id INTEGER); INSERT INTO selected_resolution_mounts VALUES(1), (3);").unwrap();
        let mut cached = MacroDefinitionReadCache::new(4096);
        let mut refused = MacroDefinitionReadCache::new(0);
        assert_eq!(cached.read(&connection, "foo").unwrap(), vec![(1, 2)]);
        assert_eq!(refused.read(&connection, "foo").unwrap(), vec![(1, 2)]);
        connection
            .execute("INSERT INTO rust_item_macros VALUES(3, 4, 0, 'foo')", [])
            .unwrap();
        assert_eq!(cached.read(&connection, "foo").unwrap(), vec![(1, 2)]);
        assert_eq!(
            refused.read(&connection, "foo").unwrap(),
            vec![(1, 2), (3, 4)]
        );
        assert!(refused.rows.is_empty());
        assert!(cached.read(&connection, "missing").unwrap().is_empty());
        assert!(cached.rows.contains_key("missing"));
    }

    #[test]
    fn masked_base_distinguishes_new_file_from_missing_persisted_blob() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TEMP TABLE selected_resolution_overlay_masks(storage_language TEXT, persisted_relative_path TEXT, masked_file_version_id INTEGER); CREATE TABLE workspace_file_versions(file_version_id INTEGER, blob_oid TEXT, lang TEXT, generation INTEGER); CREATE TABLE blobs(id INTEGER, blob_oid TEXT, lang TEXT, parse_variant BLOB, generation INTEGER); INSERT INTO selected_resolution_overlay_masks VALUES('rust','new.rs',NULL),('rust','old.rs',1); INSERT INTO workspace_file_versions VALUES(1,'oid','rust',1);").unwrap();
        assert_eq!(masked_base_blob(&conn, "absent.rs").unwrap(), Ok(None));
        assert_eq!(masked_base_blob(&conn, "new.rs").unwrap(), Ok(None));
        assert!(matches!(masked_base_blob(&conn, "old.rs").unwrap(), Err(super::super::super::resolution_selection::MissingDefinitionReason::UncertifiedDefinition)));
        conn.execute("INSERT INTO blobs VALUES(9,'oid','rust',x'',1)", [])
            .unwrap();
        assert_eq!(masked_base_blob(&conn, "old.rs").unwrap(), Ok(Some(9)));
    }

    #[test]
    fn inherent_target_requires_direct_primary_non_trait_impl() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(r#"
          CREATE TABLE resolution_semantic_sites(blob_id, source_site, semantic_key, semantic_role);
          CREATE TABLE resolution_member_owner_properties(blob_id, definition_semantic_key, owner_definition_semantic_key);
          CREATE TABLE source_native_declaration_bridges(blob_id, source_site, declaration_id);
          CREATE TABLE source_declarations(blob_id, declaration_id, occurrence_id, provenance);
          CREATE TABLE source_rust_declaration_properties(blob_id, declaration_id, nearest_declaration_boundary, trait_impl_member);
          CREATE TABLE source_rust_item_body_children(blob_id, owner_declaration_id, declaration_id);
          CREATE TABLE source_rust_impl_items(blob_id, declaration_id, context_occurrence_id, trait_type_occurrence_id, target_type_occurrence_id, body_occurrence_id);
          CREATE TABLE source_rust_item_contexts(blob_id, occurrence_id, parent_occurrence_id, context_kind, provenance);
          CREATE TABLE source_rust_item_syntax(blob_id, occurrence_id, has_error);
          CREATE TABLE source_declaration_units(blob_id, declaration_id, unit_key);
          INSERT INTO resolution_semantic_sites VALUES(1,10,10,'definition'),(1,20,20,'definition');
          INSERT INTO resolution_member_owner_properties VALUES(1,10,20);
          INSERT INTO source_native_declaration_bridges VALUES(1,10,100);
          INSERT INTO source_declarations VALUES(1,100,1000,0),(1,200,2000,0);
          INSERT INTO source_rust_declaration_properties VALUES(1,100,2,0),(1,200,0,0);
          INSERT INTO source_rust_item_body_children VALUES(1,200,100);
          INSERT INTO source_rust_impl_items VALUES(1,200,5000,NULL,3000,4000);
          INSERT INTO source_rust_item_contexts VALUES(1,5000,NULL,0,0);
          INSERT INTO source_rust_item_syntax VALUES(1,2000,0);
          INSERT INTO source_declaration_units VALUES(1,100,5);
        "#).unwrap();
        let eligible = || {
            conn.query_row(MEMBER_OWNER_SITE_SQL, rusqlite::params![1, 10], |row| {
                row.get::<_, bool>(1)
            })
            .unwrap()
        };
        assert!(eligible());
        conn.execute("DELETE FROM resolution_member_owner_properties", [])
            .unwrap();
        assert!(
            eligible(),
            "an inherent method need not have a member-owner row"
        );
        let owner: Option<i64> = conn
            .query_row(MEMBER_OWNER_SITE_SQL, rusqlite::params![1, 10], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(owner, None);
        for (change, restore) in [
            (
                "UPDATE source_rust_impl_items SET trait_type_occurrence_id=7",
                "UPDATE source_rust_impl_items SET trait_type_occurrence_id=NULL",
            ),
            (
                "UPDATE source_rust_item_contexts SET context_kind=5 WHERE occurrence_id=5000",
                "UPDATE source_rust_item_contexts SET context_kind=0 WHERE occurrence_id=5000",
            ),
            (
                "UPDATE source_declarations SET provenance=2 WHERE declaration_id=100",
                "UPDATE source_declarations SET provenance=0 WHERE declaration_id=100",
            ),
            (
                "UPDATE source_rust_item_syntax SET has_error=1",
                "UPDATE source_rust_item_syntax SET has_error=0",
            ),
            (
                "INSERT INTO source_declaration_units VALUES(1,101,5)",
                "DELETE FROM source_declaration_units WHERE declaration_id=101",
            ),
        ] {
            conn.execute_batch(change).unwrap();
            assert!(!eligible(), "{change}");
            conn.execute_batch(restore).unwrap();
        }
    }

    #[test]
    #[hardwon("#9755: reverse confirmation attached a second trace on one connection")]
    fn reverse_sql_trace_attaches_once_per_connection() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&connection);
        attach_reverse_sql_work_trace(&connection);
        attach_reverse_sql_work_trace(&connection);
        assert_eq!(REVERSE_SQL_GUARD.with(|slot| slot.borrow().len()), 1);
        detach_reverse_sql_work_trace(&connection);
        assert!(REVERSE_SQL_GUARD.with(|slot| slot.borrow().is_empty()));
    }

    #[test]
    #[hardwon("#5142: reverse name closure walked all hosts once per queued name")]
    fn target_scoped_inventory_query_uses_candidate_and_route_indexes() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let connection = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&connection, &HashMap::default())
            .unwrap();
        prepare_pin_context(&connection);
        let sites_query = pinned("rust_reverse_gap_candidate_sites");
        let broad_sites_query = pinned("rust_reverse_gap_candidate_sites_broad");
        let gaps_query = pinned("rust_reverse_target_scoped_inventory_gaps");
        for state in PlannerStatisticsState::BOTH {
            state.install(&connection);

            // The candidate sites are enumerated once per target.
            for sites_query in [&sites_query, &broad_sites_query] {
                let plan = explain_pin(&connection, sites_query);
                let hosts_start = plan
                    .iter()
                    .position(|line| line == "MATERIALIZE target_hosts")
                    .unwrap();
                let member = hosts_start
                    + plan[hosts_start..]
                        .iter()
                        .position(|line| {
                            line.contains("SEARCH member USING PRIMARY KEY (summary_id=?)")
                        })
                        .unwrap();
                let hosts_end = member
                    + plan[member..]
                        .iter()
                        .position(|line| line == "USE TEMP B-TREE FOR DISTINCT")
                        .unwrap();
                let hosts = &plan[member..hosts_end];
                for expected in [
                    "SEARCH member USING PRIMARY KEY (summary_id=?)",
                    "(storage_language=? AND persisted_relative_path=?)",
                    "SEARCH selected USING PRIMARY KEY (mount_ordinal=?)",
                    "SEARCH members USING PRIMARY KEY (summary_id=? AND member_ordinal=?)",
                ] {
                    assert!(
                        hosts.iter().any(|line| line.contains(expected)),
                        "{state:?}: missing {expected}: {hosts:?}"
                    );
                }
                assert!(
                    !hosts.iter().any(|line| line.contains("SEARCH mount ")
                        && line.contains("(storage_language=?)")),
                    "{state:?}: language-only mount walk: {hosts:?}"
                );
                let scopes_start = plan
                    .iter()
                    .position(|line| line == "MATERIALIZE target_self_scopes")
                    .unwrap();
                let scopes_end = scopes_start
                    + plan[scopes_start..]
                        .iter()
                        .position(|line| line == "USE TEMP B-TREE FOR DISTINCT")
                        .unwrap();
                let scopes = &plan[scopes_start..scopes_end];
                for expected in [
                    "SEARCH segment USING COVERING INDEX source_rust_type_segments_name (name=? AND blob_id=?)",
                    "SEARCH typ USING PRIMARY KEY (blob_id=? AND occurrence_id=?)",
                    "(target_type_occurrence_id=? AND blob_id=? AND item_kind=?)",
                ] {
                    assert!(
                        scopes.iter().any(|line| line.contains(expected)),
                        "{state:?}: missing {expected}: {scopes:?}"
                    );
                }
                assert!(
                    !scopes
                        .iter()
                        .any(|line| line.contains("SCAN source_rust_items")),
                    "{state:?}: impl scan: {scopes:?}"
                );
                assert!(
                    plan.iter()
                        .any(|line| line.contains("resolution_rust_reverse_gap_candidates_name")),
                    "{state:?}: target completeness must seek named gap rows: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| {
                        line.contains(
                            "SEARCH terminal USING COVERING INDEX source_rust_type_segments_name (name=? AND blob_id=?)",
                        )
                    }),
                    "{state:?}: type-alias closure must seek segments by target name and host blob: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| {
                        line.contains(
                            "SEARCH alias_unit USING PRIMARY KEY (blob_id=? AND unit_key=?)",
                        )
                    }),
                    "{state:?}: type-alias closure must seek declarations by blob and unit key: {plan:?}"
                );
                assert!(
                    plan.iter()
                        .any(|line| line.contains("resolution_unit_summary_dependencies_unit")),
                    "{state:?}: reverse dependency closure must seek live child summaries by unit key: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| {
                        line.contains("SEARCH mount USING PRIMARY KEY (mount_ordinal=?)")
                    }),
                    "{state:?}: selected module placements must seek the mount by ordinal: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| {
                        line.contains("rust_resolution_unit_summary_import_routes_site")
                    }),
                    "{state:?}: alias closure must seek routes by source import identity: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| {
                        line.contains("resolution_unit_summary_dependency_names_name")
                            || line.contains("resolution_unit_summary_dependency_names_owner_name")
                    }),
                    "{state:?}: external-route classification must seek the Rust dependency alias: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|line| {
                        line.contains("SCAN gap USING INDEX resolution_gaps_identity")
                    }),
                    "{state:?}: candidate completeness must not scan every gap: {plan:?}"
                );
                // Each name-keyed candidate branch seeks the name index per name. The
                // wildcard branches seek their constant key. None may scan the index.
                let candidate_seeks = plan
                    .iter()
                    .filter(|line| {
                        line.contains(
                            "SEARCH candidate USING COVERING INDEX resolution_rust_reverse_gap_candidates_name (blob_id=? AND candidate_name=? AND namespace=?",
                        )
                    })
                    .count();
                assert!(
                    candidate_seeks >= 6,
                    "{state:?}: every candidate branch must seek the name index: {candidate_seeks} seeks in {plan:?}"
                );
                assert!(
                    !plan.iter().any(|line| {
                        line.contains("SCAN candidate USING COVERING INDEX resolution_rust_reverse_gap_candidates_name")
                    }),
                    "{state:?}: no candidate branch may scan the name index: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| {
                        line.contains("idx_source_imports_identifier (identifier=? AND blob_id=?)")
                    }),
                    "{state:?}: bound import aliases must seek source imports by name and host blob: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| {
                        line.contains(
                            "idx_rust_import_targets_imported_name (imported_name=? AND blob_id=?",
                        )
                    }),
                    "{state:?}: unresolved import aliases must seek by name and host blob: {plan:?}"
                );
                // The macro wildcard arm scans inputs once per host and then
                // seeks the candidate and its reason by the complete site key.
                let candidate = plan.iter().position(|line| line.contains(
                    "SEARCH candidate USING COVERING INDEX resolution_rust_reverse_gap_candidates_name (blob_id=? AND candidate_name=? AND namespace=? AND site=?)"
                )).unwrap_or_else(|| panic!("{state:?}: wildcard candidate seek missing: {plan:?}"));
                let arm_start = plan[..candidate]
                    .iter()
                    .rposition(|line| line.contains("macro_wildcard_hosts"))
                    .unwrap_or_else(|| {
                        panic!("{state:?}: wildcard arm boundary missing: {plan:?}")
                    });
                let input = plan[arm_start..candidate]
                    .iter()
                    .position(|line| line.contains("SEARCH input USING PRIMARY KEY (blob_id=?)"))
                    .unwrap_or_else(|| panic!("{state:?}: wildcard input scan missing: {plan:?}"))
                    + arm_start;
                let arm_end = candidate
                    + 1
                    + plan[candidate + 1..]
                        .iter()
                        .position(|line| line.contains("USE TEMP B-TREE FOR ORDER BY"))
                        .unwrap_or(plan.len() - candidate - 1);
                let reason = plan[candidate + 1..arm_end].iter().position(|line| line.contains(
                    "SEARCH reason USING COVERING INDEX resolution_gap_reasons_site (blob_id=? AND site=? AND origin=?)"
                )).unwrap_or_else(|| panic!("{state:?}: wildcard reason seek missing: {plan:?}")) + candidate + 1;
                assert!(
                    input < candidate && candidate < reason,
                    "{state:?}: {plan:?}"
                );
                // The unresolved-source alias arm is the third recursive arm. Its
                // current name row must drive the host and import lookups, so each
                // queued name seeks only its matching host before reading imports.
                let recursive_name = plan
                    .iter()
                    .enumerate()
                    .filter(|(_, line)| line.as_str() == "SCAN names")
                    .nth(2)
                    .map(|(index, _)| index)
                    .unwrap_or_else(|| {
                        panic!("{state:?}: third recursive name scan missing: {plan:?}")
                    });
                let host = plan
                    .iter()
                    .enumerate()
                    .skip(recursive_name + 1)
                    .find(|(_, line)| line.contains("SEARCH host USING"))
                    .map(|(index, _)| index)
                    .unwrap_or_else(|| {
                        panic!("{state:?}: recursive name must seek its host: {plan:?}")
                    });
                let unresolved = plan
                    .iter()
                    .enumerate()
                    .skip(host + 1)
                    .find(|(_, line)| line.contains("SEARCH unresolved USING"))
                    .map(|(index, _)| index)
                    .unwrap_or_else(|| {
                        panic!("{state:?}: host must drive unresolved imports: {plan:?}")
                    });
                let imported = plan
                    .iter()
                    .enumerate()
                    .skip(unresolved + 1)
                    .find(|(_, line)| line.contains("SEARCH imported USING"))
                    .map(|(index, _)| index)
                    .unwrap_or_else(|| {
                        panic!("{state:?}: unresolved imports must drive aliases: {plan:?}")
                    });
                assert!(
                    recursive_name < host && host < unresolved && unresolved < imported,
                    "{state:?}: unresolved alias closure must read the recursive name, matching host, and import tables in that order: {plan:?}"
                );
                assert!(
                    !plan[unresolved..=imported]
                        .iter()
                        .any(|line| line.contains("AUTOMATIC")),
                    "{state:?}: unresolved source and alias imports must not need automatic indexes: {plan:?}"
                );
            }

            // The gap query, asked twice per target, reads those sites by key
            // and runs none of the closure.
            let plan = explain_pin(&connection, &gaps_query);
            assert!(
                plan.iter().any(|line| {
                    line.contains("SEARCH candidate USING PRIMARY KEY (target_key=?")
                }),
                "{state:?}: the target's candidate sites must be read by their key: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.starts_with("SCAN candidate")),
                "{state:?}: the candidate sites must not be scanned: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|line| line.contains("source_rust_type_segments_name")
                        || line.contains("idx_source_imports_identifier")
                        || line.contains("idx_rust_import_targets_unresolved_source_alias")),
                "{state:?}: the gap query must not rerun the name closure: {plan:?}"
            );
            // The raw_gaps reason and gap joins are driven by the candidate sites.
            // Each site seeks its reasons, and each reason seeks its gap rows.
            assert!(
                plan.iter().any(|line| {
                    line.contains(
                        "SEARCH reason USING COVERING INDEX resolution_gap_reasons_site (blob_id=? AND site=?",
                    )
                }),
                "{state:?}: gap reasons must seek by candidate site: {plan:?}"
            );
            assert!(
                plan.iter().any(|line| {
                    line.contains(
                        "SEARCH gap USING COVERING INDEX resolution_gaps_reason_covers (blob_id=? AND reason=? AND covers=?)",
                    )
                }),
                "{state:?}: gap rows must seek by reason and covers: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| {
                    line.contains("SCAN reason USING COVERING INDEX resolution_gap_reasons_site")
                }),
                "{state:?}: no gap reason may scan the reason index: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|line| { line.contains("SCAN gap USING INDEX resolution_gaps_identity") }),
                "{state:?}: candidate completeness must not scan every gap: {plan:?}"
            );
        }
    }

    #[test]
    fn macro_frontier_binding_queries_seek_by_scope_and_summary() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let connection = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&connection, &HashMap::default())
            .unwrap();
        prepare_pin_context(&connection);
        for state in PlannerStatisticsState::BOTH {
            state.install(&connection);
            for name in [
                "rust_reverse_macro_frontier_bindings",
                "rust_reverse_macro_frontier_declarations",
                "rust_reverse_macro_dependency_identity",
                "rust_reverse_macro_crate_named_definition",
                "rust_reverse_macro_crate_unnamed_definition",
            ] {
                let plan = explain_pin(&connection, &pinned(name));
                eprintln!("{state:?} {name}: {plan:?}");
                assert!(
                    !plan.iter().any(|line| {
                        line.starts_with("SCAN ")
                            && line != "SCAN chain"
                            && line != "SCAN reviewed_lock"
                            && line != "SCAN invoking_locks"
                            && line != "SCAN definition_ancestors"
                            && line != "SCAN CONSTANT ROW"
                            && !line.contains("VIRTUAL TABLE INDEX")
                    }),
                    "{state:?}: {name} must seek stored relations: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|line| line.contains("TEMP B-TREE")),
                    "{state:?}: {name} must not sort a request-local name set: {plan:?}"
                );
            }
        }
    }

    #[test]
    fn macro_frontier_named_definitions_probe_the_selection() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let connection = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&connection, &HashMap::default())
            .unwrap();
        prepare_pin_context(&connection);
        for state in PlannerStatisticsState::BOTH {
            state.install(&connection);
            let plan = explain_pin(
                &connection,
                &pinned("rust_reverse_macro_frontier_named_definitions"),
            );
            // Macro definitions are far fewer than mounted files, so the
            // definitions drive and each match probes the selection.
            let scans = plan
                .iter()
                .filter(|line| line.starts_with("SCAN "))
                .collect::<Vec<_>>();
            assert!(
                matches!(scans[..], [scan] if scan.starts_with("SCAN macro")),
                "{state:?}: {plan:?}"
            );
            assert!(
                plan.iter().any(|line| line.contains(
                    "SEARCH mount EXISTS USING COVERING INDEX selected_resolution_mounts_blob_ordinal (blob_id=?)"
                )),
                "{state:?}: {plan:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#16577: review of the port -- a depth-capped context walk certified a frontier without reaching the file root"
    )]
    fn macro_textual_context_walk_requires_each_file_root() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch("CREATE TABLE source_rust_item_contexts (blob_id INTEGER, occurrence_id INTEGER, parent_occurrence_id INTEGER, context_kind INTEGER, provenance INTEGER, expanding_attribute_starts TEXT); CREATE TABLE mount_steps (summary_id INTEGER, member_ordinal INTEGER, chain_occurrence INTEGER, step INTEGER, blob_id INTEGER, anchor_context INTEGER, anchor_byte INTEGER); INSERT INTO mount_steps VALUES (1, 1, 1, 0, 1, 257, 0), (1, 1, 1, 1, 2, 1, 0); INSERT INTO source_rust_item_contexts VALUES (2, 1, NULL, 0, 0, '[]');").unwrap();
        for id in 0..=257 {
            connection
                .execute(
                    "INSERT INTO source_rust_item_contexts VALUES (1, ?1, ?2, ?3, 0, '[]')",
                    rusqlite::params![id, (id > 0).then_some(id - 1), i64::from(id != 0)],
                )
                .unwrap();
        }
        let prefix = include_str!("rust_reverse_macro_textual_closure_prefix.sql");
        let chain = prefix
            .split("context_chain(summary_id")
            .nth(1)
            .unwrap()
            .split("hazard_contexts AS (")
            .next()
            .unwrap();
        let closure = include_str!("rust_reverse_macro_textual_closure.sql");
        let check = closure.split(" AS contexts_known,").next().unwrap().rsplit("AND NOT EXISTS (\n           SELECT 1 FROM mount_steps AS step\n           WHERE step.summary_id=host.summary_id").next().unwrap();
        let sql = format!(
            "WITH RECURSIVE context_chain(summary_id{chain} host AS (SELECT 1 AS summary_id, 1 AS member_ordinal, 1 AS placement_ordinal) SELECT NOT EXISTS (SELECT 1 FROM mount_steps AS step WHERE step.summary_id=host.summary_id{check} FROM host"
        );
        let known: bool = connection.query_row(&sql, [], |row| row.get(0)).unwrap();
        assert!(!known, "the first mount step stops before the file root");
        connection
            .execute("UPDATE mount_steps SET anchor_context=256 WHERE step=0", [])
            .unwrap();
        let known: bool = connection.query_row(&sql, [], |row| row.get(0)).unwrap();
        assert!(known, "both mount steps reach their file roots");
        connection.execute("UPDATE source_rust_item_contexts SET context_kind=1 WHERE blob_id=2 AND occurrence_id=1", []).unwrap();
        let known: bool = connection.query_row(&sql, [], |row| row.get(0)).unwrap();
        assert!(!known, "a parentless non-root cannot certify a step");
    }

    #[test]
    fn null_expanding_attributes_emit_an_undischargeable_hazard() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let connection = store.conn.lock().unwrap();
        let sql = concat!(
            "WITH hazard_contexts(blob_id, occurrence_id, expanding_attribute_starts) AS (VALUES (-1, -1, NULL)), ",
            include_str!("rust_textual_macro_hazards.sql"),
            " SELECT start_byte FROM hazards WHERE is_attribute=0 AND (start_byte=-1 OR ?1=0)"
        );
        let start: i64 = connection.query_row(sql, [1], |row| row.get(0)).unwrap();
        assert_eq!(start, -1);
    }

    #[test]
    fn reviewed_macro_call_site_names_are_checked_builtins() {
        let (macros, values) = reviewed_macro_call_site_names();
        assert!(!macros.is_empty());
        for name in macros {
            assert!(
                NON_SYNTHESIZING_BUILTIN_MACROS.contains(&name),
                "{name} must be a reviewed builtin whose expansion cannot invent an identifier"
            );
        }
        for name in values {
            assert_eq!(
                name, "Some",
                "a reviewed value call-site name must be a std prelude value until another is audited"
            );
        }
    }

    #[test]
    fn macro_textual_closure_seeks_one_file_and_its_enclosing_contexts() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let connection = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&connection, &HashMap::default())
            .unwrap();
        prepare_pin_context(&connection);
        let query = pinned("rust_reverse_macro_textual_closure");
        for state in PlannerStatisticsState::BOTH {
            state.install(&connection);
            let plan = explain_pin(&connection, &query);
            for required in [
                "SEARCH context USING PRIMARY KEY (blob_id=? AND occurrence_id=?)",
                "source_rust_item_macro_expansions_fk_context_occurrence_id (context_occurrence_id=? AND blob_id=?)",
                "source_rust_macro_definitions_fk_context_occurrence_id (context_occurrence_id=? AND blob_id=?)",
                "resolution_unit_summary_members_path (rel_path=?)",
            ] {
                assert!(
                    plan.iter().any(|line| line.contains(required)),
                    "{state:?}: the closure requires {required}: {plan:?}"
                );
            }
            // The recursive mount and context chains and shared hazards are request-local CTEs;
            // SQLite may index their materializations. Every base relation
            // must still use its owned index.
            let derived = [
                "step",
                "chain",
                "inner",
                "overlay",
                "hazard",
                "host_verdict",
            ];
            assert!(
                !plan.iter().any(|line| {
                    line.contains("AUTOMATIC")
                        && !derived
                            .iter()
                            .any(|name| line.contains(&format!("SEARCH {name} USING AUTOMATIC")))
                }),
                "{state:?}: the closure must use owned indexes for stored rows: {plan:?}"
            );
            for table in [
                "expansion",
                "context",
                "earlier",
                "definition",
                "declaration",
                "named",
                "import_context",
                "member",
                "attribute",
                "manifest",
                "syntax",
            ] {
                assert!(
                    !plan
                        .iter()
                        .any(|line| line.contains(&format!("SCAN {table} "))
                            || line.ends_with(&format!("SCAN {table}"))),
                    "{state:?}: the closure must not scan {table}: {plan:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#6048: gap CTE probes re-ran per raw gap and read every reference site; 10s per Rust target"
    )]
    fn target_scoped_inventory_gap_ctes_run_once_from_the_raw_gaps() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let connection = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&connection, &HashMap::default())
            .unwrap();
        prepare_pin_context(&connection);
        let gaps_query = pinned("rust_reverse_target_scoped_inventory_gaps");
        for state in PlannerStatisticsState::BOTH {
            state.install(&connection);
            let plan = explain_pin(&connection, &gaps_query);
            {
                let cte = "out_of_scope_local_alias_roots";
                assert!(
                    plan.iter()
                        .any(|line| line == &format!("MATERIALIZE {cte}")),
                    "{state:?}: {cte} must be computed once per execution: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|line| line == &format!("CO-ROUTINE {cte}")),
                    "{state:?}: {cte} must not rerun for every raw gap: {plan:?}"
                );
            }
            assert!(
                !plan
                    .iter()
                    .any(|line| line.contains("SEARCH reference_site USING AUTOMATIC")),
                "{state:?}: reference sites must be sought by the raw gap's site: {plan:?}"
            );
        }
    }

    #[test]
    fn rust_reverse_call_shape_queries_seek_candidate_and_signature_keys() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let connection = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&connection, &HashMap::default())
            .unwrap();
        prepare_pin_context(&connection);
        for state in PlannerStatisticsState::BOTH {
            state.install(&connection);
            for (name, required) in [
                (
                    "rust_reverse_call_arity",
                    &[
                        "SEARCH alternative USING COVERING INDEX source_declaration_units_unit (blob_id=? AND unit_key=?)",
                        "SEARCH signature USING PRIMARY KEY (blob_id=? AND definition=?)",
                        "SEARCH parameter USING PRIMARY KEY (blob_id=? AND declaration_id=?)",
                        "SEARCH receiver USING PRIMARY KEY (blob_id=? AND declaration_id=?)",
                    ][..],
                ),
                (
                    "rust_reverse_call_shape",
                    &[
                        "SEARCH site USING PRIMARY KEY (blob_id=? AND site=?)",
                        "SEARCH obligation USING PRIMARY KEY (blob_id=? AND callee_reference=?)",
                        "SEARCH gap USING PRIMARY KEY (blob_id=? AND site=?)",
                    ][..],
                ),
            ] {
                let plan = explain_pin(&connection, &pinned(name));
                for required in required {
                    assert!(
                        plan.iter().any(|line| line.contains(required)),
                        "{state:?}: {name} requires {required}: {plan:?}"
                    );
                }
                assert!(
                    !plan.iter().any(|line| line.contains("AUTOMATIC")),
                    "{state:?}: {name} must use owned indexes: {plan:?}"
                );
                for table in [
                    "site",
                    "signature",
                    "parameter",
                    "receiver",
                    "obligation",
                    "gap",
                    "alternative",
                ] {
                    assert!(
                        !plan
                            .iter()
                            .any(|line| line.contains(&format!("SCAN {table} "))
                                || line.ends_with(&format!("SCAN {table}"))),
                        "{state:?}: {name} must not scan {table}: {plan:?}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod root_selection_tests {
    use super::{ROOT_REFERENCES_SQL, read_root_references};
    use crate::analyzer::store::{AnalyzerStore, sealed_families};
    use rusqlite::params;

    #[test]
    fn retained_base_reverse_reads_only_the_revision_selected_product() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        // The isolated reader fixture does not need the unrelated parents of
        // the summary and blob. Use the real route/selection tables and indexes.
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        let _fixture = sealed_families::Fixture::new(&conn);
        conn.execute_batch(
            "DROP VIEW IF EXISTS temp.selected_rust_base_root_route_coverage;
             DROP TABLE IF EXISTS temp.selected_rust_unit_summaries;
             CREATE TEMP TABLE selected_rust_base_root_route_coverage(
               authority_digest BLOB, derivation_identity BLOB, workspace_id TEXT,
               generation INTEGER, revision INTEGER);
             CREATE TEMP TABLE selected_rust_unit_summaries(
               summary_id INTEGER, unit_key BLOB NOT NULL DEFAULT (zeroblob(32)));
             CREATE TEMP TABLE selected_resolution_mounts(
               blob_id INTEGER, storage_language TEXT, persisted_relative_path TEXT, mount_ordinal INTEGER);
             CREATE INDEX temp.selected_resolution_mounts_blob_ordinal
               ON selected_resolution_mounts(blob_id,mount_ordinal);
             -- The same retained-base reader is used while a replacement is mounted.
             CREATE TEMP TABLE selected_resolution_overlay_masks(storage_language TEXT, persisted_relative_path TEXT);
             INSERT INTO selected_resolution_overlay_masks VALUES('rust','other.rs');
             INSERT INTO selected_resolution_mounts VALUES(1,'rust','src/lib.rs',1);
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
               VALUES(1,0,1,'src/lib.rs','source');",
        ).unwrap();
        crate::analyzer::store::insert_selected_rust_summary_id_for_test(&conn, 1).unwrap();
        let workspace = "a".repeat(64);
        let other_workspace = "b".repeat(64);
        let old = [1_u8; 32];
        let new = [2_u8; 32];
        for (digest, site) in [(old, 10), (new, 20)] {
            conn.execute(
                "INSERT INTO rust_placement_root_route_seals VALUES(1,'src/lib.rs',1,?1,zeroblob(32),zeroblob(32),zeroblob(32),1,1,1,0)",
                [digest],
            ).unwrap();
            conn.execute(
                "INSERT INTO rust_placement_root_routes VALUES(1,'src/lib.rs',1,?1,0,'crate',0,?2,zeroblob(32),'crate','target')",
                params![digest, site],
            ).unwrap();
        }
        conn.execute(
            "INSERT INTO rust_placement_root_route_selections VALUES(?1,'rust',0,zeroblob(32),'src/lib.rs',1,2,1,1,?2)",
            params![workspace, old],
        ).unwrap();
        conn.execute(
            "INSERT INTO rust_placement_root_route_selections VALUES(?1,'rust',0,zeroblob(32),'src/lib.rs',2,NULL,1,1,?2)",
            params![workspace, new],
        ).unwrap();
        conn.execute(
            "INSERT INTO rust_placement_root_route_selections VALUES(?1,'rust',0,zeroblob(32),'src/lib.rs',1,NULL,1,1,?2)",
            params![other_workspace, old],
        ).unwrap();
        conn.execute(
            "INSERT INTO selected_rust_base_root_route_coverage VALUES(zeroblob(32),zeroblob(32),?1,0,1)",
            [&workspace],
        ).unwrap();
        let read = || {
            conn.prepare(ROOT_REFERENCES_SQL)
                .unwrap()
                .query_map(
                    params![[0_u8; 32], "crate", "target", [0_u8; 32], [0_u8; 32]],
                    |row| row.get::<_, u32>(1),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(read(), vec![10]);
        conn.execute(
            "UPDATE selected_rust_base_root_route_coverage SET revision=2",
            [],
        )
        .unwrap();
        assert_eq!(read(), vec![20]);

        // The old product sorts first but is no longer selected. Growing its
        // endpoint bucket must not add one membership probe per endpoint.
        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            state.install(&conn);
            let measure = || {
                let mut statement = conn.prepare(ROOT_REFERENCES_SQL).unwrap();
                let rows = statement
                    .query_map(
                        params![[0_u8; 32], "crate", "target", [0_u8; 32], [0_u8; 32]],
                        |row| row.get::<_, u32>(1),
                    )
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(rows, vec![20], "{state}");
                statement.get_status(rusqlite::StatementStatus::VmStep)
            };
            let small = measure();
            conn.execute(
                "WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<4195)
                 INSERT INTO rust_placement_root_routes
                 SELECT 1,'src/lib.rs',1,?1,0,'crate',0,i,zeroblob(32),'crate','target' FROM n",
                [old],
            )
            .unwrap();
            let large = measure();
            assert!(
                large <= small + 500,
                "{state}: 1 vs 4097 unselected endpoints: {small} vs {large} VM steps"
            );
            conn.execute(
                "DELETE FROM rust_placement_root_routes WHERE authority_digest=?1 AND reference_source_site>=100",
                [old],
            ).unwrap();
        }
        conn.execute(
            "INSERT INTO rust_placement_root_routes VALUES(1,'src/lib.rs',1,?1,0,'crate',1,30,zeroblob(32),'crate','target')",
            [new],
        ).unwrap();
        assert_eq!(read(), vec![20, 30]);

        // The digest is not a product key: several placements may have it.
        // One matches the target, the other has the digest but a different
        // endpoint and must not become a reverse candidate.
        for (ordinal, path, blob, site, target) in [
            (1, "src/other.rs", 2, 40, "target"),
            (2, "src/decoy.rs", 3, 50, "other"),
        ] {
            conn.execute(
                "INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,?1,?2,?3,'source')",
                params![ordinal, blob, path],
            ).unwrap();
            conn.execute(
                "INSERT INTO selected_resolution_mounts VALUES(?1,'rust',?2,?1)",
                params![blob, path],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_placement_root_route_seals VALUES(1,?1,?2,?3,zeroblob(32),zeroblob(32),zeroblob(32),1,1,1,0)",
                params![path, blob, new],
            ).unwrap();
            conn.execute(
                "INSERT INTO rust_placement_root_route_selections VALUES(?1,'rust',0,zeroblob(32),?2,2,NULL,1,?3,?4)",
                params![workspace, path, blob, new],
            ).unwrap();
            conn.execute(
                "INSERT INTO rust_placement_root_routes VALUES(1,?1,?2,?3,?4,'crate',0,?5,zeroblob(32),'crate',?6)",
                params![path, blob, new, ordinal, site, target],
            ).unwrap();
        }
        let mut sites = read();
        sites.sort_unstable();
        assert_eq!(sites, vec![20, 30, 40]);

        // The actual nomination reader must interrupt even while traversing
        // many distinct, unselected digests; partial rows are not returned.
        conn.execute_batch(
            "WITH RECURSIVE n(i) AS (VALUES(256) UNION ALL SELECT i+1 FROM n WHERE i<1279)
             INSERT INTO rust_placement_root_routes
             SELECT 1,'src/lib.rs',1,unhex(printf('%064x',i)),0,'crate',0,i,
                    zeroblob(32),'crate','target' FROM n",
        )
        .unwrap();
        let cancellation = crate::CancellationToken::cancel_after_checks_for_test(2);
        assert!(
            read_root_references(
                &conn,
                &[0; 32],
                "crate",
                "target",
                &[0; 32],
                &[0; 32],
                &cancellation,
            )
            .unwrap()
            .is_none()
        );
        assert!(cancellation.cancel_after_checks_tripped_for_test());
    }
}
