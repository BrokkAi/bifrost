//! Mounted names are a read projection of the selected Cargo module walk.

use std::path::Path;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path;
use brokk_bifrost_core::analyzer::{CodeUnit, Language, PackageAnchor, RelationalName};
use brokk_bifrost_rust::crate_naming::{
    rust_container_placement_prefixes, rust_submodule_root_components,
};
use rusqlite::{Connection, params};

use super::super::declaration_placements::{
    DeclarationPlacementOverlay, DeclarationPlacementProvider, FileDeclarationPlacementRead,
    FileDeclarationPlacements, NamedDeclarationMounts, OverlayPlacementSource,
    SourceDeclarationPlacements, SourceFileTestScope,
};
use super::super::{
    AnalyzerStore, HydratedMountedCandidateRow, Result, StoreError, StoreLanguageAdapter,
    WorkspaceSnapshots, persisted_unit_fq,
};
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::semantic::read_ledger::{LookupKind, LookupQuestion, ReadKey};
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use super::source_placements::RustSourcePlacementIndex;
use super::{crate_key_from_row, derivation_identity, stable_path};

#[path = "rust_declaration_placements_overlay.rs"]
mod overlay;

pub use overlay::RustOverlayPlacementDelta;
pub(in crate::analyzer::store) use overlay::build_rust_overlay_delta_from_selection;

pub use brokk_bifrost_store_api::rust_crates::RustDeclarationPlacement;

#[doc(hidden)]
pub fn placement_read_key(
    file: &Path,
    placements: &[RustDeclarationPlacement],
) -> crate::analyzer::semantic::read_ledger::ReadKey {
    let mut digest = CanonicalHasher::new(b"bifrost-rust-declaration-placements:v1");
    let interner = crate::analyzer::fq_name::segment_interner();
    digest.sequence("placements", placements, |digest, placement| {
        digest.field("crate_key", &placement.crate_key);
        digest.field("container", placement.container.as_bytes());
        digest.field("mount_kind", &[placement.mount_kind]);
        let module = placement.module.display_native(Language::Rust, interner);
        digest.field("module", module.as_bytes());
        let crate_root = placement
            .crate_root
            .display_native(Language::Rust, interner);
        digest.field("crate_root", crate_root.as_bytes());
    });
    ReadKey::lookup(
        LookupKind::RustDeclarationPlacements,
        LookupQuestion::File {
            rel_path: stable_path(file).into(),
        },
        StableDigest::from_array(digest.finish()),
    )
}

/// Apply the selected placement without changing any blob-local keys. A
/// declaration with an intrinsic name has no package anchor to remount.
pub fn place_declaration<A: StoreLanguageAdapter + ?Sized>(
    adapter: &A,
    unit: CodeUnit,
    placements: &[RustDeclarationPlacement],
) -> Vec<CodeUnit> {
    if placements.is_empty() || unit.is_file_scope() {
        return vec![unit];
    }
    let physical = unit.physical_unit();
    let Some(persisted) = persisted_unit_fq(adapter, physical, "") else {
        return vec![unit];
    };
    let Some(anchor) = persisted.anchor else {
        return vec![unit];
    };
    place_anchored_declaration(
        physical,
        anchor,
        &persisted.tail,
        persisted.package_tail_segments,
        placements,
    )
}

pub(in crate::analyzer::store) fn place_anchored_declaration(
    physical: &CodeUnit,
    anchor: PackageAnchor,
    tail: &FqName,
    package_tail_segments: usize,
    placements: &[RustDeclarationPlacement],
) -> Vec<CodeUnit> {
    let project_name = |placement: &RustDeclarationPlacement| {
        let mut prefix = placement.package_prefix(anchor);
        let package_segments = prefix.len() + package_tail_segments;
        prefix.extend_from(tail);
        (prefix, package_segments)
    };
    let physical_name = |placement| {
        let (fq, package_segments) = project_name(placement);
        fq == *physical.fq() && package_segments == physical.package_segment_count()
    };
    // Identical ordinary names can share one physical definition. A different
    // Cargo target name is part of the projected identity.
    if (placements.len() == 1 && physical_name(&placements[0]))
        || (ordinary_shared_module(placements) && placements.iter().all(physical_name))
    {
        return vec![physical.clone()];
    }
    placements
        .iter()
        .map(|placement| {
            let (fq, package_segments) = project_name(placement);
            physical.with_rust_placement(
                placement.crate_key,
                Arc::clone(&placement.container),
                placement.module.clone(),
                placement.crate_root.clone(),
                placements.len() > 1,
                fq,
                package_segments,
            )
        })
        .collect()
}

/// Whether `placements` render `unit` under one name. Two `#[path]` mounts of
/// a shared bench helper do; `include!` into `mod first` and `mod second`, or
/// mounts under different module names, do not. Alike placements differ only
/// in the crate that owns them, so a search keyed by the shared physical
/// definition answers exactly that name. An unanchored unit is not proven
/// alike.
pub(in crate::analyzer::store) fn placements_render_one_name(
    placements: &[RustDeclarationPlacement],
    unit: &CodeUnit,
) -> bool {
    let Some(anchor) = unit.physical_unit().package_anchor() else {
        return false;
    };
    let mut prefixes = placements
        .iter()
        .map(|placement| placement.package_prefix(anchor));
    prefixes
        .next()
        .is_some_and(|first| prefixes.all(|prefix| prefix == first))
}

// Only root-partitioned native proofs may use a shared module's physical
// identity when its target names differ.
pub(in crate::analyzer::store) fn ordinary_shared_module(
    placements: &[RustDeclarationPlacement],
) -> bool {
    placements.len() > 1
        && placements.iter().all(|placement| {
            placement.mount_kind == 0 && placement.container == placements[0].container
        })
}

struct RustFileDeclarationPlacements(Arc<Vec<RustDeclarationPlacement>>);

impl FileDeclarationPlacements for RustFileDeclarationPlacements {
    fn has_include_placement(&self) -> bool {
        self.0.iter().any(|placement| placement.mount_kind == 1)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn read_key(&self, rel_path: &Path) -> ReadKey {
        placement_read_key(rel_path, &self.0)
    }

    fn place_declaration(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        unit: CodeUnit,
    ) -> Vec<CodeUnit> {
        place_declaration(adapter, unit, &self.0)
    }

    fn package_prefixes(&self, anchor: PackageAnchor) -> Vec<FqName> {
        self.0
            .iter()
            .map(|placement| placement.package_prefix(anchor))
            .collect()
    }

    fn module_names(&self) -> Vec<FqName> {
        self.0
            .iter()
            .map(|placement| placement.module.clone())
            .collect()
    }

    fn preserves_physical_file_anchors(
        &self,
        own_module: Option<&FqName>,
        crate_root: Option<&FqName>,
    ) -> bool {
        match self.0.as_slice() {
            [] => true,
            [placement] => {
                own_module == Some(&placement.module) && crate_root == Some(&placement.crate_root)
            }
            _ => false,
        }
    }
}

/// Rust implementation of [`DeclarationPlacementProvider`], registered on
/// `RustSupport` via [`super::super::StoreLanguageSupport::declaration_placement_provider`].
pub struct RustDeclarationPlacementProvider;

pub static RUST_DECLARATION_PLACEMENT_PROVIDER: RustDeclarationPlacementProvider =
    RustDeclarationPlacementProvider;

fn file_declaration_placement_read(read: RustFilePlacementRead) -> FileDeclarationPlacementRead {
    match read {
        RustFilePlacementRead::Complete(placements) => FileDeclarationPlacementRead::Complete(
            Arc::new(RustFileDeclarationPlacements(placements)),
        ),
        RustFilePlacementRead::Gap => FileDeclarationPlacementRead::Gap {
            reason: brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPlacementGap,
        },
    }
}

impl SourceDeclarationPlacements for RustSourcePlacementIndex {
    fn placements_for_file(&self, rel_path: &Path) -> FileDeclarationPlacementRead {
        file_declaration_placement_read(RustSourcePlacementIndex::placements_for_file(
            self, rel_path,
        ))
    }

    fn file_test_scope(&self, rel_path: &Path) -> SourceFileTestScope {
        use super::source_placements::RustSourceFileTestScope as Scope;
        match RustSourcePlacementIndex::file_test_scope(self, rel_path) {
            Scope::Production => SourceFileTestScope::Production,
            Scope::TestOnly => SourceFileTestScope::TestOnly,
            Scope::Inactive => SourceFileTestScope::Inactive,
            Scope::Undecided => SourceFileTestScope::Undecided,
            Scope::Unmounted => SourceFileTestScope::Unmounted,
            Scope::Unknown => SourceFileTestScope::Unknown,
        }
    }
}

fn downcast_rust_overlay(
    overlay: Option<&dyn DeclarationPlacementOverlay>,
) -> Option<&RustOverlayPlacementDelta> {
    overlay.and_then(|overlay| overlay.as_any().downcast_ref::<RustOverlayPlacementDelta>())
}

impl DeclarationPlacementProvider for RustDeclarationPlacementProvider {
    fn snapshot_key(&self) -> &'static str {
        "rust"
    }

    fn unpublished_reason(
        &self,
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop {
        brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPlacementUnpublished
    }

    fn build_overlay(
        &self,
        store: &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        sources: &[OverlayPlacementSource],
    ) -> Result<Option<Arc<dyn DeclarationPlacementOverlay>>> {
        let store = concrete_placement_store(store.as_store_any())?;
        Ok(store
            .rust_declaration_placement_overlay(snapshots, sources)?
            .map(|delta| delta as Arc<dyn DeclarationPlacementOverlay>))
    }

    fn placements_for_file_with_overlay(
        &self,
        store: &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        rel_path: &Path,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<Option<FileDeclarationPlacementRead>> {
        let store = concrete_placement_store(store.as_store_any())?;
        let overlay = downcast_rust_overlay(overlay);
        Ok(store
            .rust_declaration_placements_with_overlay(snapshots, rel_path, overlay)?
            .map(file_declaration_placement_read))
    }

    fn source_placements(
        &self,
        store: &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<Arc<dyn SourceDeclarationPlacements>>> {
        let store = concrete_placement_store(store.as_store_any())?;
        Ok(Some(
            store.rust_source_placement_index(snapshots, cancellation)?,
        ))
    }

    fn mounts_for_name_with_overlay(
        &self,
        store: &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        name: &FqName,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<Option<NamedDeclarationMounts>> {
        let store = concrete_placement_store(store.as_store_any())?;
        let interner = crate::analyzer::fq_name::segment_interner();
        let display = name.display_native(Language::Rust, interner);
        let overlay = downcast_rust_overlay(overlay);
        Ok(store
            .rust_declaration_mounts_for_name_with_overlay(snapshots, name, overlay)?
            .map(|mounts| NamedDeclarationMounts {
                paths: mounts.paths,
                complete: mounts.complete,
                ancestor_anchor_unavailable: mounts.ancestor_anchor_unavailable,
                observation: mounts.observation,
                incomplete_message: format!("Rust module placement is incomplete for `{display}`"),
                ancestor_anchor_reason: brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustAncestorAnchorPlacementUnavailable,
            }))
    }

    fn placement_derivation_identity(&self) -> Option<StableDigest> {
        Some(StableDigest::from_array(super::derivation_identity()))
    }

    fn replay_member_ancestor_placement_with_overlay(
        &self,
        store: &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        owner: &RelationalName,
        identifier: Option<&str>,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<StableDigest> {
        let store = concrete_placement_store(store.as_store_any())?;
        let overlay = downcast_rust_overlay(overlay);
        store.replay_rust_member_ancestor_placement_with_overlay(
            snapshots, owner, identifier, overlay,
        )
    }

    fn mounted_identifier_rows(
        &self,
        store: &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        paths: &[String],
        identifier: &str,
    ) -> Result<Vec<HydratedMountedCandidateRow>> {
        let store = concrete_placement_store(store.as_store_any())?;
        store.rust_mounted_identifier_rows(snapshots, paths, identifier)
    }

    fn same_placement(&self, left: &CodeUnit, right: &CodeUnit) -> bool {
        left.at_same_rust_placement(right)
    }
}

// The latest marker does not certify a skipped or failed earlier revision
// (#14741). Use #13926 P2a's exact per-revision receipt when it lands.
macro_rules! selected_summary_verified_sql {
    () => {
        "NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                    WHERE unverified.summary_id=selected.summary_id)"
    };
}
pub(super) use selected_summary_verified_sql;

const FILE_PLACEMENTS_SQL: &str = concat!("
WITH publication AS MATERIALIZED (
    SELECT 1 FROM selected_workspace_revisions AS selected
    JOIN main.rust_crate_reconciliations AS reconciled
      ON reconciled.workspace_id=selected.workspace_id AND reconciled.generation=selected.generation
    WHERE selected.lang='rust' AND reconciled.revision=selected.revision
      AND reconciled.derivation_identity=?2
), sources AS (
    SELECT selected.summary_id,selected.unit_key AS crate_key,source.module_path AS container_path,
           source.source_kind,attributes.placement,source.member_ordinal
    FROM main.resolution_unit_summary_members AS member INDEXED BY resolution_unit_summary_members_path
    CROSS JOIN temp.selected_rust_unit_summaries AS selected ON selected.summary_id=member.summary_id
    CROSS JOIN temp.selected_rust_roster_bindings binding ON binding.unit_key=selected.unit_key AND binding.eligible=1
    CROSS JOIN temp.selected_rust_summary_placements AS source
      ON source.summary_id=member.summary_id AND source.member_ordinal=member.member_ordinal
    CROSS JOIN main.rust_resolution_unit_summary_container_attributes AS container
      ON container.summary_id=source.summary_id AND container.module_path=source.module_path
    CROSS JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS attributes
      ON attributes.summary_id=source.summary_id AND attributes.module_path=source.module_path
     AND attributes.member_ordinal=source.member_ordinal
    WHERE member.rel_path=?1 AND source.scope_ordinal=0 AND container.kind='module'
      AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                     WHERE unverified.summary_id=selected.summary_id)
), placements AS (
    SELECT source.crate_key,context.crate_name,source.container_path,source.summary_id,
           CASE WHEN source.source_kind='include' THEN 1
                WHEN source.placement='path_attribute' THEN 2 ELSE 0 END AS mount_kind,
           root_member.rel_path AS root_rel_path, context.target_kind,
           json(root_naming.package_components) AS root_package_json,
           json(root_naming.root_components) AS root_crate_root_json,
           json(source_naming.package_components) AS source_package_json,
           json(source_naming.root_components) AS source_crate_root_json
    FROM sources source
    JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=source.summary_id
    LEFT JOIN main.rust_resolution_unit_summary_placement_attributes_surface root
      ON root.summary_id=source.summary_id AND root.container_path='' AND root.source_kind='declared'
     AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unplaced_placements unplaced
       WHERE unplaced.summary_id=root.summary_id AND unplaced.container_path=root.container_path
         AND unplaced.member_ordinal=root.member_ordinal)
     AND EXISTS(SELECT 1 FROM main.resolution_unit_summary_placements placement
       JOIN temp.selected_unit_member_blobs attachment
         ON attachment.summary_id=placement.summary_id AND attachment.member_ordinal=placement.member_ordinal
       JOIN temp.surface_dense ids ON ids.blob_id=attachment.blob_id AND ids.id_space=7
         AND ids.surface_ordinal=placement.scope_surface_ordinal AND ids.dense_id=0
       WHERE placement.summary_id=root.summary_id AND placement.container_path=root.container_path
         AND placement.member_ordinal=root.member_ordinal)
    LEFT JOIN main.resolution_unit_summary_members root_member
      ON root_member.summary_id=root.summary_id AND root_member.member_ordinal=root.member_ordinal
    LEFT JOIN main.rust_resolution_unit_summary_file_naming root_naming
      ON root_naming.summary_id=root.summary_id AND root_naming.member_ordinal=root.member_ordinal
    LEFT JOIN main.rust_resolution_unit_summary_file_naming source_naming
      ON source_naming.summary_id=source.summary_id AND source_naming.member_ordinal=source.member_ordinal
    WHERE context.target_kind<>'detached' OR source.source_kind='include'
       OR source.placement='path_attribute'
)
SELECT crate_key,crate_name,container_path,mount_kind,summary_id,
       EXISTS (
         SELECT 1 FROM main.resolution_unit_summary_input_files input
         JOIN main.rust_resolution_unit_summary_inactive_placements candidate
           ON candidate.summary_id=input.summary_id AND candidate.input_file_ordinal=input.input_ordinal
         JOIN temp.selected_rust_unit_summaries selected ON selected.summary_id=input.summary_id
         JOIN temp.selected_rust_roster_bindings binding ON binding.unit_key=selected.unit_key AND binding.eligible=1
         WHERE input.rel_path=?1 AND candidate.activation=-1
           AND ", selected_summary_verified_sql!(), "
           AND NOT EXISTS(SELECT 1 FROM temp.selected_workspace_file_versions file
               CROSS JOIN main.blobs blob ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
                 AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
               CROSS JOIN main.rust_summary_coordinate_families seal
                 ON seal.summary_id=selected.summary_id AND seal.family='placement_impl'
               CROSS JOIN main.surface_sets sets ON sets.blob_id=blob.id
                 AND sets.list_digest=seal.list_digest AND input.input_value_kind='fingerprint'
                 AND sets.fingerprint=input.input_value
               CROSS JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=7
                 AND ids.surface_ordinal=candidate.module_scope_surface_ordinal AND ids.dense_id<>0
               WHERE file.workspace_id=selected.workspace_id AND file.lang='rust'
                 AND file.generation=selected.generation AND file.rel_path=input.rel_path)
         UNION ALL
         SELECT 1 FROM main.rust_resolution_unit_summary_path_probes probe
         CROSS JOIN temp.selected_rust_unit_summaries selected ON selected.summary_id=probe.summary_id
         CROSS JOIN temp.selected_rust_roster_bindings binding ON binding.unit_key=selected.unit_key AND binding.eligible=1
         CROSS JOIN main.rust_resolution_unit_summary_gaps gap ON gap.summary_id=probe.summary_id
         WHERE probe.probe_key=?3 AND gap.gap_kind='unplaced_module' AND gap.detail ->> 'path'=?1
           AND ", selected_summary_verified_sql!(), "
       ) AS placement_gap,
       root_rel_path,root_package_json,root_crate_root_json,source_package_json,source_crate_root_json,
       target_kind
FROM publication LEFT JOIN placements ON true
ORDER BY crate_key,container_path,mount_kind");

// Combines the exact-publication check with the selected workspace's crate
// root naming records so named seeks match every target kind (lib, bin,
// tests/benches/examples, build, detached) with the same root prefixes as
// `FILE_PLACEMENTS_SQL`.
const SELECTED_TOPOLOGY_ROOTS_SQL: &str = "
WITH publication AS MATERIALIZED (
    SELECT 1 FROM selected_workspace_revisions AS selected
    JOIN main.rust_crate_reconciliations AS reconciled
      ON reconciled.workspace_id=selected.workspace_id AND reconciled.generation=selected.generation
    WHERE selected.lang='rust' AND reconciled.revision=selected.revision
      AND reconciled.derivation_identity=?1
), roots AS (
    SELECT selected.summary_id,context.crate_name,member.rel_path AS root_rel_path,
           json(naming.package_components) AS root_package_json,
           json(naming.root_components) AS root_crate_root_json
    FROM temp.selected_rust_unit_summaries selected
    JOIN temp.selected_rust_roster_bindings binding ON binding.unit_key=selected.unit_key AND binding.eligible=1
    JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=selected.summary_id
    LEFT JOIN main.rust_resolution_unit_summary_placement_attributes_surface root
      ON root.summary_id=selected.summary_id AND root.container_path='' AND root.source_kind='declared'
     AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unplaced_placements unplaced
       WHERE unplaced.summary_id=root.summary_id AND unplaced.container_path=root.container_path
         AND unplaced.member_ordinal=root.member_ordinal)
     AND EXISTS(SELECT 1 FROM main.resolution_unit_summary_placements placement
       JOIN temp.selected_unit_member_blobs attachment
         ON attachment.summary_id=placement.summary_id AND attachment.member_ordinal=placement.member_ordinal
       JOIN temp.surface_dense ids ON ids.blob_id=attachment.blob_id AND ids.id_space=7
         AND ids.surface_ordinal=placement.scope_surface_ordinal AND ids.dense_id=0
       WHERE placement.summary_id=root.summary_id AND placement.container_path=root.container_path
         AND placement.member_ordinal=root.member_ordinal)
    LEFT JOIN main.resolution_unit_summary_members member
      ON member.summary_id=root.summary_id AND member.member_ordinal=root.member_ordinal
    LEFT JOIN main.rust_resolution_unit_summary_file_naming naming
      ON naming.summary_id=root.summary_id AND naming.member_ordinal=root.member_ordinal
    WHERE NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                     WHERE unverified.summary_id=selected.summary_id)
)
SELECT roots.summary_id,roots.crate_name,roots.root_rel_path,
       roots.root_package_json,roots.root_crate_root_json
FROM publication LEFT JOIN roots ON true
ORDER BY roots.summary_id";

const NAMED_MOUNTS_SQL: &str = "
SELECT DISTINCT source.rel_path,selected.unit_key,source.module_path,
       source.source_kind,attributes.placement
FROM json_each(?1) AS requested
CROSS JOIN temp.selected_rust_unit_summaries AS selected
    ON selected.summary_id=CAST(requested.value ->> '$[0]' AS INTEGER)
CROSS JOIN temp.selected_rust_roster_bindings binding ON binding.unit_key=selected.unit_key AND binding.eligible=1
CROSS JOIN temp.selected_rust_summary_placements AS source
    ON source.summary_id=selected.summary_id AND source.module_path=requested.value ->> '$[1]'
CROSS JOIN main.rust_resolution_unit_summary_container_attributes AS container
    ON container.summary_id=source.summary_id AND container.module_path=source.module_path
CROSS JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS attributes
    ON attributes.summary_id=source.summary_id AND attributes.module_path=source.module_path
   AND attributes.member_ordinal=source.member_ordinal
CROSS JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=source.summary_id
WHERE container.kind='module' AND source.scope_ordinal=0
  AND (context.target_kind<>'detached' OR source.source_kind='include' OR attributes.placement='path_attribute')
  AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                 WHERE unverified.summary_id=selected.summary_id)
ORDER BY source.rel_path,selected.unit_key,source.module_path,source.source_kind,attributes.placement";

const NAMED_GAPS_SQL: &str = "
SELECT DISTINCT selected.unit_key, gap.subject, gap.gap_kind
FROM json_each(?1) AS requested
CROSS JOIN temp.selected_rust_unit_summaries AS selected
    ON selected.summary_id = CAST(requested.value ->> '$[0]' AS INTEGER)
CROSS JOIN temp.selected_rust_roster_bindings binding ON binding.unit_key=selected.unit_key AND binding.eligible=1
CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
    ON gap.summary_id = selected.summary_id
   AND gap.gap_kind IN ('unplaced_module', 'unknown_activation', 'duplicate_placement', 'open_export_inventory')
   AND gap.subject = requested.value ->> '$[1]'
WHERE (
    gap.gap_kind IN ('unplaced_module', 'duplicate_placement')
    OR (
        gap.gap_kind = 'unknown_activation'
        AND (
            gap.detail ->> '$.activation' IS NOT NULL
            OR json_type(gap.detail, '$.evidence') IS NULL
        )
    )
    OR (
        gap.gap_kind = 'open_export_inventory'
        AND EXISTS (
            SELECT 1 FROM json_each(gap.detail, '$.evidence') AS evidence
            WHERE evidence.value ->> 'macro' = 'include'
        )
    )
)
  AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                 WHERE unverified.summary_id=selected.summary_id)
ORDER BY selected.unit_key, gap.subject, gap.gap_kind";

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    vec![
        (
            "rust_declaration_placements_for_file",
            FILE_PLACEMENTS_SQL,
            3,
        ),
        (
            "rust_declaration_selected_topology_roots",
            SELECTED_TOPOLOGY_ROOTS_SQL,
            1,
        ),
        ("rust_declaration_named_mounts", NAMED_MOUNTS_SQL, 1),
        ("rust_declaration_named_gaps", NAMED_GAPS_SQL, 1),
    ]
}

fn parse_naming_components(raw: &str) -> Result<Vec<String>> {
    serde_json::from_str(raw)
        .map_err(|error| StoreError::corrupt(format!("invalid Rust file naming JSON: {error}")))
}

/// The module and crate-root package components of one placement: the file
/// mounted at `crate::<tail>` by the target whose root file is `root_rel_path`.
/// `root_package` and `root_crate_root` are the root file's naming components.
///
/// An ordinary `mod` mount is a physically shared submodule. A `#[path]` or
/// `include!` mount below the root is one only when the target's submodules
/// live under a shared kind-level root and the mounted file's own naming
/// (`source_naming`: its package and crate-root components) already places it
/// at that root plus `tail`. `source_naming` is asked only in that case, and a
/// file without naming is not shared. Published placements and the source walk
/// index both name their placements through this one rule.
pub(super) fn placement_name_components<S: AsRef<[String]>, E>(
    root_rel_path: &Path,
    root_package: &[String],
    root_crate_root: &[String],
    tail: &[String],
    mount_kind: u8,
    source_naming: impl FnOnce() -> std::result::Result<Option<(S, S)>, E>,
) -> std::result::Result<(Vec<String>, Vec<String>), E> {
    let mut shared_target_submodule = mount_kind == 0;
    if !shared_target_submodule && !tail.is_empty() {
        let shared_root =
            rust_submodule_root_components(root_rel_path, root_package, root_crate_root);
        if shared_root != root_crate_root
            && let Some((source_package, source_crate_root)) = source_naming()?
        {
            let source_package = source_package.as_ref();
            shared_target_submodule = source_crate_root.as_ref() == shared_root
                && source_package.len() == shared_root.len() + tail.len()
                && source_package[..shared_root.len()] == *shared_root
                && source_package[shared_root.len()..] == *tail;
        }
    }
    Ok(rust_container_placement_prefixes(
        root_rel_path,
        root_package,
        root_crate_root,
        tail,
        shared_target_submodule,
    ))
}

/// A complete reconciliation can still leave a file's placement open.
#[doc(hidden)]
pub enum RustFilePlacementRead {
    Complete(Arc<Vec<RustDeclarationPlacement>>),
    Gap,
}

/// Duplicate routes and undecided activations retain the affected file paths
/// as activation -1 rows. An unplaced route with a known path keeps that path
/// on the gap itself. An absent target has no file to attribute.
/// No row means the selected revision was not reconciled.
pub(in crate::analyzer::store) fn placements_for_file(
    conn: &Connection,
    file: &Path,
) -> Result<Option<RustFilePlacementRead>> {
    placements_for_file_with_overlay(conn, file, None)
}

pub(in crate::analyzer::store) fn placements_for_file_with_overlay(
    conn: &Connection,
    file: &Path,
    overlay: Option<&RustOverlayPlacementDelta>,
) -> Result<Option<RustFilePlacementRead>> {
    if !super::super::rust_placement_summaries_known(conn)? {
        return Ok(None);
    }
    let path = stable_path(file);
    if overlay.is_some_and(|delta| delta.has_invalidated_file(&path)) {
        return Ok(Some(RustFilePlacementRead::Gap));
    }
    let mut statement = conn.prepare_cached(FILE_PLACEMENTS_SQL)?;
    let mut rows = statement.query(params![
        path,
        derivation_identity().as_slice(),
        brokk_bifrost_rust::cargo_routes::rust_case_fold_key(&path),
    ])?;
    let Some(mut row) = rows.next()? else {
        return Ok(None);
    };
    let explicit_gap: bool = row.get(5)?;
    if explicit_gap {
        return Ok(Some(RustFilePlacementRead::Gap));
    }
    let mut placements = Vec::new();
    loop {
        let Some(crate_key) = row.get::<_, Option<Vec<u8>>>(0)? else {
            break;
        };
        let crate_name: String = row.get(1)?;
        let container: String = row.get(2)?;
        let mount_kind: u8 = row.get(3)?;
        let components = parse_symbol_path(Language::Rust, &container);
        assert_eq!(components.first().map(String::as_str), Some("crate"));
        let tail = &components[1..];
        let root_rel_path: Option<String> = row.get(6)?;
        let root_package_json: Option<String> = row.get(7)?;
        let root_crate_root_json: Option<String> = row.get(8)?;
        let source_package_json: Option<String> = row.get(9)?;
        let source_crate_root_json: Option<String> = row.get(10)?;
        let (module_components, crate_root_components) =
            match (root_rel_path, root_package_json, root_crate_root_json) {
                (Some(root_rel_path), Some(root_package_json), Some(root_crate_root_json)) => {
                    let root_package = parse_naming_components(&root_package_json)?;
                    let root_crate_root = parse_naming_components(&root_crate_root_json)?;
                    placement_name_components(
                        Path::new(&root_rel_path),
                        &root_package,
                        &root_crate_root,
                        tail,
                        mount_kind,
                        || -> Result<Option<(Vec<String>, Vec<String>)>> {
                            let (Some(source_package_json), Some(source_crate_root_json)) =
                                (source_package_json, source_crate_root_json)
                            else {
                                return Ok(None);
                            };
                            Ok(Some((
                                parse_naming_components(&source_package_json)?,
                                parse_naming_components(&source_crate_root_json)?,
                            )))
                        },
                    )?
                }
                _ if row.get::<_, String>(11)? == "detached" => {
                    let fallback = std::slice::from_ref(&crate_name);
                    rust_container_placement_prefixes(
                        Path::new(""),
                        fallback,
                        fallback,
                        tail,
                        mount_kind == 0,
                    )
                }
                _ => return Ok(Some(RustFilePlacementRead::Gap)),
            };
        let placement = RustDeclarationPlacement {
            crate_key: crate_key_from_row(crate_key)?,
            container: container.into(),
            mount_kind,
            topology: row.get(4)?,
            module: FqName::from_package_components(&module_components),
            crate_root: FqName::from_package_components(&crate_root_components),
        };
        placements.push(placement);
        let Some(next) = rows.next()? else { break };
        row = next;
    }
    placements.dedup();
    // Explicit path gaps and overlay invalidation yield Gap; otherwise return
    // Complete, even empty. Complete([])
    // does not prove an unmounted file: ownership/absence checks use
    // rust_placement_inputs_known and broad_complete in rust_crates.rs
    // (rust_resolution_unit_summary_contexts).
    if let Some(delta) = overlay {
        let topologies: Vec<i64> = placements.iter().map(|p| p.topology).collect();
        if delta.invalidates_placement_for_topologies(&path, &topologies) {
            return Ok(Some(RustFilePlacementRead::Gap));
        }
    }
    Ok(Some(RustFilePlacementRead::Complete(Arc::new(placements))))
}

pub(in crate::analyzer::store) struct SelectedTopologyRoot {
    pub(in crate::analyzer::store) summary_id: i64,
    pub(in crate::analyzer::store) root_package: Vec<String>,
    pub(in crate::analyzer::store) root_crate_root: Vec<String>,
    pub(in crate::analyzer::store) shared_submodule_root: Option<Vec<String>>,
}

impl SelectedTopologyRoot {
    pub(in crate::analyzer::store) fn submodule_prefixes(&self) -> impl Iterator<Item = &[String]> {
        std::iter::once(self.root_crate_root.as_slice())
            .chain(self.shared_submodule_root.as_deref())
    }
}

/// Selected Rust Cargo roots indexed by their leading package segment so
/// batches and qualified-name seeks decode topology roots once and inspect only
/// roots whose prefix can match the queried name.
pub(in crate::analyzer::store) struct SelectedTopologyRootIndex {
    roots: Vec<SelectedTopologyRoot>,
    by_root_first: crate::hash::HashMap<String, Vec<usize>>,
    empty_root_packages: Vec<usize>,
    by_submodule_first: crate::hash::HashMap<String, Vec<usize>>,
    empty_submodule_roots: Vec<usize>,
}

impl SelectedTopologyRootIndex {
    fn from_roots(roots: Vec<SelectedTopologyRoot>) -> Self {
        let mut by_root_first: crate::hash::HashMap<String, Vec<usize>> = Default::default();
        let mut empty_root_packages = Vec::new();
        let mut by_submodule_first: crate::hash::HashMap<String, Vec<usize>> = Default::default();
        let mut empty_submodule_roots = Vec::new();
        for (index, root) in roots.iter().enumerate() {
            match root.root_package.first() {
                Some(first) => by_root_first.entry(first.clone()).or_default().push(index),
                None => empty_root_packages.push(index),
            }
            let mut seen_empty = false;
            let mut seen_first: Option<&str> = None;
            for prefix in root.submodule_prefixes() {
                match prefix.first() {
                    Some(first) if seen_first != Some(first.as_str()) => {
                        seen_first = Some(first.as_str());
                        by_submodule_first
                            .entry(first.clone())
                            .or_default()
                            .push(index);
                    }
                    Some(_) => {}
                    None if !seen_empty => {
                        seen_empty = true;
                        empty_submodule_roots.push(index);
                    }
                    None => {}
                }
            }
        }
        Self {
            roots,
            by_root_first,
            empty_root_packages,
            by_submodule_first,
            empty_submodule_roots,
        }
    }

    pub(in crate::analyzer::store) fn root_package_candidates(
        &self,
        first_segment: Option<&str>,
    ) -> impl Iterator<Item = &SelectedTopologyRoot> {
        let matched = first_segment
            .and_then(|segment| self.by_root_first.get(segment))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        self.empty_root_packages
            .iter()
            .chain(matched.iter())
            .map(|&index| &self.roots[index])
    }

    pub(in crate::analyzer::store) fn submodule_root_candidates(
        &self,
        first_segment: Option<&str>,
    ) -> impl Iterator<Item = &SelectedTopologyRoot> {
        let matched = first_segment
            .and_then(|segment| self.by_submodule_first.get(segment))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        self.empty_submodule_roots
            .iter()
            .chain(matched.iter())
            .map(|&index| &self.roots[index])
    }
}

pub(in crate::analyzer::store) fn selected_topology_roots(
    conn: &Connection,
) -> Result<Option<SelectedTopologyRootIndex>> {
    let Some(snapshot) = super::super::selected_rust_snapshot(conn)? else {
        return Ok(None);
    };
    if super::super::rust_roster_state(conn, &snapshot)?
        == super::super::RustRosterState::Unpublished
    {
        return Ok(None);
    }
    let mut statement = conn.prepare_cached(SELECTED_TOPOLOGY_ROOTS_SQL)?;
    let mut rows = statement.query([derivation_identity().as_slice()])?;
    let Some(mut row) = rows.next()? else {
        return Ok(None);
    };
    let mut roots = Vec::new();
    loop {
        let Some(summary_id) = row.get::<_, Option<i64>>(0)? else {
            break;
        };
        let crate_name: String = row.get(1)?;
        let root_rel_path: Option<String> = row.get(2)?;
        let root_package_json: Option<String> = row.get(3)?;
        let root_crate_root_json: Option<String> = row.get(4)?;
        let (root_package, root_crate_root, shared_submodule_root) =
            match (root_rel_path, root_package_json, root_crate_root_json) {
                (Some(root_rel_path), Some(root_package_json), Some(root_crate_root_json)) => {
                    let root_package = parse_naming_components(&root_package_json)?;
                    let root_crate_root = parse_naming_components(&root_crate_root_json)?;
                    let shared = rust_submodule_root_components(
                        Path::new(&root_rel_path),
                        &root_package,
                        &root_crate_root,
                    );
                    let shared_submodule_root =
                        (shared != root_crate_root.as_slice()).then(|| shared.to_vec());
                    (root_package, root_crate_root, shared_submodule_root)
                }
                _ => (vec![crate_name.clone()], vec![crate_name], None),
            };
        roots.push(SelectedTopologyRoot {
            summary_id,
            root_package,
            root_crate_root,
            shared_submodule_root,
        });
        let Some(next) = rows.next()? else { break };
        row = next;
    }
    Ok(Some(SelectedTopologyRootIndex::from_roots(roots)))
}

/// The files, completeness and observation of one structured name seek.
#[doc(hidden)]
pub struct RustNamedMounts {
    pub paths: Vec<String>,
    pub complete: bool,
    pub ancestor_anchor_unavailable: bool,
    pub observation: ReadKey,
}

/// Each prefix can name a container. A proper prefix leaves the source-local
/// declaration tail. A full prefix can itself own the members being queried.
pub(in crate::analyzer::store) fn mounts_for_name_with_overlay(
    conn: &Connection,
    name: &FqName,
    overlay: Option<&RustOverlayPlacementDelta>,
) -> Result<RustNamedMounts> {
    let Some(roots) = selected_topology_roots(conn)? else {
        return Err(StoreError::stale_resolution("rust_placement_unpublished"));
    };
    mounts_for_name_with_roots_with_overlay(conn, &roots, name, overlay)
}

pub(in crate::analyzer::store) fn mounts_for_name_with_roots_with_overlay(
    conn: &Connection,
    roots: &SelectedTopologyRootIndex,
    name: &FqName,
    overlay: Option<&RustOverlayPlacementDelta>,
) -> Result<RustNamedMounts> {
    let segments: Vec<&str> = name.resolved_segments().map(|(text, _)| text).collect();
    if segments.is_empty() {
        let mut digest = CanonicalHasher::new(b"bifrost-rust-named-declaration-placements:v1");
        digest.field("ancestor_anchor_unavailable", &[0u8]);
        let observation = ReadKey::lookup(
            LookupKind::RustDeclarationPlacements,
            LookupQuestion::Name {
                language: Some(Language::Rust),
                name: String::new().into(),
            },
            StableDigest::from_array(digest.finish()),
        );
        return Ok(RustNamedMounts {
            paths: Vec::new(),
            complete: true,
            ancestor_anchor_unavailable: false,
            observation,
        });
    }
    let first = segments.first().copied();
    let mut mount_pairs: Vec<(i64, String)> = Vec::new();
    let mut gap_pairs: Vec<(i64, String)> = Vec::new();
    let mut matched_root_topologies = crate::hash::HashSet::default();
    for root in roots.root_package_candidates(first) {
        let matches_root_package = segments.len() >= root.root_package.len()
            && segments[..root.root_package.len()]
                .iter()
                .zip(&root.root_package)
                .all(|(left, right)| *left == right.as_str());
        if matches_root_package {
            matched_root_topologies.insert(root.summary_id);
            mount_pairs.push((root.summary_id, "crate".to_owned()));
            gap_pairs.push((root.summary_id, "crate".to_owned()));
        }
    }
    for root in roots.submodule_root_candidates(first) {
        for submodule_root in root.submodule_prefixes() {
            let matches_submodule_root = segments.len() >= submodule_root.len()
                && segments[..submodule_root.len()]
                    .iter()
                    .zip(submodule_root)
                    .all(|(left, right)| *left == right.as_str());
            if matches_submodule_root {
                if !matched_root_topologies.contains(&root.summary_id) {
                    gap_pairs.push((root.summary_id, "crate".to_owned()));
                }
                let mut container = String::from("crate");
                for segment in &segments[submodule_root.len()..] {
                    container.push_str("::");
                    container.push_str(segment);
                    mount_pairs.push((root.summary_id, container.clone()));
                    gap_pairs.push((root.summary_id, container.clone()));
                }
            }
        }
    }

    let mut paths = Vec::new();
    let mut digest = CanonicalHasher::new(b"bifrost-rust-named-declaration-placements:v1");
    if !mount_pairs.is_empty() {
        let requested = serde_json::to_string(&mount_pairs).expect("mount pairs serialize");
        let mut statement = conn.prepare_cached(NAMED_MOUNTS_SQL)?;
        let mut rows = statement.query([requested])?;
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            digest.field("path", path.as_bytes());
            digest.field("crate", &row.get::<_, Vec<u8>>(1)?);
            digest.field("container", row.get::<_, String>(2)?.as_bytes());
            digest.field("source_kind", row.get::<_, String>(3)?.as_bytes());
            digest.field("placement", row.get::<_, String>(4)?.as_bytes());
            if paths.last() != Some(&path) {
                paths.push(path);
            }
        }
    }
    let mut complete = true;
    if !super::super::rust_placement_summaries_known(conn)? {
        complete = false;
        digest.field("roster_gap", &[1u8]);
    }
    if !gap_pairs.is_empty() {
        let requested = serde_json::to_string(&gap_pairs).expect("gap pairs serialize");
        let mut statement = conn.prepare_cached(NAMED_GAPS_SQL)?;
        let mut gaps = statement.query([requested])?;
        while let Some(row) = gaps.next()? {
            complete = false;
            digest.field("gap_crate", &row.get::<_, Vec<u8>>(0)?);
            digest.field("gap_subject", row.get::<_, String>(1)?.as_bytes());
            digest.field("gap_kind", row.get::<_, String>(2)?.as_bytes());
        }
    }
    if let Some(delta) = overlay {
        if delta.global_invalidated {
            complete = false;
            digest.field("overlay_global_gap", &[1u8]);
        }
        let mut overlay_containers: Vec<(i64, &str)> = gap_pairs
            .iter()
            .filter(|(summary_id, container)| delta.invalidates_container(*summary_id, container))
            .map(|(summary_id, container)| (*summary_id, container.as_str()))
            .collect();
        overlay_containers.sort();
        overlay_containers.dedup();
        for (summary_id, container) in overlay_containers {
            complete = false;
            digest.field("overlay_gap_topology", &summary_id.to_be_bytes());
            digest.field("overlay_gap_container", container.as_bytes());
        }
        for path in &paths {
            if delta.has_invalidated_file(path) {
                complete = false;
                digest.field("overlay_gap_file", path.as_bytes());
            }
        }
    }
    let ancestor_anchor_unavailable = match (name.parent(), name.resolved_segments().last()) {
        (Some(owner), Some((identifier, _))) => {
            super::super::relational_query::rust_owner_needs_ancestor_anchor_seek_with_roots(
                conn,
                roots,
                &RelationalName::stable(owner),
                &paths,
                Some(identifier),
            )?
        }
        _ => false,
    };
    digest.field(
        "ancestor_anchor_unavailable",
        &[u8::from(ancestor_anchor_unavailable)],
    );
    let observation = ReadKey::lookup(
        LookupKind::RustDeclarationPlacements,
        LookupQuestion::Name {
            language: Some(Language::Rust),
            name: name
                .display_native(Language::Rust, crate::analyzer::fq_name::segment_interner())
                .into(),
        },
        StableDigest::from_array(digest.finish()),
    );
    Ok(RustNamedMounts {
        paths,
        complete,
        ancestor_anchor_unavailable,
        observation,
    })
}

impl AnalyzerStore {
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "builds a request-local overlay placement delta against the selected revision"
    )]
    pub fn rust_declaration_placement_overlay(
        &self,
        snapshots: &WorkspaceSnapshots,
        sources: &[OverlayPlacementSource],
    ) -> Result<Option<Arc<RustOverlayPlacementDelta>>> {
        if sources.is_empty() {
            return Ok(None);
        }
        let conn = self.read_conn_for_workspace(snapshots)?;
        if !super::super::rust_placement_summaries_known(&conn)? {
            return Err(StoreError::stale_resolution("rust_placement_unpublished"));
        }
        overlay::build_rust_overlay_delta(&conn, sources)
    }

    #[doc(hidden)]
    pub fn rust_declaration_placements(
        &self,
        snapshots: &WorkspaceSnapshots,
        file: &Path,
    ) -> Result<Option<RustFilePlacementRead>> {
        self.rust_declaration_placements_with_overlay(snapshots, file, None)
    }

    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "the declaration reader records its placement observation in the analyzer's request ledger"
    )]
    pub fn rust_declaration_placements_with_overlay(
        &self,
        snapshots: &WorkspaceSnapshots,
        file: &Path,
        overlay: Option<&RustOverlayPlacementDelta>,
    ) -> Result<Option<RustFilePlacementRead>> {
        #[cfg(any(test, feature = "test-support"))]
        if self
            .rust_file_placement_read_failure
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::new(
                "injected transient Rust file placement read failure",
            ));
        }
        let conn = self.read_conn_for_workspace(snapshots)?;
        placements_for_file_with_overlay(&conn, file, overlay)
    }

    #[doc(hidden)]
    pub fn rust_declaration_mounts_for_name(
        &self,
        snapshots: &WorkspaceSnapshots,
        name: &FqName,
    ) -> Result<Option<RustNamedMounts>> {
        self.rust_declaration_mounts_for_name_with_overlay(snapshots, name, None)
    }

    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "the declaration reader records its placement observation in the analyzer's request ledger"
    )]
    pub fn rust_declaration_mounts_for_name_with_overlay(
        &self,
        snapshots: &WorkspaceSnapshots,
        name: &FqName,
        overlay: Option<&RustOverlayPlacementDelta>,
    ) -> Result<Option<RustNamedMounts>> {
        self.consume_rust_placement_mount_read_failure()?;
        let conn = self.read_conn_for_workspace(snapshots)?;
        match mounts_for_name_with_overlay(&conn, name, overlay) {
            Err(error) if error.is_stale_resolution() => Ok(None),
            answer => answer.map(Some),
        }
    }

    /// Consume the one-shot mount-read failure injection on every mount-read
    /// entry, including the indexed path, so a test-injected failure is never
    /// left armed for an unrelated read.
    fn consume_rust_placement_mount_read_failure(&self) -> Result<()> {
        #[cfg(any(test, feature = "test-support"))]
        if self
            .rust_placement_mount_read_failure
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::new(
                "injected transient Rust placement mount read failure",
            ));
        }
        Ok(())
    }
}

fn concrete_placement_store(store: Option<&dyn std::any::Any>) -> Result<&AnalyzerStore> {
    store
        .and_then(|store| store.downcast_ref::<AnalyzerStore>())
        .ok_or_else(|| {
            StoreError::corrupt(
                "rust declaration placement provider requires concrete AnalyzerStore",
            )
        })
}
#[cfg(test)]
mod foreign_store_tests {
    use super::*;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15556: foreign store implementations must fail cleanly at the declaration placement boundary"
    )]
    fn declaration_placement_foreign_store_returns_error() {
        struct ForeignStore;
        assert!(concrete_placement_store(None).is_err());
        assert!(concrete_placement_store(Some(&ForeignStore)).is_err());
    }
}
