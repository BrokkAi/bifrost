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
};
use super::super::{
    AnalyzerStore, HydratedMountedCandidateRow, Result, StoreError, StoreLanguageAdapter,
    WorkspaceSnapshots, persisted_unit_fq,
};
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::semantic::read_ledger::{LookupKind, LookupQuestion, ReadKey};
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use super::{CrateKey, crate_key_from_row, derivation_identity, stable_path};

#[path = "rust_declaration_placements_overlay.rs"]
mod overlay;

pub use overlay::RustOverlayPlacementDelta;
pub(in crate::analyzer::store) use overlay::build_rust_overlay_delta_from_selection;

/// A crate key distinguishes targets whose placements render alike.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RustDeclarationPlacement {
    pub crate_key: CrateKey,
    pub(in crate::analyzer::store) topology: i64,
    container: Arc<str>,
    mount_kind: u8,
    pub module: FqName,
    pub crate_root: FqName,
}

impl RustDeclarationPlacement {
    #[doc(hidden)]
    pub fn package_prefix(&self, anchor: PackageAnchor) -> FqName {
        match anchor {
            PackageAnchor::CrateRoot => self.crate_root.clone(),
            PackageAnchor::OwnModule { pop } => self
                .module
                .prefix(self.module.len().saturating_sub(usize::from(pop))),
        }
    }

    pub(in crate::analyzer::store) fn container(&self) -> &str {
        &self.container
    }
}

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

fn downcast_rust_overlay(
    overlay: Option<&dyn DeclarationPlacementOverlay>,
) -> Option<&RustOverlayPlacementDelta> {
    overlay.and_then(|overlay| overlay.as_any().downcast_ref::<RustOverlayPlacementDelta>())
}

impl DeclarationPlacementProvider for RustDeclarationPlacementProvider {
    fn snapshot_key(&self) -> &'static str {
        "rust"
    }

    fn unpublished_reason(&self) -> &'static str {
        "rust_placement_unpublished"
    }

    fn build_overlay(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        sources: &[OverlayPlacementSource],
    ) -> Result<Option<Arc<dyn DeclarationPlacementOverlay>>> {
        Ok(store
            .rust_declaration_placement_overlay(snapshots, sources)?
            .map(|delta| delta as Arc<dyn DeclarationPlacementOverlay>))
    }

    fn placements_for_file_with_overlay(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        rel_path: &Path,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<Option<FileDeclarationPlacementRead>> {
        let overlay = downcast_rust_overlay(overlay);
        Ok(store
            .rust_declaration_placements_with_overlay(snapshots, rel_path, overlay)?
            .map(|read| match read {
                RustFilePlacementRead::Complete(placements) => {
                    FileDeclarationPlacementRead::Complete(Arc::new(RustFileDeclarationPlacements(
                        placements,
                    )))
                }
                RustFilePlacementRead::Gap => FileDeclarationPlacementRead::Gap {
                    reason: "rust_placement_gap",
                },
            }))
    }

    fn mounts_for_name_with_overlay(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        name: &FqName,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<Option<NamedDeclarationMounts>> {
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
                ancestor_anchor_reason: "rust_ancestor_anchor_placement_unavailable",
            }))
    }

    fn replay_member_ancestor_placement_with_overlay(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        owner: &RelationalName,
        identifier: Option<&str>,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<StableDigest> {
        let overlay = downcast_rust_overlay(overlay);
        store.replay_rust_member_ancestor_placement_with_overlay(
            snapshots, owner, identifier, overlay,
        )
    }

    fn mounted_identifier_rows(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        paths: &[String],
        identifier: &str,
    ) -> Result<Vec<HydratedMountedCandidateRow>> {
        store.rust_mounted_identifier_rows(snapshots, paths, identifier)
    }

    fn same_placement(&self, left: &CodeUnit, right: &CodeUnit) -> bool {
        left.at_same_rust_placement(right)
    }
}

// The latest marker does not certify a skipped or failed earlier revision
// (#14741). Use #13926 P2a's exact per-revision receipt when it lands.
const FILE_PLACEMENTS_SQL: &str = "
WITH publication AS MATERIALIZED (
    SELECT 1 FROM selected_workspace_revisions AS selected
    JOIN main.rust_crate_reconciliations AS reconciled
      ON reconciled.workspace_id = selected.workspace_id
     AND reconciled.generation = selected.generation
    WHERE selected.lang = 'rust' AND reconciled.revision = selected.revision
      AND reconciled.derivation_identity = ?2
), sources AS (
    SELECT source.topology_id, target.crate_key, source.container_path,
           source.source_kind, container.placement
    FROM main.rust_crate_container_sources AS source INDEXED BY rust_crate_containers_rel_path
    CROSS JOIN selected_rust_crates AS target ON target.topology_id = source.topology_id
    CROSS JOIN selected_workspace_file_versions AS file
      ON file.workspace_id = target.workspace_id AND file.generation = target.generation
     AND file.lang = 'rust' AND file.rel_path = source.rel_path
    CROSS JOIN main.rust_crate_containers AS container
      ON container.topology_id = source.topology_id AND container.container_path = source.container_path
    WHERE source.rel_path = ?1
      AND container.kind = 'module' AND source.scope_ordinal = 0
), placements AS (
    SELECT source.crate_key, target.crate_name, source.container_path, source.topology_id,
           CASE WHEN source.source_kind = 'include' THEN 1
                WHEN source.placement = 'path_attribute' THEN 2
                ELSE 0 END AS mount_kind,
           root.rel_path AS root_rel_path,
           json(root_naming.package_components) AS root_package_json,
           json(root_naming.root_components) AS root_crate_root_json,
           json(source_naming.package_components) AS source_package_json,
           json(source_naming.root_components) AS source_crate_root_json
    FROM sources AS source
    CROSS JOIN main.rust_crate_topologies AS target USING (topology_id)
    LEFT JOIN main.rust_crate_container_sources AS root
      ON root.topology_id = source.topology_id
     AND root.container_path = 'crate'
     AND root.source_kind = 'declared'
     AND root.scope_ordinal = 0
    LEFT JOIN main.rust_crate_file_naming AS root_naming
      ON root_naming.topology_id = root.topology_id
     AND root_naming.rel_path = root.rel_path
    LEFT JOIN main.rust_crate_file_naming AS source_naming
      ON source_naming.topology_id = source.topology_id
     AND source_naming.rel_path = ?1
    WHERE target.target_kind <> 'detached' OR source.source_kind = 'include'
       OR source.placement = 'path_attribute'
)
SELECT crate_key, crate_name, container_path, mount_kind, topology_id,
       EXISTS (
           SELECT 1
           FROM main.rust_crate_inactive_placements AS candidate
                INDEXED BY rust_crate_inactive_placements_path
           CROSS JOIN selected_rust_crates AS selected USING (topology_id)
           WHERE candidate.rel_path = ?1 AND candidate.scope_ordinal = 0
             AND candidate.activation = -1
           UNION ALL
           SELECT 1
           FROM main.rust_crate_path_probes AS probe
           CROSS JOIN selected_rust_crates AS selected USING (topology_id)
           CROSS JOIN main.rust_crate_gaps AS gap USING (topology_id)
           WHERE probe.probe_key = ?3 AND gap.gap_kind = 'unplaced_module'
             AND gap.detail ->> 'path' = ?1
       ) AS placement_gap,
       root_rel_path, root_package_json, root_crate_root_json,
       source_package_json, source_crate_root_json
FROM publication LEFT JOIN placements ON true
ORDER BY crate_key, container_path, mount_kind";

// Combines the exact-publication check with the selected workspace's crate
// root naming records so named seeks match every target kind (lib, bin,
// tests/benches/examples, build, detached) with the same root prefixes as
// `FILE_PLACEMENTS_SQL`.
const SELECTED_TOPOLOGY_ROOTS_SQL: &str = "
WITH publication AS MATERIALIZED (
    SELECT 1 FROM selected_workspace_revisions AS selected
    JOIN main.rust_crate_reconciliations AS reconciled
      ON reconciled.workspace_id = selected.workspace_id
     AND reconciled.generation = selected.generation
    WHERE selected.lang = 'rust' AND reconciled.revision = selected.revision
      AND reconciled.derivation_identity = ?1
), roots AS (
    SELECT selected.topology_id, selected.crate_name,
           root.rel_path AS root_rel_path,
           json(root_naming.package_components) AS root_package_json,
           json(root_naming.root_components) AS root_crate_root_json
    FROM selected_rust_crates AS selected
    LEFT JOIN main.rust_crate_container_sources AS root
      ON root.topology_id = selected.topology_id
     AND root.container_path = 'crate'
     AND root.source_kind = 'declared'
     AND root.scope_ordinal = 0
    LEFT JOIN main.rust_crate_file_naming AS root_naming
      ON root_naming.topology_id = root.topology_id
     AND root_naming.rel_path = root.rel_path
)
SELECT roots.topology_id, roots.crate_name, roots.root_rel_path,
       roots.root_package_json, roots.root_crate_root_json
FROM publication LEFT JOIN roots ON true
ORDER BY roots.topology_id";

const NAMED_MOUNTS_SQL: &str = "
SELECT DISTINCT source.rel_path, selected.crate_key, container.container_path,
       source.source_kind, container.placement
FROM json_each(?1) AS requested
CROSS JOIN selected_rust_crates AS selected
    ON selected.topology_id = CAST(requested.value ->> '$[0]' AS INTEGER)
CROSS JOIN main.rust_crate_containers AS container
    ON container.topology_id = selected.topology_id
   AND container.container_path = requested.value ->> '$[1]'
CROSS JOIN main.rust_crate_container_sources AS source
    ON source.topology_id = container.topology_id
   AND source.container_path = container.container_path
CROSS JOIN selected_workspace_file_versions AS file
    ON file.workspace_id = selected.workspace_id
   AND file.generation = selected.generation
   AND file.lang = 'rust'
   AND file.rel_path = source.rel_path
WHERE container.kind = 'module' AND source.scope_ordinal = 0
  AND (selected.target_kind <> 'detached' OR source.source_kind = 'include'
       OR container.placement = 'path_attribute')
ORDER BY source.rel_path, selected.crate_key, container.container_path,
         source.source_kind, container.placement";

const NAMED_GAPS_SQL: &str = "
SELECT DISTINCT selected.crate_key, gap.subject, gap.gap_kind
FROM json_each(?1) AS requested
CROSS JOIN selected_rust_crates AS selected
    ON selected.topology_id = CAST(requested.value ->> '$[0]' AS INTEGER)
CROSS JOIN main.rust_crate_gaps AS gap
    ON gap.topology_id = selected.topology_id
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
ORDER BY selected.crate_key, gap.subject, gap.gap_kind";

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
    serde_json::from_str(raw).map_err(|error| {
        StoreError::corrupt(format!("invalid rust_crate_file_naming JSON: {error}"))
    })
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
    if row.get(5)? {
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
                    let mut shared_target_submodule = mount_kind == 0;
                    if !shared_target_submodule
                        && !tail.is_empty()
                        && let (Some(source_package_json), Some(source_crate_root_json)) =
                            (source_package_json, source_crate_root_json)
                    {
                        let shared_root = rust_submodule_root_components(
                            Path::new(&root_rel_path),
                            &root_package,
                            &root_crate_root,
                        );
                        if shared_root != root_crate_root.as_slice() {
                            let source_package = parse_naming_components(&source_package_json)?;
                            let source_crate_root =
                                parse_naming_components(&source_crate_root_json)?;
                            shared_target_submodule = source_crate_root.as_slice() == shared_root
                                && source_package.len() == shared_root.len() + tail.len()
                                && source_package[..shared_root.len()] == *shared_root
                                && source_package[shared_root.len()..] == *tail;
                        }
                    }
                    rust_container_placement_prefixes(
                        Path::new(&root_rel_path),
                        &root_package,
                        &root_crate_root,
                        tail,
                        shared_target_submodule,
                    )
                }
                _ => {
                    let fallback = std::slice::from_ref(&crate_name);
                    rust_container_placement_prefixes(
                        Path::new(""),
                        fallback,
                        fallback,
                        tail,
                        mount_kind == 0,
                    )
                }
            };
        placements.push(RustDeclarationPlacement {
            crate_key: crate_key_from_row(crate_key)?,
            container: container.into(),
            mount_kind,
            topology: row.get(4)?,
            module: FqName::from_package_components(&module_components),
            crate_root: FqName::from_package_components(&crate_root_components),
        });
        let Some(next) = rows.next()? else { break };
        row = next;
    }
    placements.dedup();
    if let Some(delta) = overlay {
        let topologies: Vec<i64> = placements.iter().map(|p| p.topology).collect();
        if delta.invalidates_placement_for_topologies(&path, &topologies) {
            return Ok(Some(RustFilePlacementRead::Gap));
        }
    }
    Ok(Some(RustFilePlacementRead::Complete(Arc::new(placements))))
}

pub(in crate::analyzer::store) struct SelectedTopologyRoot {
    pub(in crate::analyzer::store) topology_id: i64,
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
    let mut statement = conn.prepare_cached(SELECTED_TOPOLOGY_ROOTS_SQL)?;
    let mut rows = statement.query([derivation_identity().as_slice()])?;
    let Some(mut row) = rows.next()? else {
        return Ok(None);
    };
    let mut roots = Vec::new();
    loop {
        let Some(topology_id) = row.get::<_, Option<i64>>(0)? else {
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
            topology_id,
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
            matched_root_topologies.insert(root.topology_id);
            mount_pairs.push((root.topology_id, "crate".to_owned()));
            gap_pairs.push((root.topology_id, "crate".to_owned()));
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
                if !matched_root_topologies.contains(&root.topology_id) {
                    gap_pairs.push((root.topology_id, "crate".to_owned()));
                }
                let mut container = String::from("crate");
                for segment in &segments[submodule_root.len()..] {
                    container.push_str("::");
                    container.push_str(segment);
                    mount_pairs.push((root.topology_id, container.clone()));
                    gap_pairs.push((root.topology_id, container.clone()));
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
            .filter(|(topology_id, container)| delta.invalidates_container(*topology_id, container))
            .map(|(topology_id, container)| (*topology_id, container.as_str()))
            .collect();
        overlay_containers.sort();
        overlay_containers.dedup();
        for (topology_id, container) in overlay_containers {
            complete = false;
            digest.field("overlay_gap_topology", &topology_id.to_be_bytes());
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
        #[cfg(any(test, feature = "test-support"))]
        if self
            .rust_placement_mount_read_failure
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::new(
                "injected transient Rust placement mount read failure",
            ));
        }
        let conn = self.read_conn_for_workspace(snapshots)?;
        match mounts_for_name_with_overlay(&conn, name, overlay) {
            Err(error) if error.is_stale_resolution() => Ok(None),
            answer => answer.map(Some),
        }
    }
}
