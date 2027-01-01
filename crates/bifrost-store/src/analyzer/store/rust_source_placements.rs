//! Rust file placements derived from source facts and Cargo configuration.
//!
//! The index runs the per-crate module walk for every Cargo target of the
//! selected Rust revision and folds the rows into, for each file, the crate
//! targets that mount it and under which module path. It reads no published
//! unit summary and no resolution or surface table, so it answers before Rust
//! resolution is prepared. A file's answer has the type and meaning of the
//! published reader's (`declaration_placements::placements_for_file`).
//!
//! Crate reconciliation also walks each file no Cargo target compiles as a
//! detached root, and decides which of them are roots from each other's walks.
//! The index does not select detached roots. It walks every such file and
//! leaves open what a detached root could decide: the placement of a file one
//! mounts by `#[path]` or `include!`, and the test scope of every file one
//! reaches.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, TryLockError};

use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::rust_facts::{RustCfgCondition, decode_rust_cfg_condition};
use brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path;
use brokk_bifrost_core::analyzer::{Language, PackageAnchor};
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetRegion, RetentionBudget, SelfCharged, SharedAllocation,
};
use brokk_bifrost_rust::cargo_config::RustCargoConfiguration;
use brokk_bifrost_rust::cargo_routes::{is_rust_listing_path, rust_case_fold_key};
use brokk_bifrost_rust::crate_naming::RustSelectedCargoNaming;
use brokk_bifrost_rust::selected_context::{
    RustCallerTargetKind, RustCrateTarget, merge_rust_configuration_atoms,
    rust_crate_targets_with_workspace_failures_and_check,
};
use git2::Oid;
use rusqlite::Connection;

use super::super::{AnalyzerStore, Result, StoreError, WorkspaceSnapshotId, WorkspaceSnapshots};
use super::declaration_placements::{
    RustDeclarationPlacement, RustFilePlacementRead, placement_name_components,
};
use super::{
    CargoWorkspaceCheck, ItemMacroDecision, ItemMacroDecisionKind, MODULE_WALK_ADMITTED_SCHEMA,
    SQL_SELECTED_WORKSPACE_FILE_VERSIONS_3, SelectedCargoInputs, WalkRow, active_placement_counts,
    crate_key, derivation, derivation_identity, detached_configuration_directory,
    discoverable_cargo_manifests, load_selected_cargo_inputs, stable_path,
    walk_source_facts_complete,
};

/// The placements of every Rust file of one selected revision, from the source
/// walk alone.
pub struct RustSourcePlacementIndex {
    /// Keyed by the workspace-relative path with forward slashes, the form
    /// `stable_path` gives and the published reader binds. A file no walk row
    /// names has no entry.
    files: HashMap<Box<str>, IndexedFile>,
    complete: bool,
    retained_bytes: usize,
    charge: AllocationCharge,
}

enum FilePlacements {
    Placed(Box<[RustDeclarationPlacement]>),
    Gap,
}

struct IndexedFile {
    placements: FilePlacements,
    /// A target that is not a Cargo test target reaches the file from its root
    /// through active module routes that carry no `#[cfg(test)]`.
    production: bool,
    /// Some target mounts the file under an active `cfg`.
    compiled: bool,
    /// A file no Cargo target compiles reaches the file through a module
    /// declaration or `include!` that is not proven inactive.
    unplaced_mount: bool,
}

/// Whether the builds that compile a file are test builds, from the source
/// walk of the Cargo targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustSourceFileTestScope {
    /// A non-test target reaches the file through routes without a test gate.
    /// Targets and routes the index does not know cannot remove that route.
    Production,
    /// Every target that compiles the file is a Cargo test target or reaches
    /// it only through a `#[cfg(test)]` module.
    TestOnly,
    /// Every placement of the file is under an inactive `cfg`.
    Inactive,
    /// A placement of the file is undecided, or a file no Cargo target
    /// compiles reaches it, so its builds are not known.
    Undecided,
    /// No Cargo target places the file.
    Unmounted,
    /// The index does not cover every target and mount, and what it covers
    /// proves no production route.
    Unknown,
}

impl RustSourcePlacementIndex {
    /// The placements of `file` (workspace-relative), as the published reader
    /// answers a reconciled revision: `Gap` when a target leaves the file's
    /// placement open, otherwise its placements ordered by crate key, module
    /// path and mount kind, empty when no Cargo target mounts it.
    ///
    /// `RustDeclarationPlacement::topology` is the published summary id. The
    /// index publishes nothing, so it is always 0 here.
    ///
    /// A file that a file no Cargo target compiles mounts by `#[path]` or
    /// `include!` is a `Gap`: reconciliation publishes its placement under a
    /// detached root, which the index does not select.
    ///
    /// The answer is the caller's own copy and shares no allocation with the
    /// index, so it can outlive the index without holding budgeted storage
    /// the index's charge has released.
    pub fn placements_for_file(&self, file: &Path) -> RustFilePlacementRead {
        match self
            .files
            .get(stable_path(file).as_str())
            .map(|file| &file.placements)
        {
            Some(FilePlacements::Gap) => RustFilePlacementRead::Gap,
            Some(FilePlacements::Placed(placements)) => RustFilePlacementRead::Complete(Arc::new(
                placements
                    .iter()
                    .map(|placement| RustDeclarationPlacement {
                        crate_key: placement.crate_key,
                        topology: placement.topology,
                        container: Arc::from(&*placement.container),
                        mount_kind: placement.mount_kind,
                        module: placement.module.clone(),
                        crate_root: placement.crate_root.clone(),
                    })
                    .collect(),
            )),
            None => RustFilePlacementRead::Complete(Arc::default()),
        }
    }

    /// Whether the builds that compile `file` (workspace-relative) are test
    /// builds. The rule is the Cargo route index's: production reachability is
    /// pushed down from the roots of the targets that are not Cargo test
    /// targets, a `#[cfg(test)]` module stops it, and a file is test code only
    /// on the positive evidence that a target compiles it and none reaches it
    /// that way.
    pub fn file_test_scope(&self, file: &Path) -> RustSourceFileTestScope {
        match self.files.get(stable_path(file).as_str()) {
            Some(file) if file.production => RustSourceFileTestScope::Production,
            Some(IndexedFile {
                placements: FilePlacements::Gap,
                ..
            }) => RustSourceFileTestScope::Undecided,
            // A detached root may or may not reach the file in production.
            Some(file) if file.unplaced_mount => RustSourceFileTestScope::Undecided,
            Some(file) if !file.compiled => RustSourceFileTestScope::Inactive,
            None if self.complete => RustSourceFileTestScope::Unmounted,
            Some(_) if self.complete => RustSourceFileTestScope::TestOnly,
            Some(_) | None => RustSourceFileTestScope::Unknown,
        }
    }

    /// Whether the index covers every Cargo target of the revision and every
    /// mount its walks could take, those of the files no Cargo target compiles
    /// included. It is false when a manifest, workspace or
    /// Cargo configuration was rejected, target discovery failed or left a
    /// target's inventory or features incomplete, a target-layout input or a
    /// target root was unavailable, the source listing certificate is missing
    /// or records a failure, a walk was cut by the depth cap or a mount cycle,
    /// or a walked file's source facts or a mount's candidate files are not
    /// established (see `walk_coverage_complete`). A placed or empty answer of
    /// an incomplete index can miss a mount, as `Complete([])` of the
    /// published reader can.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// The estimated heap bytes charged to the retention budget.
    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }
}

impl SelfCharged for RustSourcePlacementIndex {
    fn allocation_charge(&self) -> &AllocationCharge {
        &self.charge
    }
}

/// Workspace, generation and revision of the selected Rust snapshot, and the
/// crate derivation identity the walk belongs to.
type IndexKey = (String, (i64, i64), [u8; 32]);

/// How often a reader waiting for another reader's build looks at its
/// cancellation token.
const BUILD_WAIT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

/// The store's retained index: one entry, replaced when the selected Rust
/// revision or the derivation identity changes.
pub(in crate::analyzer::store) struct RustSourcePlacementMemo {
    region: BudgetRegion<IndexKey, SharedAllocation<RustSourcePlacementIndex>>,
    /// Held while building, so concurrent first readers walk once.
    building: Mutex<()>,
    #[cfg(any(test, feature = "test-support"))]
    builds: std::sync::atomic::AtomicUsize,
}

impl RustSourcePlacementMemo {
    pub(in crate::analyzer::store) fn new(budget: &RetentionBudget) -> Self {
        Self {
            region: budget.region("store.rust-source-placement-index", Some(1)),
            building: Mutex::new(()),
            #[cfg(any(test, feature = "test-support"))]
            builds: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl Drop for RustSourcePlacementMemo {
    fn drop(&mut self) {
        // The budget can outlive this store.
        self.region.invalidate_all();
    }
}

impl AnalyzerStore {
    /// The source walk placement index of the selected Rust revision, built on
    /// first use and retained under the retention budget until the revision or
    /// the crate derivation identity changes. Nothing is written to SQLite.
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "derives a revision-keyed retained index from source facts; the caller records its own placement observation"
    )]
    pub fn rust_source_placement_index(
        &self,
        snapshots: &WorkspaceSnapshots,
        cancellation: &crate::CancellationToken,
    ) -> Result<Arc<RustSourcePlacementIndex>> {
        let snapshot = snapshots.get("rust").ok_or_else(|| {
            StoreError::new("the Rust source placement index needs a selected Rust revision")
        })?;
        let key: IndexKey = (
            snapshot.workspace_id.as_str().to_owned(),
            (snapshot.generation.0, snapshot.revision),
            derivation_identity(),
        );
        let memo = &self.rust_source_placement_indexes;
        // A cancelled request stops here whether or not the index is retained.
        if cancellation.is_cancelled() {
            return Err(cancelled());
        }
        if let Some(retained) = memo.region.get(&key) {
            return Ok(Arc::clone(retained.arc()));
        }
        // Another reader's build can take seconds on a large workspace, so
        // the wait for it ends when this request is cancelled.
        let _building = loop {
            match memo.building.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) if cancellation.is_cancelled() => {
                    return Err(cancelled());
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(BUILD_WAIT_INTERVAL),
            }
        };
        if cancellation.is_cancelled() {
            return Err(cancelled());
        }
        if let Some(retained) = memo.region.get(&key) {
            return Ok(Arc::clone(retained.arc()));
        }
        let selected = self.read_conn_for_workspace(snapshots)?;
        // One read transaction pins the walks to one database snapshot and
        // rolls the walk's temporary schema back when it ends.
        let conn = selected.unchecked_transaction()?;
        #[cfg(any(test, feature = "test-support"))]
        memo.builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let index = Arc::new(build(self, &conn, snapshot, cancellation)?);
        // The last target's walk and the fold run after the build's own checks.
        if cancellation.is_cancelled() {
            return Err(cancelled());
        }
        drop(
            memo.region
                .insert(key, SharedAllocation::new(Arc::clone(&index))),
        );
        Ok(index)
    }

    /// How often this store started building the source walk placement index.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn rust_source_placement_index_builds(&self) -> usize {
        self.rust_source_placement_indexes
            .builds
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// The package and crate-root naming components of one selected file, as
/// publication records them in a summary's file naming.
type FileNaming = (Vec<String>, Vec<String>);

/// `None` is the naming authority's structured gap for the file.
fn file_naming(naming: &RustSelectedCargoNaming, rel_path: &str) -> Option<FileNaming> {
    let components = |anchor| {
        let name = naming.resolve_package_anchor(anchor, "", Path::new(rel_path))?;
        Some(
            name.resolved_segments()
                .map(|(segment, _)| segment.to_owned())
                .collect::<Vec<_>>(),
        )
    };
    Some((
        components(PackageAnchor::OwnModule { pop: 0 })?,
        components(PackageAnchor::CrateRoot)?,
    ))
}

#[derive(Default)]
struct FileFold {
    gap: bool,
    placements: Vec<RustDeclarationPlacement>,
    production: bool,
    compiled: bool,
    unplaced_mount: bool,
}

/// The module declarations that carry a bare `#[cfg(test)]`.
struct TestGates {
    /// Out-of-line declarations, by declaring blob and declaration start byte.
    mounts: HashSet<(i64, i64)>,
    /// Inline modules, by blob and module scope ordinal.
    scopes: HashSet<(i64, i64)>,
}

impl TestGates {
    fn load(conn: &Connection) -> Result<Self> {
        let pairs = |sql: &str| -> Result<HashSet<(i64, i64)>> {
            Ok(conn
                .prepare(sql)?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?)
        };
        Ok(Self {
            mounts: pairs(
                "SELECT module.blob_id, declaration.start_byte
                 FROM source_rust_module_declarations AS module
                 JOIN source_declarations AS declaration
                   ON declaration.blob_id = module.blob_id
                  AND declaration.declaration_id = module.declaration_id
                 WHERE module.test_gated <> 0 AND module.body_occurrence_id IS NULL",
            )?,
            scopes: pairs(
                "SELECT scope.blob_id, scope.ordinal
                 FROM source_rust_module_declarations AS module
                 JOIN source_rust_module_scopes AS scope
                   ON scope.blob_id = module.blob_id
                  AND scope.declaration_id = module.declaration_id
                 WHERE module.test_gated <> 0 AND module.body_occurrence_id IS NOT NULL",
            )?,
        })
    }
}

/// The test gates of one walk: the declared ones, and the byte ranges, by
/// blob, of the passthrough invocations whose macro adds a bare `#[cfg(test)]`
/// to each item it replays. The Cargo route index gates a module declared
/// inside such an invocation the same way.
struct WalkTestGates<'a> {
    declared: &'a TestGates,
    decorated: HashMap<i64, Vec<(i64, i64)>>,
}

impl<'a> WalkTestGates<'a> {
    fn load(
        conn: &Connection,
        declared: &'a TestGates,
        decisions: &[ItemMacroDecision],
    ) -> Result<Self> {
        let mut decorated: HashMap<i64, Vec<(i64, i64)>> = HashMap::new();
        for decision in decisions {
            if decision.kind != ItemMacroDecisionKind::Passthrough {
                continue;
            }
            let decoration =
                decode_rust_cfg_condition(&decision.decoration_cfg).ok_or_else(|| {
                    StoreError::corrupt(format!(
                        "rust item macro decoration is not a cfg encoding: {:?}",
                        decision.decoration_cfg
                    ))
                })?;
            if decoration != RustCfgCondition::Atom("test".to_owned()) {
                continue;
            }
            let mut statement = conn.prepare_cached(
                "SELECT invocation_start_byte, invocation_end_byte
                 FROM source_rust_item_macro_expansions
                 WHERE blob_id = ?1 AND invocation_occurrence_id = ?2",
            )?;
            let ranges = statement.query_map(
                [decision.blob_id, decision.invocation_occurrence_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            for range in ranges {
                decorated.entry(decision.blob_id).or_default().push(range?);
            }
        }
        Ok(Self {
            declared,
            decorated,
        })
    }

    /// Whether the declaration that creates `row`'s module carries the gate.
    /// An included file belongs to its host module and adds none.
    fn gates(&self, row: &WalkRow) -> bool {
        match row.placement.as_str() {
            "inline" => row
                .blob
                .is_some_and(|blob| self.declared.scopes.contains(&(blob, row.scope))),
            "mod_declaration" | "path_attribute" => row
                .mount_blob
                .zip(row.mount_start)
                .is_some_and(|(blob, start)| {
                    self.declared.mounts.contains(&(blob, start))
                        || self.decorated.get(&blob).is_some_and(|ranges| {
                            ranges
                                .iter()
                                .any(|(from, to)| *from <= start && start < *to)
                        })
                }),
            _ => false,
        }
    }
}

/// The module paths of one walk that a production build reaches: the crate
/// root unless the target is a Cargo test target, and each active module whose
/// declaring module is reached and whose declaration has no test gate.
fn production_modules<'a>(
    rows: &'a [WalkRow],
    counts: &HashMap<&str, usize>,
    gates: &WalkTestGates<'_>,
    production_root: bool,
) -> HashSet<&'a str> {
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    for row in rows {
        // An included file is part of its host module, not a module.
        if row.placement == "include" || !row.frontier || row.placement_gap(counts).is_some() {
            continue;
        }
        if let Some(parent) = &row.parent_path
            && !gates.gates(row)
        {
            children
                .entry(parent.as_str())
                .or_default()
                .push(&row.module_path);
        }
    }
    let mut production = HashSet::new();
    let mut pending = if production_root {
        vec!["crate"]
    } else {
        Vec::new()
    };
    while let Some(module) = pending.pop() {
        if production.insert(module) {
            pending.extend(children.get(module).into_iter().flatten().copied());
        }
    }
    production
}

fn fold_file<'a>(files: &'a mut HashMap<String, FileFold>, path: &str) -> &'a mut FileFold {
    files.entry(path.to_owned()).or_default()
}

fn cancelled() -> StoreError {
    StoreError::cancelled("Rust source placement index cancelled")
}

struct Discovery {
    /// The Cargo targets with an available root.
    targets: Vec<RustCrateTarget>,
    naming: RustSelectedCargoNaming,
    /// The selected Rust paths.
    paths: Vec<String>,
    /// The `cfg` atoms of a detached root, as the walk takes them.
    detached_cfg: String,
    complete: bool,
}

/// The Cargo targets of the selected revision, the naming authority of its
/// files, and whether discovery was complete.
fn discover_targets(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    cancellation: &crate::CancellationToken,
) -> Result<Discovery> {
    let mut check = || {
        if cancellation.is_cancelled() {
            Err("cancelled".to_owned())
        } else {
            Ok(())
        }
    };
    let discovery_error = |error: String| {
        if cancellation.is_cancelled() {
            cancelled()
        } else {
            StoreError::new(error)
        }
    };
    let SelectedCargoInputs {
        manifests,
        configuration_files: _,
        inventory_errors,
        manifest_versions: _,
        layout_unavailable,
        unavailable_configuration: _,
    } = load_selected_cargo_inputs(conn, snapshot)?;
    let paths = conn
        .prepare_cached(SQL_SELECTED_WORKSPACE_FILE_VERSIONS_3)?
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let naming = RustSelectedCargoNaming::from_selected_inputs(
        paths.iter().map(|(path, _)| PathBuf::from(path)),
        &manifests,
    )
    .map_err(StoreError::new)?;
    // The index is a retained product keyed by the revision, not a query read.
    let configuration = super::super::rust_acquired_cargo_config::configuration(
        conn,
        snapshot,
        &super::super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
    )?
    .unwrap_or_else(RustCargoConfiguration::unknown_acquired);
    let CargoWorkspaceCheck {
        failed_manifests: _,
        failures: workspace_failures,
        workspace,
    } = CargoWorkspaceCheck::new(&manifests, &inventory_errors, &configuration, &mut check)
        .map_err(discovery_error)?;
    let listing_failures = AnalyzerStore::rust_source_listing_failures_on(
        conn,
        snapshot,
        super::super::rust_source_listing_derivation_identity(),
    )?;
    let mut complete = inventory_errors.is_empty()
        && workspace_failures.failed_roots().is_empty()
        && layout_unavailable.is_empty()
        && listing_failures.is_some_and(|failures| failures.is_empty());
    let target_paths = paths
        .iter()
        .map(|(path, oid)| Ok((PathBuf::from(path), Oid::from_str(oid)?)))
        .collect::<Result<Vec<_>>>()?;
    let discoverable_manifests =
        discoverable_cargo_manifests(manifests, &workspace_failures, workspace.as_ref());
    let targets = match rust_crate_targets_with_workspace_failures_and_check(
        target_paths,
        discoverable_manifests,
        &configuration,
        &workspace_failures,
        &mut check,
    ) {
        Ok(targets) => targets,
        Err(_) if cancellation.is_cancelled() => return Err(cancelled()),
        Err(error) => {
            crate::profiling::note_with(|| {
                format!("rust_source_placements.target_inventory_error: {error}")
            });
            complete = false;
            Vec::new()
        }
    };
    // Reconciliation publishes no summary for a target whose root is
    // unavailable, so such a target contributes no placement. A target whose
    // inventory or features discovery could not establish may hide targets or
    // decide a `cfg` wrongly.
    let targets: Vec<_> = targets
        .into_iter()
        .filter(|target| {
            let available = target.root_unavailable.is_none();
            complete &= available
                && target.inventory_complete
                && target.features_complete
                && target.inventory_error.is_none();
            available
        })
        .collect();
    let detached_cfg = serde_json::to_string(&merge_rust_configuration_atoms(
        &configuration.cfg_atoms(&detached_configuration_directory()),
        &std::collections::BTreeSet::new(),
    ))
    .expect("cfg atoms serialize");
    Ok(Discovery {
        targets,
        naming,
        paths: paths.into_iter().map(|(path, _)| path).collect(),
        detached_cfg,
        complete,
    })
}

/// Whether one walk saw every mount it could take, as crate
/// reconciliation decides a unit's published facts: every walked file has
/// complete source facts, no row names a selected file without them, and every
/// file a mount could name is either walked or proven absent by the selected
/// Rust listing. `facts` remembers each blob's answer across targets.
fn walk_coverage_complete(
    conn: &Connection,
    rows: &[WalkRow],
    selected: &HashSet<&str>,
    folded: &HashSet<String>,
    facts: &mut HashMap<i64, bool>,
) -> Result<bool> {
    let mut complete = true;
    for row in rows {
        if let Some(blob) = row.blob {
            let published = match facts.get(&blob) {
                Some(published) => *published,
                None => {
                    let published = walk_source_facts_complete(conn, blob)?;
                    facts.insert(blob, published);
                    published
                }
            };
            // A parse-error or unpublished file can hide a mount of any file.
            complete &= published;
        } else if let Some(path) = &row.path {
            complete &= !selected.contains(path.as_str());
        } else {
            // An active mount without candidates names a path the workspace
            // cannot represent, and a candidate that is not a Rust listing
            // path, such as an included gen.inc, is outside the selection.
            complete &= row.activation == 0 || !row.path_candidates.is_empty();
            complete &= row
                .path_candidates
                .iter()
                .all(|candidate| is_rust_listing_path(Path::new(candidate)));
        }
        // A case-insensitive volume compiles a selected file that differs from
        // an untaken candidate only by case.
        complete &= row.path_candidates.iter().all(|candidate| {
            row.path.as_deref() == Some(candidate.as_str())
                || selected.contains(candidate.as_str())
                || !folded.contains(&rust_case_fold_key(candidate))
        });
    }
    Ok(complete)
}

/// Fold one target's walk into `files`. Returns whether the walk was cut by
/// the depth cap or a mount cycle.
fn fold_walk(
    rows: &[WalkRow],
    counts: &HashMap<&str, usize>,
    target: &RustCrateTarget,
    file_namings: &mut HashMap<String, Option<FileNaming>>,
    naming: &RustSelectedCargoNaming,
    gates: &WalkTestGates<'_>,
    files: &mut HashMap<String, FileFold>,
) -> bool {
    let crate_key = crate_key(target);
    let root = stable_path(&target.root_path);
    let root = root.as_str();
    let production = production_modules(
        rows,
        counts,
        gates,
        target.kind != RustCallerTargetKind::Test,
    );
    let mut cut = false;
    let mut root_placed = false;
    // Publication keeps one placement of a file per module path, the first in
    // walk order. Rows of one module path and file are adjacent.
    let mut last_placed: Option<(&str, &str)> = None;
    for row in rows {
        if row.depth_capped || row.cycle {
            cut = true;
            if let Some(path) = &row.path {
                fold_file(files, path).gap = true;
            }
        }
        match row.placement_gap(counts) {
            None if row.frontier => {
                let path = row.path.as_deref().expect("placed module has path");
                root_placed |= row.placement == "root";
                // A nonzero scope is an inline module of the file, not a
                // mount of the file itself.
                if row.scope != 0 {
                    continue;
                }
                let file = fold_file(files, path);
                file.compiled = true;
                // An included file's row carries its host module's path.
                file.production |= production.contains(row.module_path.as_str());
                if last_placed == Some((&row.module_path, path)) {
                    continue;
                }
                last_placed = Some((&row.module_path, path));
                for file in [root, path] {
                    file_namings
                        .entry(file.to_owned())
                        .or_insert_with(|| file_naming(naming, file));
                }
                let (Some((root_package, root_crate_root)), Some((package, source_crate_root))) =
                    (&file_namings[root], &file_namings[path])
                else {
                    // The placement cannot be named.
                    fold_file(files, path).gap = true;
                    continue;
                };
                let components = parse_symbol_path(Language::Rust, &row.module_path);
                assert_eq!(
                    components.first().map(String::as_str),
                    Some("crate"),
                    "a walked module path starts at the crate root: {}",
                    row.module_path
                );
                let mount_kind = match row.placement.as_str() {
                    "include" => 1,
                    "path_attribute" => 2,
                    _ => 0,
                };
                let Ok((module, crate_root)) = placement_name_components(
                    Path::new(root),
                    root_package,
                    root_crate_root,
                    &components[1..],
                    mount_kind,
                    || {
                        Ok::<_, Infallible>(Some((
                            package.as_slice(),
                            source_crate_root.as_slice(),
                        )))
                    },
                );
                fold_file(files, path)
                    .placements
                    .push(RustDeclarationPlacement {
                        crate_key,
                        container: row.module_path.as_str().into(),
                        mount_kind,
                        topology: 0,
                        module: FqName::from_package_components(&module),
                        crate_root: FqName::from_package_components(&crate_root),
                    });
            }
            None => {}
            Some("inactive_placement") => {
                // The file stays known, so it is told apart from an unmounted one.
                if row.scope == 0
                    && let Some(path) = &row.path
                {
                    fold_file(files, path);
                }
            }
            Some("unknown_activation" | "duplicate_placement") => {
                // An inline module that is undecided leaves its file placed.
                if row.scope == 0
                    && let Some(path) = &row.path
                {
                    fold_file(files, path).gap = true;
                }
            }
            Some("unplaced_module") => {
                if let Some(path) = &row.path {
                    fold_file(files, path).gap = true;
                }
            }
            Some(kind) => unreachable!("unknown walk placement gap {kind}"),
        }
    }
    if !root_placed {
        // The root file is not selected or has no source facts.
        fold_file(files, root).gap = true;
    }
    cut
}

/// Fold the walk of `root`, a file no Cargo target compiles, into `files`.
/// Every file the walk reaches may be compiled under a detached root, unless
/// the mount that reaches it is proven inactive. Returns whether the walk was
/// cut by the depth cap or a mount cycle.
fn fold_unplaced_walk(
    rows: &[WalkRow],
    counts: &HashMap<&str, usize>,
    root: &str,
    files: &mut HashMap<String, FileFold>,
) -> bool {
    let mut cut = false;
    for row in rows {
        cut |= row.depth_capped || row.cycle;
        let Some(path) = row.path.as_deref() else {
            continue;
        };
        // A nonzero scope is an inline module of a file the walk already names.
        if path == root || row.scope != 0 || row.placement_gap(counts) == Some("inactive_placement")
        {
            continue;
        }
        let file = fold_file(files, path);
        file.unplaced_mount = true;
        // Of a detached root's placements, publication keeps these two kinds.
        file.gap |= matches!(row.placement.as_str(), "path_attribute" | "include");
    }
    cut
}

fn build(
    store: &AnalyzerStore,
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    cancellation: &crate::CancellationToken,
) -> Result<RustSourcePlacementIndex> {
    let _timing = crate::profiling::scope("rust_source_placements.build");
    if cancellation.is_cancelled() {
        return Err(cancelled());
    }
    let Discovery {
        targets,
        naming,
        paths,
        detached_cfg,
        mut complete,
    } = discover_targets(conn, snapshot, cancellation)?;
    let selected: HashSet<&str> = paths.iter().map(String::as_str).collect();
    let folded: HashSet<String> = paths.iter().map(|path| rust_case_fold_key(path)).collect();
    let mut facts: HashMap<i64, bool> = HashMap::new();
    let gates = TestGates::load(conn)?;
    // The walk stages its macro decisions in a temporary table and reads the
    // declaration scope view for enum claims.
    conn.execute_batch(MODULE_WALK_ADMITTED_SCHEMA)?;
    conn.execute_batch(derivation::source_declaration_scopes_schema_sql())?;
    let mut files: HashMap<String, FileFold> = HashMap::new();
    let mut file_namings: HashMap<String, Option<FileNaming>> = HashMap::new();
    for target in &targets {
        if cancellation.is_cancelled() {
            return Err(cancelled());
        }
        let cfg = serde_json::to_string(&merge_rust_configuration_atoms(
            &target.cfg_atoms,
            &target.features,
        ))
        .expect("cfg atoms serialize");
        let root = stable_path(&target.root_path);
        let walk = store.walk_crate_modules_prepared_observing(conn, root, &cfg, |_| {})?;
        let counts = active_placement_counts(&walk.rows, &walk.enum_claims, &walk.rejected_paths);
        let cut = fold_walk(
            &walk.rows,
            &counts,
            target,
            &mut file_namings,
            &naming,
            &WalkTestGates::load(conn, &gates, &walk.gates)?,
            &mut files,
        );
        complete &=
            !cut && walk_coverage_complete(conn, &walk.rows, &selected, &folded, &mut facts)?;
    }
    let mut unplaced_walks = 0usize;
    for path in &paths {
        if !is_rust_listing_path(Path::new(path))
            || files.get(path).is_some_and(|file| file.compiled)
        {
            continue;
        }
        if cancellation.is_cancelled() {
            return Err(cancelled());
        }
        unplaced_walks += 1;
        let walk = store.walk_crate_modules_prepared_observing(
            conn,
            path.clone(),
            &detached_cfg,
            |_| {},
        )?;
        let counts = active_placement_counts(&walk.rows, &walk.enum_claims, &walk.rejected_paths);
        let cut = fold_unplaced_walk(&walk.rows, &counts, path, &mut files);
        // A mount this walk could not see can reach any file, as one a Cargo
        // target's walk could not see can.
        complete &=
            !cut && walk_coverage_complete(conn, &walk.rows, &selected, &folded, &mut facts)?;
    }
    let mut retained_bytes = std::mem::size_of::<RustSourcePlacementIndex>();
    let mut indexed: HashMap<Box<str>, IndexedFile> = HashMap::with_capacity(files.len());
    for (path, mut fold) in files {
        retained_bytes += allocation_size(path.len());
        let placements = if fold.gap {
            FilePlacements::Gap
        } else {
            // The published reader orders by crate key, module path and mount
            // kind and drops repeats.
            fold.placements.sort_by(|left, right| {
                (&left.crate_key, &*left.container, left.mount_kind).cmp(&(
                    &right.crate_key,
                    &*right.container,
                    right.mount_kind,
                ))
            });
            fold.placements.dedup();
            retained_bytes += allocation_size(
                fold.placements.len() * std::mem::size_of::<RustDeclarationPlacement>(),
            ) + fold
                .placements
                .iter()
                .map(|placement| {
                    allocation_size(2 * std::mem::size_of::<usize>() + placement.container.len())
                        + placement.module.retained_heap_bytes()
                        + placement.crate_root.retained_heap_bytes()
                })
                .sum::<usize>();
            FilePlacements::Placed(fold.placements.into_boxed_slice())
        };
        indexed.insert(
            path.into_boxed_str(),
            IndexedFile {
                placements,
                production: fold.production,
                compiled: fold.compiled,
                unplaced_mount: fold.unplaced_mount,
            },
        );
    }
    retained_bytes +=
        allocation_size(indexed.capacity() * (std::mem::size_of::<(Box<str>, IndexedFile)>() + 1));
    crate::profiling::note_with(|| {
        format!(
            "rust_source_placements.index: {} targets, {unplaced_walks} unplaced walks, {} files, {} gaps, complete={complete}, retained_bytes={retained_bytes}",
            targets.len(),
            indexed.len(),
            indexed
                .values()
                .filter(|entry| matches!(entry.placements, FilePlacements::Gap))
                .count(),
        )
    });
    Ok(RustSourcePlacementIndex {
        files: indexed,
        complete,
        retained_bytes,
        // In-flight work stays accounted even when retention is refused.
        charge: AllocationCharge::acquire_required(store.retention_budget(), retained_bytes),
    })
}
