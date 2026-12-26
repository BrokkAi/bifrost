//! Stage 1 of the in-memory binding solver: setup, positive saturation, and
//! insert-only certificate issuance, followed by the post-quiescence macro-open
//! and SCC completion pass.
//!
//! The rules follow the specification's rule matrix and the eighteen SQL
//! passes of `rust_crate_binding_relation.rs`, not the SQL statement order.
//! Every table is a flat vector or an ordered set keyed by interned strings and
//! dense handles; traversal uses explicit worklists.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::arena::{ArenaBudget, ExtraInputCell, ExtraInputRow, KeyId, SolverArena, StrId};
use super::binding_invariants::{
    BindingInvariant, InvariantGapSink, InvariantViolation, fail_closed,
};
use super::state::{
    BindingImport, ExportRow, GapRow, ImportKey, KnownStrings, MaskRow, NodeId, OwnerId, RouteRow,
    SolverState, TargetKey, TargetValue, module_path_prefix,
};
use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
    LookupKey, Reader, Witness,
};
use crate::analyzer::store::{Result, StoreError};

#[cfg(any(test, feature = "test-support"))]
fn timing_enabled() -> bool {
    std::env::var_os("BIFROST_SOLVER_TIMING").is_some()
}

#[cfg(not(any(test, feature = "test-support")))]
fn timing_enabled() -> bool {
    false
}

type LookupsByKey = BTreeMap<ImportKey, Vec<(i64, OwnerId, StrId, StrId)>>;
type TargetsByName = BTreeMap<(OwnerId, StrId, StrId), Vec<(TargetKey, TargetValue)>>;
type PathsByKey = BTreeMap<(ImportKey, i64), Vec<(i64, OwnerId)>>;
type ImportsByOwnerName = BTreeMap<(OwnerId, Option<StrId>), Vec<(ImportKey, BindingImport)>>;
type LookupPositionsByName = BTreeMap<(OwnerId, StrId, StrId), Vec<(ImportKey, i64)>>;
type DeclarationEndpoints = BTreeMap<(OwnerId, StrId, StrId), BTreeSet<(KeyId, StrId, StrId)>>;
type DependencyLookups = BTreeMap<StrId, Vec<(ImportKey, i64, OwnerId, StrId, StrId)>>;

/// The foreign capture operations the solver needs. The production derivation
/// implements this over its `ForeignCaptureContext`; tests use a fake.
/// One owned foreign read. The budget charge follows the rows through every
/// consumer, including iteration, and drops when the batch is no longer live.
pub(in crate::analyzer::store) struct CapturedRead {
    rows: Vec<Witness>,
    _charges: Vec<brokk_bifrost_core::retention_budget::AllocationCharge>,
}

impl CapturedRead {
    pub(in crate::analyzer::store) fn from_charged(
        rows: Vec<Witness>,
        charges: Vec<brokk_bifrost_core::retention_budget::AllocationCharge>,
    ) -> Self {
        Self {
            rows,
            _charges: charges,
        }
    }
    pub(in crate::analyzer::store) fn empty() -> Self {
        Self {
            rows: Vec::new(),
            _charges: Vec::new(),
        }
    }
    #[cfg(test)]
    pub(in crate::analyzer::store) fn for_test(rows: Vec<Witness>) -> Self {
        use brokk_bifrost_core::retention_budget::{
            AllocationCharge, RetainedBytes, RetentionBudget,
        };
        let bytes = rows
            .capacity()
            .saturating_mul(std::mem::size_of::<Witness>())
            .saturating_add(
                rows.iter()
                    .map(|row| row.captures.retained_bytes())
                    .sum::<usize>(),
            );
        let owner = RetentionBudget::for_test_capacity(
            u64::try_from(bytes.saturating_add(1024)).unwrap_or(u64::MAX),
        );
        Self::from_charged(
            rows,
            vec![AllocationCharge::acquire_required(&owner, bytes)],
        )
    }
    #[cfg(test)]
    pub(in crate::analyzer::store) fn for_test_result(
        read: impl FnOnce() -> Result<Vec<Witness>>,
    ) -> Result<Self> {
        read().map(Self::for_test)
    }
}

impl std::ops::Deref for CapturedRead {
    type Target = [Witness];
    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

impl<'a> IntoIterator for &'a CapturedRead {
    type Item = &'a Witness;
    type IntoIter = std::slice::Iter<'a, Witness>;
    fn into_iter(self) -> Self::IntoIter {
        self.rows.iter()
    }
}

#[cfg(test)]
mod captured_read_budget_tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};

    #[test]
    fn two_foreign_batches_hold_charges_until_each_batch_drops() {
        let owner = RetentionBudget::for_test_capacity(64 * 1024);
        let make = |reader, bytes| {
            CapturedRead::from_charged(
                vec![Witness {
                    reader,
                    unit_key: [1; 32],
                    captures: Vec::new(),
                    digest: [0; 32],
                }],
                vec![AllocationCharge::acquire_required(&owner, bytes)],
            )
        };
        let before = owner.accounted_bytes();
        let named = make(Reader::ReexportSteps, 1024);
        let named_bytes = owner.accounted_bytes() - before;
        let globs = make(Reader::GlobSteps, 2048);
        let both = owner.accounted_bytes();
        assert!(named_bytes > 0 && both > before + named_bytes);
        assert!(named.iter().next().is_some());
        assert_eq!(owner.accounted_bytes(), both);
        drop(globs);
        assert_eq!(owner.accounted_bytes(), before + named_bytes);
        drop(named);
        assert_eq!(owner.accounted_bytes(), before);
    }
}

pub(in crate::analyzer::store) trait ForeignBridge {
    /// The speculative units not yet promoted, as crate keys.
    fn speculative_units(&self) -> Vec<[u8; 32]>;
    /// Capture the hits of `keys` for `reader`. Empty rows certify absence.
    fn capture(&mut self, reader: Reader, keys: &[LookupKey]) -> Result<CapturedRead>;
    /// Promote one reached speculative unit and remember its container witness.
    fn promote(&mut self, unit_key: [u8; 32]) -> Result<()>;
    /// Start one binding producer; called before Stage 1a setup.
    fn begin_binding(&mut self) {}
    /// Finish the binding producer after Stage 1 quiescence.
    fn finalize_binding(&mut self) -> Result<()> {
        Ok(())
    }
    fn cancellation(&self) -> crate::CancellationToken;
    /// Check the request token between solver passes.
    fn check_cancelled(&self) -> Result<()> {
        if self.cancellation().is_cancelled() {
            Err(StoreError::cancelled(
                "binding solver observed cancellation",
            ))
        } else {
            Ok(())
        }
    }
}

/// Whether an import's root lookup reads the extern prelude.
enum PreludeRoot {
    /// Never: the prelude is off, or a scope hides the name for good.
    Unread,
    /// Not yet: an enclosing scope or a visible import can still hide it.
    Waiting,
    Ready(super::arena::KeyId),
}

/// The synthetic prelude target: an extern dependency root reached by a
/// position-zero type lookup. It has no declaration witness.
#[derive(Clone, Debug)]
pub(in crate::analyzer::store) struct PreludeRead {
    pub(in crate::analyzer::store) key: ImportKey,
    pub(in crate::analyzer::store) position: i64,
    pub(in crate::analyzer::store) owner: OwnerId,
    pub(in crate::analyzer::store) name: StrId,
    pub(in crate::analyzer::store) dependency: super::arena::KeyId,
}

pub(in crate::analyzer::store) const GAP_DETAIL_CHUNK: usize = 64;

pub(in crate::analyzer::store) struct Solver<'a> {
    #[cfg(test)]
    prefix_visits: usize,
    pub(in crate::analyzer::store) arena: &'a mut SolverArena,
    pub(in crate::analyzer::store) known: KnownStrings,
    pub(in crate::analyzer::store) budget: ArenaBudget,
    pub(in crate::analyzer::store) state: SolverState,
    pub(in crate::analyzer::store) gap_detail_budgets: Vec<Option<ArenaBudget>>,
    pub(in crate::analyzer::store) foreign: &'a mut dyn ForeignBridge,
    // Captured binding inputs belong to this pinned solve attempt only.
    pub(in crate::analyzer::store) foreign_applied: BTreeSet<(Reader, LookupKey)>,
    pub(in crate::analyzer::store) pending_targets: BTreeSet<TargetKey>,
    pub(in crate::analyzer::store) pending_paths: Vec<(ImportKey, i64, OwnerId)>,
    pub(in crate::analyzer::store) pending_names: BTreeSet<(OwnerId, StrId, StrId)>,
    // Deterministic capture order across worklist schedules.
    pub(in crate::analyzer::store) foreign_open_dirty: BTreeSet<(OwnerId, StrId, StrId)>,
    // Stable deduplication of unavailable foreign path demands.
    pub(in crate::analyzer::store) missing_foreign_paths: BTreeSet<(ImportKey, KeyId, StrId)>,
    pub(in crate::analyzer::store) lookup_new: BTreeSet<(OwnerId, StrId, StrId)>,
    /// Stage 3's captured ambiguity primary rows and the DiagnosticMacro
    /// demands replayed from them.
    pub(in crate::analyzer::store) ambiguity_primary: super::state::AmbiguityPrimary,
    pub(in crate::analyzer::store) ambiguity_diagnostics: BTreeSet<LookupKey>,
    pub(in crate::analyzer::store) lookup_index: LookupsByKey,
    pub(in crate::analyzer::store) target_index: TargetsByName,
    pub(in crate::analyzer::store) lookup_positions_by_name: LookupPositionsByName,
    pub(in crate::analyzer::store) paths_index: PathsByKey,
    pub(in crate::analyzer::store) glob_destinations: BTreeMap<ImportKey, Vec<OwnerId>>,
    globs_by_target: BTreeSet<(OwnerId, OwnerId)>,
    pub(in crate::analyzer::store) destinations_by_import: BTreeMap<ImportKey, Vec<OwnerId>>,
    named_imports_by_owner_name: BTreeMap<(OwnerId, StrId), Vec<ImportKey>>,
    glob_destination_owners: HashSet<OwnerId>,
    extern_import_names: HashSet<StrId>,
    live_foreign_units: HashSet<(super::arena::KeyId, i64)>,
    dependencies_by_extern: HashMap<StrId, Vec<usize>>,
    inventory_by_extern: HashMap<StrId, Vec<usize>>,
    pub(in crate::analyzer::store) declaration_endpoints: DeclarationEndpoints,
    pub(in crate::analyzer::store) lookups_by_name:
        BTreeMap<(OwnerId, StrId, StrId), BTreeSet<ImportKey>>,
    pub(in crate::analyzer::store) present_dirty: BTreeSet<ImportKey>,
    pub(in crate::analyzer::store) present_initialized: bool,
    pub(in crate::analyzer::store) glob_edges_initialized: bool,
    pub(in crate::analyzer::store) source_open_static_done: bool,
    pub(in crate::analyzer::store) fallback_dirty: BTreeSet<(OwnerId, StrId, StrId)>,
    pub(in crate::analyzer::store) present_all_dirty: bool,
    pub(in crate::analyzer::store) declaration_dirty: BTreeSet<(OwnerId, StrId, StrId)>,
    #[expect(
        dead_code,
        reason = "legacy differential state is retired after cutover"
    )]
    pub(in crate::analyzer::store) stage4_row_charges: BTreeMap<(Reader, LookupKey), usize>,
    pub(in crate::analyzer::store) dependency_names: BTreeSet<StrId>,
    pub(in crate::analyzer::store) dependency_lookup_count: usize,
    dependency_lookups: DependencyLookups,
    pending_prelude_opens: Vec<(OwnerId, StrId, StrId)>,
    /// Test-only worklist permutation. It changes insertion order into every
    /// ordered worklist, never a rule.
    pub(in crate::analyzer::store) worklist_seed: Option<u64>,
    /// Conflict-declaration keys replayed from captured conflict-subject rows.
    pub(in crate::analyzer::store) secondary_conflicts: BTreeSet<LookupKey>,
    pub(in crate::analyzer::store) conflict_subjects: BTreeSet<(OwnerId, StrId, StrId)>,
    pub(in crate::analyzer::store) local_authority_index:
        Option<super::local_authority::LocalAuthorityIndex>,
    pub(in crate::analyzer::store) extra_index: BTreeMap<StrId, Vec<usize>>,
    pub(in crate::analyzer::store) owned_module_paths: Vec<String>,
    pub(in crate::analyzer::store) stage_openness_dirty: bool,
}

pub(in crate::analyzer::store) struct PassWork {
    pub(in crate::analyzer::store) delta: BTreeSet<TargetKey>,
    pub(in crate::analyzer::store) path_delta: Vec<(ImportKey, i64, OwnerId)>,
    pub(in crate::analyzer::store) name_delta: BTreeSet<(OwnerId, StrId, StrId)>,
    pub(in crate::analyzer::store) lookup_new: BTreeSet<(OwnerId, StrId, StrId)>,
}

impl PassWork {}

impl<'a> Solver<'a> {
    pub(in crate::analyzer::store) fn new(
        arena: &'a mut SolverArena,
        known: KnownStrings,
        mut budget: ArenaBudget,
        foreign: &'a mut dyn ForeignBridge,
    ) -> Self {
        budget.ensure(
            arena
                .foreign
                .len()
                .saturating_mul(64)
                .saturating_add(arena.dependencies.len().saturating_mul(96))
                .saturating_add(arena.extern_inventory.len().saturating_mul(96)),
        );
        let live_foreign_units = arena
            .foreign
            .iter()
            .map(|unit| (unit.crate_key, unit.pass_unit_id))
            .collect();
        let mut dependencies_by_extern: HashMap<StrId, Vec<usize>> = HashMap::new();
        for (index, row) in arena.dependencies.iter().enumerate() {
            dependencies_by_extern
                .entry(row.extern_name)
                .or_default()
                .push(index);
        }
        let mut inventory_by_extern: HashMap<StrId, Vec<usize>> = HashMap::new();
        for (index, row) in arena.extern_inventory.iter().enumerate() {
            inventory_by_extern
                .entry(row.extern_name)
                .or_default()
                .push(index);
        }
        let mut extra_index: BTreeMap<StrId, Vec<usize>> = BTreeMap::new();
        for (index, row) in arena.extra_inputs.iter().enumerate() {
            extra_index.entry(row.relation).or_default().push(index);
        }
        let mut state = SolverState::default();
        for row in &arena.exports {
            let export = ExportRow {
                crate_key: row.crate_key,
                module_path: row.module_path,
                namespace: row.namespace,
                name: row.name,
                origin: row.origin,
                visibility: row.visibility,
                restricted_module_path: row.restricted_module_path,
                declaration_blob_id: row
                    .declaration_blob_id
                    .map(|blob| arena.blob_store_id(blob)),
                declaration_site: row.declaration_site,
                target_form: row.target_form,
                target_unit_key: row.target_unit_key,
                target_module_path: row.target_module_path,
                target_kind: row.target_kind,
                target_name: row.target_name,
                target_origin: row.target_origin,
                occurrences: row.occurrences,
            };
            state.insert_export(export);
        }
        // Input detail strings are cloned below. Keep their charges in small
        // blocks that collection can release as it consumes the source rows.
        let gap_detail_budgets = arena
            .gaps
            .chunks(GAP_DETAIL_CHUNK)
            .map(|rows| {
                let mut region = budget.temporary();
                for row in rows {
                    if let Some(detail) = row.detail {
                        region.ensure(arena.string(detail).len());
                    }
                }
                Some(region)
            })
            .collect();
        state.gaps = arena
            .gaps
            .iter()
            .map(|gap| GapRow {
                gap_kind: gap.gap_kind,
                subject: gap.subject,
                detail: gap.detail.map(|detail| arena.string(detail).to_owned()),
                inventory_owner_module: gap.inventory_owner_module,
                inventory_source_module: gap.inventory_source_module,
                inventory_source_path: gap.inventory_source_path,
                inventory_namespace: gap.inventory_namespace,
                inventory_secondary_namespace: gap.inventory_secondary_namespace,
                inventory_binding_name: gap.inventory_binding_name,
                inventory_visibility: gap.inventory_visibility,
                inventory_extra: gap.inventory_extra,
                sources: gap
                    .source_gaps
                    .iter()
                    .map(|&index| index as usize)
                    .collect(),
            })
            .collect();
        state.input_gap_count = state.gaps.len();
        if let Some(id) = arena.find_str("cr_routes") {
            let columns = arena
                .extra_input_columns
                .get(&id)
                .cloned()
                .unwrap_or_default();
            let position = |name: &str| {
                columns
                    .iter()
                    .position(|&column| arena.string(column) == name)
            };
            let int = |row: &ExtraInputRow, name: &str| match position(name)
                .and_then(|index| row.cells.get(index))
            {
                Some(ExtraInputCell::Int(value)) => Some(*value),
                _ => None,
            };
            let text = |row: &ExtraInputRow, name: &str| match position(name)
                .and_then(|index| row.cells.get(index))
            {
                Some(ExtraInputCell::Text(value)) => Some(*value),
                _ => None,
            };
            let key = |row: &ExtraInputRow, name: &str| match position(name)
                .and_then(|index| row.cells.get(index))
            {
                Some(ExtraInputCell::Blob(value)) => <[u8; 32]>::try_from(value.as_slice()).ok(),
                _ => None,
            };
            for row in arena.extra_inputs.iter().filter(|row| row.relation == id) {
                let (
                    Some(blob_id),
                    Some(import_ordinal),
                    Some(module_path),
                    Some(target_crate_key),
                    Some(target_module_path),
                ) = (
                    int(row, "blob_id"),
                    int(row, "import_ordinal"),
                    text(row, "module_path"),
                    key(row, "target_crate_key"),
                    text(row, "target_module_path"),
                )
                else {
                    continue;
                };
                let Some(target_crate_key) = arena.find_key(&target_crate_key) else {
                    continue;
                };
                state.input_routes.push(RouteRow {
                    blob_id,
                    import_ordinal,
                    module_path,
                    target_crate_key,
                    target_module_path,
                });
            }
        }
        let stage_openness_dirty = false;
        let dependency_names = arena
            .dependencies
            .iter()
            .map(|dependency| dependency.extern_name)
            .chain(arena.extern_inventory.iter().map(|row| row.extern_name))
            .collect();
        Self {
            #[cfg(test)]
            prefix_visits: 0,
            arena,
            known,
            budget,
            state,
            gap_detail_budgets,
            foreign,
            foreign_applied: BTreeSet::new(),
            pending_targets: BTreeSet::new(),
            pending_paths: Vec::new(),
            pending_names: BTreeSet::new(),
            foreign_open_dirty: BTreeSet::new(),
            missing_foreign_paths: BTreeSet::new(),
            lookup_new: BTreeSet::new(),
            ambiguity_primary: super::state::AmbiguityPrimary::default(),
            ambiguity_diagnostics: BTreeSet::new(),
            lookup_index: BTreeMap::new(),
            target_index: BTreeMap::new(),
            lookup_positions_by_name: BTreeMap::new(),
            paths_index: BTreeMap::new(),
            glob_destinations: BTreeMap::new(),
            globs_by_target: BTreeSet::new(),
            destinations_by_import: BTreeMap::new(),
            named_imports_by_owner_name: BTreeMap::new(),
            glob_destination_owners: HashSet::new(),
            extern_import_names: HashSet::new(),
            live_foreign_units,
            dependencies_by_extern,
            inventory_by_extern,
            declaration_endpoints: BTreeMap::new(),
            lookups_by_name: BTreeMap::new(),
            present_dirty: BTreeSet::new(),
            present_initialized: false,
            glob_edges_initialized: false,
            source_open_static_done: false,
            fallback_dirty: BTreeSet::new(),
            present_all_dirty: false,
            declaration_dirty: BTreeSet::new(),
            stage4_row_charges: BTreeMap::new(),
            dependency_names,
            dependency_lookup_count: 0,
            dependency_lookups: BTreeMap::new(),
            pending_prelude_opens: Vec::new(),
            worklist_seed: None,
            secondary_conflicts: BTreeSet::new(),
            conflict_subjects: BTreeSet::new(),
            local_authority_index: None,
            extra_index,
            owned_module_paths: Vec::new(),
            stage_openness_dirty,
        }
    }

    pub(in crate::analyzer::store) fn shuffle<T>(&self, items: &mut [T]) {
        let Some(mut state) = self.worklist_seed else {
            return;
        };
        if items.len() < 2 {
            return;
        }
        state |= 1;
        for index in (1..items.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let target = (state as usize) % (index + 1);
            items.swap(index, target);
        }
    }

    pub(in crate::analyzer::store) fn identity(&self) -> Option<super::arena::KeyId> {
        self.arena.identity
    }

    pub(in crate::analyzer::store) fn charge<T>(&mut self, rows: usize) {
        self.budget
            .ensure(rows.saturating_mul(std::mem::size_of::<T>()));
    }

    pub(in crate::analyzer::store) fn push_gap(&mut self, gap: GapRow) {
        let index = self.state.gaps.len() / GAP_DETAIL_CHUNK;
        while self.gap_detail_budgets.len() <= index {
            self.gap_detail_budgets.push(Some(self.budget.temporary()));
        }
        if let Some(detail) = &gap.detail {
            self.gap_detail_budgets[index]
                .as_mut()
                .expect("live gap detail block")
                .ensure(detail.capacity());
        }
        self.state.gaps.push(gap);
    }

    pub(in crate::analyzer::store) fn charge_bytes(&mut self, bytes: usize) {
        self.budget.ensure(bytes);
    }

    pub(in crate::analyzer::store) fn module_owner(
        &self,
        crate_key: super::arena::KeyId,
        module_path: StrId,
    ) -> Option<OwnerId> {
        self.state.owner_by_key(crate_key, module_path, 0, 0)
    }

    pub(in crate::analyzer::store) fn import(&self, key: &ImportKey) -> &BindingImport {
        self.state
            .imports
            .get(key)
            .expect("every referenced import is materialized")
    }

    pub(in crate::analyzer::store) fn mask_for(&self, key: &ImportKey) -> Option<MaskRow> {
        self.state
            .mask_of_import
            .get(key)
            .map(|owner| self.state.masks[owner])
    }

    pub(in crate::analyzer::store) fn releases_namespace(
        &self,
        key: &ImportKey,
        namespace: StrId,
    ) -> bool {
        if !self.state.import_complete.contains(&(*key, namespace))
            || self.state.import_present.contains(&(*key, namespace))
        {
            return false;
        }
        self.state
            .import_present
            .range((*key, StrId::MIN)..=(*key, StrId::MAX))
            .next()
            .is_some()
    }

    pub(in crate::analyzer::store) fn label(&self, owner: OwnerId) -> String {
        format!(
            "{}::{}#{}",
            String::from_utf8_lossy(self.arena.key(self.state.owner(owner).crate_key).as_slice()),
            self.arena.string(self.state.owner(owner).module_path),
            self.state.owner(owner).blob_id
        )
    }

    // ----- generic staged input access -------------------------------------

    pub(in crate::analyzer::store) fn extra_rows<'b>(
        &'b self,
        relation: &str,
    ) -> Option<(&'b [StrId], impl Iterator<Item = &'b ExtraInputRow> + 'b)> {
        let id = self.arena.find_str(relation)?;
        assert!(
            !self.arena.retired_inputs.contains(&id),
            "attempted to read retired input {relation}"
        );
        let columns = self.arena.extra_input_columns.get(&id)?.as_slice();
        let rows = self
            .extra_index
            .get(&id)
            .into_iter()
            .flatten()
            .map(move |&index| &self.arena.extra_inputs[index])
            .chain(
                self.arena
                    .isolated_inputs
                    .get(&id)
                    .into_iter()
                    .flat_map(|rows| rows.rows.iter()),
            );
        Some((columns, rows))
    }

    pub(in crate::analyzer::store) fn cell<'b>(
        &self,
        columns: &[StrId],
        row: &'b ExtraInputRow,
        name: &str,
    ) -> Option<&'b ExtraInputCell> {
        let index = columns
            .iter()
            .position(|&column| self.arena.string(column) == name)
            .unwrap_or_else(|| {
                panic!(
                    "missing staged column {}.{name}",
                    self.arena.string(row.relation)
                )
            });
        Some(
            row.cells
                .get(index)
                .expect("staged row matches its projection"),
        )
    }

    pub(in crate::analyzer::store) fn cell_text(
        &self,
        columns: &[StrId],
        row: &ExtraInputRow,
        name: &str,
    ) -> Option<String> {
        match self.cell(columns, row, name)? {
            ExtraInputCell::Text(text) => Some(self.arena.string(*text).to_owned()),
            ExtraInputCell::Null => None,
            other => panic!("staged column {name} is not text: {other:?}"),
        }
    }

    pub(in crate::analyzer::store) fn cell_int(
        &self,
        columns: &[StrId],
        row: &ExtraInputRow,
        name: &str,
    ) -> Option<i64> {
        match self.cell(columns, row, name)? {
            ExtraInputCell::Int(number) => Some(*number),
            ExtraInputCell::Null => None,
            other => panic!("staged column {name} is not an integer: {other:?}"),
        }
    }

    pub(in crate::analyzer::store) fn cell_str_id(
        &self,
        columns: &[StrId],
        row: &ExtraInputRow,
        name: &str,
    ) -> Option<StrId> {
        match self.cell(columns, row, name)? {
            ExtraInputCell::Text(text) => Some(*text),
            ExtraInputCell::Null => None,
            other => panic!("staged column {name} is not text: {other:?}"),
        }
    }

    pub(in crate::analyzer::store) fn json_scope(
        &self,
        detail: Option<StrId>,
        field: &str,
    ) -> Option<i64> {
        let detail = detail?;
        let value: serde_json::Value = serde_json::from_str(self.arena.string(detail)).ok()?;
        value.get(field)?.as_i64()
    }
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------

impl Solver<'_> {
    /// Settle bindings, openness and exports. The foreign bridge records
    /// actual reads as they happen, including empty results.
    pub(in crate::analyzer::store) fn run(
        &mut self,
        edition: &str,
        cfg: &str,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<()> {
        #[cfg(any(test, feature = "test-support"))]
        let qualification_started = std::time::Instant::now();
        let setup_timing = crate::profiling::scope_with(|| {
            format!(
                "rust_solver.setup unit={:02x?}",
                self.identity().map(|key| self.arena.key(key))
            )
        });
        crate::profiling::note_with(|| {
            format!(
                "rust_solver.unit {:?}",
                self.identity().map(|key| self.arena.key(key))
            )
        });
        self.foreign.begin_binding();
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_owners unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_owners()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.load_owned_module_paths unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.load_owned_module_paths();
        }
        let local_index = {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.local_authority_index unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.build_local_authority_index(owner)?
        };
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_local_owners unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_local_owners(&local_index, owner)?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_parents unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_parents()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_local_parents unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_local_parents(&local_index, owner)?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_imports unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_imports()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_generic_sources unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_generic_sources()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_route_sources unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_route_sources()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_segments unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_segments()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_masks unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_masks()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_destinations unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_destinations();
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_seeds unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_seeds()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_macro_item_seeds unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_macro_item_seeds()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_self_seeds unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_self_seeds()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_mask_seeds unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_mask_seeds();
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_seed_demands unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_seed_demands()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_initial_openness unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_initial_openness()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_absolute_sources unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_absolute_sources()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_seed_paths unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_seed_paths(edition)?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.setup_local_declarations unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.setup_local_declarations(cfg, &local_index, owner)?;
        }
        self.local_authority_index = Some(local_index);
        drop(setup_timing);
        let started = std::time::Instant::now();
        let stage_timing = crate::profiling::scope_with(|| {
            format!(
                "rust_solver.stage1 unit={:02x?}",
                self.identity().map(|key| self.arena.key(key))
            )
        });
        self.stage1()?;
        drop(stage_timing);
        if timing_enabled() {
            eprintln!("phase stage1 {:?}", started.elapsed());
        }
        let started = std::time::Instant::now();
        let stage_timing = crate::profiling::scope_with(|| {
            format!(
                "rust_solver.stage2 unit={:02x?}",
                self.identity().map(|key| self.arena.key(key))
            )
        });
        self.foreign.finalize_binding()?;
        self.finalize_declaration_witnesses()?;
        self.stage2()?;
        drop(stage_timing);
        if timing_enabled() {
            eprintln!("phase stage2 {:?}", started.elapsed());
        }
        let started = std::time::Instant::now();
        let stage_timing = crate::profiling::scope_with(|| {
            format!(
                "rust_solver.stage3 unit={:02x?}",
                self.identity().map(|key| self.arena.key(key))
            )
        });
        self.stage3(cfg)?;
        drop(stage_timing);
        if timing_enabled() {
            eprintln!("phase stage3 {:?}", started.elapsed());
        }
        #[cfg(any(test, feature = "test-support"))]
        super::record_solver_micros_for_test(
            u64::try_from(qualification_started.elapsed().as_micros()).unwrap_or(u64::MAX),
        );
        Ok(())
    }

    pub(in crate::analyzer::store) fn load_owned_module_paths(&mut self) {
        let Some(identity) = self.identity() else {
            return;
        };
        let mut paths = self
            .state
            .owners
            .iter()
            .filter(|owner| {
                owner.crate_key == identity && owner.blob_id == 0 && owner.binder_scope == 0
            })
            .map(|owner| self.arena.string(owner.module_path).to_owned())
            .collect::<Vec<_>>();
        paths.sort();
        paths.dedup();
        self.owned_module_paths = paths;
    }

    pub(in crate::analyzer::store) fn setup_owners(&mut self) -> Result<()> {
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        let speculative = self
            .arena
            .speculative_foreign
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        let containers = self.arena.containers.clone();
        for row in containers {
            if row.container_path == self.known.empty || speculative.contains(&row.crate_key) {
                continue;
            }
            self.charge::<super::state::Owner>(1);
            self.state
                .insert_owner(row.crate_key, row.container_path, 0, 0, None);
        }
        self.state
            .insert_owner(identity, self.known.crate_, 0, -1, None);
        self.state
            .insert_owner(identity, self.known.empty, 0, -1, None);
        let module_imports = self.module_import_keys();
        for source in self.arena.source_imports.clone() {
            if source.module_path == self.known.empty {
                continue;
            }
            let key = ImportKey {
                blob_id: self.arena.blob_store_id(source.blob_id),
                import_ordinal: source.import_ordinal,
                module_path: source.module_path,
            };
            if module_imports.contains(&key) {
                continue;
            }
            let scope = source.binder_scope.ok_or_else(|| {
                StoreError::corrupt("staged cr_source_imports row has no binder_scope")
            })?;
            self.charge::<super::state::Owner>(1);
            self.state
                .insert_owner(identity, source.module_path, key.blob_id, scope, None);
        }
        for gap in self.arena.gaps.clone() {
            if gap.gap_kind.map(|kind| self.arena.string(kind)) != Some("unknown_activation") {
                continue;
            }
            let Some(scope) = self.json_scope(gap.detail, "binder_scope") else {
                continue;
            };
            let Some(blob) = self.json_scope(gap.detail, "member_blob") else {
                continue;
            };
            let Some(module_path) = gap.inventory_owner_module else {
                continue;
            };
            self.charge::<super::state::Owner>(1);
            self.state
                .insert_owner(identity, module_path, blob, scope, None);
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn module_import_keys(&self) -> BTreeSet<ImportKey> {
        let mut keys = BTreeSet::new();
        let Some((columns, rows)) = self.extra_rows("cr_module_imports") else {
            return keys;
        };
        for row in rows {
            let Some(blob) = self.cell_int(columns, row, "blob_id") else {
                continue;
            };
            let Some(ordinal) = self.cell_int(columns, row, "import_ordinal") else {
                continue;
            };
            let Some(module) = self.cell_str_id(columns, row, "module_path") else {
                continue;
            };
            keys.insert(ImportKey {
                blob_id: blob,
                import_ordinal: ordinal,
                module_path: module,
            });
        }
        keys
    }

    pub(in crate::analyzer::store) fn setup_parents(&mut self) -> Result<()> {
        let owners = self.state.owners.clone();
        for (index, owner) in owners.iter().enumerate() {
            if owner.blob_id == 0 {
                continue;
            }
            if let Some(parent) = self
                .state
                .owner_by_key(owner.crate_key, owner.module_path, 0, 0)
            {
                self.state.owners[index].parent_owner = Some(parent);
            }
        }
        self.lexical_parents()
    }

    /// `LEXICAL_PARENTS_SQL`'s active-import arm: an enclosing import whose
    /// local source extent strictly contains the inner import's extent becomes
    /// the block owner's parent. The gap-driven native-scope arm is equivalent
    /// when the gap names the same enclosing owner, so the minimal extent wins.
    pub(in crate::analyzer::store) fn lexical_parents(&mut self) -> Result<()> {
        let Some((columns, rows)) = self.extra_rows("main.source_rust_import_targets") else {
            return Ok(());
        };
        #[derive(Clone, Copy)]
        struct Extent {
            start: Option<i64>,
            end: Option<i64>,
        }
        let mut scratch = self.budget.temporary();
        scratch.ensure(
            self.state
                .owners
                .len()
                .saturating_mul(160)
                .saturating_add(self.arena.gaps.len().saturating_mul(64))
                .saturating_add(self.arena.source_imports.len().saturating_mul(96)),
        );
        let mut by_ordinal = HashMap::new();
        let mut by_native = HashMap::new();
        for (index, row) in rows.enumerate() {
            scratch.ensure(128);
            if index % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            let (Some(blob), Some(ordinal)) = (
                self.cell_int(columns, row, "blob_id"),
                self.cell_int(columns, row, "ordinal"),
            ) else {
                continue;
            };
            let extent = Extent {
                start: self.cell_int(columns, row, "local_start"),
                end: self.cell_int(columns, row, "local_end"),
            };
            by_ordinal.entry((blob, ordinal)).or_insert(extent);
            if let Some(scope) = self.cell_int(columns, row, "native_scope") {
                by_native.entry((blob, scope)).or_insert(extent);
            }
        }
        let gaps: HashSet<_> = self
            .arena
            .gaps
            .iter()
            .filter(|gap| {
                gap.gap_kind.map(|kind| self.arena.string(kind)) == Some("unknown_activation")
            })
            .filter_map(|gap| {
                Some((
                    gap.inventory_owner_module?,
                    self.json_scope(gap.detail, "member_blob")?,
                    self.json_scope(gap.detail, "binder_scope")?,
                ))
            })
            .collect();
        let mut active = HashMap::new();
        for (index, source) in self.arena.source_imports.iter().enumerate() {
            if index.is_multiple_of(256) {
                self.foreign.check_cancelled()?;
            }
            let Some(scope) = source.binder_scope else {
                continue;
            };
            let blob = self.arena.blob_store_id(source.blob_id);
            if let Some(&extent) = by_ordinal.get(&(blob, source.import_ordinal)) {
                // The original collected map kept the last active source for a key.
                active.insert((blob, scope, source.module_path), extent);
            }
        }
        type Group = (super::arena::KeyId, StrId, i64);
        type Interval = (i64, i64, (i64, OwnerId));
        let mut active_groups: HashMap<Group, Vec<Interval>> = HashMap::new();
        let mut native_groups: HashMap<Group, Vec<Interval>> = HashMap::new();
        let mut gap_groups: HashMap<Group, Vec<Interval>> = HashMap::new();
        for (index, owner) in self.state.owners.iter().enumerate() {
            if index % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            if owner.blob_id == 0 {
                continue;
            }
            let group = (owner.crate_key, owner.module_path, owner.blob_id);
            let id = OwnerId::try_from(index).unwrap();
            let add = |groups: &mut HashMap<Group, Vec<Interval>>, extent: Option<&Extent>| {
                if let Some(Extent {
                    start: Some(start),
                    end: Some(end),
                }) = extent
                {
                    groups
                        .entry(group)
                        .or_default()
                        .push((*start, *end, (end - start, id)));
                }
            };
            add(
                &mut active_groups,
                active.get(&(owner.blob_id, owner.binder_scope, owner.module_path)),
            );
            let extent = by_native.get(&(owner.blob_id, owner.binder_scope));
            add(&mut native_groups, extent);
            if gaps.contains(&(owner.module_path, owner.blob_id, owner.binder_scope)) {
                add(&mut gap_groups, extent);
            }
        }
        let make_index = |groups: HashMap<Group, Vec<Interval>>, scratch: &mut ArenaBudget| {
            groups
                .into_iter()
                .map(|(group, intervals)| {
                    (
                        group,
                        super::interval_index::IntervalIndex::new(intervals, scratch),
                    )
                })
                .collect::<HashMap<_, _>>()
        };
        let active_groups = make_index(active_groups, &mut scratch);
        let native_groups = make_index(native_groups, &mut scratch);
        let gap_groups = make_index(gap_groups, &mut scratch);
        for index in 0..self.state.owners.len() {
            if index % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            let owner = self.state.owners[index];
            if owner.blob_id == 0 {
                continue;
            }
            let group = (owner.crate_key, owner.module_path, owner.blob_id);
            let mut candidates = Vec::new();
            let mut iteration = self.budget.temporary();
            let mut collect = |extent: Option<&Extent>,
                               intervals: Option<
                &super::interval_index::IntervalIndex<(i64, OwnerId)>,
            >| {
                let (
                    Some(Extent {
                        start: Some(start),
                        end: Some(end),
                    }),
                    Some(intervals),
                ) = (extent, intervals)
                else {
                    return;
                };
                let width = end - start;
                let found = intervals.covering(*start, *end, &mut iteration);
                iteration.ensure(
                    found
                        .len()
                        .saturating_mul(2 * std::mem::size_of::<(i64, OwnerId)>()),
                );
                candidates.extend(
                    found
                        .into_iter()
                        .filter(|(outer_width, _)| *outer_width > width),
                );
            };
            collect(
                active.get(&(owner.blob_id, owner.binder_scope, owner.module_path)),
                active_groups.get(&group),
            );
            let scoped_groups =
                if gaps.contains(&(owner.module_path, owner.blob_id, owner.binder_scope)) {
                    &native_groups
                } else {
                    &gap_groups
                };
            collect(
                by_native.get(&(owner.blob_id, owner.binder_scope)),
                scoped_groups.get(&group),
            );
            let Some(minimum) = candidates.iter().map(|(extent, _)| *extent).min() else {
                continue;
            };
            let ambiguous: BTreeSet<_> = candidates
                .into_iter()
                .filter_map(|(extent, id)| (extent == minimum).then_some(id))
                .collect();
            if ambiguous.len() > 1 {
                let details = ambiguous
                    .iter()
                    .map(|&candidate| self.label(candidate))
                    .collect::<Vec<_>>();
                fail_closed(
                    self,
                    InvariantViolation::new(BindingInvariant::LexicalParentUnique, details),
                );
            }
            if let Some(candidate) = ambiguous.into_iter().next() {
                self.state.owners[index].parent_owner = Some(candidate);
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_imports(&mut self) -> Result<()> {
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        let module_imports = self.module_import_keys();
        let source_imports = self.arena.source_imports.clone();
        for source in source_imports {
            let key = ImportKey {
                blob_id: self.arena.blob_store_id(source.blob_id),
                import_ordinal: source.import_ordinal,
                module_path: source.module_path,
            };
            let is_module_import = module_imports.contains(&key);
            let scope = source.binder_scope.unwrap_or(0);
            let local = self
                .state
                .owner_by_key(identity, source.module_path, key.blob_id, scope)
                .filter(|&owner| self.state.owner(owner).blob_id != 0);
            let module = is_module_import
                .then(|| self.state.owner_by_key(identity, source.module_path, 0, 0))
                .flatten()
                .filter(|&owner| {
                    let row = self.state.owner(owner);
                    row.blob_id == 0 && row.binder_scope == 0
                });
            let owner = match local.or(module) {
                Some(owner) => owner,
                None => continue,
            };
            let visibility = self.normalize_visibility(source.visibility);
            let restriction = self
                .arena
                .restrictions
                .iter()
                .find(|restriction| {
                    restriction.module_path == source.module_path
                        && restriction.visibility == source.visibility
                })
                .and_then(|restriction| restriction.restricted_module_path);
            let segments = self.import_segment_count(key.blob_id, key.import_ordinal);
            self.charge::<BindingImport>(1);
            self.state.insert_import(
                key,
                BindingImport {
                    blob_id: key.blob_id,
                    import_ordinal: key.import_ordinal,
                    module_path: key.module_path,
                    owner,
                    is_glob: source.is_glob,
                    bound_name: source.bound_name,
                    imported_name: source.imported_name,
                    visibility,
                    restricted_module_path: restriction,
                    segments,
                    is_extern_crate: source.is_extern_crate,
                },
            );
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn normalize_visibility(&self, raw: StrId) -> StrId {
        match self.arena.string(raw) {
            "public" => self.known.public,
            "crate" => self.known.crate_,
            "private" => self.known.private,
            _ => self.known.restricted,
        }
    }

    pub(in crate::analyzer::store) fn import_segment_count(
        &self,
        blob_id: i64,
        ordinal: i64,
    ) -> i64 {
        let Some((columns, rows)) = self.extra_rows("main.source_rust_import_module_segments")
        else {
            return 0;
        };
        rows.filter(|row| {
            self.cell_int(columns, row, "blob_id") == Some(blob_id)
                && self.cell_int(columns, row, "import_ordinal") == Some(ordinal)
        })
        .count() as i64
    }

    pub(in crate::analyzer::store) fn setup_generic_sources(&mut self) -> Result<()> {
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        let Some((columns, rows)) = self.extra_rows("cr_impl_sources") else {
            return Ok(());
        };
        let sources = rows
            .filter_map(|row| {
                Some((
                    self.cell_int(columns, row, "blob_id")?,
                    self.cell_int(columns, row, "relation_key")?,
                    self.cell_str_id(columns, row, "module_path")?,
                    self.cell_str_id(columns, row, "subject_name"),
                    self.cell_int(columns, row, "subject_segments")?,
                    self.cell_str_id(columns, row, "trait_name"),
                    self.cell_int(columns, row, "trait_segments"),
                ))
            })
            .collect::<Vec<_>>();
        for (
            blob_id,
            relation_key,
            module_path,
            subject_name,
            subject_segments,
            trait_name,
            trait_segments,
        ) in sources
        {
            let Some(owner) = self.module_owner(identity, module_path) else {
                continue;
            };
            if let Some(subject) = subject_name {
                let key = ImportKey {
                    blob_id,
                    import_ordinal: -2 - 4 * relation_key,
                    module_path,
                };
                self.charge::<BindingImport>(1);
                self.state.insert_import(
                    key,
                    BindingImport {
                        blob_id,
                        import_ordinal: key.import_ordinal,
                        module_path,
                        owner,
                        is_glob: false,
                        bound_name: None,
                        imported_name: Some(subject),
                        visibility: self.known.private,
                        restricted_module_path: None,
                        segments: subject_segments,
                        is_extern_crate: false,
                    },
                );
            }
            if let Some(trait_name) = trait_name {
                let key = ImportKey {
                    blob_id,
                    import_ordinal: -3 - 4 * relation_key,
                    module_path,
                };
                self.charge::<BindingImport>(1);
                self.state.insert_import(
                    key,
                    BindingImport {
                        blob_id,
                        import_ordinal: key.import_ordinal,
                        module_path,
                        owner,
                        is_glob: false,
                        bound_name: None,
                        imported_name: Some(trait_name),
                        visibility: self.known.private,
                        restricted_module_path: None,
                        segments: trait_segments.unwrap_or(0),
                        is_extern_crate: false,
                    },
                );
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_route_sources(&mut self) -> Result<()> {
        let table = self.intern("source_rust_import_module_segments");
        for source in self.arena.source_imports.clone() {
            self.state.route_sources.insert((
                table,
                ImportKey {
                    blob_id: self.arena.blob_store_id(source.blob_id),
                    import_ordinal: source.import_ordinal,
                    module_path: source.module_path,
                },
                source.import_ordinal,
            ));
        }
        self.route_sources_for_impls("cr_impl_subject_segments", "subject_name", -2)?;
        self.route_sources_for_impls("cr_impl_trait_segments", "trait_name", -3)?;
        Ok(())
    }

    pub(in crate::analyzer::store) fn route_sources_for_impls(
        &mut self,
        relation: &str,
        name_column: &str,
        base: i64,
    ) -> Result<()> {
        let table = self.intern(relation);
        let Some((source_columns, source_rows)) = self.extra_rows("cr_impl_sources") else {
            return Ok(());
        };
        let sources = source_rows
            .filter(|row| self.cell_str_id(source_columns, row, name_column).is_some())
            .filter_map(|row| {
                Some((
                    self.cell_int(source_columns, row, "blob_id")?,
                    self.cell_int(source_columns, row, "relation_key")?,
                    self.cell_str_id(source_columns, row, "module_path")?,
                ))
            })
            .collect::<Vec<_>>();
        for (blob_id, relation_key, module_path) in sources {
            let import_ordinal = base - 4 * relation_key;
            self.state.route_sources.insert((
                table,
                ImportKey {
                    blob_id,
                    import_ordinal,
                    module_path,
                },
                relation_key,
            ));
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_segments(&mut self) -> Result<()> {
        let Some((source_columns, source_rows)) = self.extra_rows("cr_impl_sources") else {
            return Ok(());
        };
        let impl_sources = source_rows
            .filter_map(|row| {
                Some((
                    self.cell_int(source_columns, row, "blob_id")?,
                    self.cell_int(source_columns, row, "relation_key")?,
                    self.cell_str_id(source_columns, row, "module_path")?,
                    self.cell_str_id(source_columns, row, "subject_name"),
                    self.cell_str_id(source_columns, row, "trait_name"),
                ))
            })
            .collect::<Vec<_>>();
        let import_segments = if let Some((columns, rows)) =
            self.extra_rows("main.source_rust_import_module_segments")
        {
            rows.filter_map(|row| {
                Some((
                    self.cell_int(columns, row, "blob_id")?,
                    self.cell_int(columns, row, "import_ordinal")?,
                    self.cell_int(columns, row, "ordinal")?,
                    self.cell_str_id(columns, row, "segment")?,
                ))
            })
            .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        for (blob_id, import_ordinal, ordinal, segment) in import_segments {
            let mut keys = self
                .state
                .imports
                .keys()
                .filter(|key| key.blob_id == blob_id && key.import_ordinal == import_ordinal)
                .copied()
                .collect::<Vec<_>>();
            keys.sort();
            for key in keys {
                self.charge_bytes(64);
                self.state.segments.insert((key, ordinal), segment);
            }
        }
        for (blob_id, relation_key, module_path, subject_name, trait_name) in impl_sources {
            let mut arms = Vec::new();
            if subject_name.is_some() {
                arms.push((-2 - 4 * relation_key, "cr_impl_subject_segments"));
            }
            if trait_name.is_some() {
                arms.push((-3 - 4 * relation_key, "cr_impl_trait_segments"));
            }
            for (import_ordinal, relation) in arms {
                let key = ImportKey {
                    blob_id,
                    import_ordinal,
                    module_path,
                };
                let Some((columns, rows)) = self.extra_rows(relation) else {
                    continue;
                };
                let segments = rows
                    .filter_map(|row| {
                        if self.cell_int(columns, row, "blob_id") != Some(blob_id)
                            || self.cell_int(columns, row, "relation_key") != Some(relation_key)
                        {
                            return None;
                        }
                        Some((
                            self.cell_int(columns, row, "ordinal")?,
                            self.cell_str_id(columns, row, "segment")?,
                        ))
                    })
                    .collect::<Vec<_>>();
                for (ordinal, segment) in segments {
                    self.charge_bytes(64);
                    self.state.segments.insert((key, ordinal), segment);
                }
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_masks(&mut self) -> Result<()> {
        let base_imports = self
            .state
            .imports
            .iter()
            .filter(|(_, import)| !import.is_glob && import.bound_name.is_some())
            .map(|(&key, &import)| (key, import))
            .collect::<Vec<_>>();
        for (index, (key, import)) in base_imports.iter().enumerate() {
            let mask_scope = -2 - i64::try_from(index).expect("mask import count fits i64");
            let parent = self.state.owner(import.owner).parent_owner;
            let base = *self.state.owner(import.owner);
            let masked = self.state.insert_owner(
                base.crate_key,
                import.module_path,
                base.blob_id,
                mask_scope,
                parent,
            );
            self.state.masks.insert(
                masked,
                MaskRow {
                    base_owner: import.owner,
                    blob_id: import.blob_id,
                    import_ordinal: import.import_ordinal,
                    module_path: import.module_path,
                    name: import.bound_name.expect("named import has a bound name"),
                },
            );
            self.state.mask_of_import.insert(*key, masked);
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_destinations(&mut self) {
        let imports = self.state.imports.clone();
        // Imports are fixed after setup_imports and setup_generic_sources.
        self.named_imports_by_owner_name.clear();
        self.extern_import_names.clear();
        self.charge_bytes(imports.len().saturating_mul(32));
        for import in imports.values() {
            if import.is_extern_crate
                && import.imported_name == import.bound_name
                && let Some(name) = import.imported_name
            {
                self.extern_import_names.insert(name);
            }
        }
        // Charge before allocating, and only for the named imports the index
        // retains; glob imports and synthetic lookups without a bound name
        // allocate nothing here.
        let indexed = imports
            .values()
            .filter(|import| !import.is_glob && import.bound_name.is_some())
            .count();
        self.charge_bytes(indexed.saturating_mul(128));
        for (&key, import) in &imports {
            if !import.is_glob
                && let Some(name) = import.bound_name
            {
                self.named_imports_by_owner_name
                    .entry((import.owner, name))
                    .or_default()
                    .push(key);
            }
            self.state.destinations.insert((key, import.owner));
        }
        for (masked, mask) in self.state.masks.clone() {
            for (&key, import) in &imports {
                if import.owner != mask.base_owner {
                    continue;
                }
                if !(import.is_glob || import.bound_name == Some(mask.name)) {
                    continue;
                }
                if key.blob_id == mask.blob_id
                    && key.import_ordinal == mask.import_ordinal
                    && key.module_path == mask.module_path
                {
                    continue;
                }
                self.state.destinations.insert((key, masked));
            }
        }
        self.glob_destinations.clear();
        self.glob_destination_owners.clear();
        self.charge_bytes(self.state.destinations.len().saturating_mul(32));
        self.destinations_by_import.clear();
        for &(key, destination) in &self.state.destinations {
            self.destinations_by_import
                .entry(key)
                .or_default()
                .push(destination);
            if self.import(&key).is_glob {
                self.glob_destination_owners.insert(destination);
                self.glob_destinations
                    .entry(key)
                    .or_default()
                    .push(destination);
            }
        }
    }

    fn setup_macro_item_seeds(&mut self) -> Result<()> {
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        let count = self
            .extra_rows("cr_macro_items")
            .map_or(0, |(_, rows)| rows.count());
        self.charge_bytes(count.saturating_mul(std::mem::size_of::<(TargetKey, TargetValue)>()));
        let mut seeds = Vec::with_capacity(count);
        if let Some((columns, rows)) = self.extra_rows("cr_macro_items") {
            for row in rows {
                let text = |name| match self.cell(columns, row, name) {
                    Some(ExtraInputCell::Text(value)) => Ok(*value),
                    _ => Err(crate::analyzer::store::StoreError::corrupt(format!(
                        "invalid macro item {name}"
                    ))),
                };
                let module = text("module_path")?;
                let Some(owner) = self.state.owner_by_key(identity, module, 0, 0) else {
                    continue;
                };
                let namespace = text("namespace")?;
                let name = text("name")?;
                let visibility = text("visibility")?;
                let restricted_module_path = match self.cell(columns, row, "restricted_module_path")
                {
                    Some(ExtraInputCell::Text(value)) => Some(*value),
                    Some(ExtraInputCell::Null) => None,
                    _ => {
                        return Err(crate::analyzer::store::StoreError::corrupt(
                            "invalid macro item restricted_module_path",
                        ));
                    }
                };
                seeds.push((
                    TargetKey {
                        owner,
                        namespace,
                        name,
                        target_crate_key: identity,
                        target_module_path: module,
                        target_name: name,
                    },
                    TargetValue {
                        declaration_blob_id: Some(0),
                        declaration_site: Some(0),
                        origin: self.known.declaration,
                        visibility,
                        restricted_module_path,
                    },
                ));
            }
        }
        for (key, value) in seeds {
            self.target_insert(key, value);
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_seeds(&mut self) -> Result<()> {
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        self.foreign.check_cancelled()?;
        if !self
            .arena
            .exports
            .iter()
            .any(|row| row.crate_key == identity && row.origin == Some(self.known.declaration))
        {
            return Ok(());
        }
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        struct SeedWitness {
            path: StrId,
            start: i64,
            kind: i64,
        }
        #[derive(Clone, Copy)]
        struct Seed {
            key: TargetKey,
            value: TargetValue,
            witness: Option<SeedWitness>,
            ambiguous: bool,
        }
        fn visibility_rank(arena: &SolverArena, visibility: StrId) -> i8 {
            match arena.string(visibility) {
                "private" => 0,
                "restricted" => 1,
                "crate" => 2,
                "public" => 3,
                _ => -1,
            }
        }

        // These temporary maps translate physical blob/site ids to the
        // fact-defined witness tuple, and charge their bucket capacity first.
        let metadata_rows = [
            "main.source_declarations",
            "main.source_rust_declaration_properties",
            "main.source_native_declaration_bridges",
            "cr_enums",
        ]
        .into_iter()
        .map(|name| self.extra_rows(name).map_or(0, |(_, rows)| rows.count()))
        .fold(self.arena.members.len(), usize::saturating_add);
        self.charge_bytes(metadata_rows.saturating_mul(128));
        let mut paths = HashMap::<(StrId, i64), StrId>::new();
        for (index, member) in self.arena.members.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let key = (member.module_path, self.arena.blob_store_id(member.blob_id));
            paths
                .entry(key)
                .and_modify(|path| {
                    if self.arena.string(member.rel_path) < self.arena.string(*path) {
                        *path = member.rel_path;
                    }
                })
                .or_insert(member.rel_path);
        }
        // Enum variants are exported under an enum container, not a member module.
        // Use the placed enum's source path for its logical declaration witness.
        if let Some((columns, rows)) = self.extra_rows("cr_enums") {
            for (index, row) in rows.enumerate() {
                if index % 1024 == 0 {
                    self.foreign.check_cancelled()?;
                }
                if let (
                    Some(ExtraInputCell::Text(container)),
                    Some(blob),
                    Some(ExtraInputCell::Text(rel_path)),
                ) = (
                    self.cell(columns, row, "container_path"),
                    self.cell_int(columns, row, "blob_id"),
                    self.cell(columns, row, "rel_path"),
                ) {
                    paths
                        .entry((*container, blob))
                        .and_modify(|path| {
                            if self.arena.string(*rel_path) < self.arena.string(*path) {
                                *path = *rel_path;
                            }
                        })
                        .or_insert(*rel_path);
                }
            }
        }
        let mut starts = HashMap::<(i64, i64), i64>::new();
        if let Some((columns, rows)) = self.extra_rows("main.source_declarations") {
            for (index, row) in rows.enumerate() {
                if index % 1024 == 0 {
                    self.foreign.check_cancelled()?;
                }
                if let Some((blob, declaration, start)) = self
                    .cell_int(columns, row, "blob_id")
                    .zip(self.cell_int(columns, row, "declaration_id"))
                    .zip(self.cell_int(columns, row, "start_byte"))
                    .map(|((blob, declaration), start)| (blob, declaration, start))
                {
                    starts.insert((blob, declaration), start);
                }
            }
        }
        let mut kinds = HashMap::<(i64, i64), i64>::new();
        if let Some((columns, rows)) = self.extra_rows("main.source_rust_declaration_properties") {
            for (index, row) in rows.enumerate() {
                if index % 1024 == 0 {
                    self.foreign.check_cancelled()?;
                }
                if let Some((blob, declaration)) = self
                    .cell_int(columns, row, "blob_id")
                    .zip(self.cell_int(columns, row, "declaration_id"))
                {
                    kinds.insert(
                        (blob, declaration),
                        self.cell_int(columns, row, "declaration_kind")
                            .unwrap_or(-1),
                    );
                }
            }
        }
        let mut sites = HashMap::<(i64, i64), (i64, i64)>::new();
        if let Some((columns, rows)) = self.extra_rows("main.source_native_declaration_bridges") {
            for (index, row) in rows.enumerate() {
                if index % 1024 == 0 {
                    self.foreign.check_cancelled()?;
                }
                if let Some((blob, site, declaration)) = self
                    .cell_int(columns, row, "blob_id")
                    .zip(self.cell_int(columns, row, "source_site"))
                    .zip(self.cell_int(columns, row, "declaration_id"))
                    .map(|((blob, site), declaration)| (blob, site, declaration))
                    && let Some(&start) = starts.get(&(blob, declaration))
                {
                    sites.insert(
                        (blob, site),
                        (
                            start,
                            kinds.get(&(blob, declaration)).copied().unwrap_or(-1),
                        ),
                    );
                }
            }
        }
        self.charge_bytes(self.arena.exports.len().saturating_mul(256));
        let rows = self
            .arena
            .exports
            .iter()
            .filter(|row| {
                row.origin.map(|origin| self.arena.string(origin)) == Some("declaration")
                    && row.crate_key == identity
            })
            .map(|row| {
                (
                    row.module_path,
                    row.namespace,
                    row.name,
                    row.declaration_blob_id
                        .map(|blob| self.arena.blob_store_id(blob)),
                    row.declaration_site,
                    row.visibility,
                    row.restricted_module_path,
                )
            })
            .collect::<Vec<_>>();
        let mut winners = HashMap::<(OwnerId, StrId, StrId), Seed>::new();
        for (
            index,
            (
                module_path,
                namespace,
                name,
                declaration_blob_id,
                declaration_site,
                visibility,
                restriction,
            ),
        ) in rows.into_iter().enumerate()
        {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(owner) = self.module_owner(identity, module_path) else {
                continue;
            };
            let visibility = visibility
                .ok_or_else(|| StoreError::corrupt("declaration export has no visibility"))?;
            let new_rank = visibility_rank(self.arena, visibility);
            if new_rank < 0 {
                return Err(StoreError::corrupt("invalid Rust declaration visibility"));
            }
            let witness = declaration_blob_id
                .zip(declaration_site)
                .and_then(|(blob, site)| {
                    let path = *paths.get(&(module_path, blob))?;
                    let &(start, kind) = sites.get(&(blob, site))?;
                    Some(SeedWitness { path, start, kind })
                });
            let key = TargetKey {
                owner,
                namespace,
                name,
                target_crate_key: identity,
                target_module_path: module_path,
                target_name: name,
            };
            let value = TargetValue {
                declaration_blob_id,
                declaration_site,
                origin: self.known.declaration,
                visibility,
                restricted_module_path: restriction,
            };
            let candidate = Seed {
                key,
                value,
                witness,
                ambiguous: false,
            };
            let group = (owner, namespace, name);
            let Some(existing) = winners.get_mut(&group) else {
                winners.insert(group, candidate);
                continue;
            };
            // A witnessed declaration precedes an unwitnessed declaration;
            // synthetic macro seeds come last. Only a tie at the final best
            // rank is ambiguous, regardless of the input iteration order.
            let rank = |seed: &Seed| {
                if seed.value.declaration_blob_id == Some(0) {
                    (2, None)
                } else if let Some(witness) = seed.witness {
                    (
                        0,
                        Some((self.arena.string(witness.path), witness.start, witness.kind)),
                    )
                } else {
                    (1, None)
                }
            };
            let ordering = rank(&candidate).cmp(&rank(existing));
            let (old_visibility, old_restriction) = (
                existing.value.visibility,
                existing.value.restricted_module_path,
            );
            let old_rank = visibility_rank(self.arena, old_visibility);
            if visibility == self.known.restricted && old_visibility == self.known.restricted {
                let a = restriction.map(|id| self.arena.string(id)).unwrap_or("");
                let b = old_restriction
                    .map(|id| self.arena.string(id))
                    .unwrap_or("");
                if !module_path_prefix(a, b) && !module_path_prefix(b, a) {
                    let evidence = format!("incomparable restricted seed supports {a:?} and {b:?}");
                    fail_closed(
                        self,
                        InvariantViolation::new(BindingInvariant::AncestorChain, vec![evidence]),
                    );
                }
            }
            let broader = new_rank > old_rank
                || (visibility == self.known.restricted
                    && old_visibility == self.known.restricted
                    && restriction
                        .map(|id| self.arena.string(id).len())
                        .unwrap_or(usize::MAX)
                        < old_restriction
                            .map(|id| self.arena.string(id).len())
                            .unwrap_or(usize::MAX));
            if ordering.is_lt() {
                existing.value.declaration_blob_id = declaration_blob_id;
                existing.value.declaration_site = declaration_site;
                existing.witness = witness;
                existing.ambiguous = false;
            } else if ordering.is_eq() && declaration_blob_id != Some(0) {
                existing.ambiguous = true;
            }
            if broader {
                existing.value.visibility = visibility;
                existing.value.restricted_module_path = restriction;
            }
        }
        for seed in winners.into_values() {
            if seed.ambiguous {
                // Missing or tied source witnesses can come from ordinary
                // input, so report an open module in every build instead of
                // using the test-only invariant panic.
                let module = self.arena.string(seed.key.target_module_path).to_owned();
                self.publish_open_boundary_gap(
                    &module,
                    BindingInvariant::SeedUniqueness,
                    &[format!(
                        "seed group {:?}/{:?} has tied best declaration witnesses",
                        seed.key.namespace, seed.key.name
                    )],
                );
                continue;
            }
            self.target_insert(seed.key, seed.value);
        }
        Ok(())
    }

    /// Replace copied endpoint witnesses with the module declaration's
    /// canonical seed after the positive fixed point has settled.
    fn finalize_declaration_witnesses(&mut self) -> Result<()> {
        type Endpoint = (KeyId, StrId, StrId, StrId);
        type Location = (Option<i64>, Option<i64>);
        self.foreign.check_cancelled()?;
        self.charge_bytes(self.state.targets.len().saturating_mul(128));
        let mut declarations = HashMap::<Endpoint, Location>::new();
        for (index, (key, value)) in self.state.targets.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if value.origin != self.known.declaration
                || !value.declaration_blob_id.is_some_and(|blob| blob != 0)
            {
                continue;
            }
            let owner = self.state.owner(key.owner);
            if owner.blob_id != 0
                || owner.binder_scope != 0
                || owner.crate_key != key.target_crate_key
                || owner.module_path != key.target_module_path
                || key.name != key.target_name
            {
                continue;
            }
            declarations.insert(
                (
                    key.target_crate_key,
                    key.target_module_path,
                    key.namespace,
                    key.target_name,
                ),
                (value.declaration_blob_id, value.declaration_site),
            );
        }
        // A lexical declaration can share a path and spelling with a module
        // declaration, but its copied witness still names the lexical item.
        for (index, (key, value)) in self.state.targets.iter_mut().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if value.origin == self.known.declaration
                || !value.declaration_blob_id.is_some_and(|blob| blob != 0)
                || value
                    .declaration_blob_id
                    .zip(value.declaration_site)
                    .is_some_and(|witness| self.state.local_seed_witnesses.contains(&witness))
            {
                continue;
            }
            let endpoint = (
                key.target_crate_key,
                key.target_module_path,
                key.namespace,
                key.target_name,
            );
            if let Some(&(blob, site)) = declarations.get(&endpoint) {
                value.declaration_blob_id = blob;
                value.declaration_site = site;
                if let Some(entries) =
                    self.target_index
                        .get_mut(&(key.owner, key.namespace, key.name))
                {
                    for (indexed_key, indexed_value) in entries {
                        if indexed_key == key {
                            *indexed_value = *value;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_self_seeds(&mut self) -> Result<()> {
        let module_declarations = self.load_module_declarations();
        let enums = self.load_enum_modules();
        let exports = self.arena.exports.clone();
        let owners = self.state.owners.clone();
        for (owner_index, owner_row) in owners.iter().enumerate() {
            if owner_row.blob_id != 0 || owner_row.binder_scope != 0 {
                continue;
            }
            let owner = OwnerId::try_from(owner_index).unwrap();
            let module = module_declarations.get(&owner_row.module_path);
            let enum_module = enums.get(&owner_row.module_path).copied();
            let declaration_path = module.map(|(parent, _)| *parent).or(enum_module);
            let mut chosen: Option<(StrId, Option<StrId>)> = None;
            for row in &exports {
                let Some(origin) = row.origin else {
                    continue;
                };
                if self.arena.string(origin) != "declaration"
                    || row.crate_key != owner_row.crate_key
                    || row.namespace != self.known.type_
                {
                    continue;
                }
                if declaration_path != Some(row.module_path) {
                    continue;
                }
                let matches_name = match module {
                    Some((_, module_name)) => {
                        self.arena.string(*module_name) == self.arena.string(row.name)
                    }
                    None => {
                        let joined = format!(
                            "{}::{}",
                            self.arena.string(row.module_path),
                            self.arena.string(row.name)
                        );
                        joined == self.arena.string(owner_row.module_path)
                    }
                };
                if !matches_name {
                    continue;
                }
                let visibility = match row.visibility {
                    Some(visibility) if self.arena.string(visibility) == "private" => {
                        if self.arena.string(row.module_path) == "crate" {
                            (self.known.crate_, None)
                        } else {
                            (self.known.restricted, Some(row.module_path))
                        }
                    }
                    Some(visibility) => (visibility, row.restricted_module_path),
                    None => (self.known.public, None),
                };
                chosen = Some((visibility.0, visibility.1));
                break;
            }
            let (visibility, restriction) = chosen.unwrap_or((self.known.public, None));
            let declaration_blob_id = Some(0);
            let declaration_site = Some(0);
            let key = TargetKey {
                owner,
                namespace: self.known.type_,
                name: self.known.self_,
                target_crate_key: owner_row.crate_key,
                target_module_path: owner_row.module_path,
                target_name: self.known.self_,
            };
            let value = TargetValue {
                declaration_blob_id,
                declaration_site,
                origin: self.known.declaration,
                visibility,
                restricted_module_path: restriction,
            };
            self.target_insert(key, value);
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn load_module_declarations(
        &self,
    ) -> BTreeMap<StrId, (StrId, StrId)> {
        let mut result = BTreeMap::new();
        let Some((columns, rows)) = self.extra_rows("cr_module_declarations") else {
            return result;
        };
        for row in rows {
            let (Some(module_path), Some(parent), Some(module_name)) = (
                self.cell_str_id(columns, row, "module_path"),
                self.cell_str_id(columns, row, "parent_module_path"),
                self.cell_str_id(columns, row, "module_name"),
            ) else {
                continue;
            };
            result.insert(module_path, (parent, module_name));
        }
        result
    }

    pub(in crate::analyzer::store) fn load_enum_modules(&self) -> BTreeMap<StrId, StrId> {
        let mut result = BTreeMap::new();
        let Some((columns, rows)) = self.extra_rows("cr_enums") else {
            return result;
        };
        for row in rows {
            let (Some(container), Some(module_path)) = (
                self.cell_str_id(columns, row, "container_path"),
                self.cell_str_id(columns, row, "module_path"),
            ) else {
                continue;
            };
            result.insert(container, module_path);
        }
        result
    }

    pub(in crate::analyzer::store) fn setup_mask_seeds(&mut self) {
        let masks = self.state.masks.clone();
        let targets = self.state.targets.clone();
        for (masked, mask) in masks {
            for (&key, &value) in &targets {
                if key.owner != mask.base_owner
                    || key.name != mask.name
                    || value.origin != self.known.declaration
                {
                    continue;
                }
                let masked_key = TargetKey {
                    owner: masked,
                    ..key
                };
                self.target_insert(masked_key, value);
            }
        }
    }

    pub(in crate::analyzer::store) fn setup_seed_demands(&mut self) -> Result<()> {
        let imports = self.state.imports.clone();
        let mut names = Vec::new();
        for (&key, import) in &imports {
            if import.is_glob {
                continue;
            }
            if let Some(bound) = import.bound_name {
                for namespace in [self.known.type_, self.known.value, self.known.macro_] {
                    names.push((import.owner, namespace, bound));
                }
            }
            let _ = key;
        }
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        for gap in self.arena.gaps.clone() {
            if gap.gap_kind.map(|kind| self.arena.string(kind)) != Some("unknown_activation") {
                continue;
            }
            let Some(scope) = self.json_scope(gap.detail, "binder_scope") else {
                continue;
            };
            let Some(blob) = self.json_scope(gap.detail, "member_blob") else {
                continue;
            };
            let (Some(owner_module), Some(subject)) = (gap.inventory_owner_module, gap.subject)
            else {
                continue;
            };
            let Some(owner) = self.state.owner_by_key(identity, owner_module, blob, scope) else {
                continue;
            };
            let owner_path = self.arena.string(owner_module);
            let subject_text = self.arena.string(subject);
            let Some(name_text) = subject_text
                .strip_prefix(&format!("{owner_path}::"))
                .map(str::to_owned)
            else {
                continue;
            };
            let name = self.intern(&name_text);
            for namespace in [self.known.type_, self.known.value, self.known.macro_] {
                names.push((owner, namespace, name));
            }
        }
        for (&masked, mask) in &self.state.masks.clone() {
            for namespace in [self.known.type_, self.known.value, self.known.macro_] {
                names.push((masked, namespace, mask.name));
            }
        }
        for (owner, namespace, name) in names {
            if self.state.insert_name(owner, namespace, name) {
                self.pending_names.insert((owner, namespace, name));
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn setup_initial_openness(&mut self) -> Result<()> {
        self.foreign_open()?;
        self.open_owners();
        Ok(())
    }

    pub(in crate::analyzer::store) fn open_owners(&mut self) {
        let openness = self.inventory_openness();
        for (owner, namespace) in openness {
            if namespace.is_some() {
                continue;
            }
            if let Some(row) = self.state.owners.get_mut(owner as usize) {
                row.open = true;
            }
        }
    }

    pub(in crate::analyzer::store) fn setup_absolute_sources(&mut self) -> Result<()> {
        let count =
            self.extra_rows("main.source_rust_import_targets")
                .map_or(0, |(columns, rows)| {
                    rows.filter(|row| self.cell_int(columns, row, "leading_absolute") == Some(1))
                        .count()
                });
        self.charge_bytes(count.saturating_mul(64));
        let Some((columns, rows)) = self.extra_rows("main.source_rust_import_targets") else {
            return Ok(());
        };
        let mut absolute_ordinals = HashSet::new();
        for row in rows {
            if self.cell_int(columns, row, "leading_absolute") != Some(1) {
                continue;
            }
            let (Some(blob), Some(ordinal)) = (
                self.cell_int(columns, row, "blob_id"),
                self.cell_int(columns, row, "ordinal"),
            ) else {
                continue;
            };
            absolute_ordinals.insert((blob, ordinal));
        }
        let impl_items = self.load_impl_item_absolutes()?;
        // The syntax row's module_path is the imported path; an ImportKey
        // instead identifies each placed source module for that ordinal.
        for key in self.state.imports.keys() {
            if key.import_ordinal >= 0
                && absolute_ordinals.contains(&(key.blob_id, key.import_ordinal))
            {
                self.state.absolute_sources.insert(*key);
            }
        }
        for key in impl_items {
            self.state.absolute_sources.insert(key);
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn load_impl_item_absolutes(
        &mut self,
    ) -> Result<Vec<ImportKey>> {
        let Some((impl_columns, impl_rows)) = self.extra_rows("cr_impl_sources") else {
            return Ok(Vec::new());
        };
        let sources = impl_rows
            .filter_map(|row| {
                Some((
                    self.cell_int(impl_columns, row, "blob_id")?,
                    self.cell_int(impl_columns, row, "relation_key")?,
                    self.cell_str_id(impl_columns, row, "module_path")?,
                    self.cell_int(impl_columns, row, "impl_declaration_id")?,
                ))
            })
            .collect::<Vec<_>>();
        let Some((item_columns, item_rows)) = self.extra_rows("main.source_rust_impl_items") else {
            return Ok(Vec::new());
        };
        let items = item_rows
            .filter_map(|row| {
                Some((
                    self.cell_int(item_columns, row, "blob_id")?,
                    self.cell_int(item_columns, row, "declaration_id")?,
                    self.cell_int(item_columns, row, "target_type_occurrence_id"),
                    self.cell_int(item_columns, row, "trait_type_occurrence_id"),
                ))
            })
            .collect::<Vec<_>>();
        let Some((type_columns, type_rows)) = self.extra_rows("main.source_rust_types") else {
            return Ok(Vec::new());
        };
        let types = type_rows
            .filter_map(|row| {
                Some((
                    self.cell_int(type_columns, row, "blob_id")?,
                    self.cell_int(type_columns, row, "occurrence_id")?,
                    self.cell_int(type_columns, row, "leading_absolute")?,
                ))
            })
            .collect::<Vec<_>>();
        let mut scratch = self.budget.temporary();
        scratch.ensure(
            items
                .len()
                .saturating_mul(96)
                .saturating_add(types.len().saturating_mul(64)),
        );
        let mut item_by_declaration = HashMap::new();
        for (blob, declaration, target, trait_) in items {
            item_by_declaration
                .entry((blob, declaration))
                .or_insert((target, trait_));
        }
        let absolute_types: HashSet<_> = types
            .into_iter()
            .filter_map(|(blob, occurrence, leading)| (leading == 1).then_some((blob, occurrence)))
            .collect();
        let mut keys = Vec::new();
        for (index, (blob_id, relation_key, module_path, declaration_id)) in
            sources.into_iter().enumerate()
        {
            if index % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(&(target_occurrence, trait_occurrence)) =
                item_by_declaration.get(&(blob_id, declaration_id))
            else {
                continue;
            };
            for (occurrence, base) in [(target_occurrence, -2), (trait_occurrence, -3)] {
                let Some(occurrence) = occurrence else {
                    continue;
                };
                if absolute_types.contains(&(blob_id, occurrence)) {
                    keys.push(ImportKey {
                        blob_id,
                        import_ordinal: base - 4 * relation_key,
                        module_path,
                    });
                }
            }
        }
        Ok(keys)
    }

    pub(in crate::analyzer::store) fn setup_seed_paths(&mut self, edition: &str) -> Result<()> {
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        let root = self.module_owner(identity, self.known.crate_);
        let extern_prelude = self.state.owner_by_key(identity, self.known.crate_, 0, -1);
        let inventory_rhs = self
            .state
            .owner_by_key(identity, self.known.empty, 0, -1)
            .filter(|&owner| self.state.owner(owner).parent_owner.is_none());
        let imports = self.state.imports.clone();
        for (key, import) in imports {
            let absolute = self.state.absolute_sources.contains(&key);
            let first_segment = self.state.segments.get(&(key, 0)).copied();
            let root_special = first_segment.is_some_and(|segment| {
                ["crate", "self", "super"]
                    .iter()
                    .any(|name| self.arena.string(segment) == *name)
            });
            let owner = if import.is_extern_crate {
                inventory_rhs
            } else if edition != "2015" && absolute {
                extern_prelude
            } else if edition == "2015" && (import.import_ordinal >= 0 || absolute) && !root_special
            {
                root
            } else {
                Some(import.owner)
            };
            let Some(owner) = owner else {
                continue;
            };
            self.path_insert(key, 0, owner);
        }
        for key in self.state.imports.keys().copied().collect::<Vec<_>>() {
            self.state.path_complete.insert((key, 0));
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn path_insert(
        &mut self,
        key: ImportKey,
        position: i64,
        owner: OwnerId,
    ) -> bool {
        let inserted = self.state.insert_path(key, position, owner);
        if inserted {
            self.paths_index
                .entry((key, position))
                .or_default()
                .push((position, owner));
            self.present_dirty.insert(key);
            self.pending_paths.push((key, position, owner));
        }
        inserted
    }

    pub(in crate::analyzer::store) fn target_insert(
        &mut self,
        key: TargetKey,
        value: TargetValue,
    ) -> bool {
        if self.state.targets.contains_key(&key) {
            return false;
        }
        self.charge::<(TargetKey, TargetValue)>(1);
        self.state.targets.insert(key, value);
        self.charge::<(TargetKey, TargetValue)>(1);
        self.target_index
            .entry((key.owner, key.namespace, key.name))
            .or_default()
            .push((key, value));
        if value.origin == self.known.declaration {
            self.declaration_dirty
                .insert((key.owner, key.namespace, key.name));
            self.declaration_endpoints
                .entry((key.owner, key.namespace, key.name))
                .or_default()
                .insert((
                    key.target_crate_key,
                    key.target_module_path,
                    key.target_name,
                ));
        }
        if let Some(keys) = self
            .lookups_by_name
            .get(&(key.owner, key.namespace, key.name))
        {
            self.present_dirty.extend(keys.iter().copied());
        }
        self.pending_targets.insert(key);
        true
    }

    pub(in crate::analyzer::store) fn name_insert(
        &mut self,
        owner: OwnerId,
        namespace: StrId,
        name: StrId,
    ) -> bool {
        if self.state.insert_name(owner, namespace, name) {
            self.pending_names.insert((owner, namespace, name));
            let row = self.state.owner(owner);
            if Some(row.crate_key) != self.identity()
                && row.blob_id == 0
                && row.binder_scope == 0
                && (namespace == self.known.type_ || namespace == self.known.value)
            {
                // BindingOpen name keys grow as the foreign graph is explored.
                self.charge::<(OwnerId, StrId, StrId)>(1);
                self.foreign_open_dirty.insert((owner, namespace, name));
                if self
                    .declaration_endpoints
                    .contains_key(&(owner, namespace, name))
                {
                    self.declaration_dirty.insert((owner, namespace, name));
                }
            }
            true
        } else {
            false
        }
    }
}

impl InvariantGapSink for Solver<'_> {
    fn own_modules(&self) -> &[String] {
        &self.owned_module_paths
    }

    fn publish_open_boundary_gap(
        &mut self,
        module_path: &str,
        invariant: BindingInvariant,
        details: &[String],
    ) {
        let subject = self.arena.find_str(module_path).unwrap_or(self.known.empty);
        let detail = serde_json::json!({
            "subject_level": "module",
            "reason": "OpenBoundary",
            "invariant": invariant.name(),
            "violations": details,
        })
        .to_string();
        self.push_gap(GapRow {
            gap_kind: Some(self.known.open_export_inventory),
            subject: Some(subject),
            detail: Some(detail),
            inventory_owner_module: Some(subject),
            inventory_source_module: Some(subject),
            inventory_source_path: None,
            inventory_namespace: None,
            inventory_secondary_namespace: None,
            inventory_binding_name: None,
            inventory_visibility: None,
            inventory_extra: 0,
            sources: Vec::new(),
        });
    }
}

// ---------------------------------------------------------------------------
// Stage 1a: positive saturation and insert-only certificates
// ---------------------------------------------------------------------------

impl Solver<'_> {
    pub(in crate::analyzer::store) fn stage1(&mut self) -> Result<()> {
        let mut round = 0usize;
        loop {
            let before_facts = self.state.targets.len()
                + self.state.paths.len()
                + self.state.lookups.len()
                + self.state.complete.len()
                + self.state.open_names.len();
            let stage1a_started = std::time::Instant::now();
            let timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage1a unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.stage1a()?;
            drop(timing);
            if timing_enabled() {
                eprintln!("stage1a {:?}", stage1a_started.elapsed());
            }
            let timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage1b unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            let deferred = self.stage1b()?;
            drop(timing);
            crate::profiling::note_with(|| {
                format!(
                    "rust_solver.stage1 unit={:02x?} round={} worklist={} newly_derived={} restart={}",
                    self.identity().map(|key| self.arena.key(key)),
                    round + 1,
                    self.pending_targets.len()
                        + self.pending_paths.len()
                        + self.pending_names.len(),
                    (self.state.targets.len()
                        + self.state.paths.len()
                        + self.state.lookups.len()
                        + self.state.complete.len()
                        + self.state.open_names.len())
                    .saturating_sub(before_facts),
                    usize::from(deferred)
                )
            });
            if deferred {
                continue;
            }
            let timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage1.components unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            let phase_timing = crate::profiling::scope_with(|| {
                "rust_solver.components.macro_open_names".to_owned()
            });
            let mut changed = self.macro_open_names()?;
            drop(phase_timing);
            let phase_timing =
                crate::profiling::scope_with(|| "rust_solver.components.sync_nodes".to_owned());
            self.sync_nodes();
            drop(phase_timing);
            let phase_timing =
                crate::profiling::scope_with(|| "rust_solver.components.rebuild_edges".to_owned());
            self.rebuild_edges()?;
            drop(phase_timing);
            let phase_timing = crate::profiling::scope_with(|| {
                "rust_solver.components.compute_components".to_owned()
            });
            self.compute_components()?;
            drop(phase_timing);
            let phase_timing = crate::profiling::scope_with(|| {
                "rust_solver.components.complete_components".to_owned()
            });
            let completed = self.complete_components()?;
            drop(phase_timing);
            changed += completed;
            drop(timing);
            crate::profiling::note_with(|| {
                format!(
                    "rust_solver.stage1 unit={:02x?} round={} worklist={} newly_derived={} restart=0",
                    self.identity().map(|key| self.arena.key(key)),
                    round + 1,
                    self.pending_targets.len()
                        + self.pending_paths.len()
                        + self.pending_names.len(),
                    changed
                )
            });
            round += 1;
            assert!(
                round < 4096,
                "binding solver stage 1 did not converge after {round} rounds"
            );
            if changed == 0 {
                break;
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn stage1a(&mut self) -> Result<()> {
        loop {
            let wrote = self.saturate()?;
            let timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.certificates unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            let issued = self.issue_certificates()?;
            drop(timing);
            crate::profiling::note_with(|| {
                format!(
                    "rust_solver.certificates unit={:02x?} newly_derived={}",
                    self.identity().map(|key| self.arena.key(key)),
                    issued
                )
            });
            if wrote == 0 && issued == 0 {
                return Ok(());
            }
        }
    }

    pub(in crate::analyzer::store) fn saturate(&mut self) -> Result<usize> {
        let _timing = crate::profiling::scope_with(|| {
            format!(
                "rust_solver.saturate unit={:02x?}",
                self.identity().map(|key| self.arena.key(key))
            )
        });
        let started = std::time::Instant::now();
        let mut total = 0;
        let mut timing_round = 0usize;
        loop {
            timing_round += 1;
            self.foreign.check_cancelled()?;
            let mut work = PassWork {
                delta: std::mem::take(&mut self.pending_targets),
                path_delta: std::mem::take(&mut self.pending_paths),
                name_delta: std::mem::take(&mut self.pending_names),
                lookup_new: BTreeSet::new(),
            };
            crate::profiling::note_with(|| {
                format!(
                    "rust_solver.saturate begin unit={:02x?} round={} worklist={} targets={} paths={} names={}",
                    self.identity().map(|key| self.arena.key(key)),
                    timing_round,
                    work.delta.len() + work.path_delta.len() + work.name_delta.len(),
                    work.delta.len(),
                    work.path_delta.len(),
                    work.name_delta.len()
                )
            });
            let mut added = 0;
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.local_demands unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.lookups(&work)?;
            work.lookup_new = std::mem::take(&mut self.lookup_new);
            added += self.demands(&work)?;
            // Refresh newly demanded foreign-name openness before declarations
            // or paths can receive irreversible completion certificates.
            added += self.refresh_foreign_name_openness()?;
            added += self.gap_names(&work)?;
            drop(phase_timing);
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.foreign_round unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.foreign_symbols(&work)?;
            added += self.foreign_conflicts(&work)?;
            added += self.foreign_macros(&work)?;
            added += self.foreign_roots(&work)?;
            let promoted = self.promote_reached_speculatives(&work)?;
            if promoted > 0 {
                added += promoted + 1;
            }
            drop(phase_timing);
            let pass_started = std::time::Instant::now();
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.paths unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.paths(&work)?;
            drop(phase_timing);
            if timing_enabled() {
                eprintln!("satpass paths: {:?} added={added}", pass_started.elapsed());
            }
            let closure_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.closure unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.glob_edges unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.glob_edges(&work)?;
            drop(phase_timing);
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.fallback_requests unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.fallback_requests()?;
            drop(phase_timing);
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.fallback unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.fallback()?;
            drop(phase_timing);
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.source_open unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.source_open()?;
            drop(phase_timing);
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.open_names unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.open_names()?;
            drop(phase_timing);
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.present unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.present()?;
            drop(phase_timing);
            drop(closure_timing);
            let pass_started = std::time::Instant::now();
            let phase_timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.saturate.admit unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            added += self.admit(&work)?;
            drop(phase_timing);
            if timing_enabled() {
                eprintln!("satpass admit: {:?} added={added}", pass_started.elapsed());
            }
            // Admission can create more foreign demands in this same pass.
            // Refresh them and project openness before completing declarations.
            let refreshed = self.refresh_foreign_name_openness()?;
            if refreshed > 0 {
                added += refreshed;
                added += self.open_names()?;
            }
            added += self.declaration_complete()?;
            crate::profiling::note_with(|| {
                format!(
                    "rust_solver.saturate end unit={:02x?} round={} worklist={} newly_derived={} restarts={} next_worklist={}",
                    self.identity().map(|key| self.arena.key(key)),
                    timing_round,
                    work.delta.len() + work.path_delta.len() + work.name_delta.len(),
                    added,
                    promoted,
                    self.pending_targets.len()
                        + self.pending_paths.len()
                        + self.pending_names.len()
                )
            });
            total += added;
            if added == 0 {
                if timing_enabled() {
                    eprintln!("saturate {:?}", started.elapsed());
                }
                return Ok(total);
            }
        }
    }

    pub(in crate::analyzer::store) fn issue_certificates(&mut self) -> Result<usize> {
        // Taken before the loop: a certificate issued below can make a prelude
        // read ready, and only the next saturation performs that read.
        let waiting = self.imports_waiting_for_prelude();
        let mut issued = 0;
        loop {
            let paths = self.path_complete_pass(&waiting)?;
            issued += paths;
            let imports = self.import_complete_pass(&waiting)?;
            issued += imports;
            if paths == 0 && imports == 0 {
                return Ok(issued);
            }
        }
    }

    pub(in crate::analyzer::store) fn lookups(&mut self, work: &PassWork) -> Result<usize> {
        let mut added = 0;
        let deltas = work.path_delta.clone();
        for (key, position, path_owner) in deltas {
            let source = self.import(&key);
            let mask = self.mask_for(&key);
            let mut names = Vec::new();
            if let Some(segment) = self.state.segments.get(&(key, position)).copied() {
                let segment_text = self.arena.string(segment);
                if !matches!(segment_text, "crate" | "self" | "super") {
                    let owner = if path_owner == source.owner && source.bound_name == Some(segment)
                    {
                        mask.map(|mask| mask_owner(&self.state, &mask))
                            .unwrap_or(path_owner)
                    } else {
                        path_owner
                    };
                    names.push((position, owner, self.known.type_, segment));
                }
            }
            if position == source.segments
                && !source.is_glob
                && let Some(imported) = source.imported_name
            {
                let owner = if path_owner == source.owner && source.bound_name == Some(imported) {
                    mask.map(|mask| mask_owner(&self.state, &mask))
                        .unwrap_or(path_owner)
                } else {
                    path_owner
                };
                for namespace in [self.known.type_, self.known.value, self.known.macro_] {
                    names.push((position, owner, namespace, imported));
                }
            }
            for (position, owner, namespace, name) in names {
                self.charge_bytes(64);
                if self
                    .state
                    .insert_lookup(key, position, owner, namespace, name)
                {
                    self.queue_prelude_open(key, position, owner, namespace, name);
                    self.lookup_index
                        .entry(key)
                        .or_default()
                        .push((position, owner, namespace, name));
                    self.lookup_positions_by_name
                        .entry((owner, namespace, name))
                        .or_default()
                        .push((key, position));
                    self.lookups_by_name
                        .entry((owner, namespace, name))
                        .or_default()
                        .insert(key);
                    self.present_dirty.insert(key);
                    if self.dependency_names.contains(&name)
                        || matches!(self.arena.string(name), "std" | "core" | "alloc")
                    {
                        self.dependency_lookup_count += 1;
                        self.dependency_lookups
                            .entry(name)
                            .or_default()
                            .push((key, position, owner, namespace, name));
                    }
                    self.lookup_new.insert((owner, namespace, name));
                    self.queue_targets_at(owner, namespace, name);
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn demands(&mut self, work: &PassWork) -> Result<usize> {
        let mut wanted = Vec::new();
        for &key in &work.delta {
            wanted.push((key.owner, key.namespace, key.name));
        }
        wanted.extend(work.lookup_new.iter().copied());
        // Keep the original glob-major order while seeking only owners present
        // in the deltas. The primary glob relation is ordered by source; the
        // reverse index is maintained when a new glob is discovered.
        let mut active_budget = self.budget.temporary();
        let mut active = BTreeSet::new();
        let mut previous = None;
        for &(owner, _, _) in &work.name_delta {
            if previous == Some(owner) {
                continue;
            }
            previous = Some(owner);
            for &glob in self.state.globs.range((owner, 0)..=(owner, u32::MAX)) {
                if !active.contains(&glob) {
                    active_budget.ensure(64);
                    active.insert(glob);
                }
            }
        }
        previous = None;
        for key in &work.delta {
            if previous == Some(key.owner) {
                continue;
            }
            previous = Some(key.owner);
            for &(target, source) in self
                .globs_by_target
                .range((key.owner, 0)..=(key.owner, u32::MAX))
            {
                let glob = (source, target);
                if !active.contains(&glob) {
                    active_budget.ensure(64);
                    active.insert(glob);
                }
            }
        }
        for (glob_owner, target_owner) in active {
            for &(_, namespace, name) in work
                .name_delta
                .range((glob_owner, 0, 0)..=(glob_owner, u32::MAX, u32::MAX))
            {
                wanted.push((target_owner, namespace, name));
            }
            let first = TargetKey {
                owner: target_owner,
                namespace: 0,
                name: 0,
                target_crate_key: 0,
                target_module_path: 0,
                target_name: 0,
            };
            let last = TargetKey {
                owner: target_owner,
                namespace: u32::MAX,
                name: u32::MAX,
                target_crate_key: u32::MAX,
                target_module_path: u32::MAX,
                target_name: u32::MAX,
            };
            for key in work.delta.range(first..=last) {
                let masked = self
                    .state
                    .masks
                    .get(&glob_owner)
                    .is_some_and(|mask| mask.name != key.name);
                if !masked {
                    wanted.push((glob_owner, key.namespace, key.name));
                }
            }
        }
        for &(owner, namespace, name) in &work.name_delta {
            if let Some(parent) = self.state.owner(owner).parent_owner {
                wanted.push((parent, namespace, name));
            }
        }
        self.shuffle(&mut wanted);
        let mut added = 0;
        for (owner, namespace, name) in wanted {
            if self.name_insert(owner, namespace, name) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn paths(&mut self, work: &PassWork) -> Result<usize> {
        let mut added = 0;
        let mut inserts = Vec::new();
        for &(key, position, path_owner) in &work.path_delta {
            if let Some(segment) = self.state.segments.get(&(key, position)).copied() {
                let text = self.arena.string(segment);
                let destination_path = match text {
                    "crate" if position == 0 => Some(self.known.crate_),
                    "self" => Some(self.state.owner(path_owner).module_path),
                    "super" => {
                        self.member_parent_module(self.state.owner(path_owner).module_path)?
                    }
                    _ => None,
                };
                if let Some(destination_path) = destination_path {
                    let current = *self.state.owner(path_owner);
                    if let Some(destination) =
                        self.module_owner(current.crate_key, destination_path)
                    {
                        inserts.push((key, position + 1, destination));
                    } else if Some(current.crate_key) != self.identity() {
                        added += self.demand_foreign_path_owner(
                            key,
                            current.crate_key,
                            destination_path,
                        )?;
                    }
                }
            }
        }
        let reads = self.delta_reads(&work.delta);
        for (binding_key, binding, key, position, binding_owner, namespace, name) in reads {
            if namespace != self.known.type_ {
                continue;
            }
            let Some(segment) = self.state.segments.get(&(key, position)).copied() else {
                continue;
            };
            if segment != name {
                continue;
            }
            let segment_text = self.arena.string(segment);
            if matches!(segment_text, "crate" | "self" | "super") {
                continue;
            }
            let destination_path = if binding_key.target_name == self.known.self_ {
                binding_key.target_module_path
            } else {
                let text = format!(
                    "{}::{}",
                    self.arena.string(binding_key.target_module_path),
                    self.arena.string(binding_key.target_name)
                );
                self.intern(&text)
            };
            if self.state.local_seed_witnesses.contains(&(
                binding.declaration_blob_id.unwrap_or(i64::MIN),
                binding.declaration_site.unwrap_or(i64::MIN),
            )) {
                continue;
            }
            let source = self.import(&key);
            let requesting = self.state.owner(source.owner);
            let current = self.state.owner(binding_owner);
            let domain = self.binding_domain(&binding, current.module_path);
            let accessible = binding.visibility == self.known.public
                || (requesting.crate_key == current.crate_key
                    && domain
                        .map(|domain| {
                            self.arena.string(requesting.module_path) == self.arena.string(domain)
                                || module_path_prefix(
                                    self.arena.string(domain),
                                    self.arena.string(requesting.module_path),
                                )
                        })
                        .unwrap_or(false));
            if !accessible {
                continue;
            }
            let Some(destination) =
                self.module_owner(binding_key.target_crate_key, destination_path)
            else {
                if Some(binding_key.target_crate_key) != self.identity() {
                    added += self.demand_foreign_path_owner(
                        key,
                        binding_key.target_crate_key,
                        destination_path,
                    )?;
                }
                continue;
            };
            inserts.push((key, position + 1, destination));
        }
        self.shuffle(&mut inserts);
        for (key, position, owner) in inserts {
            if self.path_insert(key, position, owner) {
                self.queue_path_targets(key, position, owner);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Demand a reached provider before abandoning a route. The native worker
    /// restarts with its selected containers when this is a new frontier read.
    /// If it is still unavailable, publish an open boundary for the source
    /// module; a captured proof that the container does not exist is final.
    fn demand_foreign_path_owner(
        &mut self,
        import: ImportKey,
        unit: KeyId,
        module: StrId,
    ) -> Result<usize> {
        if self.missing_foreign_paths.contains(&(import, unit, module)) {
            return Ok(0);
        }
        self.charge::<(ImportKey, KeyId, StrId)>(1);
        self.missing_foreign_paths.insert((import, unit, module));
        let key = LookupKey::Unit {
            unit_key: *self.arena.key(unit),
        };
        let witnesses = self.capture(Reader::Containers, vec![key.clone()])?;
        let captured = witnesses
            .iter()
            .flat_map(|witness| &witness.captures)
            .find(|capture| capture.key == key);
        if let Some(captured) = captured
            && !captured.rows.iter().any(|row| {
                self.row_text(Reader::Containers, &key, row, "container_path")
                    .is_some_and(|path| path == self.arena.string(module))
            })
        {
            return Ok(0);
        }
        self.charge_bytes(512);
        let subject = import.module_path;
        let detail = serde_json::json!({
            "subject_level": "module",
            "reason": "OpenBoundary",
            "boundary": "workspace_local",
        })
        .to_string();
        self.push_gap(GapRow {
            gap_kind: Some(self.known.open_export_inventory),
            subject: Some(subject),
            detail: Some(detail),
            inventory_owner_module: Some(subject),
            inventory_source_module: Some(subject),
            inventory_source_path: None,
            inventory_namespace: None,
            inventory_secondary_namespace: None,
            inventory_binding_name: None,
            inventory_visibility: None,
            inventory_extra: 0,
            sources: Vec::new(),
        });
        let identity = self.identity();
        for owner in &mut self.state.owners {
            if Some(owner.crate_key) == identity && owner.module_path == subject {
                owner.open = true;
            }
        }
        Ok(1)
    }

    pub(in crate::analyzer::store) fn queue_targets_at(
        &mut self,
        owner: OwnerId,
        namespace: StrId,
        name: StrId,
    ) {
        if let Some(targets) = self.target_index.get(&(owner, namespace, name)) {
            self.pending_targets
                .extend(targets.iter().map(|(key, _)| *key));
        }
    }

    fn queue_path_targets(&mut self, key: ImportKey, position: i64, owner: OwnerId) {
        let Some(import) = self.state.imports.get(&key).copied() else {
            return;
        };
        if import.segments != position {
            return;
        }
        for ((_, _, name), targets) in self
            .target_index
            .range((owner, StrId::MIN, StrId::MIN)..=(owner, StrId::MAX, StrId::MAX))
        {
            if import.is_glob || import.imported_name == Some(*name) {
                self.pending_targets
                    .extend(targets.iter().map(|(key, _)| *key));
            }
        }
    }

    fn queue_released_glob_targets(&mut self, key: ImportKey, namespace: StrId) {
        let Some(import) = self.state.imports.get(&key).copied() else {
            return;
        };
        if import.is_glob {
            return;
        }
        let Some(bound) = import.bound_name else {
            return;
        };
        if !self.releases_namespace(&key, namespace) {
            return;
        }
        for &(_, target_owner) in self
            .state
            .globs
            .range((import.owner, OwnerId::MIN)..=(import.owner, OwnerId::MAX))
        {
            if let Some(targets) = self.target_index.get(&(target_owner, namespace, bound)) {
                self.pending_targets
                    .extend(targets.iter().map(|(key, _)| *key));
            }
        }
    }

    pub(in crate::analyzer::store) fn member_parent_module(
        &mut self,
        module_path: StrId,
    ) -> Result<Option<StrId>> {
        let parents = self
            .arena
            .members
            .iter()
            .filter(|member| {
                member.module_path == module_path
                    && self.arena.string(member.placement) != "include"
            })
            .filter_map(|member| member.parent_module_path)
            .collect::<BTreeSet<_>>();
        if parents.len() > 1 {
            let details = parents
                .iter()
                .map(|parent| self.arena.string(*parent).to_owned())
                .collect::<Vec<_>>();
            fail_closed(
                self,
                InvariantViolation::new(BindingInvariant::SuperParentUnique, details),
            );
        }
        Ok(parents.into_iter().next())
    }

    pub(in crate::analyzer::store) fn binding_domain(
        &self,
        binding: &TargetValue,
        provider_module: StrId,
    ) -> Option<StrId> {
        match self.arena.string(binding.visibility) {
            "private" => Some(provider_module),
            "crate" => Some(self.known.crate_),
            "restricted" => binding.restricted_module_path,
            _ => None,
        }
    }

    pub(in crate::analyzer::store) fn delta_reads(
        &self,
        delta: &BTreeSet<TargetKey>,
    ) -> Vec<(
        TargetKey,
        TargetValue,
        ImportKey,
        i64,
        OwnerId,
        StrId,
        StrId,
    )> {
        let mut reads = Vec::new();
        #[cfg(any(test, feature = "test-support"))]
        let mut visited = delta.len();
        for &key in delta {
            let Some(&value) = self.state.targets.get(&key) else {
                continue;
            };
            if let Some(lookups) =
                self.lookup_positions_by_name
                    .get(&(key.owner, key.namespace, key.name))
            {
                #[cfg(any(test, feature = "test-support"))]
                {
                    visited = visited.saturating_add(lookups.len());
                }
                for &(lookup_key, position) in lookups {
                    reads.push((
                        key,
                        value,
                        lookup_key,
                        position,
                        key.owner,
                        key.namespace,
                        key.name,
                    ));
                }
            }
        }
        for read in self.prelude_reads() {
            #[cfg(any(test, feature = "test-support"))]
            {
                visited = visited.saturating_add(1);
            }
            let value = TargetValue {
                declaration_blob_id: Some(0),
                declaration_site: Some(0),
                origin: self.known.prelude,
                visibility: self.known.public,
                restricted_module_path: None,
            };
            let key = TargetKey {
                owner: read.owner,
                namespace: self.known.type_,
                name: read.name,
                target_crate_key: read.dependency,
                target_module_path: self.known.crate_,
                target_name: self.known.self_,
            };
            reads.push((
                key,
                value,
                read.key,
                read.position,
                read.owner,
                self.known.type_,
                read.name,
            ));
        }
        #[cfg(any(test, feature = "test-support"))]
        super::note_native_binding_work_for_test(visited);
        reads
    }

    fn dependency_key_live(&self, dependency: &super::arena::DependencyRow) -> bool {
        let Some(key) = dependency.dependency_key else {
            return false;
        };
        self.identity() == Some(key)
            || dependency
                .pass_unit_id
                .is_some_and(|unit| self.live_foreign_units.contains(&(key, unit)))
    }

    fn live_dependency(&self, name: StrId) -> bool {
        self.dependencies_by_extern
            .get(&name)
            .into_iter()
            .flatten()
            .any(|&index| self.dependency_key_live(&self.arena.dependencies[index]))
    }

    fn unindexed_dependency(&self, name: StrId) -> bool {
        self.dependencies_by_extern
            .get(&name)
            .into_iter()
            .flatten()
            .any(|&index| self.arena.dependencies[index].dependency_key.is_none())
    }

    fn extern_inventory_entry(&self, name: StrId) -> bool {
        self.inventory_by_extern.contains_key(&name)
    }

    fn live_inventory_key(&self, name: StrId) -> Option<super::arena::KeyId> {
        self.inventory_by_extern
            .get(&name)
            .into_iter()
            .flatten()
            .find_map(|&index| {
                let row = &self.arena.extern_inventory[index];
                let key = row.dependency_key?;
                let self_entry =
                    self.arena.string(row.extern_name) == "self" && self.identity() == Some(key);
                (self_entry
                    || row
                        .pass_unit_id
                        .is_some_and(|unit| self.live_foreign_units.contains(&(key, unit))))
                .then_some(key)
            })
    }

    fn live_extern_inventory(&self, name: StrId) -> bool {
        self.live_inventory_key(name).is_some()
    }

    fn strong_type_target(&self, owner: OwnerId, name: StrId) -> bool {
        let first = TargetKey {
            owner,
            namespace: self.known.type_,
            name,
            target_crate_key: 0,
            target_module_path: 0,
            target_name: 0,
        };
        let last = TargetKey {
            target_crate_key: u32::MAX,
            target_module_path: u32::MAX,
            target_name: u32::MAX,
            ..first
        };
        self.state
            .targets
            .range(first..=last)
            .any(|(_, value)| matches!(self.arena.string(value.origin), "declaration" | "reexport"))
    }

    fn mask_excludes(&self, owner: OwnerId, key: &ImportKey) -> bool {
        self.state.masks.get(&owner).is_some_and(|mask| {
            key.blob_id == mask.blob_id
                && key.import_ordinal == mask.import_ordinal
                && key.module_path == mask.module_path
        })
    }

    fn any_named_import(
        &self,
        owner: OwnerId,
        name: StrId,
        exclude_mask_import: bool,
        require_extern: Option<bool>,
    ) -> bool {
        self.named_imports_by_owner_name
            .get(&(owner, name))
            .into_iter()
            .flatten()
            .any(|key| {
                let import = self.import(key);
                require_extern
                    .map(|value| import.is_extern_crate == value)
                    .unwrap_or(true)
                    && !(exclude_mask_import
                        && self.state.masks.contains_key(&owner)
                        && self.mask_excludes(owner, key))
            })
    }

    /// The named imports of `name` that `owner` sees. A mask owner sees its
    /// base owner's imports except the one it masks.
    fn visible_named_imports(
        &self,
        owner: OwnerId,
        name: StrId,
    ) -> impl Iterator<Item = &ImportKey> {
        let base = self
            .state
            .masks
            .get(&owner)
            .map_or(owner, |mask| mask.base_owner);
        self.named_imports_by_owner_name
            .get(&(base, name))
            .into_iter()
            .flatten()
            .filter(move |key| !self.mask_excludes(owner, key))
    }

    fn unreleased_named_import(&self, owner: OwnerId, name: StrId, namespace: StrId) -> bool {
        self.visible_named_imports(owner, name)
            .any(|key| !self.releases_namespace(key, namespace))
    }

    /// Whether a named import hides `name` from every outer scope for good.
    /// Rust reserves all three namespaces for an import that resolves in none,
    /// and releases the others once it resolves in one. An import that is still
    /// incomplete in any namespace can release this one later, so callers must
    /// keep waiting on the outer scopes until all three are certified.
    fn named_import_reserves(&self, owner: OwnerId, name: StrId, namespace: StrId) -> bool {
        self.visible_named_imports(owner, name).any(|key| {
            [self.known.type_, self.known.value, self.known.macro_]
                .into_iter()
                .all(|each| self.state.import_complete.contains(&(*key, each)))
                && !self.releases_namespace(key, namespace)
        })
    }

    /// How an import's root lookup of `name` at `owner` relates to the extern
    /// prelude, which Rust reads only after every enclosing scope.
    fn prelude_root(&self, key: &ImportKey, owner: OwnerId, name: StrId) -> PreludeRoot {
        use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude;
        let Some(dependency) = self
            .dependencies_by_extern
            .get(&name)
            .into_iter()
            .flatten()
            .find_map(|&index| self.arena.dependencies[index].dependency_key)
        else {
            return PreludeRoot::Unread;
        };
        let context = self.state.owner(owner);
        let private_inventory = self.identity() == Some(context.crate_key)
            && context.module_path == self.known.empty
            && context.blob_id == 0
            && context.binder_scope == -1;
        if private_inventory
            || self.import(key).is_extern_crate
            || self.extern_prelude_availability(key, owner) != RustImplicitPrelude::Enabled
        {
            return PreludeRoot::Unread;
        }
        let mut waiting = false;
        let mut scope = Some(owner);
        let mut visited = BTreeSet::new();
        while let Some(current) = scope {
            assert!(visited.insert(current), "owner parents are acyclic");
            if self.strong_type_target(current, name)
                || self.named_import_reserves(current, name, self.known.type_)
            {
                return PreludeRoot::Unread;
            }
            waiting |= self.unreleased_named_import(current, name, self.known.type_)
                || (current != owner
                    && !self
                        .state
                        .complete
                        .contains(&(current, self.known.type_, name)));
            scope = self.state.owner(current).parent_owner;
        }
        if waiting {
            PreludeRoot::Waiting
        } else {
            PreludeRoot::Ready(dependency)
        }
    }

    /// The imports whose root can still turn out to be an extern crate.
    fn imports_waiting_for_prelude(&self) -> BTreeSet<ImportKey> {
        self.dependency_lookups
            .values()
            .flatten()
            .filter(|&&(key, position, owner, namespace, name)| {
                position == 0
                    && namespace == self.known.type_
                    && matches!(self.prelude_root(&key, owner, name), PreludeRoot::Waiting)
            })
            .map(|&(key, ..)| key)
            .collect()
    }

    fn visible_extern_root(&self, root: OwnerId, name: StrId) -> bool {
        // `visible` starts at the lookup owner; a parent joins only while the
        // current owner has no masking named import, glob destination or type
        // target. The outer query then wants an explicit `extern crate` at one
        // visible owner whose base owner still has no named non-extern import.
        let mut visible = vec![root];
        let mut current = root;
        let mut visited = BTreeSet::new();
        visited.insert(root);
        while let Some(parent) = self.state.owner(current).parent_owner {
            if !visited.insert(parent) {
                break;
            }
            let base = self
                .state
                .masks
                .get(&current)
                .map(|mask| mask.base_owner)
                .unwrap_or(current);
            if self.any_named_import(base, name, true, None) {
                break;
            }
            let first = TargetKey {
                owner: current,
                namespace: self.known.type_,
                name,
                target_crate_key: 0,
                target_module_path: 0,
                target_name: 0,
            };
            let last = TargetKey {
                target_crate_key: u32::MAX,
                target_module_path: u32::MAX,
                target_name: u32::MAX,
                ..first
            };
            if self.glob_destination_owners.contains(&current)
                || self.state.targets.range(first..=last).next().is_some()
            {
                break;
            }
            visible.push(parent);
            current = parent;
        }
        for &owner in &visible {
            let base = self
                .state
                .masks
                .get(&owner)
                .map(|mask| mask.base_owner)
                .unwrap_or(owner);
            if !self.any_named_import(base, name, true, Some(true)) {
                continue;
            }
            if self.live_extern_inventory(name) {
                continue;
            }
            if self.any_named_import(base, name, true, Some(false)) {
                continue;
            }
            return true;
        }
        false
    }

    fn extern_prelude_availability(
        &self,
        key: &ImportKey,
        owner: OwnerId,
    ) -> brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude {
        use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude;
        let context = self.state.owner(owner);
        let state = self
            .arena
            .prelude
            .get(&context.module_path)
            .copied()
            .unwrap_or(RustImplicitPrelude::Unknown);
        crate::analyzer::store::rust_crates::derivation::extern_prelude_availability(
            state,
            self.state.absolute_sources.contains(key)
                || (key.import_ordinal >= 0
                    && self.arena.edition_2015
                    && self.arena.prelude.contains_key(&context.module_path)),
        )
    }

    fn queue_prelude_open(
        &mut self,
        key: ImportKey,
        position: i64,
        owner: OwnerId,
        namespace: StrId,
        name: StrId,
    ) {
        if position == 0
            && namespace == self.known.type_
            && !self.import(&key).is_extern_crate
            && self.extern_prelude_availability(&key, owner)
                == brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::Unknown
        {
            self.charge_bytes(std::mem::size_of::<(OwnerId, StrId, StrId)>());
            self.pending_prelude_opens.push((owner, namespace, name));
        }
    }

    pub(in crate::analyzer::store) fn prelude_reads(&self) -> Vec<PreludeRead> {
        let Some(identity) = self.identity() else {
            return Vec::new();
        };
        if self.dependency_lookup_count == 0 {
            return Vec::new();
        }
        let mut reads = Vec::new();
        for entries in self.dependency_lookups.values() {
            for &(key, position, owner, namespace, name) in entries {
                if position != 0 || namespace != self.known.type_ {
                    continue;
                }
                let PreludeRoot::Ready(dependency) = self.prelude_root(&key, owner, name) else {
                    continue;
                };
                reads.push(PreludeRead {
                    key,
                    position,
                    owner,
                    name,
                    dependency,
                });
            }
        }
        // Synthetic extern-inventory arm, bounded to this crate's private
        // inventory owner before visiting lookups.
        let rhs = self
            .state
            .owner_by_key(identity, self.known.empty, 0, -1)
            .filter(|&owner| self.state.owner(owner).parent_owner.is_none());
        if let Some(rhs) = rhs {
            for entries in self.dependency_lookups.values() {
                for &(key, position, owner, namespace, name) in entries {
                    if owner != rhs || position != 0 || namespace != self.known.type_ {
                        continue;
                    }
                    let source = self.import(&key);
                    if !source.is_extern_crate {
                        continue;
                    }
                    let Some(inventory) = self.live_inventory_key(name) else {
                        continue;
                    };
                    reads.push(PreludeRead {
                        key,
                        position,
                        owner,
                        name,
                        dependency: inventory,
                    });
                }
            }
        }
        reads
    }

    pub(in crate::analyzer::store) fn glob_edges(&mut self, work: &PassWork) -> Result<usize> {
        // Compare the incremental join with a full join over the paths visible
        // to this pass. Paths created by paths() are queued for the next pass,
        // except when their import is already selected by this pass's delta.
        #[cfg(test)]
        let expected = {
            let selected: BTreeSet<_> = work
                .path_delta
                .iter()
                .filter_map(|&(key, position, _)| {
                    self.state
                        .imports
                        .get(&key)
                        .filter(|import| import.is_glob && position == import.segments)
                        .map(|_| key)
                })
                .collect();
            let pending: BTreeSet<_> = self.pending_paths.iter().copied().collect();
            let mut edges = self.state.globs.clone();
            for (&key, destinations) in &self.glob_destinations {
                let import = &self.state.imports[&key];
                for &(position, owner) in self
                    .paths_index
                    .get(&(key, import.segments))
                    .into_iter()
                    .flatten()
                {
                    if !self.glob_edges_initialized
                        || selected.contains(&key)
                        || !pending.contains(&(key, position, owner))
                    {
                        edges.extend(destinations.iter().map(|&destination| (destination, owner)));
                    }
                }
            }
            edges
        };
        let mut added = 0;
        let mut keys = BTreeSet::new();
        if self.glob_edges_initialized {
            for &(key, position, _) in &work.path_delta {
                if let Some(import) = self.state.imports.get(&key)
                    && import.is_glob
                    && position == import.segments
                {
                    keys.insert(key);
                }
            }
        } else {
            self.glob_edges_initialized = true;
            for (&key, import) in &self.state.imports {
                if import.is_glob {
                    keys.insert(key);
                }
            }
        }
        let mut keys = keys.into_iter().collect::<Vec<_>>();
        self.shuffle(&mut keys);
        for key in keys {
            let Some(import) = self.state.imports.get(&key).copied() else {
                continue;
            };
            let Some(destinations) = self.glob_destinations.get(&key).cloned() else {
                continue;
            };
            let Some(providers) = self.paths_index.get(&(key, import.segments)).cloned() else {
                continue;
            };
            for destination in destinations {
                for &(_position, path_owner) in &providers {
                    if !self.state.globs.contains(&(destination, path_owner)) {
                        self.charge_bytes(64);
                        assert!(self.state.insert_glob(destination, path_owner));
                        assert!(self.globs_by_target.insert((path_owner, destination)));
                        self.glob_names(destination, path_owner);
                        added += 1;
                    }
                }
            }
        }
        #[cfg(test)]
        assert_eq!(
            self.state.globs, expected,
            "incremental glob edges differ from full join"
        );
        Ok(added)
    }

    /// `cr_binding_glob_names`: both owners inherit each other's names, the
    /// consumer through its mask filter.
    fn glob_names(&mut self, glob_owner: OwnerId, target_owner: OwnerId) {
        let names = self
            .state
            .names
            .range((glob_owner, 0, 0)..=(glob_owner, u32::MAX, u32::MAX))
            .copied()
            .collect::<Vec<_>>();
        for (owner, namespace, name) in &names {
            debug_assert_eq!(*owner, glob_owner);
            if self.name_insert(target_owner, *namespace, *name) {
                self.pending_names.insert((target_owner, *namespace, *name));
            }
        }
        let mask = self.state.masks.get(&glob_owner).copied();
        let first = TargetKey {
            owner: target_owner,
            namespace: 0,
            name: 0,
            target_crate_key: 0,
            target_module_path: 0,
            target_name: 0,
        };
        let last = TargetKey {
            owner: target_owner,
            namespace: u32::MAX,
            name: u32::MAX,
            target_crate_key: u32::MAX,
            target_module_path: u32::MAX,
            target_name: u32::MAX,
        };
        let targets = self
            .state
            .targets
            .range(first..=last)
            .map(|(&key, _)| key)
            .collect::<Vec<_>>();
        for target in targets {
            if mask.is_some_and(|mask| mask.name != target.name) {
                continue;
            }
            if self.name_insert(glob_owner, target.namespace, target.name) {
                self.pending_names
                    .insert((glob_owner, target.namespace, target.name));
            }
        }
    }

    pub(in crate::analyzer::store) fn fallback_requests(&mut self) -> Result<usize> {
        let mut added = 0;
        for (owner, namespace, name) in std::mem::take(&mut self.fallback_dirty) {
            if self.state.owner(owner).parent_owner.is_none()
                || self.target_index.contains_key(&(owner, namespace, name))
            {
                continue;
            }
            if self.unreleased_named_import(owner, name, namespace) {
                // Ask again next pass: the import can still release the namespace.
                self.fallback_dirty.insert((owner, namespace, name));
                continue;
            }
            if self.state.fallback.insert((owner, namespace, name)) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn fallback(&mut self) -> Result<usize> {
        let mut added = 0;
        let fallbacks = self.state.fallback.clone();
        for (owner, namespace, name) in fallbacks {
            let Some(parent) = self.state.owner(owner).parent_owner else {
                continue;
            };
            let mut copies = self
                .target_index
                .get(&(parent, namespace, name))
                .cloned()
                .unwrap_or_default();
            copies.sort_unstable_by_key(|(key, _)| *key);
            for (key, value) in copies {
                let fallback_key = TargetKey { owner, ..key };
                if self.target_insert(fallback_key, value) {
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn present(&mut self) -> Result<usize> {
        let mut added = 0;
        let mut wanted = Vec::new();
        let local_targets = self.local_seed_targets();
        let keys = if self.present_all_dirty || !self.present_initialized {
            self.present_initialized = true;
            self.present_all_dirty = false;
            self.present_dirty.clear();
            self.state.imports.keys().copied().collect::<BTreeSet<_>>()
        } else {
            std::mem::take(&mut self.present_dirty)
        };
        for key in keys {
            let Some(import) = self.state.imports.get(&key).copied() else {
                continue;
            };
            if let Some(lookups) = self.lookup_index.get(&key) {
                for &(position, owner, namespace, name) in lookups {
                    if position >= import.segments || namespace != self.known.type_ {
                        continue;
                    }
                    let Some(candidates) = self.target_index.get(&(owner, namespace, name)) else {
                        continue;
                    };
                    for (_target_key, target) in candidates {
                        if target.origin != self.known.declaration {
                            continue;
                        }
                        let is_local = local_targets.contains(&(
                            target.declaration_blob_id.unwrap_or(i64::MIN),
                            target.declaration_site.unwrap_or(i64::MIN),
                        ));
                        if !is_local {
                            continue;
                        }
                        for namespace in [self.known.type_, self.known.value, self.known.macro_] {
                            wanted.push((key, namespace));
                        }
                    }
                }
            }
            if import.is_extern_crate && import.bound_name.is_some() {
                wanted.push((key, self.known.type_));
            }
            if import.is_glob || import.bound_name.is_none() {
                continue;
            }
            let Some(paths) = self.paths_index.get(&(key, import.segments)) else {
                continue;
            };
            for &(_position, path_owner) in paths {
                for (
                    _binding_key,
                    binding,
                    path_key,
                    binding_position,
                    binding_owner,
                    namespace,
                    name,
                ) in self.reads_for_path(
                    key,
                    import.segments,
                    path_owner,
                    &self.lookup_index,
                    &self.target_index,
                ) {
                    let _ = binding_position;
                    if name != import.imported_name.unwrap_or(self.known.empty) {
                        continue;
                    }
                    let owner = self.state.owner(import.owner);
                    let exporting = self.state.owner(binding_owner);
                    let domain = self.binding_domain(&binding, exporting.module_path);
                    let accessible = binding.visibility == self.known.public
                        || (owner.crate_key == exporting.crate_key
                            && domain
                                .map(|domain| {
                                    self.arena.string(owner.module_path)
                                        == self.arena.string(domain)
                                        || module_path_prefix(
                                            self.arena.string(domain),
                                            self.arena.string(owner.module_path),
                                        )
                                })
                                .unwrap_or(false));
                    if accessible {
                        wanted.push((path_key, namespace));
                    }
                }
            }
        }
        // `use ::dep as f` resolves its last segment in the extern prelude. An
        // `extern crate` read binds the same namespace the arm above records.
        for read in self.prelude_reads() {
            let import = self.import(&read.key);
            if read.position == import.segments && import.bound_name.is_some() {
                wanted.push((read.key, self.known.type_));
            }
        }
        self.shuffle(&mut wanted);
        for (key, namespace) in wanted {
            if !self.state.import_present.contains(&(key, namespace)) {
                let import = self.import(&key);
                if let Some(bound) = import.bound_name {
                    let globbed = self.named_import_after_glob(key, namespace, bound);
                    if globbed {
                        fail_closed(
                            self,
                            InvariantViolation::new(
                                BindingInvariant::NamedImportAfterGlobAdmission,
                                vec![format!(
                                    "named import present after glob admission for {namespace:?}"
                                )],
                            ),
                        );
                    }
                }
            }
            if self.state.import_present.insert((key, namespace)) {
                for other in [self.known.type_, self.known.value, self.known.macro_] {
                    if other != namespace {
                        self.queue_released_glob_targets(key, other);
                    }
                }
                added += 1;
            }
        }
        Ok(added)
    }

    fn named_import_after_glob(&self, key: ImportKey, namespace: StrId, name: StrId) -> bool {
        self.destinations_by_import
            .get(&key)
            .is_some_and(|destinations| {
                destinations.iter().any(|owner| {
                    self.target_index
                        .get(&(*owner, namespace, name))
                        .is_some_and(|targets| {
                            targets
                                .iter()
                                .any(|(_, target)| target.origin == self.known.glob_reexport)
                        })
                })
            })
    }

    pub(in crate::analyzer::store) fn reads_for_path(
        &self,
        key: ImportKey,
        position: i64,
        path_owner: OwnerId,
        lookups_by_key: &LookupsByKey,
        targets_by_name: &TargetsByName,
    ) -> Vec<(
        TargetKey,
        TargetValue,
        ImportKey,
        i64,
        OwnerId,
        StrId,
        StrId,
    )> {
        let mut reads = Vec::new();
        let Some(lookups) = lookups_by_key.get(&key) else {
            return reads;
        };
        for &(lookup_position, owner, namespace, name) in lookups {
            if lookup_position != position || owner != path_owner {
                continue;
            }
            if let Some(targets) = targets_by_name.get(&(owner, namespace, name)) {
                for (target_key, target) in targets {
                    reads.push((*target_key, *target, key, position, owner, namespace, name));
                }
            }
        }
        reads
    }

    pub(in crate::analyzer::store) fn local_seed_targets(&self) -> BTreeSet<(i64, i64)> {
        self.state.local_seed_witnesses.clone()
    }

    fn refresh_foreign_name_openness(&mut self) -> Result<usize> {
        if self.foreign_open_dirty.is_empty() {
            return Ok(0);
        }
        self.charge::<(OwnerId, StrId, StrId)>(self.foreign_open_dirty.len());
        let names = std::mem::take(&mut self.foreign_open_dirty)
            .into_iter()
            .collect::<Vec<_>>();
        let captured = self.foreign_open_names(&names)?;
        let refreshed = names.len();
        self.open_owners();
        for &name in &names {
            if self.declaration_endpoints.contains_key(&name) {
                self.declaration_dirty.insert(name);
            }
        }
        Ok(captured.saturating_add(refreshed))
    }

    pub(in crate::analyzer::store) fn declaration_complete(&mut self) -> Result<usize> {
        let mut added = 0;
        let mut decls = std::mem::take(&mut self.declaration_dirty)
            .into_iter()
            .collect::<Vec<_>>();
        self.shuffle(&mut decls);
        for (owner, namespace, name) in decls {
            let owner_row = self.state.owner(owner);
            if Some(owner_row.crate_key) != self.identity() {
                let open_key = |tail| super::state::OpenName {
                    owner,
                    namespace,
                    name,
                    reason: tail,
                    boundary: tail,
                    inventory: tail,
                };
                if self.foreign_open_dirty.contains(&(owner, namespace, name))
                    || !self.state.names.contains(&(owner, namespace, name))
                    || self
                        .state
                        .open_names
                        .range(open_key(StrId::MIN)..=open_key(StrId::MAX))
                        .next()
                        .is_some()
                {
                    continue;
                }
            }
            if self.state.insert_complete(owner, namespace, name) {
                self.fallback_dirty.insert((owner, namespace, name));
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn path_complete_pass(
        &mut self,
        waiting: &BTreeSet<ImportKey>,
    ) -> Result<usize> {
        // In tests, compare the worklist closure to repeated original full scans
        // on every fixture that exercises certificate issuance.
        #[cfg(test)]
        let expected = {
            let mut complete = self.state.path_complete.clone();
            loop {
                let before = complete.len();
                for (key, position) in complete.iter().copied().collect::<Vec<_>>() {
                    if self.state.segments.contains_key(&(key, position))
                        && !(position == 0 && waiting.contains(&key))
                        && !self.lookup_index.get(&key).is_some_and(|lookups| {
                            lookups.iter().any(|&(at, owner, namespace, name)| {
                                at == position
                                    && !self.state.complete.contains(&(owner, namespace, name))
                            })
                        })
                    {
                        complete.insert((key, position + 1));
                    }
                }
                if complete.len() == before {
                    break complete;
                }
            }
        };
        let mut added = 0;
        let mut done = self.state.path_complete.iter().copied().collect::<Vec<_>>();
        self.shuffle(&mut done);
        while let Some((key, position)) = done.pop() {
            #[cfg(test)]
            {
                self.prefix_visits += 1;
            }
            let Some(segment) = self.state.segments.get(&(key, position)).copied() else {
                continue;
            };
            let _ = segment;
            if self.state.path_complete.contains(&(key, position + 1)) {
                continue;
            }
            let blocked = (position == 0 && waiting.contains(&key))
                || self.lookup_index.get(&key).is_some_and(|lookups| {
                    lookups
                        .iter()
                        .any(|&(lookup_position, owner, namespace, name)| {
                            lookup_position == position
                                && !self.state.complete.contains(&(owner, namespace, name))
                        })
                });
            if blocked {
                continue;
            }
            if self.state.path_complete.insert((key, position + 1)) {
                added += 1;
                done.push((key, position + 1));
            }
        }
        #[cfg(test)]
        assert_eq!(self.state.path_complete, expected);
        Ok(added)
    }

    pub(in crate::analyzer::store) fn import_complete_pass(
        &mut self,
        waiting: &BTreeSet<ImportKey>,
    ) -> Result<usize> {
        let mut added = 0;
        let mut imports = self
            .state
            .imports
            .iter()
            .map(|(&key, &import)| (key, import))
            .collect::<Vec<_>>();
        self.shuffle(&mut imports);
        for (key, import) in imports {
            for namespace in [self.known.type_, self.known.value, self.known.macro_] {
                if self.state.import_complete.contains(&(key, namespace)) {
                    continue;
                }
                if self.state.open_sources.contains(&(key, namespace)) {
                    continue;
                }
                if !self.state.path_complete.contains(&(key, import.segments)) {
                    continue;
                }
                if import.segments == 0 && waiting.contains(&key) {
                    continue;
                }
                if !import.is_glob {
                    let blocked = self.lookup_index.get(&key).is_some_and(|lookups| {
                        lookups
                            .iter()
                            .any(|&(position, owner, lookup_namespace, name)| {
                                position == import.segments
                                    && lookup_namespace == namespace
                                    && !self.state.complete.contains(&(owner, namespace, name))
                            })
                    });
                    if blocked {
                        continue;
                    }
                }
                if self.state.import_complete.insert((key, namespace)) {
                    self.queue_released_glob_targets(key, namespace);
                    added += 1;
                }
            }
        }
        Ok(added)
    }
}

fn mask_owner(state: &SolverState, mask: &MaskRow) -> OwnerId {
    state
        .masks
        .iter()
        .find(|(_, row)| *row == mask)
        .map(|(&owner, _)| owner)
        .expect("mask row has an owner")
}

// ---------------------------------------------------------------------------
// Admission, openness, macro completion, dependencies and SCC completion
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(in crate::analyzer::store) struct Candidate {
    owner: OwnerId,
    namespace: StrId,
    name: StrId,
    target_crate_key: super::arena::KeyId,
    target_module_path: StrId,
    target_name: StrId,
    declaration_blob_id: Option<i64>,
    declaration_site: Option<i64>,
    origin: StrId,
    source_visibility: StrId,
    source_restriction: Option<StrId>,
    target_visibility: StrId,
    target_restriction: Option<StrId>,
    exporting_owner: OwnerId,
}

impl Solver<'_> {
    pub(in crate::analyzer::store) fn admit(&mut self, work: &PassWork) -> Result<usize> {
        // Buckets retain the original ordered-relation scan order.
        let mut index_budget = self.budget.temporary();
        index_budget.ensure(
            self.state
                .globs
                .len()
                .saturating_add(self.state.destinations.len())
                .saturating_add(self.state.imports.len())
                .saturating_mul(128),
        );
        let mut globs_by_target = std::collections::HashMap::<OwnerId, Vec<OwnerId>>::new();
        for &(owner, target) in &self.state.globs {
            globs_by_target.entry(target).or_default().push(owner);
        }
        let mut destinations_by_owner = std::collections::HashMap::<OwnerId, Vec<ImportKey>>::new();
        for &(key, owner) in &self.state.destinations {
            if self.import(&key).is_glob {
                destinations_by_owner.entry(owner).or_default().push(key);
            }
        }
        let mut named_by_owner =
            std::collections::HashMap::<(OwnerId, Option<StrId>), Vec<ImportKey>>::new();
        for (&key, import) in &self.state.imports {
            if !import.is_glob {
                named_by_owner
                    .entry((import.owner, import.bound_name))
                    .or_default()
                    .push(key);
            }
        }
        let mut candidates = Vec::new();
        for &key in &work.delta {
            let Some(&value) = self.state.targets.get(&key) else {
                continue;
            };
            // Named terminal imports, keyed by the target's lookup location.
            let positions = self
                .lookup_positions_by_name
                .get(&(key.owner, key.namespace, key.name))
                .cloned()
                .unwrap_or_default();
            for (lookup_key, position) in positions {
                let source = self.import(&lookup_key);
                if source.is_glob || source.bound_name.is_none() || position != source.segments {
                    continue;
                }
                let destinations = self
                    .destinations_by_import
                    .get(&lookup_key)
                    .cloned()
                    .unwrap_or_default();
                for destination in destinations {
                    candidates.push(Candidate {
                        owner: destination,
                        namespace: key.namespace,
                        name: source.bound_name.expect("named import"),
                        target_crate_key: key.target_crate_key,
                        target_module_path: key.target_module_path,
                        target_name: key.target_name,
                        declaration_blob_id: value.declaration_blob_id,
                        declaration_site: value.declaration_site,
                        origin: self.known.reexport,
                        source_visibility: source.visibility,
                        source_restriction: source.restricted_module_path,
                        target_visibility: value.visibility,
                        target_restriction: value.restricted_module_path,
                        exporting_owner: key.owner,
                    });
                }
            }
            // Glob expansion.
            for &glob_owner in globs_by_target.get(&key.owner).into_iter().flatten() {
                if key.name == self.known.self_ {
                    continue;
                }
                let mask = self.state.masks.get(&glob_owner).copied();
                if let Some(mask) = mask
                    && mask.name != key.name
                {
                    continue;
                }
                for &destination_key in destinations_by_owner.get(&glob_owner).into_iter().flatten()
                {
                    let source = self.import(&destination_key);
                    if !self
                        .state
                        .paths
                        .contains(&(destination_key, source.segments, key.owner))
                    {
                        continue;
                    }
                    let blocked = named_by_owner
                        .get(&(source.owner, Some(key.name)))
                        .into_iter()
                        .flatten()
                        .any(|named_key| {
                            if let Some(mask) = mask
                                && named_key.blob_id == mask.blob_id
                                && named_key.import_ordinal == mask.import_ordinal
                                && named_key.module_path == mask.module_path
                            {
                                return false;
                            }
                            !self.releases_namespace(named_key, key.namespace)
                        });
                    if blocked {
                        continue;
                    }
                    candidates.push(Candidate {
                        owner: glob_owner,
                        namespace: key.namespace,
                        name: key.name,
                        target_crate_key: key.target_crate_key,
                        target_module_path: key.target_module_path,
                        target_name: key.target_name,
                        declaration_blob_id: value.declaration_blob_id,
                        declaration_site: value.declaration_site,
                        origin: self.known.glob_reexport,
                        source_visibility: source.visibility,
                        source_restriction: source.restricted_module_path,
                        target_visibility: value.visibility,
                        target_restriction: value.restricted_module_path,
                        exporting_owner: key.owner,
                    });
                }
            }
        }
        // Prelude reads.
        for read in self.prelude_reads() {
            let Some(source) = self.state.imports.get(&read.key) else {
                continue;
            };
            if source.is_glob || source.bound_name.is_none() || read.position != source.segments {
                continue;
            }
            for destination in self
                .destinations_by_import
                .get(&read.key)
                .into_iter()
                .flatten()
            {
                candidates.push(Candidate {
                    owner: *destination,
                    namespace: self.known.type_,
                    name: source.bound_name.expect("named prelude import"),
                    target_crate_key: read.dependency,
                    target_module_path: self.known.crate_,
                    target_name: self.known.self_,
                    declaration_blob_id: Some(0),
                    declaration_site: Some(0),
                    origin: self.known.reexport,
                    source_visibility: source.visibility,
                    source_restriction: source.restricted_module_path,
                    target_visibility: self.known.public,
                    target_restriction: None,
                    exporting_owner: read.owner,
                });
            }
        }
        self.shuffle(&mut candidates);
        let mut added = 0;
        for candidate in candidates {
            if self.admit_candidate(candidate)? {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn admit_candidate(
        &mut self,
        candidate: Candidate,
    ) -> Result<bool> {
        let consumer = self.state.owner(candidate.owner);
        let exporting = self.state.owner(candidate.exporting_owner);
        if candidate.source_visibility == self.known.restricted
            && candidate.source_restriction.is_none()
        {
            return Ok(false);
        }
        let source_domain = match self.arena.string(candidate.source_visibility) {
            "public" => None,
            "private" => Some(consumer.module_path),
            "crate" => Some(self.known.crate_),
            "restricted" => candidate.source_restriction,
            other => panic!("unknown visibility {other}"),
        };
        let target_domain = if candidate.namespace == self.known.macro_
            && candidate.target_visibility == self.known.private
            && candidate.source_visibility != self.known.public
            && consumer.crate_key == exporting.crate_key
        {
            source_domain
        } else {
            match self.arena.string(candidate.target_visibility) {
                "public" => None,
                "private" => Some(exporting.module_path),
                "crate" => Some(self.known.crate_),
                "restricted" => candidate.target_restriction,
                other => panic!("unknown visibility {other}"),
            }
        };
        let distinct_declaration = self
            .declaration_endpoints
            .get(&(candidate.owner, candidate.namespace, candidate.name))
            .is_some_and(|endpoints| {
                endpoints.iter().any(|(crate_key, module_path, name)| {
                    *crate_key != candidate.target_crate_key
                        || *module_path != candidate.target_module_path
                        || *name != candidate.target_name
                })
            });
        if distinct_declaration {
            return Ok(false);
        }
        let accessible = candidate.target_visibility == self.known.public
            || (consumer.crate_key == exporting.crate_key
                && target_domain.is_some_and(|domain| {
                    module_path_prefix(
                        self.arena.string(domain),
                        self.arena.string(consumer.module_path),
                    ) || self.arena.string(domain) == "crate"
                }));
        if !accessible {
            return Ok(false);
        }
        let domain_path = match (source_domain, target_domain) {
            (None, other) => other,
            (Some(source), None) => Some(source),
            (Some(source), Some(target)) => {
                if source == target
                    || module_path_prefix(self.arena.string(target), self.arena.string(source))
                {
                    Some(source)
                } else if module_path_prefix(self.arena.string(source), self.arena.string(target)) {
                    Some(target)
                } else {
                    None
                }
            }
        };
        if domain_path.is_none() && !(source_domain.is_none() && target_domain.is_none()) {
            return Ok(false);
        }
        let (visibility, restriction) = match domain_path {
            None => (self.known.public, None),
            Some(domain) => {
                let text = self.arena.string(domain);
                let consumer_module = self.arena.string(consumer.module_path);
                if text == consumer_module && candidate.source_visibility == self.known.private {
                    (self.known.private, None)
                } else if text == "crate" {
                    (self.known.crate_, None)
                } else if text == consumer_module {
                    (self.known.private, None)
                } else {
                    (self.known.restricted, Some(domain))
                }
            }
        };
        let key = TargetKey {
            owner: candidate.owner,
            namespace: candidate.namespace,
            name: candidate.name,
            target_crate_key: candidate.target_crate_key,
            target_module_path: candidate.target_module_path,
            target_name: candidate.target_name,
        };
        if let Some(existing) = self.state.targets.get(&key).copied() {
            // A non-macro declaration owns its visibility even when an import
            // independently reaches the same endpoint.
            if existing.origin == self.known.declaration && key.namespace != self.known.macro_ {
                return Ok(false);
            }
            if visibility == self.known.restricted && existing.visibility == self.known.restricted {
                let new_path = restriction
                    .map(|path| self.arena.string(path))
                    .unwrap_or("");
                let old_path = existing
                    .restricted_module_path
                    .map(|path| self.arena.string(path))
                    .unwrap_or("");
                if !module_path_prefix(old_path, new_path)
                    && !module_path_prefix(new_path, old_path)
                {
                    fail_closed(
                        self,
                        InvariantViolation::new(
                            BindingInvariant::AncestorChain,
                            vec![format!(
                                "incomparable restricted supports {old_path:?} and {new_path:?}"
                            )],
                        ),
                    );
                }
            }
            let broaden = (visibility == self.known.public
                && existing.visibility != self.known.public)
                || (visibility == self.known.crate_
                    && matches!(
                        self.arena.string(existing.visibility),
                        "private" | "restricted"
                    ))
                || (visibility == self.known.restricted
                    && (self.arena.string(existing.visibility) == "private"
                        || (self.arena.string(existing.visibility) == "restricted"
                            && self
                                .arena
                                .string(restriction.unwrap_or(self.known.empty))
                                .len()
                                < self
                                    .arena
                                    .string(
                                        existing.restricted_module_path.unwrap_or(self.known.empty),
                                    )
                                    .len())));
            let promote_origin = existing.origin == self.known.glob_reexport
                && candidate.origin == self.known.reexport;
            if broaden || promote_origin {
                let existing = self
                    .state
                    .targets
                    .get_mut(&key)
                    .expect("the contested target row exists");
                if broaden {
                    existing.visibility = visibility;
                    existing.restricted_module_path = restriction;
                }
                if promote_origin {
                    existing.origin = candidate.origin;
                }
                let updated = *existing;
                if let Some(entries) =
                    self.target_index
                        .get_mut(&(key.owner, key.namespace, key.name))
                {
                    for (index_key, index_value) in entries {
                        if *index_key == key {
                            *index_value = updated;
                        }
                    }
                }
                if let Some(keys) = self
                    .lookups_by_name
                    .get(&(key.owner, key.namespace, key.name))
                {
                    self.present_dirty.extend(keys.iter().copied());
                }
                self.pending_targets.insert(key);
                return Ok(true);
            }
            return Ok(false);
        }
        let value = TargetValue {
            declaration_blob_id: candidate.declaration_blob_id,
            declaration_site: candidate.declaration_site,
            origin: candidate.origin,
            visibility,
            restricted_module_path: restriction,
        };
        Ok(self.target_insert(key, value))
    }

    pub(in crate::analyzer::store) fn inventory_openness(&self) -> Vec<(OwnerId, Option<StrId>)> {
        let Some(identity) = self.identity() else {
            return Vec::new();
        };
        let mut result = BTreeSet::new();
        for (index, owner) in self.state.owners.iter().enumerate() {
            if owner.crate_key != identity {
                continue;
            }
            let owner_id = OwnerId::try_from(index).unwrap();
            for gap in &self.state.gaps {
                if !matches!(
                    gap.gap_kind.map(|kind| self.arena.string(kind)),
                    Some("open_export_inventory" | "unknown_activation" | "unresolved_visibility")
                ) {
                    continue;
                }
                if gap.subject != Some(owner.module_path) {
                    continue;
                }
                if gap.gap_kind.map(|kind| self.arena.string(kind)) == Some("unknown_activation") {
                    let scope = gap
                        .detail
                        .as_deref()
                        .and_then(|detail| serde_json::from_str::<serde_json::Value>(detail).ok())
                        .and_then(|value| value.get("binder_scope").and_then(|v| v.as_i64()));
                    if let Some(scope) = scope {
                        let blob = gap
                            .detail
                            .as_deref()
                            .and_then(|detail| {
                                serde_json::from_str::<serde_json::Value>(detail).ok()
                            })
                            .and_then(|value| value.get("member_blob").and_then(|v| v.as_i64()));
                        if blob != Some(owner.blob_id) || scope != owner.binder_scope {
                            continue;
                        }
                    }
                }
                let Some(detail) = gap
                    .detail
                    .as_deref()
                    .and_then(|detail| serde_json::from_str::<serde_json::Value>(detail).ok())
                else {
                    result.insert((owner_id, None));
                    continue;
                };
                let evidence = match detail.get("evidence") {
                    Some(serde_json::Value::Array(items)) => items.clone(),
                    Some(other) => vec![other.clone()],
                    None => vec![detail.clone()],
                };
                for item in evidence {
                    let binding =
                        item.get("subject_level").and_then(|v| v.as_str()) == Some("binding");
                    let namespace = if binding {
                        item.get("namespace")
                            .and_then(|v| v.as_str())
                            .filter(|value| !value.is_empty())
                            .and_then(|value| self.arena.find_str(value))
                    } else {
                        None
                    };
                    result.insert((owner_id, namespace));
                }
            }
        }
        for &(owner, subject_level, namespace) in &self.state.captured_openness {
            if subject_level
                .map(|level| self.arena.string(level))
                .is_some_and(|level| level == "binding")
            {
                result.insert((owner, namespace));
            } else if self.state.owners.get(owner as usize).is_some() {
                result.insert((owner, None));
            }
        }
        result.into_iter().collect()
    }

    pub(in crate::analyzer::store) fn source_open(&mut self) -> Result<usize> {
        let mut added = 0;
        let mut wanted = BTreeSet::new();
        for key in self.unmodeled_local_imports() {
            for namespace in [self.known.type_, self.known.value, self.known.macro_] {
                wanted.insert((key, namespace));
            }
        }
        if !self.source_open_static_done {
            self.source_open_static_done = true;
            for (key, import) in &self.state.imports {
                if import.is_extern_crate
                    && import
                        .imported_name
                        .is_some_and(|name| !self.live_extern_inventory(name))
                {
                    wanted.insert((*key, self.known.type_));
                }
            }
        }
        // Root-lookup arm: an unindexed workspace or std root stays open.
        // Dependency/extern-inventory names are indexed at lookup insertion.
        let mut lookups = self
            .dependency_lookups
            .values()
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        self.shuffle(&mut lookups);
        for (key, position, owner, namespace, name) in lookups {
            if position != 0 || namespace != self.known.type_ {
                continue;
            }
            let import = self.import(&key);
            if import.is_extern_crate {
                continue;
            }
            let std_like = matches!(self.arena.string(name), "std" | "core" | "alloc");
            let completes = self
                .state
                .complete
                .contains(&(owner, self.known.type_, name));
            let first = completes
                && ((std_like && !self.live_dependency(name)) || self.unindexed_dependency(name));
            let second = (std_like || self.extern_inventory_entry(name))
                && !self.live_extern_inventory(name)
                && self.extern_import_names.contains(&name)
                && self.visible_extern_root(owner, name);
            if !(first || second) {
                continue;
            }
            if self.strong_type_target(owner, name) {
                continue;
            }
            for open_namespace in [self.known.type_, self.known.value, self.known.macro_] {
                if import.segments > 0 || open_namespace == self.known.type_ {
                    wanted.insert((key, open_namespace));
                }
            }
        }
        let mut wanted = wanted.into_iter().collect::<Vec<_>>();
        self.shuffle(&mut wanted);
        for (key, namespace) in wanted {
            if self.state.open_sources.insert((key, namespace)) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn unmodeled_local_imports(&self) -> BTreeSet<ImportKey> {
        let locals = self.local_seed_targets();
        let mut result = BTreeSet::new();
        if locals.is_empty() {
            return result;
        }
        for &(key, position, owner, namespace, name) in &self.state.lookups {
            if namespace != self.known.type_ {
                continue;
            }
            let import = self.import(&key);
            if position >= import.segments {
                continue;
            }
            // Aliases retain the local witness and are no more traversable
            // as module paths than the declaration they name.
            let first = TargetKey {
                owner,
                namespace,
                name,
                target_crate_key: 0,
                target_module_path: 0,
                target_name: 0,
            };
            let last = TargetKey {
                target_crate_key: u32::MAX,
                target_module_path: u32::MAX,
                target_name: u32::MAX,
                ..first
            };
            for (_, target) in self.state.targets.range(first..=last) {
                if locals.contains(&(
                    target.declaration_blob_id.unwrap_or(i64::MIN),
                    target.declaration_site.unwrap_or(i64::MIN),
                )) {
                    result.insert(key);
                }
            }
        }
        result
    }

    pub(in crate::analyzer::store) fn open_names(&mut self) -> Result<usize> {
        let mut added = 0;
        let mut wanted = Vec::new();
        for (owner, namespace, name) in std::mem::take(&mut self.pending_prelude_opens) {
            wanted.push(OpenNameRow {
                owner,
                namespace,
                name,
                boundary: self.known.workspace_local,
                reason: self.known.open_boundary,
            });
        }
        let open_sources = self.state.open_sources.clone();
        let unmodeled_imports = if open_sources.is_empty() {
            BTreeSet::new()
        } else {
            self.unmodeled_local_imports()
        };
        for (key, namespace) in open_sources {
            let import = self.import(&key);
            for destination in self.destinations_by_import.get(&key).into_iter().flatten() {
                let unmodeled = unmodeled_imports.contains(&key);
                let (boundary, reason) = if unmodeled {
                    (
                        self.known.workspace_local,
                        self.known.unsupported_import_target,
                    )
                } else {
                    (
                        self.known.external_declared_unindexed,
                        self.known.open_boundary,
                    )
                };
                if !import.is_glob {
                    if let Some(bound) = import.bound_name {
                        wanted.push(OpenNameRow {
                            owner: *destination,
                            namespace,
                            name: bound,
                            boundary,
                            reason,
                        });
                    }
                } else {
                    let mask = self.state.masks.get(destination).copied();
                    let names = self
                        .state
                        .names
                        .range(
                            (*destination, namespace, StrId::MIN)
                                ..=(*destination, namespace, StrId::MAX),
                        )
                        .filter(|(_, _, name)| {
                            let strong = self
                                .target_index
                                .get(&(*destination, namespace, *name))
                                .is_some_and(|targets| {
                                    targets.iter().any(|(_, value)| {
                                        matches!(
                                            self.arena.string(value.origin),
                                            "declaration" | "reexport"
                                        )
                                    })
                                });
                            let masked = mask.is_some_and(|mask| mask.name != *name);
                            let blocked = self
                                .named_imports_by_owner_name
                                .get(&(import.owner, *name))
                                .into_iter()
                                .flatten()
                                .any(|named_key| {
                                    if let Some(mask) = mask
                                        && named_key.blob_id == mask.blob_id
                                        && named_key.import_ordinal == mask.import_ordinal
                                        && named_key.module_path == mask.module_path
                                    {
                                        return false;
                                    }
                                    !self.releases_namespace(named_key, namespace)
                                });
                            !strong && !masked && !blocked
                        })
                        .map(|(_, _, name)| *name)
                        .collect::<Vec<_>>();
                    for name in names {
                        wanted.push(OpenNameRow {
                            owner: *destination,
                            namespace,
                            name,
                            boundary,
                            reason,
                        });
                    }
                }
            }
            if import.is_extern_crate
                && namespace == self.known.type_
                && let (Some(imported), Some(rhs)) = (
                    import.imported_name,
                    self.identity().and_then(|identity| {
                        self.state.owner_by_key(identity, self.known.empty, 0, -1)
                    }),
                )
                && self.state.owner(rhs).parent_owner.is_none()
            {
                wanted.push(OpenNameRow {
                    owner: rhs,
                    namespace: self.known.type_,
                    name: imported,
                    boundary: self.known.external_declared_unindexed,
                    reason: self.known.open_boundary,
                });
            }
        }
        for (owner, namespace) in self.inventory_openness() {
            let Some(namespace) = namespace else {
                continue;
            };
            let names = self
                .state
                .names
                .range((owner, namespace, StrId::MIN)..=(owner, namespace, StrId::MAX))
                .map(|(_, _, name)| *name)
                .collect::<Vec<_>>();
            for name in names {
                wanted.push(OpenNameRow {
                    owner,
                    namespace,
                    name,
                    boundary: self.known.workspace_local,
                    reason: self.known.open_boundary,
                });
            }
        }
        let inventory = self.known.null_json;
        for row in wanted {
            let open = super::state::OpenName {
                owner: row.owner,
                namespace: row.namespace,
                name: row.name,
                reason: row.reason,
                boundary: row.boundary,
                inventory,
            };
            if self.state.open_names.insert(open) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn macro_open_names(&mut self) -> Result<usize> {
        let Some(identity) = self.identity() else {
            return Ok(0);
        };
        let mut definitions = Vec::new();
        if let Some((columns, rows)) = self.extra_rows("main.source_rust_macro_definitions") {
            for row in rows {
                let (Some(blob), Some(declaration)) = (
                    self.cell_int(columns, row, "blob_id"),
                    self.cell_int(columns, row, "declaration_id"),
                ) else {
                    continue;
                };
                definitions.push((blob, declaration));
            }
        }
        let mut mappings = Vec::new();
        if let Some((columns, rows)) = self.extra_rows("main.source_declaration_units") {
            for row in rows {
                let (Some(blob), Some(declaration), Some(unit)) = (
                    self.cell_int(columns, row, "blob_id"),
                    self.cell_int(columns, row, "declaration_id"),
                    self.cell_int(columns, row, "unit_key"),
                ) else {
                    continue;
                };
                mappings.push((blob, declaration, unit));
            }
        }
        let mut units = Vec::new();
        if let Some((columns, rows)) = self.extra_rows("main.code_units") {
            for row in rows {
                let (Some(blob), Some(unit), Some(identifier)) = (
                    self.cell_int(columns, row, "blob_id"),
                    self.cell_int(columns, row, "unit_key"),
                    self.cell_text(columns, row, "identifier"),
                ) else {
                    continue;
                };
                units.push((blob, unit, identifier));
            }
        }
        let mut arms = Vec::new();
        if let Some((columns, rows)) = self.extra_rows("main.source_rust_macro_arms") {
            for row in rows {
                let (Some(blob), Some(declaration), Some(identifiers)) = (
                    self.cell_int(columns, row, "blob_id"),
                    self.cell_int(columns, row, "declaration_id"),
                    self.cell_text(columns, row, "transcriber_identifiers"),
                ) else {
                    continue;
                };
                let identifiers =
                    serde_json::from_str::<Vec<String>>(&identifiers).map_err(|error| {
                        StoreError::corrupt(format!(
                            "invalid transcriber identifiers JSON: {error}"
                        ))
                    })?;
                arms.push((blob, declaration, identifiers));
            }
        }
        let names = self.state.names.iter().copied().collect::<Vec<_>>();
        // Index crate-wide inputs once; a gap may consult only its own blob,
        // definition, and module/name bucket.
        let mut index_budget = self.budget.temporary();
        index_budget.ensure(
            (definitions.len()
                + mappings.len()
                + units.len()
                + arms.len()
                + names.len()
                + self.state.imports.len())
            .saturating_mul(192),
        );
        let mut definitions_by_blob = HashMap::<i64, Vec<i64>>::new();
        for &(blob, declaration) in &definitions {
            definitions_by_blob
                .entry(blob)
                .or_default()
                .push(declaration);
        }
        let mut mapping_by_decl = HashMap::<(i64, i64), Vec<i64>>::new();
        for &(blob, declaration, unit) in &mappings {
            mapping_by_decl
                .entry((blob, declaration))
                .or_default()
                .push(unit);
        }
        let unit_names: HashSet<_> = units
            .iter()
            .map(|(blob, unit, name)| (*blob, *unit, name.as_str()))
            .collect();
        let mut arms_by_decl = HashMap::<(i64, i64), Vec<&[String]>>::new();
        for (blob, declaration, identifiers) in &arms {
            arms_by_decl
                .entry((*blob, *declaration))
                .or_default()
                .push(identifiers);
        }
        let mut names_by_module = HashMap::<(StrId, StrId), Vec<(OwnerId, StrId, StrId)>>::new();
        for &(owner, namespace, name) in &names {
            names_by_module
                .entry((self.state.owner(owner).module_path, name))
                .or_default()
                .push((owner, namespace, name));
        }
        let mut imports_by_owner_name = HashMap::<(OwnerId, StrId), Vec<ImportKey>>::new();
        for (key, import) in &self.state.imports {
            if !import.is_glob
                && let Some(name) = import.bound_name
            {
                imports_by_owner_name
                    .entry((import.owner, name))
                    .or_default()
                    .push(*key);
            }
        }
        let mut wanted = Vec::new();
        for gap in &self.state.gaps {
            if gap.gap_kind.map(|kind| self.arena.string(kind)) != Some("open_export_inventory") {
                continue;
            }
            let Some(detail) = gap
                .detail
                .as_deref()
                .and_then(|detail| serde_json::from_str::<serde_json::Value>(detail).ok())
            else {
                continue;
            };
            if detail.get("reason").and_then(|value| value.as_str())
                != Some("UnsupportedMacroGeneratedModule")
            {
                continue;
            }
            let (Some(member_blob), Some(macro_name)) = (
                detail.get("member_blob").and_then(|value| value.as_i64()),
                detail.get("macro").and_then(|value| value.as_str()),
            ) else {
                continue;
            };
            let Some(subject) = gap.subject else {
                continue;
            };
            for &definition_declaration in
                definitions_by_blob.get(&member_blob).into_iter().flatten()
            {
                let unit_found = mapping_by_decl
                    .get(&(member_blob, definition_declaration))
                    .into_iter()
                    .flatten()
                    .any(|unit| unit_names.contains(&(member_blob, *unit, macro_name)));
                if !unit_found {
                    continue;
                }
                for identifiers in arms_by_decl
                    .get(&(member_blob, definition_declaration))
                    .into_iter()
                    .flatten()
                {
                    for identifier in *identifiers {
                        let Some(identifier) = self.arena.find_str(identifier) else {
                            continue;
                        };
                        for &(owner, namespace, name) in names_by_module
                            .get(&(subject, identifier))
                            .into_iter()
                            .flatten()
                        {
                            let strong = self
                                .state
                                .targets
                                .range(super::stage23::target_range(
                                    owner,
                                    Some(namespace),
                                    Some(name),
                                ))
                                .any(|(_, value)| {
                                    matches!(
                                        self.arena.string(value.origin),
                                        "declaration" | "reexport"
                                    )
                                });
                            if strong {
                                continue;
                            }
                            let blocked = imports_by_owner_name
                                .get(&(owner, name))
                                .into_iter()
                                .flatten()
                                .any(|key| !self.releases_namespace(key, namespace));
                            if blocked {
                                continue;
                            }
                            wanted.push((owner, namespace, name, gap.detail.clone()));
                        }
                    }
                }
            }
        }
        let mut added = 0;
        for (owner, namespace, name, detail) in wanted {
            let inventory = if Some(self.state.owner(owner).crate_key) == Some(identity) {
                detail
                    .as_deref()
                    .and_then(|detail| self.arena.find_str(detail))
                    .unwrap_or(self.known.null_json)
            } else {
                self.known.null_json
            };
            if self.state.open_names.insert(super::state::OpenName {
                owner,
                namespace,
                name,
                reason: self.known.open_boundary,
                boundary: self.known.workspace_local,
                inventory,
            }) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn sync_nodes(&mut self) {
        let mut names = self.state.names.iter().copied().collect::<Vec<_>>();
        names.sort();
        for (owner, namespace, name) in names {
            self.state.insert_node(self.arena, owner, namespace, name);
        }
    }

    pub(in crate::analyzer::store) fn rebuild_edges(&mut self) -> Result<()> {
        self.state.edges.clear();
        let lookups_by_key = self.state.lookups.iter().fold(
            BTreeMap::<super::state::ImportKey, Vec<(i64, OwnerId, StrId, StrId)>>::new(),
            |mut index, &(key, position, owner, namespace, name)| {
                index
                    .entry(key)
                    .or_default()
                    .push((position, owner, namespace, name));
                index
            },
        );
        let imports_by_owner_name = self.state.imports.iter().fold(
            ImportsByOwnerName::new(),
            |mut index, (&key, &import)| {
                index
                    .entry((import.owner, import.bound_name))
                    .or_default()
                    .push((key, import));
                index
            },
        );
        let strong_names = self
            .state
            .targets
            .iter()
            .filter(|(_, value)| {
                matches!(self.arena.string(value.origin), "declaration" | "reexport")
            })
            .map(|(target, _)| (target.owner, target.namespace, target.name))
            .collect::<BTreeSet<_>>();
        let dependencies_by_name = self.arena.dependencies.iter().fold(
            BTreeMap::<StrId, &super::arena::DependencyRow>::new(),
            |mut index, dependency| {
                index.entry(dependency.extern_name).or_insert(dependency);
                index
            },
        );
        let import_names = self.import_name_candidates();
        type DependencyKey = (OwnerId, StrId, StrId, OwnerId, StrId, StrId, bool);
        let mut dependencies: BTreeMap<DependencyKey, bool> = BTreeMap::new();
        // Glob positive edges.
        for &(glob_owner, target_owner) in &self.state.globs {
            // Both relations are ordered by owner; seek only this owner's names.
            for &(_, namespace, name) in self
                .state
                .names
                .range((glob_owner, StrId::MIN, StrId::MIN)..=(glob_owner, StrId::MAX, StrId::MAX))
            {
                if strong_names.contains(&(glob_owner, namespace, name)) {
                    continue;
                }
                let ambiguity = self.carries(glob_owner, target_owner, namespace, name);
                let key = (
                    glob_owner,
                    namespace,
                    name,
                    target_owner,
                    namespace,
                    name,
                    false,
                );
                let merged = dependencies.get(&key).copied().unwrap_or(false) || ambiguity;
                dependencies.insert(key, merged);
            }
        }
        for candidate in &import_names {
            let Some(candidate_lookups) = lookups_by_key.get(&candidate.key) else {
                continue;
            };
            for &(position, owner, namespace, name) in candidate_lookups {
                if !(position < candidate.segments || namespace == candidate.namespace) {
                    continue;
                }
                let key = (
                    candidate.owner,
                    candidate.namespace,
                    candidate.name,
                    owner,
                    namespace,
                    name,
                    false,
                );
                let merged = dependencies.get(&key).copied().unwrap_or(false)
                    || candidate.propagates_ambiguity;
                dependencies.insert(key, merged);
            }
        }
        // Negative named blocker edges.
        for &(owner, namespace, name) in &self.state.names {
            let mask = self.state.masks.get(&owner).copied();
            let base = mask.map(|mask| mask.base_owner).unwrap_or(owner);
            let has_glob = self
                .state
                .globs
                .range((owner, OwnerId::MIN)..=(owner, OwnerId::MAX))
                .next()
                .is_some();
            let is_dependency = namespace == self.known.type_
                && self
                    .arena
                    .dependencies
                    .iter()
                    .any(|dependency| dependency.extern_name == name);
            if !has_glob && !is_dependency {
                continue;
            }
            if strong_names.contains(&(owner, namespace, name)) {
                continue;
            }
            let Some(blockers) = imports_by_owner_name.get(&(base, Some(name))) else {
                continue;
            };
            for (blocker_key, blocker) in blockers {
                if blocker.is_glob {
                    continue;
                }
                if let Some(mask) = mask
                    && blocker_key.blob_id == mask.blob_id
                    && blocker_key.import_ordinal == mask.import_ordinal
                    && blocker_key.module_path == mask.module_path
                {
                    continue;
                }
                let Some(blocker_lookups) = lookups_by_key.get(blocker_key) else {
                    continue;
                };
                for &(position, lookup_owner, lookup_namespace, lookup_name) in blocker_lookups {
                    if !(position < blocker.segments || lookup_namespace == namespace) {
                        continue;
                    }
                    let key = (
                        owner,
                        namespace,
                        name,
                        lookup_owner,
                        lookup_namespace,
                        lookup_name,
                        true,
                    );
                    let merged = dependencies.get(&key).copied().unwrap_or(false);
                    dependencies.insert(key, merged);
                }
            }
        }
        // Extern-root and parent negative edges.
        for candidate in &import_names {
            if candidate.is_extern_crate {
                continue;
            }
            let Some(candidate_lookups) = lookups_by_key.get(&candidate.key) else {
                continue;
            };
            for &(position, owner, namespace, name) in candidate_lookups {
                if position != 0 || namespace != self.known.type_ {
                    continue;
                }
                if candidate.segments == 0 && candidate.namespace != self.known.type_ {
                    continue;
                }
                if candidate.owner == owner
                    && candidate.namespace == self.known.type_
                    && candidate.name == name
                {
                    continue;
                }
                let dependency = dependencies_by_name.get(&name).copied();
                let std_like = matches!(self.arena.string(name), "std" | "core" | "alloc");
                let negative = match dependency {
                    None => std_like,
                    Some(dependency) if dependency.dependency_key.is_none() => true,
                    Some(dependency) => !self.dependency_key_live(dependency),
                };
                // A competing glob cannot supply an import's extern root (E0659).
                let candidate_std =
                    matches!(self.arena.string(candidate.name), "std" | "core" | "alloc");
                let competing_extern_root = self.import(&candidate.key).is_glob
                    && candidate.namespace == self.known.type_
                    && ((candidate_std && !self.live_dependency(candidate.name))
                        || self.unindexed_dependency(candidate.name))
                    && self
                        .dependency_lookups
                        .get(&candidate.name)
                        .is_some_and(|roots| {
                            roots
                                .iter()
                                .any(|&(key, position, root_owner, root_namespace, _)| {
                                    position == 0
                                        && root_owner == candidate.owner
                                        && root_namespace == self.known.type_
                                        && self.destinations_by_import.contains_key(&key)
                                })
                        });
                if negative && !competing_extern_root {
                    let key = (
                        candidate.owner,
                        candidate.namespace,
                        candidate.name,
                        owner,
                        self.known.type_,
                        name,
                        true,
                    );
                    let merged = dependencies.get(&key).copied().unwrap_or(false);
                    dependencies.insert(key, merged);
                }
                if matches!(
                    self.prelude_root(&candidate.key, owner, name),
                    PreludeRoot::Unread
                ) {
                    continue;
                }
                let mut scope = self.state.owner(owner).parent_owner;
                while let Some(parent) = scope {
                    dependencies
                        .entry((
                            candidate.owner,
                            candidate.namespace,
                            candidate.name,
                            parent,
                            self.known.type_,
                            name,
                            true,
                        ))
                        .or_insert(false);
                    scope = self.state.owner(parent).parent_owner;
                }
            }
        }
        // Fallback positive edges.
        for &(owner, namespace, name) in &self.state.names {
            let Some(parent) = self.state.owner(owner).parent_owner else {
                continue;
            };
            if !self.target_index.contains_key(&(owner, namespace, name))
                && !self.named_import_reserves(owner, name, namespace)
            {
                let key = (owner, namespace, name, parent, namespace, name, false);
                dependencies.insert(key, true);
            }
        }
        let mut edge_map = BTreeMap::<(NodeId, NodeId, bool), bool>::new();
        for (
            (owner, namespace, name, target_owner, target_namespace, target_name, negative),
            ambiguity,
        ) in dependencies
        {
            let (Some(source), Some(target)) = (
                self.state.node_id(owner, namespace, name),
                self.state
                    .node_id(target_owner, target_namespace, target_name),
            ) else {
                continue;
            };
            edge_map
                .entry((source, target, negative))
                .and_modify(|current| *current |= ambiguity)
                .or_insert(ambiguity);
        }
        self.state.edges = edge_map
            .into_iter()
            .map(|((source, target, negative), ambiguity)| (source, target, negative, ambiguity))
            .collect();
        Ok(())
    }

    pub(in crate::analyzer::store) fn carries(
        &self,
        consumer: OwnerId,
        provider: OwnerId,
        namespace: StrId,
        name: StrId,
    ) -> bool {
        let provider_row = self.state.owner(provider);
        let consumer_row = self.state.owner(consumer);
        let first = TargetKey {
            owner: provider,
            namespace,
            name,
            target_crate_key: 0,
            target_module_path: 0,
            target_name: 0,
        };
        let last = TargetKey {
            target_crate_key: u32::MAX,
            target_module_path: u32::MAX,
            target_name: u32::MAX,
            ..first
        };
        for (provided_key, provided) in self.state.targets.range(first..=last) {
            let admitted = self.state.targets.contains_key(&TargetKey {
                owner: consumer,
                ..*provided_key
            });
            if !admitted {
                continue;
            }
            if self.arena.string(provided.visibility) == "public" {
                return true;
            }
            if consumer_row.crate_key != provider_row.crate_key {
                continue;
            }
            let domain = match self.arena.string(provided.visibility) {
                "private" => Some(provider_row.module_path),
                "crate" => Some(self.known.crate_),
                "restricted" => provided.restricted_module_path,
                _ => None,
            };
            if domain.is_some_and(|domain| {
                let domain = self.arena.string(domain);
                let module = self.arena.string(consumer_row.module_path);
                domain == "crate" || module == domain || module_path_prefix(domain, module)
            }) {
                return true;
            }
        }
        false
    }

    pub(in crate::analyzer::store) fn compute_components(&mut self) -> Result<()> {
        self.foreign.check_cancelled()?;
        let node_count = self.state.nodes.len();
        let mut adjacency = vec![Vec::<usize>::new(); node_count];
        let mut reverse = vec![Vec::<usize>::new(); node_count];
        for &(source, target, _, _) in &self.state.edges {
            adjacency[source as usize].push(target as usize);
            reverse[target as usize].push(source as usize);
        }
        // Kosaraju, iterative: post-order on the graph, then components on the
        // reversed graph in reverse post-order.
        let mut order = Vec::with_capacity(node_count);
        let mut seen = vec![false; node_count];
        for root in 0..node_count {
            if seen[root] {
                continue;
            }
            let mut stack = vec![(root, 0usize)];
            seen[root] = true;
            while let Some((node, edge_index)) = stack.pop() {
                self.foreign.check_cancelled()?;
                if edge_index < adjacency[node].len() {
                    let next = adjacency[node][edge_index];
                    stack.push((node, edge_index + 1));
                    if !seen[next] {
                        seen[next] = true;
                        stack.push((next, 0));
                    }
                } else {
                    order.push(node);
                }
            }
        }
        let mut component_of = vec![u32::MAX; node_count];
        let mut component = 0u32;
        for &root in order.iter().rev() {
            if component_of[root] != u32::MAX {
                continue;
            }
            let mut stack = vec![root];
            component_of[root] = component;
            while let Some(node) = stack.pop() {
                self.foreign.check_cancelled()?;
                for &next in &reverse[node] {
                    if component_of[next] == u32::MAX {
                        component_of[next] = component;
                        stack.push(next);
                    }
                }
            }
            component += 1;
        }
        self.state.components.clear();
        for (node, &component) in component_of.iter().enumerate() {
            self.state.components.push(super::state::ComponentRow {
                node: NodeId::try_from(node).expect("node count fits u32"),
                component,
            });
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn import_name_candidates(&self) -> Vec<ImportNameCandidate> {
        let mut destinations_by_key = BTreeMap::<super::state::ImportKey, Vec<OwnerId>>::new();
        for &(key, destination) in &self.state.destinations {
            destinations_by_key
                .entry(key)
                .or_default()
                .push(destination);
        }
        let names_by_owner = self.state.names.iter().fold(
            BTreeMap::<OwnerId, Vec<(StrId, StrId)>>::new(),
            |mut index, &(owner, namespace, name)| {
                index.entry(owner).or_default().push((namespace, name));
                index
            },
        );
        let strong_names = self
            .state
            .targets
            .iter()
            .filter(|(_, value)| {
                matches!(self.arena.string(value.origin), "declaration" | "reexport")
            })
            .map(|(target, _)| (target.owner, target.namespace, target.name))
            .collect::<BTreeSet<_>>();
        let declared_names = self
            .state
            .targets
            .iter()
            .filter(|(_, value)| value.origin == self.known.declaration)
            .map(|(target, _)| (target.owner, target.namespace, target.name))
            .collect::<BTreeSet<_>>();
        let mut candidates = Vec::new();
        for (&key, import) in &self.state.imports {
            let Some(destinations) = destinations_by_key.get(&key) else {
                continue;
            };
            for &destination in destinations {
                let Some(names) = names_by_owner.get(&destination) else {
                    continue;
                };
                if import.is_glob {
                    for &(namespace, name) in names {
                        if strong_names.contains(&(destination, namespace, name)) {
                            continue;
                        }
                        let ambiguity = self
                            .state
                            .paths
                            .range(
                                (key, import.segments, OwnerId::MIN)
                                    ..=(key, import.segments, OwnerId::MAX),
                            )
                            .any(|(_, _, path_owner)| {
                                self.carries(destination, *path_owner, namespace, name)
                            });
                        candidates.push(ImportNameCandidate {
                            key,
                            owner: destination,
                            namespace,
                            name,
                            segments: import.segments,
                            is_extern_crate: import.is_extern_crate,
                            propagates_ambiguity: ambiguity,
                        });
                    }
                } else {
                    let Some(bound) = import.bound_name else {
                        continue;
                    };
                    for &(namespace, name) in names {
                        if name != bound {
                            continue;
                        }
                        if declared_names.contains(&(destination, namespace, name)) {
                            continue;
                        }
                        candidates.push(ImportNameCandidate {
                            key,
                            owner: destination,
                            namespace,
                            name,
                            segments: import.segments,
                            is_extern_crate: import.is_extern_crate,
                            propagates_ambiguity: true,
                        });
                    }
                }
            }
        }
        candidates
    }

    pub(in crate::analyzer::store) fn complete_components(&mut self) -> Result<usize> {
        self.foreign.check_cancelled()?;
        let mut component_of = BTreeMap::<NodeId, u32>::new();
        for row in &self.state.components {
            component_of.insert(row.node, row.component);
        }
        let mut negative_from = BTreeMap::<NodeId, Vec<NodeId>>::new();
        let mut positive_dependents = BTreeMap::<NodeId, Vec<NodeId>>::new();
        for &(source, target, negative, _) in &self.state.edges {
            if negative {
                negative_from.entry(source).or_default().push(target);
            } else {
                positive_dependents.entry(target).or_default().push(source);
            }
        }
        let open_names = self
            .state
            .open_names
            .iter()
            .map(|open| (open.owner, open.namespace, open.name))
            .collect::<BTreeSet<_>>();
        let target_names = self
            .state
            .targets
            .keys()
            .map(|target| (target.owner, target.namespace, target.name))
            .collect::<BTreeSet<_>>();
        let mut blocked = BTreeSet::<u32>::new();
        for row in &self.state.components {
            self.foreign.check_cancelled()?;
            let node = row.node;
            let key = self.state.node(node);
            if self
                .state
                .complete
                .contains(&(key.owner, key.namespace, key.name))
            {
                continue;
            }
            let owner = self.state.owner(key.owner);
            let name_key = (key.owner, key.namespace, key.name);
            let mut is_blocked =
                (owner.open && !target_names.contains(&name_key)) || open_names.contains(&name_key);
            if !is_blocked && let Some(targets) = negative_from.get(&node) {
                for target in targets {
                    let same_component = component_of.get(target) == Some(&row.component);
                    let target_key = self.state.node(*target);
                    let unsettled = !self.state.complete.contains(&(
                        target_key.owner,
                        target_key.namespace,
                        target_key.name,
                    ));
                    if same_component || unsettled {
                        is_blocked = true;
                        break;
                    }
                }
            }
            if is_blocked {
                blocked.insert(row.component);
            }
        }
        // Propagate blocked status to positive dependents through a queue, so
        // a long unblocked chain costs one edge scan rather than one per
        // component.
        if !blocked.is_empty() {
            let mut component_nodes = BTreeMap::<u32, Vec<NodeId>>::new();
            for (&node, &component) in &component_of {
                component_nodes.entry(component).or_default().push(node);
            }
            let mut queue = blocked.iter().copied().collect::<Vec<_>>();
            while let Some(component) = queue.pop() {
                self.foreign.check_cancelled()?;
                let Some(nodes) = component_nodes.get(&component) else {
                    continue;
                };
                for node in nodes {
                    let Some(sources) = positive_dependents.get(node) else {
                        continue;
                    };
                    for source in sources {
                        let Some(&source_component) = component_of.get(source) else {
                            continue;
                        };
                        if blocked.insert(source_component) {
                            queue.push(source_component);
                        }
                    }
                }
            }
        }
        let mut added = 0;
        let rows = self.state.components.clone();
        for row in rows {
            if blocked.contains(&row.component) {
                continue;
            }
            let key = *self.state.node(row.node);
            if self
                .state
                .insert_complete(key.owner, key.namespace, key.name)
            {
                self.fallback_dirty
                    .insert((key.owner, key.namespace, key.name));
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn stage1b(&mut self) -> Result<bool> {
        if !self.stage_openness_dirty {
            return Ok(false);
        }
        self.foreign_open()?;
        self.open_owners();
        self.stage_openness_dirty = false;
        Ok(true)
    }
}

struct OpenNameRow {
    owner: OwnerId,
    namespace: StrId,
    name: StrId,
    boundary: StrId,
    reason: StrId,
}

pub(in crate::analyzer::store) struct ImportNameCandidate {
    key: ImportKey,
    owner: OwnerId,
    namespace: StrId,
    name: StrId,
    segments: i64,
    is_extern_crate: bool,
    propagates_ambiguity: bool,
}

impl Solver<'_> {
    /// Promote speculative foreign units that the current relations demand,
    /// before the next `PATHS` pass, exactly like the SQL statement does.
    pub(in crate::analyzer::store) fn promote_reached_speculatives(
        &mut self,
        work: &PassWork,
    ) -> Result<usize> {
        let speculative = self.foreign.speculative_units();
        if speculative.is_empty() {
            return Ok(0);
        }
        let demanded = self.demanded_target_crates();
        let reached = speculative
            .into_iter()
            .filter(|key| {
                demanded
                    .iter()
                    .any(|candidate| self.arena.key(*candidate) == key)
            })
            .collect::<Vec<_>>();
        let mut promoted = 0;
        for key in reached {
            let key_id = self.arena.find_key(&key);
            let Some(key_id) = key_id else {
                continue;
            };
            let containers = self
                .arena
                .containers
                .iter()
                .filter(|row| row.crate_key == key_id && row.container_path != self.known.empty)
                .map(|row| row.container_path)
                .collect::<Vec<_>>();
            for container_path in containers {
                self.charge::<super::state::Owner>(1);
                self.state.insert_owner(key_id, container_path, 0, 0, None);
            }
            self.foreign.promote(key)?;
            self.state.promoted_units.insert(key_id);
            self.setup_self_seeds()?;
            self.foreign_roots(work)?;
            self.stage_openness_dirty = true;
            self.present_dirty
                .extend(self.state.imports.keys().copied());
            promoted += 1;
        }
        Ok(promoted)
    }

    pub(in crate::analyzer::store) fn demanded_target_crates(
        &self,
    ) -> BTreeSet<super::arena::KeyId> {
        let Some(identity) = self.identity() else {
            return BTreeSet::new();
        };
        let mut demanded = BTreeSet::new();
        for key in self.state.targets.keys() {
            if key.target_crate_key == identity {
                continue;
            }
            let owner = self.state.owner(key.owner);
            let named = self
                .state
                .names
                .contains(&(key.owner, key.namespace, key.name));
            let looked_up = owner.crate_key != identity
                && self
                    .lookups_by_name
                    .contains_key(&(key.owner, key.namespace, key.name));
            if (owner.crate_key == identity && named)
                || (owner.crate_key != identity
                    && self.state.targets[key].visibility == self.known.public
                    && looked_up)
            {
                demanded.insert(key.target_crate_key);
            }
        }
        demanded
    }
}

#[cfg(test)]
mod active_parent_tests {
    use super::super::arena::{ArenaBudget, ExtraInputCell, ExtraInputRow, SolverArena};
    use super::*;
    use crate::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    struct EmptyBridge;
    impl ForeignBridge for EmptyBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(
            &mut self,
            _: Reader,
            _: &[LookupKey],
        ) -> crate::analyzer::store::Result<
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead,
        > {
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
                Ok(Vec::new())
            })
        }
        fn promote(&mut self, _: [u8; 32]) -> crate::analyzer::store::Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> CancellationToken {
            CancellationToken::new()
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: fresh binding rounds repeatedly decoded full demand sets (a6be9901f2d5)"
    )]
    fn binding_demand_additions_preserve_glob_broadening_and_outer_admission() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            KeyCapture, Witness,
        };
        use std::collections::BTreeSet;
        struct DemandBridge {
            calls: Vec<Vec<LookupKey>>,
        }
        impl ForeignBridge for DemandBridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(
                &mut self,
                reader: Reader,
                keys: &[LookupKey],
            ) -> Result<super::CapturedRead> {
                assert_eq!(reader, Reader::BindingForeign);
                self.calls.push(keys.to_vec());
                let captures = keys
                    .iter()
                    .filter(|key| key.unit_key() == [2; 32])
                    .cloned()
                    .map(|key| KeyCapture {
                        key,
                        rows: Vec::new(),
                    })
                    .collect::<Vec<_>>();
                Ok(super::CapturedRead::for_test(if captures.is_empty() {
                    Vec::new()
                } else {
                    vec![Witness {
                        reader,
                        unit_key: [2; 32],
                        captures,
                        digest: [0; 32],
                    }]
                }))
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> crate::CancellationToken {
                crate::CancellationToken::default()
            }
        }
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        let unit = arena.intern_key(&[2; 32]);
        let missing = arena.intern_key(&[3; 32]);
        arena.identity = Some(own);
        let root = arena.intern_str("crate");
        let late = arena.intern_str("later");
        let a = arena.intern_str("A");
        let early = arena.intern_str("early");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = DemandBridge { calls: Vec::new() };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let local = solver.state.insert_owner(own, root, 0, 0, None);
        let provider = solver.state.insert_owner(unit, root, 0, 0, None);
        let outside = solver.state.insert_owner(missing, root, 0, 0, None);
        let ty = solver.known.type_;
        let value = solver.known.value;
        solver.name_insert(provider, ty, a);
        solver.name_insert(outside, ty, early);
        let empty = || super::PassWork {
            delta: BTreeSet::new(),
            path_delta: Vec::new(),
            name_delta: BTreeSet::new(),
            lookup_new: BTreeSet::new(),
        };
        solver.foreign_symbols(&empty()).unwrap();
        solver.foreign_symbols(&empty()).unwrap();
        solver.charge_bytes(64);
        assert!(solver.state.insert_glob(local, provider));
        assert!(solver.globs_by_target.insert((provider, local)));
        solver.glob_names(local, provider);
        solver.foreign_symbols(&empty()).unwrap();
        solver.name_insert(provider, value, late);
        solver.foreign_symbols(&empty()).unwrap();
        let module = LookupKey::Module {
            unit_key: [2; 32],
            module_path: "crate".into(),
        };
        let name = LookupKey::Name {
            unit_key: [2; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "A".into(),
        };
        let absent = LookupKey::Name {
            unit_key: [3; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "early".into(),
        };
        assert!(solver.state.names.contains(&(provider, value, late)));
        assert!(
            solver
                .foreign_applied
                .contains(&(Reader::BindingForeign, name.clone()))
        );
        assert!(
            solver
                .foreign_applied
                .contains(&(Reader::BindingForeign, module.clone()))
        );
        assert!(
            !solver
                .foreign_applied
                .contains(&(Reader::BindingForeign, absent.clone()))
        );
        drop(solver);
        assert_eq!(bridge.calls.len(), 4);
        assert_eq!(bridge.calls[0], vec![name, absent.clone()]);
        assert_eq!(bridge.calls[1], vec![absent.clone()]);
        assert_eq!(bridge.calls[2], vec![module, absent.clone()]);
        assert_eq!(bridge.calls[3], vec![absent]);
    }

    #[test]
    fn active_parent_uses_the_import_ordinal_not_the_native_scope() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let module = arena.intern_str("crate");
        let relation = arena.intern_str("main.source_rust_import_targets");
        let columns = [
            "blob_id",
            "ordinal",
            "native_scope",
            "local_start",
            "local_end",
        ]
        .iter()
        .map(|column| arena.intern_str(column))
        .collect::<Vec<_>>();
        arena.extra_input_columns.insert(relation, columns.clone());
        // Scope 1 resolves through import ordinal 2 (inner range), scope 2
        // resolves through import ordinal 1 (outer range). The old direct
        // native_scope comparison swaps them and finds no enclosing parent.
        for (ordinal, native_scope, start, end) in [(1, 2, 0, 100), (2, 1, 10, 20)] {
            arena.charge_table::<ExtraInputRow>(1);
            arena.extra_inputs.push(ExtraInputRow {
                relation,
                cells: vec![
                    ExtraInputCell::Int(1),
                    ExtraInputCell::Int(ordinal),
                    ExtraInputCell::Int(native_scope),
                    ExtraInputCell::Int(start),
                    ExtraInputCell::Int(end),
                ],
            });
        }
        let blob_id = arena.intern_blob(1);
        for (binder_scope, import_ordinal) in [(1, 2), (2, 1)] {
            let visibility = arena.intern_str("public");
            arena
                .source_imports
                .push(super::super::arena::SourceImportRow {
                    blob_id,
                    import_ordinal,
                    module_path: module,
                    binder_scope: Some(binder_scope),
                    bound_name: None,
                    imported_name: None,
                    is_glob: false,
                    visibility,
                    head_segment: None,
                    is_macro_use: false,
                    is_extern_crate: false,
                });
        }
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let raw_blob = solver.arena.blob_store_id(blob_id);
        let inner = solver
            .state
            .insert_owner(identity, module, raw_blob, 1, None);
        let outer = solver
            .state
            .insert_owner(identity, module, raw_blob, 2, None);
        solver.setup_parents().unwrap();
        assert_eq!(
            solver.state.owner(inner).parent_owner,
            Some(outer),
            "the active import for scope 1 is ordinal 2, which is enclosed by the ordinal 1 owner"
        );
    }
    #[test]
    #[should_panic(expected = "lexical_parent_unique")]
    #[brokk_bifrost_test_macros::hardwon(
        "#17224: equal minimum lexical parents must remain ambiguous"
    )]
    fn equal_minimum_parent_extents_remain_ambiguous() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let module = arena.intern_str("crate");
        let relation = arena.intern_str("main.source_rust_import_targets");
        let columns = [
            "blob_id",
            "ordinal",
            "native_scope",
            "local_start",
            "local_end",
        ]
        .iter()
        .map(|column| arena.intern_str(column))
        .collect::<Vec<_>>();
        arena.extra_input_columns.insert(relation, columns.clone());
        // Scope 1 resolves through import ordinal 2 (inner range), scope 2
        // resolves through import ordinal 1 (outer range). The old direct
        // native_scope comparison swaps them and finds no enclosing parent.
        for (ordinal, native_scope, start, end) in [(1, 2, 0, 100), (2, 1, 10, 20), (3, 3, 0, 100)]
        {
            arena.charge_table::<ExtraInputRow>(1);
            arena.extra_inputs.push(ExtraInputRow {
                relation,
                cells: vec![
                    ExtraInputCell::Int(1),
                    ExtraInputCell::Int(ordinal),
                    ExtraInputCell::Int(native_scope),
                    ExtraInputCell::Int(start),
                    ExtraInputCell::Int(end),
                ],
            });
        }
        let blob_id = arena.intern_blob(1);
        for (binder_scope, import_ordinal) in [(1, 2), (2, 1), (3, 3)] {
            let visibility = arena.intern_str("public");
            arena
                .source_imports
                .push(super::super::arena::SourceImportRow {
                    blob_id,
                    import_ordinal,
                    module_path: module,
                    binder_scope: Some(binder_scope),
                    bound_name: None,
                    imported_name: None,
                    is_glob: false,
                    visibility,
                    head_segment: None,
                    is_macro_use: false,
                    is_extern_crate: false,
                });
        }
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let raw_blob = solver.arena.blob_store_id(blob_id);
        let inner = solver
            .state
            .insert_owner(identity, module, raw_blob, 1, None);
        let outer = solver
            .state
            .insert_owner(identity, module, raw_blob, 2, None);
        solver
            .state
            .insert_owner(identity, module, raw_blob, 3, None);
        solver.setup_parents().unwrap();
        assert_eq!(
            solver.state.owner(inner).parent_owner,
            Some(outer),
            "the active import for scope 1 is ordinal 2, which is enclosed by the ordinal 1 owner"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17224: duplicate impl items retain the first staged row"
    )]
    fn duplicate_impl_items_keep_first_occurrences() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let module = arena.intern_str("crate");
        let mut add = |relation: &str, columns: &[&str], rows: Vec<Vec<ExtraInputCell>>| {
            let relation = arena.intern_str(relation);
            let columns = columns.iter().map(|name| arena.intern_str(name)).collect();
            arena.extra_input_columns.insert(relation, columns);
            for cells in rows {
                arena.extra_inputs.push(ExtraInputRow { relation, cells });
            }
        };
        use ExtraInputCell::{Int, Null, Text};
        add(
            "cr_impl_sources",
            &[
                "blob_id",
                "relation_key",
                "module_path",
                "impl_declaration_id",
            ],
            vec![vec![Int(1), Int(7), Text(module), Int(11)]],
        );
        add(
            "main.source_rust_impl_items",
            &[
                "blob_id",
                "declaration_id",
                "target_type_occurrence_id",
                "trait_type_occurrence_id",
            ],
            vec![
                vec![Int(1), Int(11), Int(20), Null],
                vec![Int(1), Int(11), Int(21), Null],
            ],
        );
        add(
            "main.source_rust_types",
            &["blob_id", "occurrence_id", "leading_absolute"],
            vec![vec![Int(1), Int(20), Int(1)], vec![Int(1), Int(21), Int(0)]],
        );
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let keys = solver.load_impl_item_absolutes().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].import_ordinal, -30);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17224: indexed foreign inventory must retain duplicate and self semantics"
    )]
    fn indexed_extern_inventory_keeps_duplicate_and_self_semantics() {
        use super::super::arena::{DependencyRow, ForeignUnit};
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let unit = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        let name = arena.intern_str("dep");
        let self_name = arena.intern_str("self");
        arena.identity = Some(unit);
        arena.foreign.push(ForeignUnit {
            crate_key: foreign,
            pass_unit_id: 9,
            crate_name: name,
        });
        arena.extern_inventory.extend([
            DependencyRow {
                extern_name: name,
                dependency_key: Some(foreign),
                pass_unit_id: Some(8),
            },
            DependencyRow {
                extern_name: name,
                dependency_key: Some(foreign),
                pass_unit_id: Some(9),
            },
            DependencyRow {
                extern_name: self_name,
                dependency_key: Some(unit),
                pass_unit_id: None,
            },
        ]);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        assert_eq!(solver.live_inventory_key(name), Some(foreign));
        assert_eq!(solver.live_inventory_key(self_name), Some(unit));
        assert!(solver.extern_inventory_entry(name));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17224: indexed extern visibility must respect local blockers"
    )]
    fn indexed_visible_extern_root_respects_named_blockers() {
        use super::super::state::BindingImport;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        let module = arena.intern_str("crate");
        let name = arena.intern_str("dep");
        arena.identity = Some(identity);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let root = solver.state.insert_owner(identity, module, 0, 0, None);
        let key = ImportKey {
            blob_id: 1,
            import_ordinal: 1,
            module_path: module,
        };
        solver.state.imports.insert(
            key,
            BindingImport {
                blob_id: 1,
                import_ordinal: 1,
                module_path: module,
                owner: root,
                is_glob: false,
                bound_name: Some(name),
                imported_name: Some(name),
                visibility: solver.known.public,
                restricted_module_path: None,
                segments: 1,
                is_extern_crate: true,
            },
        );
        solver.setup_destinations();
        assert!(solver.visible_extern_root(root, name));
        let competing = ImportKey {
            import_ordinal: 2,
            ..key
        };
        solver.state.imports.insert(
            competing,
            BindingImport {
                import_ordinal: 2,
                is_extern_crate: false,
                ..solver.state.imports[&key]
            },
        );
        solver.setup_destinations();
        assert!(!solver.visible_extern_root(root, name));
    }
}

#[cfg(test)]
mod scc_cancellation_tests {
    use super::super::arena::{ArenaBudget, SolverArena};
    use super::*;
    use crate::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CancellingBridge {
        checks: AtomicUsize,
        cancel_at: usize,
    }
    impl ForeignBridge for CancellingBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(
            &mut self,
            _: Reader,
            _: &[LookupKey],
        ) -> crate::analyzer::store::Result<
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead,
        > {
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
                Ok(Vec::new())
            })
        }
        fn promote(&mut self, _: [u8; 32]) -> crate::analyzer::store::Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> CancellationToken {
            CancellationToken::new()
        }
        fn check_cancelled(&self) -> crate::analyzer::store::Result<()> {
            let count = self.checks.fetch_add(1, Ordering::Relaxed) + 1;
            if count >= self.cancel_at {
                return Err(StoreError::cancelled("cancelled inside SCC traversal"));
            }
            Ok(())
        }
    }

    #[test]
    fn stage2_closure_observes_cancellation() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = CancellingBridge {
            checks: AtomicUsize::new(0),
            cancel_at: 1,
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let error = solver.stage2().unwrap_err();
        assert!(
            error.is_cancelled(),
            "the Stage 2 closure must observe cancellation: {error}"
        );
    }

    #[test]
    fn scc_traversal_observes_cancellation() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = CancellingBridge {
            checks: AtomicUsize::new(0),
            cancel_at: 2,
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let module = solver.arena.intern_str("crate");
        let owner = solver.state.insert_owner(identity, module, 0, 0, None);
        let name = solver.arena.intern_str("Thing");
        let node = solver
            .state
            .insert_node(solver.arena, owner, solver.known.type_, name);
        solver.state.edges.insert((node, node, false, false));
        let error = solver.compute_components().unwrap_err();
        assert!(
            error.is_cancelled(),
            "the SCC traversal must propagate cancellation: {error}"
        );
    }
}

#[cfg(test)]
mod invariant_report_tests {
    use super::super::arena::{ArenaBudget, SolverArena};
    use super::*;
    use crate::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    struct EmptyBridge;
    impl ForeignBridge for EmptyBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(
            &mut self,
            _: Reader,
            _: &[LookupKey],
        ) -> crate::analyzer::store::Result<
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead,
        > {
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
                Ok(Vec::new())
            })
        }
        fn promote(&mut self, _: [u8; 32]) -> crate::analyzer::store::Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> CancellationToken {
            CancellationToken::new()
        }
    }

    #[test]
    fn production_report_publishes_open_boundary_gaps_on_every_owned_module() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let outer = solver.arena.intern_str("crate");
        let inner = solver.arena.intern_str("crate::inner");
        solver.state.insert_owner(identity, outer, 0, 0, None);
        solver
            .state
            .insert_owner(identity, solution_inner(inner), 0, 0, None);
        solver.load_owned_module_paths();
        assert_eq!(solver.owned_module_paths.len(), 2);
        super::super::binding_invariants::report(
            &mut solver,
            InvariantViolation::new(
                BindingInvariant::SuperParentUnique,
                vec!["forced".to_owned()],
            ),
        );
        assert_eq!(solver.state.gaps.len(), 2);
        for gap in &solver.state.gaps {
            let detail: serde_json::Value =
                serde_json::from_str(gap.detail.as_deref().unwrap()).unwrap();
            assert_eq!(detail["reason"], "OpenBoundary");
        }
    }

    fn solution_inner(module: StrId) -> StrId {
        module
    }
}

#[cfg(test)]
mod closure_gap_tests {
    use super::super::arena::{ArenaBudget, SolverArena};
    use super::*;
    use crate::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    struct EmptyBridge;
    impl ForeignBridge for EmptyBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(
            &mut self,
            _: Reader,
            _: &[LookupKey],
        ) -> crate::analyzer::store::Result<
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead,
        > {
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
                Ok(Vec::new())
            })
        }
        fn promote(&mut self, _: [u8; 32]) -> crate::analyzer::store::Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> CancellationToken {
            CancellationToken::new()
        }
    }

    #[test]
    fn activation_gap_seeds_a_suffix_that_only_appears_in_the_qualified_subject() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let module = arena.intern_str("crate");
        let name = arena.intern_str("Thing");
        let subject = arena.intern_str("crate::Thing");
        let kind = arena.intern_str("unknown_activation");
        let detail = arena.intern_str("{\"member_blob\":1,\"binder_scope\":0}");
        arena.gaps.push(super::super::arena::GapInputRow {
            gap_kind: Some(kind),
            subject: Some(subject),
            detail: Some(detail),
            inventory_owner_module: Some(module),
            inventory_source_module: None,
            inventory_source_path: None,
            inventory_namespace: None,
            inventory_secondary_namespace: None,
            inventory_binding_name: None,
            inventory_visibility: None,
            inventory_extra: 0,
            source_gaps: Vec::new(),
        });
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let owner = solver.state.insert_owner(identity, module, 1, 0, None);
        solver.setup_seed_demands().unwrap();
        assert!(
            solver
                .state
                .names
                .contains(&(owner, solver.known.type_, name)),
            "the suffix from gap.subject must be interned and seeded"
        );
    }

    #[test]
    fn stage2_closure_completes_a_chain_larger_than_the_old_round_cap() {
        let budget = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let module = solver.arena.intern_str("crate");
        let owner = solver.state.insert_owner(identity, module, 0, 0, None);
        for index in 0..5000u32 {
            let name = solver.arena.intern_str(&format!("item{index}"));
            solver
                .state
                .insert_node(solver.arena, owner, solver.known.type_, name);
        }
        solver
            .stage2()
            .expect("the closure terminates without a round cap");
    }
}

#[cfg(test)]
mod late_named_glob_tests {
    use super::super::arena::{ArenaBudget, SolverArena};
    use super::super::state::{BindingImport, ImportKey, KnownStrings, TargetKey, TargetValue};
    use super::{Candidate, ForeignBridge, Solver};
    use crate::analyzer::store::Result;
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use rusqlite::{Connection, params};

    struct EmptyBridge(crate::CancellationToken);
    impl ForeignBridge for EmptyBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(
            &mut self,
            _: Reader,
            _: &[LookupKey],
        ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead> {
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
                Ok(Vec::new())
            })
        }
        fn promote(&mut self, _: [u8; 32]) -> Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> crate::CancellationToken {
            self.0.clone()
        }
    }

    #[test]
    fn unrecorded_implicit_prelude_opens_core_without_external_read() {
        use super::super::arena::DependencyRow;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let unit = arena.intern_key(&[1; 32]);
        let dependency = arena.intern_key(&[2; 32]);
        let root = arena.intern_str("crate");
        let core = arena.intern_str("core");
        arena.identity = Some(unit);
        arena.dependencies.push(DependencyRow {
            extern_name: core,
            dependency_key: Some(dependency),
            pass_unit_id: None,
        });
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let owner = solver.state.insert_owner(unit, root, 1, 0, None);
        let key = ImportKey {
            blob_id: 1,
            import_ordinal: 0,
            module_path: root,
        };
        solver.state.imports.insert(
            key,
            BindingImport {
                blob_id: 1,
                import_ordinal: 0,
                module_path: root,
                owner,
                is_glob: false,
                bound_name: Some(core),
                imported_name: Some(core),
                visibility: solver.known.public,
                restricted_module_path: None,
                segments: 1,
                is_extern_crate: false,
            },
        );
        let lookup = (key, 0, owner, solver.known.type_, core);
        solver.state.lookups.insert(lookup);
        solver.queue_prelude_open(key, 0, owner, solver.known.type_, core);
        solver
            .dependency_lookups
            .entry(core)
            .or_default()
            .push(lookup);
        solver.dependency_lookup_count = 1;
        assert!(solver.prelude_reads().is_empty());
        solver.open_names().unwrap();
        assert!(solver.state.open_names.iter().any(|row| row.owner == owner
            && row.namespace == solver.known.type_
            && row.name == core
            && row.reason == solver.known.open_boundary
            && row.boundary == solver.known.workspace_local));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12898: completed prefixes were rescanned quadratically along long import paths (d5621cc9347c)"
    )]
    fn completion_path_chain_visits_scale_with_dirty_prefixes() {
        let mut measurements = Vec::new();
        for length in [256_i64, 512] {
            let budget = RetentionBudget::for_test_capacity(1024 * 1024);
            let mut arena = SolverArena::new(&budget);
            let unit = arena.intern_key(&[1; 32]);
            let root = arena.intern_str("crate");
            let segment = arena.intern_str("segment");
            let known = KnownStrings::intern(&mut arena);
            let mut bridge = EmptyBridge(crate::CancellationToken::default());
            let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
            let owner = solver.state.insert_owner(unit, root, 0, 0, None);
            let key = ImportKey {
                blob_id: 1,
                import_ordinal: 0,
                module_path: root,
            };
            solver.state.imports.insert(
                key,
                BindingImport {
                    blob_id: 1,
                    import_ordinal: 0,
                    module_path: root,
                    owner,
                    is_glob: false,
                    bound_name: Some(segment),
                    imported_name: Some(segment),
                    visibility: solver.known.public,
                    restricted_module_path: None,
                    segments: length,
                    is_extern_crate: false,
                },
            );
            for position in 0..length {
                solver.state.segments.insert((key, position), segment);
            }
            solver.state.path_complete.insert((key, 0));
            solver.issue_certificates().unwrap();
            assert_eq!(solver.state.path_complete.len(), length as usize + 1);
            assert_eq!(solver.state.import_complete.len(), 3);
            measurements.push(solver.prefix_visits);
        }
        assert!(
            measurements[1] < measurements[0] * 5 / 2,
            "{measurements:?}"
        );
    }

    #[test]
    fn missing_foreign_path_demands_the_unit_and_keeps_unavailable_input_open() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            KeyCapture, Witness,
        };
        struct PathBridge {
            complete: bool,
            seen: Vec<LookupKey>,
            cancellation: crate::CancellationToken,
        }
        impl ForeignBridge for PathBridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(
                &mut self,
                reader: Reader,
                keys: &[LookupKey],
            ) -> Result<super::CapturedRead> {
                assert_eq!(reader, Reader::Containers);
                self.seen.extend_from_slice(keys);
                let rows = if self.complete {
                    vec![Witness {
                        reader,
                        unit_key: keys[0].unit_key(),
                        captures: vec![KeyCapture {
                            key: keys[0].clone(),
                            rows: Vec::new(),
                        }],
                        digest: [0; 32],
                    }]
                } else {
                    Vec::new()
                };
                Ok(super::CapturedRead::for_test(rows))
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> crate::CancellationToken {
                self.cancellation.clone()
            }
        }
        for complete in [false, true] {
            let budget = RetentionBudget::for_test_capacity(1024 * 1024);
            let mut arena = SolverArena::new(&budget);
            let own = arena.intern_key(&[1; 32]);
            let foreign = arena.intern_key(&[2; 32]);
            arena.identity = Some(own);
            let root = arena.intern_str("crate");
            let known = KnownStrings::intern(&mut arena);
            let mut bridge = PathBridge {
                complete,
                seen: Vec::new(),
                cancellation: crate::CancellationToken::default(),
            };
            let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
            let owner = solver.state.insert_owner(own, root, 0, 0, None);
            let import = ImportKey {
                blob_id: 1,
                import_ordinal: 3,
                module_path: root,
            };
            let added = solver
                .demand_foreign_path_owner(import, foreign, root)
                .unwrap();
            assert_eq!(added, usize::from(!complete));
            assert_eq!(solver.state.owner(owner).open, !complete);
            assert_eq!(solver.state.gaps.len(), usize::from(!complete));
            if !complete {
                assert_eq!(
                    solver.state.gaps[0].gap_kind,
                    Some(solver.known.open_export_inventory)
                );
                assert!(solver.inventory_openness().contains(&(owner, None)));
            }
            assert_eq!(
                solver
                    .demand_foreign_path_owner(import, foreign, root)
                    .unwrap(),
                0
            );
            drop(solver);
            assert_eq!(bridge.seen, vec![LookupKey::Unit { unit_key: [2; 32] }]);
        }
    }

    #[test]
    fn late_named_guard_follows_receiving_owner() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let unit = arena.intern_key(&[1; 32]);
        arena.identity = Some(unit);
        let receiver_path = arena.intern_str("crate");
        let provider_path = arena.intern_str("crate::provider");
        let name = arena.intern_str("Name");
        let other = arena.intern_str("Other");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let receiver = solver.state.insert_owner(unit, receiver_path, 0, 0, None);
        let provider = solver.state.insert_owner(unit, provider_path, 0, 0, None);
        let masked = solver.state.insert_owner(unit, receiver_path, 7, -1, None);
        let import = ImportKey {
            blob_id: 7,
            import_ordinal: 1,
            module_path: receiver_path,
        };
        solver
            .destinations_by_import
            .insert(import, vec![receiver, masked]);
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE targets(owner INTEGER,namespace TEXT,name TEXT,origin TEXT); CREATE TABLE destinations(owner INTEGER)",
        )
        .unwrap();
        db.execute(
            "INSERT INTO destinations VALUES(?1),(?2)",
            params![receiver, masked],
        )
        .unwrap();
        for (owner, namespace, binding, origin, expected) in [
            (
                provider,
                solver.known.type_,
                name,
                solver.known.glob_reexport,
                false,
            ),
            (
                receiver,
                solver.known.type_,
                other,
                solver.known.glob_reexport,
                false,
            ),
            (
                receiver,
                solver.known.value,
                name,
                solver.known.glob_reexport,
                false,
            ),
            (
                masked,
                solver.known.type_,
                name,
                solver.known.glob_reexport,
                true,
            ),
        ] {
            let key = TargetKey {
                owner,
                namespace,
                name: binding,
                target_crate_key: unit,
                target_module_path: provider_path,
                target_name: binding,
            };
            let value = TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin,
                visibility: solver.known.public,
                restricted_module_path: None,
            };
            assert!(solver.target_insert(key, value));
            db.execute(
                "INSERT INTO targets VALUES(?1,?2,?3,?4)",
                params![
                    owner,
                    solver.arena.string(namespace),
                    solver.arena.string(binding),
                    solver.arena.string(origin)
                ],
            )
            .unwrap();
            let sql: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM targets JOIN destinations USING(owner) WHERE namespace='type' AND name='Name' AND origin='glob_reexport')", [], |row| row.get(0)).unwrap();
            assert_eq!(sql, expected);
            assert_eq!(
                solver.named_import_after_glob(import, solver.known.type_, name),
                sql
            );
        }
    }

    #[test]
    fn admission_preserves_origin_precedence_and_declaration_visibility() {
        for (
            namespace,
            existing_origin,
            existing_visibility,
            incoming_origin,
            incoming_visibility,
            expected_origin,
            expected_visibility,
        ) in [
            (
                "type",
                "glob_reexport",
                "public",
                "reexport",
                "public",
                "reexport",
                "public",
            ),
            (
                "type",
                "reexport",
                "public",
                "glob_reexport",
                "public",
                "reexport",
                "public",
            ),
            (
                "type",
                "declaration",
                "private",
                "reexport",
                "public",
                "declaration",
                "private",
            ),
            (
                "macro",
                "declaration",
                "private",
                "reexport",
                "public",
                "declaration",
                "public",
            ),
            (
                "type",
                "glob_reexport",
                "private",
                "reexport",
                "public",
                "reexport",
                "public",
            ),
            (
                "type",
                "glob_reexport",
                "public",
                "reexport",
                "private",
                "reexport",
                "public",
            ),
            (
                "type",
                "reexport",
                "private",
                "glob_reexport",
                "public",
                "reexport",
                "public",
            ),
        ] {
            let budget = RetentionBudget::for_test_capacity(1024 * 1024);
            let mut arena = SolverArena::new(&budget);
            let unit = arena.intern_key(&[1; 32]);
            arena.identity = Some(unit);
            let root = arena.intern_str("crate");
            let provider = arena.intern_str("crate::provider");
            let name = arena.intern_str("Thing");
            let namespace_id = arena.intern_str(namespace);
            let existing_origin_id = arena.intern_str(existing_origin);
            let existing_visibility_id = arena.intern_str(existing_visibility);
            let incoming_origin_id = arena.intern_str(incoming_origin);
            let incoming_visibility_id = arena.intern_str(incoming_visibility);
            let known = KnownStrings::intern(&mut arena);
            let mut bridge = EmptyBridge(crate::CancellationToken::default());
            let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
            let owner = solver.state.insert_owner(unit, root, 0, 0, None);
            let exporting = solver.state.insert_owner(unit, provider, 0, 0, None);
            let key = TargetKey {
                owner,
                namespace: namespace_id,
                name,
                target_crate_key: unit,
                target_module_path: provider,
                target_name: name,
            };
            assert!(solver.target_insert(
                key,
                TargetValue {
                    declaration_blob_id: Some(7),
                    declaration_site: Some(42),
                    origin: existing_origin_id,
                    visibility: existing_visibility_id,
                    restricted_module_path: None
                }
            ));
            solver
                .admit_candidate(Candidate {
                    owner,
                    namespace: namespace_id,
                    name,
                    target_crate_key: unit,
                    target_module_path: provider,
                    target_name: name,
                    declaration_blob_id: Some(9),
                    declaration_site: Some(43),
                    origin: incoming_origin_id,
                    source_visibility: incoming_visibility_id,
                    source_restriction: None,
                    target_visibility: solver.known.public,
                    target_restriction: None,
                    exporting_owner: exporting,
                })
                .unwrap();
            let actual = solver.state.targets[&key];
            let db = Connection::open_in_memory().unwrap();
            db.execute_batch("CREATE TABLE target(name TEXT PRIMARY KEY,namespace TEXT,origin TEXT,visibility TEXT,blob INTEGER,site INTEGER)").unwrap();
            db.execute(
                "INSERT INTO target VALUES('Thing',?1,?2,?3,7,42)",
                params![namespace, existing_origin, existing_visibility],
            )
            .unwrap();
            db.execute("INSERT INTO target VALUES('Thing',?1,?2,?3,9,43) ON CONFLICT(name) DO UPDATE SET
                origin=CASE WHEN target.origin='glob_reexport' AND excluded.origin='reexport' THEN excluded.origin ELSE target.origin END,
                visibility=CASE WHEN target.origin='declaration' AND target.namespace<>'macro' THEN target.visibility WHEN excluded.visibility='public' THEN 'public' ELSE target.visibility END",
                params![namespace, incoming_origin, incoming_visibility]).unwrap();
            let sql: (String, String, i64, i64) = db
                .query_row(
                    "SELECT origin,visibility,blob,site FROM target",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert_eq!(
                sql,
                (
                    expected_origin.to_owned(),
                    expected_visibility.to_owned(),
                    7,
                    42
                )
            );
            assert_eq!(
                (
                    solver.arena.string(actual.origin),
                    solver.arena.string(actual.visibility),
                    actual.declaration_blob_id.unwrap(),
                    actual.declaration_site.unwrap()
                ),
                (sql.0.as_str(), sql.1.as_str(), sql.2, sql.3)
            );
            assert_eq!(
                solver.target_index[&(owner, namespace_id, name)][0].1,
                actual
            );
        }
    }

    #[test]
    fn indexed_replay_matches_relational_target_selection() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let unit = arena.intern_key(&[1; 32]);
        arena.identity = Some(unit);
        let root = arena.intern_str("crate");
        let provider_path = arena.intern_str("crate::provider");
        let other_path = arena.intern_str("crate::other");
        let name = arena.intern_str("Name");
        let other = arena.intern_str("Other");
        let endpoint = arena.intern_str("Endpoint");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let receiver = solver.state.insert_owner(unit, root, 0, 0, None);
        let provider = solver.state.insert_owner(unit, provider_path, 0, 0, None);
        let provider2 = solver.state.insert_owner(unit, other_path, 0, 0, None);
        let named = ImportKey {
            blob_id: 7,
            import_ordinal: 1,
            module_path: root,
        };
        let glob = ImportKey {
            import_ordinal: 2,
            ..named
        };
        for (key, is_glob) in [(named, false), (glob, true)] {
            solver.state.imports.insert(
                key,
                BindingImport {
                    blob_id: 7,
                    import_ordinal: key.import_ordinal,
                    module_path: root,
                    owner: receiver,
                    is_glob,
                    bound_name: Some(name),
                    imported_name: Some(name),
                    visibility: solver.known.public,
                    restricted_module_path: None,
                    segments: 2,
                    is_extern_crate: false,
                },
            );
        }
        solver.state.globs.insert((receiver, provider));
        solver.state.globs.insert((receiver, provider2));
        solver.state.globs.insert((provider, receiver));
        solver
            .state
            .import_complete
            .insert((named, solver.known.type_));
        solver
            .state
            .import_present
            .insert((named, solver.known.value));
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE targets(owner INTEGER,namespace INTEGER,name INTEGER,endpoint INTEGER); CREATE TABLE globs(owner INTEGER,provider INTEGER)").unwrap();
        db.execute(
            "INSERT INTO globs VALUES(?1,?2),(?1,?3),(?2,?1)",
            params![receiver, provider, provider2],
        )
        .unwrap();
        for (owner, namespace, binding, target_name) in [
            (provider, solver.known.type_, name, name),
            (provider, solver.known.type_, name, endpoint),
            (provider, solver.known.value, name, name),
            (provider, solver.known.type_, other, other),
            (provider2, solver.known.type_, name, name),
            (receiver, solver.known.type_, name, name),
        ] {
            let key = TargetKey {
                owner,
                namespace,
                name: binding,
                target_crate_key: unit,
                target_module_path: root,
                target_name,
            };
            assert!(solver.target_insert(
                key,
                TargetValue {
                    declaration_blob_id: None,
                    declaration_site: None,
                    origin: solver.known.declaration,
                    visibility: solver.known.public,
                    restricted_module_path: None
                }
            ));
            db.execute(
                "INSERT INTO targets VALUES(?1,?2,?3,?4)",
                params![owner, namespace, binding, target_name],
            )
            .unwrap();
        }
        let expected = |sql: &str| -> std::collections::BTreeSet<(u32, u32, u32, u32)> {
            db.prepare(sql)
                .unwrap()
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let actual = |solver: &Solver<'_>| -> std::collections::BTreeSet<(u32, u32, u32, u32)> {
            solver
                .pending_targets
                .iter()
                .map(|key| (key.owner, key.namespace, key.name, key.target_name))
                .collect()
        };
        solver.pending_targets.clear();
        solver.queue_targets_at(provider, solver.known.type_, name);
        assert_eq!(
            actual(&solver),
            expected(&format!(
                "SELECT owner,namespace,name,endpoint FROM targets WHERE owner={provider} AND namespace={} AND name={name}",
                solver.known.type_
            ))
        );
        solver.pending_targets.clear();
        solver.queue_path_targets(glob, 1, provider);
        assert!(
            solver.pending_targets.is_empty(),
            "nonterminal paths do not replay targets"
        );
        solver.queue_path_targets(glob, 2, provider);
        assert_eq!(
            actual(&solver),
            expected(&format!(
                "SELECT owner,namespace,name,endpoint FROM targets WHERE owner={provider}"
            ))
        );
        solver.pending_targets.clear();
        solver.queue_path_targets(named, 2, provider);
        assert_eq!(
            actual(&solver),
            expected(&format!(
                "SELECT owner,namespace,name,endpoint FROM targets WHERE owner={provider} AND name={name}"
            ))
        );
        solver.pending_targets.clear();
        solver.queue_released_glob_targets(named, solver.known.type_);
        assert_eq!(
            actual(&solver),
            expected(&format!(
                "SELECT targets.owner,namespace,name,endpoint FROM targets JOIN globs ON targets.owner=globs.provider WHERE globs.owner={receiver} AND namespace={} AND name={name}",
                solver.known.type_
            ))
        );
        solver.pending_targets.clear();
        solver.queue_released_glob_targets(named, solver.known.value);
        assert!(
            solver.pending_targets.is_empty(),
            "a present namespace is not released"
        );
    }

    #[test]
    fn declaration_seeds_use_logical_witness_and_reduce_visibility() {
        use super::super::arena::{
            ExportSeedRow, ExtraInputCell as Cell, ExtraInputRow, MemberRow,
        };
        for reverse in [false, true] {
            let budget = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
            let mut arena = SolverArena::new(&budget);
            let unit = arena.intern_key(&[1; 32]);
            arena.identity = Some(unit);
            let root = arena.intern_str("crate");
            let name = arena.intern_str("Thing");
            let type_ = arena.intern_str("type");
            let declaration = arena.intern_str("declaration");
            let public = arena.intern_str("public");
            let private = arena.intern_str("private");
            let form = arena.intern_str("declaration");
            let placement = arena.intern_str("file");
            let blobs: Vec<_> = (7..=11).map(|blob| arena.intern_blob(blob)).collect();
            let a = arena.intern_str("src/a.rs");
            let z = arena.intern_str("src/z.rs");
            for (blob_id, rel_path) in [
                (blobs[0], z),
                (blobs[1], a),
                (blobs[2], z),
                (blobs[2], a),
                (blobs[3], a),
                (blobs[4], a),
            ] {
                arena.members.push(MemberRow {
                    module_path: root,
                    blob_id,
                    scope_ordinal: 0,
                    rel_path,
                    placement,
                    parent_module_path: None,
                    start_byte: 0,
                    end_byte: 1000,
                });
            }
            for (index, blob) in blobs.iter().enumerate() {
                arena.exports.push(ExportSeedRow {
                    crate_key: unit,
                    module_path: root,
                    namespace: type_,
                    name,
                    origin: Some(declaration),
                    visibility: Some(if index == 0 { public } else { private }),
                    restricted_module_path: None,
                    declaration_blob_id: Some(*blob),
                    declaration_site: Some(1),
                    target_form: form,
                    target_unit_key: None,
                    target_module_path: None,
                    target_kind: None,
                    target_name: None,
                    target_origin: None,
                    occurrences: 1,
                });
            }
            let witnessless = arena.intern_blob(0);
            let mut macro_seed = arena.exports[0];
            macro_seed.declaration_blob_id = Some(witnessless);
            macro_seed.declaration_site = Some(0);
            arena.exports.push(macro_seed);
            if reverse {
                arena.exports.reverse();
            }
            for (relation_name, columns, rows) in [
                (
                    "main.source_declarations",
                    vec!["blob_id", "declaration_id", "start_byte"],
                    vec![
                        vec![Cell::Int(7), Cell::Int(70), Cell::Int(1)],
                        vec![Cell::Int(8), Cell::Int(80), Cell::Int(10)],
                        vec![Cell::Int(9), Cell::Int(90), Cell::Int(10)],
                    ],
                ),
                (
                    "main.source_native_declaration_bridges",
                    vec!["blob_id", "source_site", "declaration_id"],
                    vec![
                        vec![Cell::Int(7), Cell::Int(1), Cell::Int(70)],
                        vec![Cell::Int(8), Cell::Int(1), Cell::Int(80)],
                        vec![Cell::Int(9), Cell::Int(1), Cell::Int(90)],
                    ],
                ),
                (
                    "main.source_rust_declaration_properties",
                    vec!["blob_id", "declaration_id", "declaration_kind"],
                    vec![
                        vec![Cell::Int(7), Cell::Int(70), Cell::Int(0)],
                        vec![Cell::Int(8), Cell::Int(80), Cell::Int(1)],
                        vec![Cell::Int(9), Cell::Int(90), Cell::Null],
                    ],
                ),
            ] {
                let relation = arena.intern_str(relation_name);
                let columns = columns
                    .into_iter()
                    .map(|name| arena.intern_str(name))
                    .collect();
                arena.extra_input_columns.insert(relation, columns);
                arena.extra_inputs.extend(
                    rows.into_iter()
                        .map(|cells| ExtraInputRow { relation, cells }),
                );
            }
            let known = KnownStrings::intern(&mut arena);
            let mut bridge = EmptyBridge(crate::CancellationToken::default());
            let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
            let owner = solver.state.insert_owner(unit, root, 0, 0, None);
            solver.setup_seeds().unwrap();
            let key = TargetKey {
                owner,
                namespace: type_,
                name,
                target_crate_key: unit,
                target_module_path: root,
                target_name: name,
            };
            let actual = solver.state.targets[&key];
            let db = Connection::open_in_memory().unwrap();
            db.execute_batch("CREATE TABLE seeds(blob INTEGER,site INTEGER,visibility TEXT); CREATE TABLE members(blob INTEGER,path TEXT); CREATE TABLE declarations(blob INTEGER,id INTEGER,start INTEGER,kind INTEGER); CREATE TABLE bridges(blob INTEGER,site INTEGER,id INTEGER);
                INSERT INTO seeds VALUES(7,1,'public'),(8,1,'private'),(9,1,'private'),(10,1,'private'),(11,1,'private'),(0,0,'public');
                INSERT INTO members VALUES(7,'src/z.rs'),(8,'src/a.rs'),(9,'src/z.rs'),(9,'src/a.rs'),(10,'src/a.rs'),(11,'src/a.rs');
                INSERT INTO declarations VALUES(7,70,1,0),(8,80,10,1),(9,90,10,NULL);
                INSERT INTO bridges VALUES(7,1,70),(8,1,80),(9,1,90);").unwrap();
            let expected: (i64,i64) = db.query_row("SELECT s.blob,s.site FROM seeds s LEFT JOIN bridges b ON b.blob=s.blob AND b.site=s.site LEFT JOIN declarations d ON d.blob=b.blob AND d.id=b.id ORDER BY ((SELECT min(path) FROM members WHERE blob=s.blob) IS NULL OR d.start IS NULL), (SELECT min(path) FROM members WHERE blob=s.blob),d.start,coalesce(d.kind,-1) LIMIT 1", [], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
            assert_eq!(expected, (9, 1));
            assert_eq!(
                (
                    actual.declaration_blob_id.unwrap(),
                    actual.declaration_site.unwrap()
                ),
                expected
            );
            assert_eq!(solver.arena.string(actual.visibility), "public");
            let properties = solver
                .arena
                .find_str("main.source_rust_declaration_properties")
                .unwrap();
            let duplicate = solver
                .arena
                .extra_inputs
                .iter_mut()
                .find(|row| row.relation == properties && row.cells.first() == Some(&Cell::Int(8)))
                .unwrap();
            duplicate.cells[2] = Cell::Null;
            solver.state.targets.clear();
            solver.setup_seeds().unwrap();
            assert!(!solver.state.targets.contains_key(&key));
            assert!(
                solver.state.gaps.iter().any(|gap| {
                    gap.gap_kind == Some(solver.known.open_export_inventory)
                        && gap.subject == Some(root)
                        && gap
                            .detail
                            .as_deref()
                            .is_some_and(|detail| detail.contains("seed_uniqueness"))
                }),
                "equal best logical witnesses must produce an open boundary"
            );
            assert!(solver.inventory_openness().contains(&(owner, None)));
            solver.arena.exports.retain(|row| {
                row.declaration_blob_id
                    .is_some_and(|blob| blobs[3..].contains(&blob))
            });
            solver.state.targets.clear();
            solver.state.gaps.clear();
            solver.setup_seeds().unwrap();
            assert!(!solver.state.targets.contains_key(&key));
            assert!(
                solver.state.gaps.iter().any(|gap| {
                    gap.gap_kind == Some(solver.known.open_export_inventory)
                        && gap.subject == Some(root)
                        && gap
                            .detail
                            .as_deref()
                            .is_some_and(|detail| detail.contains("seed_uniqueness"))
                }),
                "unwitnessed declarations tied at the best rank must produce an open boundary"
            );
            assert!(solver.inventory_openness().contains(&(owner, None)));
        }
    }

    #[test]
    fn copied_witnesses_use_the_module_declaration_only() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let unit = arena.intern_key(&[1; 32]);
        arena.identity = Some(unit);
        let root = arena.intern_str("crate");
        let user = arena.intern_str("crate::user");
        let name = arena.intern_str("Thing");
        let alias = arena.intern_str("Alias");
        let local_alias = arena.intern_str("LocalAlias");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let declaration_owner = solver.state.insert_owner(unit, root, 0, 0, None);
        let masked_owner = solver.state.insert_owner(unit, root, 7, -1, None);
        let consumer = solver.state.insert_owner(unit, user, 0, 0, None);
        let type_ = solver.known.type_;
        let make = |owner, binding| TargetKey {
            owner,
            namespace: type_,
            name: binding,
            target_crate_key: unit,
            target_module_path: root,
            target_name: name,
        };
        let public = solver.known.public;
        let value = |origin, blob, site| TargetValue {
            declaration_blob_id: Some(blob),
            declaration_site: Some(site),
            origin,
            visibility: public,
            restricted_module_path: None,
        };
        let declaration = solver.known.declaration;
        let reexport = solver.known.reexport;
        assert!(solver.target_insert(make(declaration_owner, name), value(declaration, 9, 19)));
        assert!(solver.target_insert(make(masked_owner, name), value(declaration, 1, 1)));
        let copied = make(consumer, alias);
        assert!(solver.target_insert(copied, value(reexport, 7, 17)));
        let lexical = make(consumer, local_alias);
        solver.state.local_seed_witnesses.insert((8, 18));
        assert!(solver.target_insert(lexical, value(reexport, 8, 18)));
        solver.finalize_declaration_witnesses().unwrap();
        let result = solver.state.targets[&copied];
        assert_eq!(
            (result.declaration_blob_id, result.declaration_site),
            (Some(9), Some(19))
        );
        assert_eq!(solver.target_index[&(consumer, type_, alias)][0].1, result);
        let lexical_result = solver.state.targets[&lexical];
        assert_eq!(
            (
                lexical_result.declaration_blob_id,
                lexical_result.declaration_site
            ),
            (Some(8), Some(18))
        );
        assert_eq!(
            solver.target_index[&(consumer, type_, local_alias)][0].1,
            lexical_result
        );
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE owners(id INTEGER,blob INTEGER,scope INTEGER); CREATE TABLE targets(owner INTEGER,origin TEXT,blob INTEGER,site INTEGER);
            INSERT INTO owners VALUES(1,0,0),(2,7,-1); INSERT INTO targets VALUES(1,'declaration',9,19),(2,'declaration',1,1)").unwrap();
        let expected: (i64,i64) = db.query_row("SELECT targets.blob,targets.site FROM targets JOIN owners ON owners.id=targets.owner WHERE owners.blob=0 AND owners.scope=0 AND targets.origin='declaration'", [], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
        assert_eq!(
            (
                result.declaration_blob_id.unwrap(),
                result.declaration_site.unwrap()
            ),
            expected
        );
    }
}
