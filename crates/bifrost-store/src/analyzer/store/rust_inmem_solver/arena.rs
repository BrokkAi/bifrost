//! Compact interners and the charged allocation budget of [`SolverArena`].
//!
//! `P2a-Step-1a` fixes the storage shape only: strings and crate keys become
//! `u32` handles, every table is a dense `Vec` of fixed-size rows, and every
//! allocation is charged to the owning [`RetentionBudget`] with
//! [`AllocationCharge::acquire_required`] *before* it happens. Charges are held
//! for as long as the arena lives and released when it drops, so a derivation
//! that keeps the arena only for its own attempt returns the memory to the
//! owner immediately.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};

/// A string handle. Handles are dense and valid only inside one [`SolverArena`].
pub(crate) type StrId = u32;
/// A 32-byte crate key handle.
pub(crate) type KeyId = u32;
/// A store blob row id handle.
pub(crate) type BlobId = u32;

/// Allocations are charged in chunks of at least this many bytes. Charging a
/// chunk before the first allocation it covers keeps the rule "charge before
/// you allocate" while amortizing the charge bookkeeping across many small
/// pushes.
pub(crate) const CHARGE_CHUNK_BYTES: usize = 4096;

/// The arena's view of its owner budget. Every acquired charge is retained for
/// the arena's lifetime; dropping the arena releases all of them.
pub(crate) struct ArenaBudget {
    owner: RetentionBudget,
    charges: Vec<AllocationCharge>,
    charged_bytes: usize,
    used_bytes: usize,
}

impl ArenaBudget {
    pub(crate) fn new(owner: &RetentionBudget) -> Self {
        Self {
            owner: owner.clone(),
            charges: Vec::new(),
            charged_bytes: 0,
            used_bytes: 0,
        }
    }

    /// Create a separately charged region for temporary solver allocations.
    pub(crate) fn temporary(&self) -> Self {
        Self::new(&self.owner)
    }

    /// Account `bytes` of upcoming allocation, acquiring a charge first when
    /// the already-charged chunk cannot cover it.
    pub(crate) fn ensure(&mut self, bytes: usize) {
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        while self.used_bytes > self.charged_bytes {
            let chunk = CHARGE_CHUNK_BYTES.max(bytes);
            self.charges
                .push(AllocationCharge::acquire_required(&self.owner, chunk));
            self.charged_bytes = self.charged_bytes.saturating_add(chunk);
        }
    }

    /// Grow a vector geometrically, charging its added capacity before use.
    pub(crate) fn reserve_vec<T>(&mut self, rows: &mut Vec<T>, additional: usize) {
        let required = rows.len().saturating_add(additional);
        let before = rows.capacity();
        if required <= before {
            return;
        }
        let target = required.max(before.saturating_mul(2)).max(4);
        let planned = target - before;
        self.ensure(planned.saturating_mul(std::mem::size_of::<T>()));
        rows.reserve_exact(target - rows.len());
        let actual = rows.capacity() - before;
        if actual > planned {
            self.ensure((actual - planned).saturating_mul(std::mem::size_of::<T>()));
        }
    }

    /// Bytes this arena currently holds in the owner budget.
    pub(crate) fn accounted_bytes(&self) -> u64 {
        self.charges.iter().map(AllocationCharge::bytes).sum()
    }
}

/// The capacity growth of a `Vec`/`HashMap` between two observations, when the
/// allocation grew.
fn capacity_growth(before: usize, after: usize) -> Option<usize> {
    after.checked_sub(before).filter(|growth| *growth > 0)
}

/// A hash-map entry estimate: its key, its value and one control byte.
const fn hash_map_entry_bytes(key: usize, value: usize) -> usize {
    key + value + 1
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// One owned string per distinct value, addressed by a dense `u32`. The index
/// stores only hash buckets and handles, so the text is not duplicated.
pub(crate) struct StringInterner {
    values: Vec<Box<str>>,
    buckets: HashMap<u64, Vec<StrId>>,
}

impl StringInterner {
    pub(crate) fn new() -> Self {
        Self {
            values: Vec::new(),
            buckets: HashMap::new(),
        }
    }

    pub(crate) fn intern(&mut self, budget: &mut ArenaBudget, value: &str) -> StrId {
        let hash = fnv1a(value.as_bytes());
        if let Some(ids) = self.buckets.get(&hash) {
            for &id in ids {
                if &*self.values[id as usize] == value {
                    return id;
                }
            }
        }
        // Charge the owned text, then the capacities that actually grow. The
        // outer vector's spare capacity, the hash-map buckets and each bucket
        // vector's capacity are all real retained allocations.
        budget.ensure(allocation_size(value.len()));
        let id = StrId::try_from(self.values.len()).expect("solver arena string handles fit u32");
        let before = self.values.capacity();
        self.values.push(value.into());
        if let Some(growth) = capacity_growth(before, self.values.capacity()) {
            budget.ensure(growth * std::mem::size_of::<Box<str>>());
        }
        if !self.buckets.contains_key(&hash) {
            let before = self.buckets.capacity();
            self.buckets.insert(hash, Vec::new());
            if let Some(growth) = capacity_growth(before, self.buckets.capacity()) {
                budget.ensure(
                    growth
                        * hash_map_entry_bytes(
                            std::mem::size_of::<u64>(),
                            std::mem::size_of::<Vec<StrId>>(),
                        ),
                );
            }
        }
        let bucket = self.buckets.get_mut(&hash).expect("string bucket");
        let before = bucket.capacity();
        bucket.push(id);
        if let Some(growth) = capacity_growth(before, bucket.capacity()) {
            budget.ensure(growth * std::mem::size_of::<StrId>());
        }
        id
    }

    pub(crate) fn resolve(&self, id: StrId) -> &str {
        &self.values[id as usize]
    }

    /// Resolve a handle previously interned in this arena, if any.
    pub(crate) fn find(&self, value: &str) -> Option<StrId> {
        let hash = fnv1a(value.as_bytes());
        let ids = self.buckets.get(&hash)?;
        ids.iter()
            .copied()
            .find(|&id| &*self.values[id as usize] == value)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.values.len()
    }
}

/// The same shape for 32-byte crate keys, which are values rather than text.
pub(crate) struct KeyInterner {
    values: Vec<[u8; 32]>,
    buckets: HashMap<u64, Vec<KeyId>>,
}

impl KeyInterner {
    pub(crate) fn new() -> Self {
        Self {
            values: Vec::new(),
            buckets: HashMap::new(),
        }
    }

    pub(crate) fn intern(&mut self, budget: &mut ArenaBudget, value: &[u8; 32]) -> KeyId {
        let hash = fnv1a(value);
        if let Some(ids) = self.buckets.get(&hash) {
            for &id in ids {
                if &self.values[id as usize] == value {
                    return id;
                }
            }
        }
        let id = KeyId::try_from(self.values.len()).expect("solver arena key handles fit u32");
        let before = self.values.capacity();
        self.values.push(*value);
        if let Some(growth) = capacity_growth(before, self.values.capacity()) {
            budget.ensure(growth * std::mem::size_of::<[u8; 32]>());
        }
        if !self.buckets.contains_key(&hash) {
            let before = self.buckets.capacity();
            self.buckets.insert(hash, Vec::new());
            if let Some(growth) = capacity_growth(before, self.buckets.capacity()) {
                budget.ensure(
                    growth
                        * hash_map_entry_bytes(
                            std::mem::size_of::<u64>(),
                            std::mem::size_of::<Vec<KeyId>>(),
                        ),
                );
            }
        }
        let bucket = self.buckets.get_mut(&hash).expect("key bucket");
        let before = bucket.capacity();
        bucket.push(id);
        if let Some(growth) = capacity_growth(before, bucket.capacity()) {
            budget.ensure(growth * std::mem::size_of::<KeyId>());
        }
        id
    }

    pub(crate) fn resolve(&self, id: KeyId) -> &[u8; 32] {
        &self.values[id as usize]
    }

    pub(crate) fn find(&self, value: &[u8; 32]) -> Option<KeyId> {
        let hash = fnv1a(value);
        let ids = self.buckets.get(&hash)?;
        ids.iter()
            .copied()
            .find(|&id| &self.values[id as usize] == value)
    }
}

/// Store blob row ids become dense handles too; the id itself is retained so a
/// row can still name the store row it came from.
pub(crate) struct BlobInterner {
    values: Vec<i64>,
    ids: HashMap<i64, BlobId>,
}

impl BlobInterner {
    pub(crate) fn new() -> Self {
        Self {
            values: Vec::new(),
            ids: HashMap::new(),
        }
    }

    pub(crate) fn intern(&mut self, budget: &mut ArenaBudget, value: i64) -> BlobId {
        if let Some(&id) = self.ids.get(&value) {
            return id;
        }
        let id = BlobId::try_from(self.values.len()).expect("solver arena blob handles fit u32");
        let before = self.values.capacity();
        self.values.push(value);
        if let Some(growth) = capacity_growth(before, self.values.capacity()) {
            budget.ensure(growth * std::mem::size_of::<i64>());
        }
        let before = self.ids.capacity();
        self.ids.insert(value, id);
        if let Some(growth) = capacity_growth(before, self.ids.capacity()) {
            budget.ensure(
                growth
                    * hash_map_entry_bytes(
                        std::mem::size_of::<i64>(),
                        std::mem::size_of::<BlobId>(),
                    ),
            );
        }
        id
    }

    pub(crate) fn store_id(&self, id: BlobId) -> i64 {
        self.values[id as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ForeignUnit {
    pub(crate) crate_key: KeyId,
    pub(crate) pass_unit_id: i64,
    pub(crate) crate_name: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DependencyRow {
    pub(crate) extern_name: StrId,
    pub(crate) dependency_key: Option<KeyId>,
    pub(crate) pass_unit_id: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ContainerRow {
    pub(crate) crate_key: KeyId,
    pub(crate) container_path: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MemberRow {
    pub(crate) module_path: StrId,
    pub(crate) blob_id: BlobId,
    pub(crate) scope_ordinal: i64,
    pub(crate) rel_path: StrId,
    pub(crate) placement: StrId,
    pub(crate) parent_module_path: Option<StrId>,
    pub(crate) start_byte: i64,
    pub(crate) end_byte: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ScopeRow {
    pub(crate) blob_id: BlobId,
    pub(crate) scope_ordinal: i64,
    pub(crate) start_byte: i64,
    pub(crate) end_byte: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SourceImportRow {
    pub(crate) blob_id: BlobId,
    pub(crate) import_ordinal: i64,
    pub(crate) module_path: StrId,
    pub(crate) binder_scope: Option<i64>,
    pub(crate) bound_name: Option<StrId>,
    pub(crate) imported_name: Option<StrId>,
    pub(crate) is_glob: bool,
    pub(crate) visibility: StrId,
    pub(crate) head_segment: Option<StrId>,
    pub(crate) is_macro_use: bool,
    pub(crate) is_extern_crate: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SourceDeclarationRow {
    pub(crate) module_path: StrId,
    pub(crate) blob_id: BlobId,
    pub(crate) module_scope_ordinal: i64,
    pub(crate) declaration_id: i64,
    pub(crate) visibility: StrId,
    pub(crate) cfg_condition: StrId,
    pub(crate) activation: i64,
    pub(crate) declaration_kind: Option<i64>,
    pub(crate) macro_exported: Option<bool>,
    pub(crate) nearest_declaration_boundary: Option<i64>,
    pub(crate) identifier: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RestrictionRow {
    pub(crate) module_path: StrId,
    pub(crate) visibility: StrId,
    pub(crate) restricted_module_path: Option<StrId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ExportSeedRow {
    pub(crate) crate_key: KeyId,
    pub(crate) module_path: StrId,
    pub(crate) namespace: StrId,
    pub(crate) name: StrId,
    pub(crate) origin: Option<StrId>,
    pub(crate) visibility: Option<StrId>,
    pub(crate) restricted_module_path: Option<StrId>,
    pub(crate) declaration_blob_id: Option<BlobId>,
    pub(crate) declaration_site: Option<i64>,
    pub(crate) target_form: StrId,
    pub(crate) target_unit_key: Option<KeyId>,
    pub(crate) target_module_path: Option<StrId>,
    pub(crate) target_kind: Option<StrId>,
    pub(crate) target_name: Option<StrId>,
    pub(crate) target_origin: Option<StrId>,
    pub(crate) occurrences: i64,
}

/// One staged `cr_gaps` input. Every column the SQL derivation reads is
/// loaded. `inventory_source_gaps` keeps its rowid links, but as indices into
/// this arena's canonical gap rows: the physical rowids were resolved to the
/// natural content of the rows they point at.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct GapInputRow {
    pub(crate) gap_kind: Option<StrId>,
    pub(crate) subject: Option<StrId>,
    pub(crate) detail: Option<StrId>,
    pub(crate) inventory_owner_module: Option<StrId>,
    pub(crate) inventory_source_module: Option<StrId>,
    pub(crate) inventory_source_path: Option<StrId>,
    pub(crate) inventory_namespace: Option<StrId>,
    pub(crate) inventory_secondary_namespace: Option<StrId>,
    pub(crate) inventory_binding_name: Option<StrId>,
    pub(crate) inventory_visibility: Option<StrId>,
    pub(crate) inventory_extra: i64,
    pub(crate) source_gaps: Vec<u32>,
}

/// One cell of a relation the typed rules do not model yet. Every column the
/// binding derivation reads is retained; text is interned and blob bytes are
/// kept as they are, so the arena digest separates distinct inputs even before
/// a rule consumes the relation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ExtraInputCell {
    Null,
    Int(i64),
    Real(u64),
    Text(StrId),
    Blob(Vec<u8>),
}

/// One row of an extra input relation: the relation handle plus every column.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ExtraInputRow {
    pub(crate) relation: StrId,
    pub(crate) cells: Vec<ExtraInputCell>,
}

/// Input families whose buffers can end before the rest of the solver arena.
pub(crate) struct IsolatedExtraRows {
    pub(crate) rows: Vec<ExtraInputRow>,
    pub(crate) budget: ArenaBudget,
}

/// The compact staged input of one Rust crate derivation attempt.
pub(crate) struct SolverArena {
    budget: ArenaBudget,
    strings: StringInterner,
    keys: KeyInterner,
    blobs: BlobInterner,
    pub(crate) identity: Option<KeyId>,
    pub(crate) foreign: Vec<ForeignUnit>,
    pub(crate) speculative_foreign: Vec<KeyId>,
    pub(crate) containers: Vec<ContainerRow>,
    pub(crate) dependencies: Vec<DependencyRow>,
    pub(crate) extern_inventory: Vec<DependencyRow>,
    pub(crate) restrictions: Vec<RestrictionRow>,
    pub(crate) members: Vec<MemberRow>,
    pub(crate) scopes: Vec<ScopeRow>,
    pub(crate) prelude:
        HashMap<StrId, brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude>,
    pub(crate) edition_2015: bool,
    pub(crate) source_imports: Vec<SourceImportRow>,
    pub(crate) source_declarations: Vec<SourceDeclarationRow>,
    pub(crate) exports: Vec<ExportSeedRow>,
    pub(crate) gaps: Vec<GapInputRow>,
    /// Attempt-local source rows not yet represented as typed solver inputs.
    /// Each relation carries the columns required by its consumers.
    pub(crate) extra_inputs: Vec<ExtraInputRow>,
    pub(crate) isolated_inputs: BTreeMap<StrId, IsolatedExtraRows>,
    pub(crate) retired_inputs: BTreeSet<StrId>,
    /// Column names of every generically loaded relation, interned, in the
    /// relation's declared column order.
    pub(crate) extra_input_columns: BTreeMap<StrId, Vec<StrId>>,
    /// Which declared input relations a loader actually consumed. The census
    /// test requires this to cover the whole declared manifest, so a relation
    /// cannot be listed as an input while silently skipping its rows.
    pub(crate) loaded_inputs: BTreeSet<&'static str>,
}

impl std::fmt::Debug for SolverArena {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SolverArena")
            .field("accounted_bytes", &self.budget.accounted_bytes())
            .field("strings", &self.strings.values.len())
            .field("keys", &self.keys.values.len())
            .field("blobs", &self.blobs.values.len())
            .field("foreign", &self.foreign.len())
            .field("members", &self.members.len())
            .field("source_imports", &self.source_imports.len())
            .field("exports", &self.exports.len())
            .field("gaps", &self.gaps.len())
            .finish_non_exhaustive()
    }
}

impl SolverArena {
    pub(crate) fn new(owner: &RetentionBudget) -> Self {
        Self {
            budget: ArenaBudget::new(owner),
            strings: StringInterner::new(),
            keys: KeyInterner::new(),
            blobs: BlobInterner::new(),
            identity: None,
            foreign: Vec::new(),
            speculative_foreign: Vec::new(),
            containers: Vec::new(),
            dependencies: Vec::new(),
            extern_inventory: Vec::new(),
            restrictions: Vec::new(),
            members: Vec::new(),
            scopes: Vec::new(),
            prelude: HashMap::new(),
            edition_2015: false,
            source_imports: Vec::new(),
            source_declarations: Vec::new(),
            exports: Vec::new(),
            gaps: Vec::new(),
            extra_inputs: Vec::new(),
            isolated_inputs: BTreeMap::new(),
            retired_inputs: BTreeSet::new(),
            extra_input_columns: BTreeMap::new(),
            loaded_inputs: BTreeSet::new(),
        }
    }

    pub(crate) fn isolated_budget(&self) -> ArenaBudget {
        self.budget.temporary()
    }

    pub(crate) fn release_isolated_input(&mut self, name: &str) {
        let Some(id) = self.find_str(name) else {
            return;
        };
        if let Some(rows) = self.isolated_inputs.remove(&id) {
            if !rows.rows.is_empty() {
                self.retired_inputs.insert(id);
            }
            drop(rows);
        }
    }

    pub(crate) fn intern_str(&mut self, value: &str) -> StrId {
        self.strings.intern(&mut self.budget, value)
    }

    pub(crate) fn find_str(&self, value: &str) -> Option<StrId> {
        self.strings.find(value)
    }

    pub(crate) fn find_key(&self, value: &[u8; 32]) -> Option<KeyId> {
        self.keys.find(value)
    }

    pub(crate) fn intern_str_opt(&mut self, value: Option<&str>) -> Option<StrId> {
        value.map(|value| self.intern_str(value))
    }

    pub(crate) fn intern_key(&mut self, value: &[u8; 32]) -> KeyId {
        self.keys.intern(&mut self.budget, value)
    }

    pub(crate) fn intern_blob(&mut self, value: i64) -> BlobId {
        self.blobs.intern(&mut self.budget, value)
    }

    pub(crate) fn string(&self, id: StrId) -> &str {
        self.strings.resolve(id)
    }

    pub(crate) fn string_opt(&self, id: Option<StrId>) -> Option<&str> {
        id.map(|id| self.string(id))
    }

    pub(crate) fn key(&self, id: KeyId) -> &[u8; 32] {
        self.keys.resolve(id)
    }

    pub(crate) fn blob_store_id(&self, id: BlobId) -> i64 {
        self.blobs.store_id(id)
    }

    /// Charge the exact capacity of a table vector that is about to be
    /// allocated with `Vec::with_capacity(rows)`. Charging the capacity, not
    /// `rows * len`, accounts for the allocation the allocator actually makes.
    pub(crate) fn charge_table<T>(&mut self, rows: usize) {
        self.budget
            .ensure(rows.saturating_mul(std::mem::size_of::<T>()));
    }

    pub(crate) fn reserve_table<T>(&mut self, rows: &mut Vec<T>, additional: usize) {
        self.budget.reserve_vec(rows, additional);
    }

    pub(crate) fn reserve_gaps(&mut self, additional: usize) {
        self.budget.reserve_vec(&mut self.gaps, additional);
    }

    pub(crate) fn reserve_containers(&mut self, additional: usize) {
        self.budget.reserve_vec(&mut self.containers, additional);
    }

    pub(crate) fn reserve_extra_inputs(&mut self, additional: usize) {
        self.budget.reserve_vec(&mut self.extra_inputs, additional);
    }

    pub(crate) fn reserve_table_exports(&mut self, additional: usize) {
        self.budget.reserve_vec(&mut self.exports, additional);
    }

    /// Record that a loader consumed one declared input relation.
    pub(crate) fn mark_loaded_input(&mut self, name: &'static str) {
        self.loaded_inputs.insert(name);
    }

    /// Charge variable-size payload bytes (for example captured-row slots)
    /// before their vectors are allocated.
    pub(crate) fn charge_bytes(&mut self, bytes: usize) {
        self.budget.ensure(bytes);
    }

    #[cfg(test)]
    pub(crate) fn accounted_bytes(&self) -> u64 {
        self.budget.accounted_bytes()
    }

    #[cfg(test)]
    pub(crate) fn string_count(&self) -> usize {
        self.strings.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_vector_growth_charges_capacity_and_is_amortized() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut budget = ArenaBudget::new(&owner);
        let mut rows = Vec::<u64>::new();
        let mut growths = 0;
        for value in 0..257 {
            let before = rows.capacity();
            budget.reserve_vec(&mut rows, 1);
            growths += usize::from(rows.capacity() != before);
            rows.push(value);
            assert_eq!(
                budget.used_bytes,
                rows.capacity() * std::mem::size_of::<u64>()
            );
        }
        assert!(growths <= 8, "growths: {growths}");
    }

    #[test]
    fn interners_deduplicate_and_resolve() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let first = arena.intern_str("crate");
        let second = arena.intern_str("crate");
        let other = arena.intern_str("crate::inner");
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(arena.string(first), "crate");
        assert_eq!(arena.string(other), "crate::inner");
        assert_eq!(arena.string_count(), 2);
        let key = arena.intern_key(&[7; 32]);
        assert_eq!(key, arena.intern_key(&[7; 32]));
        assert_eq!(arena.key(key), &[7; 32]);
        let blob = arena.intern_blob(41);
        assert_eq!(blob, arena.intern_blob(41));
        assert_eq!(arena.blob_store_id(blob), 41);
    }

    #[test]
    fn interner_charges_cover_every_allocated_capacity() {
        let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        for index in 0..500_u32 {
            arena.intern_str(&format!("module::item::{index}"));
            let mut key = [0_u8; 32];
            key[..4].copy_from_slice(&index.to_le_bytes());
            arena.intern_key(&key);
            arena.intern_blob(i64::from(index));
        }
        let strings = &arena.strings;
        let mut retained = strings.values.capacity() * std::mem::size_of::<Box<str>>();
        retained += strings
            .values
            .iter()
            .map(|value| allocation_size(value.len()))
            .sum::<usize>();
        retained += strings.buckets.capacity()
            * hash_map_entry_bytes(
                std::mem::size_of::<u64>(),
                std::mem::size_of::<Vec<StrId>>(),
            );
        retained += strings
            .buckets
            .values()
            .map(|bucket| bucket.capacity() * std::mem::size_of::<StrId>())
            .sum::<usize>();
        let keys = &arena.keys;
        retained += keys.values.capacity() * std::mem::size_of::<[u8; 32]>();
        retained += keys.buckets.capacity()
            * hash_map_entry_bytes(
                std::mem::size_of::<u64>(),
                std::mem::size_of::<Vec<KeyId>>(),
            );
        retained += keys
            .buckets
            .values()
            .map(|bucket| bucket.capacity() * std::mem::size_of::<KeyId>())
            .sum::<usize>();
        retained += arena.blobs.values.capacity() * std::mem::size_of::<i64>();
        retained += arena.blobs.ids.capacity()
            * hash_map_entry_bytes(std::mem::size_of::<i64>(), std::mem::size_of::<BlobId>());
        assert!(
            arena.accounted_bytes() >= retained as u64,
            "the arena charges {} bytes but retains at least {retained}",
            arena.accounted_bytes()
        );
    }

    #[test]
    fn arena_charges_before_allocating_and_releases_on_drop() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let baseline = owner.accounted_bytes();
        let charged = {
            let mut arena = SolverArena::new(&owner);
            for index in 0..512 {
                arena.intern_str(&format!("module::item::{index}"));
                arena.charge_bytes(64);
                arena.members.push(MemberRow {
                    module_path: 0,
                    blob_id: 0,
                    scope_ordinal: index,
                    rel_path: 0,
                    placement: 0,
                    parent_module_path: None,
                    start_byte: 0,
                    end_byte: 0,
                });
            }
            let charged = arena.accounted_bytes();
            assert!(
                charged >= 512 * 64,
                "the arena charges every ensured row: {charged}"
            );
            assert!(owner.accounted_bytes() > baseline);
            charged
        };
        assert_eq!(
            owner.accounted_bytes(),
            baseline,
            "dropping the arena releases all {charged} charged bytes"
        );
    }
}
