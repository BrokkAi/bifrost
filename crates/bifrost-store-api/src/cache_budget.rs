//! Temporary allocation census shared by store and analysis.
use std::sync::Arc;

pub use brokk_bifrost_core::retention_budget::{ENTRY_OVERHEAD_BYTES, RetainedBytes};

#[derive(Clone, Copy, Default)]
struct OwnerSlot {
    identity: usize,
    bytes: usize,
    expanded: bool,
}

#[derive(Default)]
struct OwnerRegistry {
    slots: Box<[OwnerSlot]>,
    len: usize,
}

impl OwnerRegistry {
    fn index(&self, identity: usize) -> usize {
        // Mix allocation alignment bits before probing the power-of-two table.
        let mut hash = identity as u64;
        hash ^= hash >> 30;
        hash = hash.wrapping_mul(0xbf58476d1ce4e5b9);
        hash ^= hash >> 27;
        hash = hash.wrapping_mul(0x94d049bb133111eb);
        hash ^= hash >> 31;
        let mut index = hash as usize & (self.slots.len() - 1);
        while self.slots[index].identity != 0 && self.slots[index].identity != identity {
            index = (index + 1) & (self.slots.len() - 1);
        }
        index
    }

    fn get(&self, identity: usize) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let slot = self.slots[self.index(identity)];
        (slot.identity != 0).then_some(slot.bytes)
    }
}

/// Temporary census for a single value. Aliases of shared immutable backing
/// allocations are charged once, not once per Arc handle. This set dies at the
/// end of weighing and is never retained by the store. Collection elements and
/// distinct Arc allocations contribute entries; other visits use `add_entries`.
#[derive(Default)]
pub struct RetainedHeap {
    allocation_estimator: Option<fn(usize) -> usize>,
    /// Round the scratch used by the semantic visitor and owner registry too.
    rounded_census_scratch: bool,
    bytes: usize,
    entries: usize,
    shared: OwnerRegistry,
    owner: Option<usize>,
    exclusive_bytes: usize,
    limit: Option<usize>,
    scratch_bytes: usize,
    refused: bool,
    // Declared after the registry: its reservation drops only after the
    // registry allocation it pays for has been freed.
    optional_scratch: Option<OptionalCensusScratch>,
    #[cfg(test)]
    registry_allocations: usize,
}
struct OptionalCensusScratch {
    budget: Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
    reservation: brokk_bifrost_core::execution_memory_budget::MemoryReservation,
}

impl RetainedHeap {
    /// Census allocated storage for a pure evictable cache. The default and
    /// bounded constructors keep the unrounded refusing-admission computation.
    pub fn allocated() -> Self {
        Self::with_allocation_estimator(brokk_bifrost_core::allocation_size::allocation_size)
    }
    /// Census storage with each allocation mapped through `estimator`.
    pub fn with_allocation_estimator(estimator: fn(usize) -> usize) -> Self {
        Self {
            allocation_estimator: Some(estimator),
            ..Self::default()
        }
    }
    /// Bounded allocator-rounded census for an optional evictable owner.
    /// Scratch is reserved incrementally and opportunistically against the
    /// supplied execution budget before allocation, then released on drop.
    /// The joint limit covers payload plus simultaneous registry/walker
    /// scratch. Refusal is terminal and must only skip optional retention.
    /// Direct `reserve_scratch` calls require a pre-rounded grant; the
    /// semantic visitor's `RetentionCensusSink` interface rounds automatically.
    pub fn bounded_allocated(
        limit: usize,
        budget: Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
    ) -> Self {
        let mut heap = Self::bounded_with_estimator(
            limit,
            brokk_bifrost_core::allocation_size::allocation_size,
        );
        heap.optional_scratch = Some(OptionalCensusScratch {
            reservation: brokk_bifrost_core::execution_memory_budget::MemoryReservation::new(
                Arc::clone(&budget),
            ),
            budget,
        });
        heap
    }

    /// Whether traversal scratch must be prepaid and allocator-rounded.
    pub fn is_bounded_allocated(&self) -> bool {
        self.rounded_census_scratch
    }

    fn bounded_with_estimator(limit: usize, estimator: fn(usize) -> usize) -> Self {
        Self {
            allocation_estimator: Some(estimator),
            rounded_census_scratch: true,
            limit: Some(limit),
            ..Self::default()
        }
    }

    fn census_scratch_bytes(&self, bytes: usize) -> usize {
        if self.rounded_census_scratch {
            self.allocation_bytes(bytes)
        } else {
            bytes
        }
    }

    pub fn allocation_bytes(&self, bytes: usize) -> usize {
        self.allocation_estimator
            .map_or(bytes, |estimate| estimate(bytes))
    }
    pub fn add_allocation(&mut self, bytes: usize) {
        let bytes = self.allocation_bytes(bytes);
        if self.rounded_census_scratch && bytes == usize::MAX {
            self.refuse();
        } else {
            self.add(bytes);
        }
    }
    /// One allowance covers retained payload and live census scratch together.
    /// A refusal is terminal; callers must keep all recorded owners alive until
    /// this census is dropped, including when visiting another result.
    pub fn bounded(limit: usize) -> Self {
        Self {
            limit: Some(limit),
            ..Self::default()
        }
    }

    pub const fn is_refused(&self) -> bool {
        self.refused
    }
    pub fn refuse(&mut self) {
        self.refused = true;
    }
    pub const fn scratch_bytes(&self) -> usize {
        self.scratch_bytes
    }
    pub fn owner_count(&self) -> usize {
        self.shared.len
    }

    /// The live joint charge, or refusal. Ordinary byte getters remain payload
    /// censuses and exclude this temporary registry's storage.
    pub fn retained_total(&self) -> Option<usize> {
        if self.refused {
            None
        } else {
            self.bytes.checked_add(self.scratch_bytes)
        }
    }

    pub fn remaining_bytes(&self) -> usize {
        if self.refused {
            return 0;
        }
        self.limit.map_or(usize::MAX, |limit| {
            limit.saturating_sub(self.bytes.saturating_add(self.scratch_bytes))
        })
    }

    fn fits(&mut self, additional: usize) -> bool {
        if self.refused {
            return false;
        }
        if self.limit.is_some_and(|limit| {
            self.bytes
                .checked_add(self.scratch_bytes)
                .and_then(|bytes| bytes.checked_add(additional))
                .is_none_or(|bytes| bytes > limit)
        }) {
            self.refused = true;
            return false;
        }
        true
    }

    /// Admit scratch BEFORE allocation. Release only after its allocation drops.
    pub fn reserve_scratch(&mut self, bytes: usize) -> bool {
        if !self.fits(bytes) {
            return false;
        }
        let Some(total) = self.scratch_bytes.checked_add(bytes) else {
            self.refused = true;
            return false;
        };
        if let Some(account) = &mut self.optional_scratch {
            let Ok(mut grant) = account.budget.try_reserve_optional(bytes) else {
                self.refused = true;
                return false;
            };
            grant.take_into(&mut account.reservation);
        }
        self.scratch_bytes = total;
        true
    }

    pub fn release_scratch(&mut self, bytes: usize) {
        self.scratch_bytes = self
            .scratch_bytes
            .checked_sub(bytes)
            .expect("only live funded scratch can be released");
        if let Some(account) = &mut self.optional_scratch {
            account.reservation.release(bytes);
        }
    }

    fn register(&mut self, identity: usize, bytes: usize, prepaid: usize, expanded: bool) -> bool {
        let bytes = if bytes == 0 {
            0
        } else {
            self.allocation_bytes(bytes)
        };
        if self.rounded_census_scratch && bytes == usize::MAX {
            self.refuse();
            return false;
        }
        assert_ne!(identity, 0, "allocation identities are non-null");
        assert!(
            prepaid <= self.scratch_bytes,
            "prepaid storage must remain funded"
        );
        assert!(
            bytes <= prepaid || prepaid == 0,
            "allocation cannot exceed its preflighted storage"
        );
        if self.refused {
            return false;
        }
        if let Some(previous) = self.shared.get(identity) {
            let additional = bytes.saturating_sub(previous).saturating_sub(prepaid);
            if !self.fits(additional) {
                return false;
            }
            let index = self.shared.index(identity);
            let first_expansion = expanded && !self.shared.slots[index].expanded;
            self.shared.slots[index].expanded |= expanded;
            let additional = bytes.saturating_sub(previous);
            self.shared.slots[index].bytes = previous.saturating_add(additional);
            self.bytes = self.bytes.saturating_add(additional);
            self.release_scratch(prepaid);
            return first_expansion;
        }
        let additional = bytes.saturating_sub(prepaid);
        if !self.fits(additional) {
            return false;
        }
        if self.shared.len >= self.shared.slots.len() / 2 {
            let Some(capacity) = self.shared.slots.len().max(2).checked_mul(2) else {
                self.refused = true;
                return false;
            };
            let Some(storage) = capacity.checked_mul(std::mem::size_of::<OwnerSlot>()) else {
                self.refused = true;
                return false;
            };
            let charge = self.census_scratch_bytes(storage);
            if self.rounded_census_scratch && charge == usize::MAX {
                self.refuse();
                return false;
            }
            // Both tables coexist while rehashing. Include the new payload in
            // this peak check before allocating even the census replacement.
            let Some(peak) = charge.checked_add(additional) else {
                self.refused = true;
                return false;
            };
            if !self.fits(peak) || !self.reserve_scratch(charge) {
                return false;
            }
            #[cfg(test)]
            {
                self.registry_allocations += 1;
            }
            let mut slots = Box::<[OwnerSlot]>::new_uninit_slice(capacity);
            for slot in &mut slots {
                slot.write(OwnerSlot::default());
            }
            // SAFETY: every slot was initialized above; initialization cannot panic.
            let slots = unsafe { slots.assume_init() };
            let mut replacement = OwnerRegistry {
                slots,
                len: self.shared.len,
            };
            for slot in self.shared.slots.iter().filter(|slot| slot.identity != 0) {
                let index = replacement.index(slot.identity);
                replacement.slots[index] = *slot;
            }
            let old = std::mem::replace(&mut self.shared, replacement);
            let old_bytes = std::mem::size_of_val(old.slots.as_ref());
            drop(old);
            self.release_scratch(self.census_scratch_bytes(old_bytes));
        }
        let index = self.shared.index(identity);
        self.shared.slots[index] = OwnerSlot {
            identity,
            bytes,
            expanded,
        };
        self.shared.len += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        self.release_scratch(prepaid);
        true
    }

    /// Visit one actual allocation, whose byte weight already includes its
    /// inline storage. Child owners must be visited independently.
    pub fn allocation(&mut self, identity: usize, bytes: usize) -> bool {
        bytes != 0 && self.register(identity, bytes, 0, true)
    }

    /// Expand an allocation already charged to the same owner without charging it again.
    pub fn visit_credited_allocation(&mut self, identity: usize) -> bool {
        self.register(identity, 0, 0, true)
    }

    /// Transfer already-funded allocation storage from scratch to its actual
    /// owner record. `actual_bytes` must not exceed the PREALLOCATION grant.
    /// Use exact boxed storage, or validate the allocator's capacity against
    /// that grant; this method never admits an excess after allocation.
    /// On refusal the prepaid charge remains until the caller drops storage
    /// and releases it. Rehashing is itself prepaid while this storage lives.
    pub fn adopt_allocation(
        &mut self,
        identity: usize,
        actual_bytes: usize,
        prepaid: usize,
    ) -> bool {
        assert!(
            actual_bytes <= prepaid,
            "adoption requires its preallocation grant"
        );
        if actual_bytes == 0 {
            self.release_scratch(prepaid);
            return false;
        }
        // The optional-budgeted census is a read-only borrower. It cannot
        // extend a new allocation's execution reservation beyond its own
        // drop; callers must discard it and release the grant on refusal.
        if self.optional_scratch.is_some() {
            self.refuse();
            return false;
        }
        // Funding storage is not a visit of its children. The later ordinary
        // owner walk must still descend once, including into borrowed semantic
        // owners that were not copied by the metadata allocation.
        self.register(identity, actual_bytes, prepaid, false)
    }

    /// A Weak pins the control allocation but not the value's owned children.
    /// A later Arc visit expands this SAME record instead of hiding its heap.
    pub fn weak_allocation(&mut self, identity: usize, bytes: usize) {
        if identity != usize::MAX {
            self.register(identity, bytes, 0, false);
        }
    }

    pub fn add(&mut self, bytes: usize) {
        if !self.fits(bytes) {
            return;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        if let Some(owner) = self.owner {
            let index = self.shared.index(owner);
            let retained = &mut self.shared.slots[index].bytes;
            *retained = retained.saturating_add(bytes);
        } else {
            self.exclusive_bytes = self.exclusive_bytes.saturating_add(bytes);
        }
    }
    pub fn exclusive_bytes(&self) -> usize {
        self.exclusive_bytes
    }
    /// Owner identities remain valid only while the measured owners are live.
    pub fn shared_allocations(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.shared
            .slots
            .iter()
            .filter(|slot| slot.identity != 0)
            .map(|slot| (slot.identity, slot.bytes))
    }
    pub fn add_entries(&mut self, entries: usize) {
        if !self.refused {
            self.entries = self.entries.saturating_add(entries);
        }
    }
    pub fn totals(self) -> (usize, usize) {
        (self.bytes, self.entries)
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn total(self) -> usize {
        self.bytes
    }
    pub fn slice<T>(&mut self, slice: &[T]) {
        self.add_allocation(std::mem::size_of_val(slice));
        self.add_entries(slice.len());
    }
    /// Census a borrowed view of one independently owned Box allocation.
    /// The caller keeps its owner alive until the pointer record is removed.
    /// Empty slices have no allocation identity.
    pub fn owned_slice<T>(&mut self, slice: &[T]) {
        let bytes = std::mem::size_of_val(slice);
        if bytes == 0 {
            return;
        }
        let identity = slice.as_ptr().cast::<()>() as usize;
        if self.register(identity, bytes, 0, true) {
            self.add_entries(slice.len());
        }
    }

    pub fn vec<T>(&mut self, values: &Vec<T>) {
        self.add_allocation(values.capacity().saturating_mul(std::mem::size_of::<T>()));
        self.add_entries(values.len());
    }
    pub fn map<K, V, S>(&mut self, values: &std::collections::HashMap<K, V, S>) {
        self.add_entries(values.len());
        self.add_allocation(
            brokk_bifrost_semantic_api::analyzer::semantic::service::retained_hash_table_bytes::<(
                K,
                V,
            )>(values.capacity()),
        );
    }
    pub fn hash_set<T, S>(&mut self, values: &std::collections::HashSet<T, S>) {
        self.add_entries(values.len());
        self.add_allocation(
            brokk_bifrost_semantic_api::analyzer::semantic::service::retained_hash_table_bytes::<T>(
                values.capacity(),
            ),
        );
    }
    pub fn arc<T: ?Sized>(&mut self, value: &Arc<T>, charge: impl FnOnce(&T, &mut Self)) {
        let identity = Arc::as_ptr(value).cast::<()>() as usize;
        let bytes =
            std::mem::size_of_val(&**value).saturating_add(2 * std::mem::size_of::<usize>());
        if self.register(identity, bytes, 0, true) {
            let previous_owner = self.owner.replace(identity);
            self.add_entries(1);
            charge(value, self);
            self.owner = previous_owner;
        }
    }
    fn btree_nodes<T>(&mut self, entries: usize) {
        self.add_entries(entries);
        // Existing conservative node model: eleven key slots, twelve child
        // pointers and header, allowing one node per five retained entries.
        self.add(entries.div_ceil(5).saturating_mul(
            self.allocation_bytes(
                11 * std::mem::size_of::<T>() + 14 * std::mem::size_of::<usize>(),
            ),
        ));
    }
    pub fn btree_set<T>(&mut self, values: &std::collections::BTreeSet<T>) {
        self.btree_nodes::<T>(values.len());
    }
    pub fn btree_map<K, V>(&mut self, values: &std::collections::BTreeMap<K, V>) {
        self.btree_nodes::<(K, V)>(values.len());
    }
}

impl brokk_bifrost_semantic_api::analyzer::semantic::service::RetentionCensusSink for RetainedHeap {
    fn allocation(&mut self, identity: usize, bytes: usize) -> bool {
        RetainedHeap::allocation(self, identity, bytes)
    }
    fn visit_credited_allocation(&mut self, identity: usize) -> bool {
        RetainedHeap::visit_credited_allocation(self, identity)
    }
    fn exclusive(&mut self, bytes: usize) {
        let bytes = if self.rounded_census_scratch {
            self.allocation_bytes(bytes)
        } else {
            bytes
        };
        if self.rounded_census_scratch && bytes == usize::MAX {
            self.refuse();
        } else {
            RetainedHeap::add(self, bytes);
        }
    }
    fn reserve_scratch(&mut self, bytes: usize) -> bool {
        let bytes = self.census_scratch_bytes(bytes);
        if self.rounded_census_scratch && bytes == usize::MAX {
            self.refuse();
            false
        } else {
            RetainedHeap::reserve_scratch(self, bytes)
        }
    }
    fn release_scratch(&mut self, bytes: usize) {
        RetainedHeap::release_scratch(self, self.census_scratch_bytes(bytes));
    }
    fn is_refused(&self) -> bool {
        RetainedHeap::is_refused(self)
    }
    fn refuse(&mut self) {
        RetainedHeap::refuse(self);
    }
    fn weak_allocation(&mut self, identity: usize, bytes: usize) {
        RetainedHeap::weak_allocation(self, identity, bytes);
    }
}

impl
    brokk_bifrost_core::analyzer::memo_attribution::DetachedMemoCensusSink<
        crate::read_ledger::ReadKey,
    > for RetainedHeap
{
    fn visit_arc_owner(
        &mut self,
        identity: usize,
        bytes: usize,
        charge: &mut dyn FnMut(
            &mut dyn brokk_bifrost_core::analyzer::memo_attribution::DetachedMemoCensusSink<
                crate::read_ledger::ReadKey,
            >,
        ),
    ) -> bool {
        if !self.register(identity, bytes, 0, true) {
            return false;
        }
        let previous = self.owner.replace(identity);
        self.add_entries(1);
        charge(self);
        self.owner = previous;
        true
    }
    fn add_allocation(&mut self, bytes: usize) {
        RetainedHeap::add_allocation(self, bytes);
    }
    fn add_entries(&mut self, entries: usize) {
        RetainedHeap::add_entries(self, entries);
    }
    fn visit_key(&mut self, key: &crate::read_ledger::ReadKey) {
        retained_read_key(self, key);
    }
    fn reserve_scratch(&mut self, bytes: usize) -> bool {
        brokk_bifrost_semantic_api::analyzer::semantic::service::RetentionCensusSink::reserve_scratch(self, bytes)
    }
    fn release_scratch(&mut self, bytes: usize) {
        brokk_bifrost_semantic_api::analyzer::semantic::service::RetentionCensusSink::release_scratch(self, bytes);
    }
    fn is_bounded_allocated(&self) -> bool {
        RetainedHeap::is_bounded_allocated(self)
    }
    fn is_refused(&self) -> bool {
        RetainedHeap::is_refused(self)
    }
    fn refuse(&mut self) {
        RetainedHeap::refuse(self);
    }
}

/// Census one lookup question's owned allocations. The enclosing key or
/// collection charges the question's inline storage separately.
pub fn retained_lookup_question(
    heap: &mut RetainedHeap,
    question: &crate::read_ledger::LookupQuestion,
) {
    use crate::read_ledger::{FactSubject, LookupQuestion};
    match question {
        LookupQuestion::RustDeclarationPlacementTopology => {}
        LookupQuestion::CertifiedDefinition {
            name, delegates, ..
        } => {
            heap.add(
                heap.allocation_bytes(name.len())
                    .saturating_add(heap.allocation_bytes(
                        delegates.capacity()
                            * std::mem::size_of::<brokk_bifrost_core::analyzer::Language>(),
                    )),
            );
            heap.add_entries(2);
        }
        LookupQuestion::SelectedReceiverProof(question) => {
            let source = question.source();
            if heap.is_bounded_allocated() {
                heap.add_allocation(source.rel_path.len());
                heap.add_allocation(source.storage_language.len());
                heap.add_allocation(source.producer_epoch.len());
            } else {
                heap.add(
                    source
                        .rel_path
                        .len()
                        .saturating_add(source.storage_language.len())
                        .saturating_add(source.producer_epoch.len()),
                );
            }
            heap.add_entries(3);
        }
        LookupQuestion::StoredSemanticIrPublication(question) => {
            heap.add(
                heap.allocation_bytes(question.rel_path.len())
                    .saturating_add(heap.allocation_bytes(question.storage_language.len())),
            );
            heap.add_entries(2);
        }
        // #9737 M3: persisted derivation replay is not available yet.
        LookupQuestion::Derivation(question) => {
            if let Some(path) = &question.rel_path {
                heap.add(heap.allocation_bytes(path.len()));
                heap.add_entries(1);
            }
            if let Some(name) = &question.name {
                heap.add(heap.allocation_bytes(name.len()));
                heap.add_entries(1);
            }
        }
        LookupQuestion::StructuralName { name, .. }
        | LookupQuestion::StructuralRoleName { name, .. } => {
            heap.add(heap.allocation_bytes(name.len()));
            heap.add_entries(1);
        }
        LookupQuestion::StructuralRecovered { .. }
        | LookupQuestion::StructuralUnreadItem { .. }
        | LookupQuestion::ExternalSelection { .. } => {}
        LookupQuestion::RustDropSubject { rel_path, .. } => {
            heap.add(heap.allocation_bytes(rel_path.len()));
            heap.add_entries(1);
        }
        LookupQuestion::RustDropInventory {
            module_path,
            rel_path,
            ..
        } => {
            heap.add(
                heap.allocation_bytes(module_path.len()) + heap.allocation_bytes(rel_path.len()),
            );
            heap.add_entries(1);
        }
        LookupQuestion::RustMacroInvocations {
            module_path,
            macro_name,
            ..
        } => {
            heap.add(
                heap.allocation_bytes(module_path.len()) + heap.allocation_bytes(macro_name.len()),
            );
            heap.add_entries(2);
        }
        LookupQuestion::RustCopyAbsence { module_path, .. } => {
            heap.add(heap.allocation_bytes(module_path.len()));
            heap.add_entries(1);
        }
        LookupQuestion::Name { name, .. } => {
            heap.add(heap.allocation_bytes(name.len()));
            heap.add_entries(1);
        }
        LookupQuestion::Declaration {
            rel_path,
            fq_name,
            signature,
            ..
        } => {
            heap.add(
                heap.allocation_bytes(rel_path.len())
                    .saturating_add(heap.allocation_bytes(fq_name.len())),
            );
            heap.add_entries(2);
            if let Some(signature) = signature {
                heap.add(heap.allocation_bytes(signature.capacity()));
                heap.add_entries(1);
            }
        }
        LookupQuestion::RustPlacedDeclaration { rel_path, .. }
        | LookupQuestion::File { rel_path }
        | LookupQuestion::CallSite { rel_path, .. } => {
            heap.add(heap.allocation_bytes(rel_path.len()));
            heap.add_entries(1);
        }
        LookupQuestion::ReceiverCallSite {
            rel_path,
            receiver_class,
            ..
        } => {
            heap.add(
                heap.allocation_bytes(rel_path.len())
                    .saturating_add(heap.allocation_bytes(receiver_class.len())),
            );
            heap.add_entries(2);
        }
        LookupQuestion::Summary { .. } => {}
        LookupQuestion::WorkspaceFact { subject, .. } => {
            let mut string = |value: &str| {
                heap.add(heap.allocation_bytes(value.len()));
                heap.add_entries(1);
            };
            match subject {
                FactSubject::Whole | FactSubject::Class { .. } => {}
                FactSubject::File { rel_path } => string(rel_path),
                FactSubject::Named { name } => string(name),
                FactSubject::NamedMember { owner, member } => {
                    string(owner);
                    string(member);
                }
                FactSubject::ClassMember { member, .. } => string(member),
                FactSubject::NameGroupMember { names, member } => {
                    string(member);
                    for name in names {
                        string(name);
                    }
                    heap.vec(names);
                }
                FactSubject::FileNamedMember {
                    rel_path,
                    owner,
                    member,
                    ..
                } => {
                    string(rel_path);
                    string(owner);
                    string(member);
                }
            }
        }
    }
}

/// Census one read key's owned allocations. The enclosing collection charges
/// the key's inline storage and the collection's own capacity separately.
pub fn retained_read_key(heap: &mut RetainedHeap, key: &crate::read_ledger::ReadKey) {
    use crate::read_ledger::ReadKey;
    match key {
        ReadKey::File { rel_path, .. } | ReadKey::PathAbsent { rel_path, .. } => {
            heap.add(heap.allocation_bytes(rel_path.len()));
            heap.add_entries(1);
        }
        ReadKey::Index { key, .. } => {
            heap.add(heap.allocation_bytes(key.len()));
            heap.add_entries(1);
        }
        ReadKey::Lookup { question, .. } => retained_lookup_question(heap, question),
        ReadKey::Artifact { rel_path, .. } => {
            if let Some(path) = rel_path {
                heap.add(heap.allocation_bytes(path.len()));
                heap.add_entries(1);
            }
        }
        ReadKey::Scope { languages, .. } => {
            heap.slice(languages);
        }
        ReadKey::Models(_)
        | ReadKey::Policy { .. }
        | ReadKey::Configuration(_)
        | ReadKey::Epoch(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_allocated_rounds_payload_registry_and_walker_scratch() {
        use brokk_bifrost_semantic_api::analyzer::semantic::service::RetentionCensusSink;
        fn twice(bytes: usize) -> usize {
            bytes.saturating_mul(2)
        }
        let allocation = vec![0u8; 5].into_boxed_slice();
        let registry = 4 * std::mem::size_of::<OwnerSlot>();
        let needed = twice(registry) + twice(allocation.len());
        let mut short = RetainedHeap::bounded_with_estimator(needed - 1, twice);
        assert!(!short.allocation(allocation.as_ptr() as usize, allocation.len()));
        assert!(short.is_refused());
        assert_eq!(
            short.registry_allocations, 0,
            "the rounded table peak is checked before allocation"
        );

        let mut heap = RetainedHeap::bounded_with_estimator(needed + 64, twice);
        assert!(heap.allocation(allocation.as_ptr() as usize, allocation.len()));
        assert_eq!(heap.bytes(), twice(allocation.len()));
        assert_eq!(heap.scratch_bytes(), twice(registry));
        assert!(!heap.allocation(allocation.as_ptr() as usize, allocation.len()));
        assert_eq!(heap.owner_count(), 1, "aliases count once");
        assert!(RetentionCensusSink::reserve_scratch(&mut heap, 7));
        assert_eq!(heap.scratch_bytes(), twice(registry) + twice(7));
        RetentionCensusSink::release_scratch(&mut heap, 7);
        assert_eq!(heap.scratch_bytes(), twice(registry));
        RetentionCensusSink::exclusive(&mut heap, 3);
        assert_eq!(heap.bytes(), twice(allocation.len()) + twice(3));
        let second = vec![1u8; 7].into_boxed_slice();
        let grant = heap.allocation_bytes(second.len());
        assert!(heap.reserve_scratch(grant));
        assert!(heap.adopt_allocation(second.as_ptr() as usize, second.len(), grant));
        assert_eq!(heap.bytes(), twice(allocation.len()) + twice(3) + grant);
        assert!(heap.reserve_scratch(grant));
        assert!(!heap.adopt_allocation(second.as_ptr() as usize, second.len(), grant));
        assert_eq!(
            heap.scratch_bytes(),
            twice(registry),
            "duplicate adoption consumes its grant"
        );
        drop(heap);
        drop(second);
        drop(allocation);
    }

    #[test]
    fn bounded_allocated_refusal_drops_only_its_incremental_scratch_guards() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        use brokk_bifrost_semantic_api::analyzer::semantic::service::RetentionCensusSink;
        let budget = ExecutionMemoryBudget::new(4096, None);
        let prior = budget.try_reserve(11).unwrap();
        let mut heap = RetainedHeap::bounded_allocated(4096, Arc::clone(&budget));
        let owner = vec![1u8; 5].into_boxed_slice();
        assert!(heap.allocation(owner.as_ptr() as usize, owner.len()));
        let registry = heap.scratch_bytes();
        assert_eq!(budget.local_live_bytes(), 11 + registry);
        assert!(RetentionCensusSink::reserve_scratch(&mut heap, 7));
        let scratch = heap.allocation_bytes(7);
        assert_eq!(budget.local_live_bytes(), 11 + registry + scratch);
        assert!(!RetentionCensusSink::reserve_scratch(&mut heap, usize::MAX));
        assert!(heap.is_refused());
        RetentionCensusSink::release_scratch(&mut heap, 7);
        assert_eq!(budget.local_live_bytes(), 11 + registry);
        drop(heap);
        assert_eq!(
            budget.local_live_bytes(),
            11,
            "preexisting caller memory is preserved"
        );
        drop(prior);
        assert_eq!(budget.local_live_bytes(), 0);
        drop(owner);
    }

    #[test]
    fn bounded_allocated_rejects_adoption_without_losing_the_prepaid_grant() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let budget = ExecutionMemoryBudget::new(4096, None);
        let prior = budget.try_reserve(11).unwrap();
        let mut heap = RetainedHeap::bounded_allocated(4096, Arc::clone(&budget));
        let allocation = vec![1u8; 7].into_boxed_slice();
        let grant = heap.allocation_bytes(allocation.len());
        assert!(heap.reserve_scratch(grant));
        assert!(!heap.adopt_allocation(allocation.as_ptr() as usize, allocation.len(), grant));
        assert!(heap.is_refused());
        assert_eq!(heap.scratch_bytes(), grant);
        assert_eq!(budget.local_live_bytes(), 11 + grant);
        drop(allocation);
        heap.release_scratch(grant);
        drop(heap);
        assert_eq!(budget.local_live_bytes(), 11);
        drop(prior);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn bounded_allocated_rehash_refusal_and_overflow_leave_existing_owners() {
        fn twice(bytes: usize) -> usize {
            bytes.saturating_mul(2)
        }
        let owners = [Arc::new(1u64), Arc::new(2u64), Arc::new(3u64)];
        let mut reference = RetainedHeap::bounded_with_estimator(usize::MAX, twice);
        for owner in &owners {
            reference.arc(owner, |_, _| {});
        }
        let final_bytes = reference.retained_total().unwrap();
        let mut tight = RetainedHeap::bounded_with_estimator(final_bytes, twice);
        tight.arc(&owners[0], |_, _| {});
        tight.arc(&owners[1], |_, _| {});
        let (before_bytes, before_scratch, before_count, allocations) = (
            tight.bytes(),
            tight.scratch_bytes(),
            tight.owner_count(),
            tight.registry_allocations,
        );
        tight.arc(&owners[2], |_, _| {
            panic!("unfunded owner must not be visited")
        });
        assert!(tight.is_refused());
        assert_eq!(
            (
                tight.bytes(),
                tight.scratch_bytes(),
                tight.owner_count(),
                tight.registry_allocations
            ),
            (before_bytes, before_scratch, before_count, allocations)
        );
        assert_eq!(tight.retained_total(), None);
        drop(tight);
        drop(reference);
        drop(owners);

        let mut overflow = RetainedHeap::bounded_with_estimator(usize::MAX, twice);
        assert!(!overflow.allocation(1, usize::MAX));
        assert!(overflow.is_refused());
        assert_eq!(overflow.owner_count(), 0);
        assert_eq!(overflow.scratch_bytes(), 0);

        let mut exclusive_overflow = RetainedHeap::bounded_with_estimator(usize::MAX, twice);
        exclusive_overflow.add_allocation(usize::MAX);
        assert!(exclusive_overflow.is_refused());
        assert_eq!(exclusive_overflow.bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: joined input census allocated replacement owner tables before admitting their live peak"
    )]
    fn bounded_owner_registry_preflights_replacement_and_stops_after_refusal() {
        let owners = [Arc::new(1u64), Arc::new(2u64), Arc::new(3u64)];
        let mut reference = RetainedHeap::bounded(usize::MAX);
        for owner in &owners {
            reference.arc(owner, |_, _| {});
        }
        let final_bytes = reference.retained_total().expect("unlimited census");
        // Final storage fits, but the previous table must remain live during
        // replacement. Refusing that peak must happen BEFORE allocation.
        let mut tight = RetainedHeap::bounded(final_bytes);
        tight.arc(&owners[0], |_, _| {});
        tight.arc(&owners[1], |_, _| {});
        let allocations_before = tight.registry_allocations;
        let scratch_before = tight.scratch_bytes();
        tight.arc(&owners[2], |_, _| {
            panic!("refused owner must not be visited")
        });
        assert!(tight.is_refused());
        assert_eq!(tight.retained_total(), None);
        assert_eq!(tight.remaining_bytes(), 0);
        assert_eq!(tight.registry_allocations, allocations_before);
        assert_eq!(tight.scratch_bytes(), scratch_before);
        tight.arc(&owners[0], |_, _| panic!("terminal census must not resume"));
        let extra = vec![4u64, 5].into_boxed_slice();
        tight.owned_slice(&extra);
        assert_eq!(tight.registry_allocations, allocations_before);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: a weak control record must not hide a later strong owner's heap or charge aliases twice"
    )]
    fn bounded_census_expands_weak_controls_and_adopts_prepaid_storage() {
        let owner = Arc::new(vec![1u64, 2].into_boxed_slice());
        let weak = Arc::downgrade(&owner);
        let mut joined = RetainedHeap::bounded(usize::MAX);
        joined.weak_allocation(
            weak.as_ptr() as usize,
            std::mem::size_of_val(owner.as_ref()) + 2 * std::mem::size_of::<usize>(),
        );
        let mut visits = 0;
        let alias = Arc::clone(&owner);
        for alias in [&owner, &alias] {
            joined.arc(alias, |values, heap| {
                visits += 1;
                heap.owned_slice(values);
            });
        }
        assert_eq!(visits, 1);
        let mut direct = RetainedHeap::default();
        direct.arc(&owner, |values, heap| heap.owned_slice(values));
        assert_eq!(joined.bytes(), direct.bytes());
        assert_eq!(joined.owner_count(), direct.owner_count());

        let bytes = 7;
        assert!(joined.reserve_scratch(bytes));
        let allocation = vec![0u8; bytes].into_boxed_slice();
        let payload_before = joined.bytes();
        assert!(joined.adopt_allocation(allocation.as_ptr() as usize, allocation.len(), bytes));
        assert_eq!(joined.bytes(), payload_before + bytes);
        // Prepaying an allocation must not hide its as-yet-unvisited children.
        assert!(joined.allocation(allocation.as_ptr() as usize, bytes));
        assert!(!joined.allocation(allocation.as_ptr() as usize, bytes));
        let retained = joined.retained_total();
        joined.owned_slice(&allocation);
        assert_eq!(joined.retained_total(), retained);

        let mut refused = RetainedHeap::bounded(bytes);
        assert!(refused.reserve_scratch(bytes));
        let allocation = vec![0u8; bytes].into_boxed_slice();
        assert!(!refused.adopt_allocation(allocation.as_ptr() as usize, bytes, bytes));
        assert!(refused.is_refused());
        assert_eq!(refused.registry_allocations, 0);
        assert_eq!(refused.scratch_bytes(), bytes);
        drop(allocation);
        refused.release_scratch(bytes);
        assert_eq!(refused.scratch_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: context Box allocation ownership must agree across joined retained censuses"
    )]
    fn owned_slice_records_preserve_parent_owner_charge() {
        let owner: Arc<Box<[u64]>> = Arc::new(vec![1, 2].into_boxed_slice());
        let mut heap = RetainedHeap::default();
        heap.arc(&owner, |values, heap| {
            heap.add(1);
            heap.owned_slice(values);
            heap.add(2);
            heap.owned_slice(values);
            heap.owned_slice::<u64>(&[]);
        });
        let records: Vec<_> = heap.shared_allocations().collect();
        assert_eq!(records.len(), 2);
        let parent = std::mem::size_of_val(owner.as_ref()) + 2 * std::mem::size_of::<usize>() + 3;
        let child = std::mem::size_of_val(owner.as_ref().as_ref());
        assert!(records.contains(&(Arc::as_ptr(&owner) as usize, parent)));
        assert!(records.contains(&(owner.as_ref().as_ptr() as usize, child)));
        assert_eq!(heap.bytes(), parent + child);
        assert_eq!(heap.exclusive_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18175: credited owners must expand once after weak census without fake bytes"
    )]
    fn credited_allocation_expands_weak_record_without_charging() {
        let owner = Arc::new(42u64);
        let id = Arc::as_ptr(&owner) as usize;
        let mut heap = RetainedHeap::bounded_allocated(
            usize::MAX,
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
        );
        heap.weak_allocation(id, 16);
        let before = heap.bytes();
        assert!(heap.visit_credited_allocation(id));
        assert!(!heap.visit_credited_allocation(id));
        assert_eq!(heap.bytes(), before);
        let other = Arc::new(43u64);
        assert!(heap.visit_credited_allocation(Arc::as_ptr(&other) as usize));
        assert_eq!(heap.bytes(), before);
    }

    #[test]
    fn retained_heap_counts_aliased_allocations_and_entries_once() {
        let values = Arc::new(vec![1u64, 2]);
        let alias = Arc::clone(&values);
        let mut heap = RetainedHeap::default();
        let mut visits = 0;
        for value in [&values, &alias] {
            heap.arc(value, |values, heap| {
                visits += 1;
                heap.vec(values);
                heap.add_entries(3);
            });
        }
        let (bytes, entries) = heap.totals();
        let mut single = RetainedHeap::default();
        single.arc(&values, |values, heap| heap.vec(values));
        assert_eq!(bytes, single.total());
        assert_eq!(entries, 6); // One Arc, two elements, three explicit visits.
        assert_eq!(visits, 1);
    }
}
