//! Independent retention budgets sharing one process-required memory account.
#[cfg(any(test, feature = "test-support"))]
use std::any::Any;
use std::any::TypeId;
use std::cell::{Ref, RefCell, RefMut};
use std::hash::Hash;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, Weak};

use crate::hash::HashMap;

/// Estimated inline and owned storage, excluding any separately leased backing.
pub trait RetainedBytes {
    fn retained_bytes(&self) -> usize;
    /// The bytes evicting this value frees when its entry is the value's last
    /// holder: the eviction weight. It differs from the charge only for a
    /// value whose bytes are charged elsewhere, such as a shared allocation
    /// that owns its own charge.
    fn eviction_bytes(&self) -> usize {
        self.retained_bytes()
    }
    /// Internal hook for pin-aware reclaim, not a retention size. `None` for an
    /// ordinary value, whose reclaimable bytes are its entry charge plus a
    /// backing lease only this entry holds. A [`SharedAllocation`] returns
    /// `Some((bytes, multi_resident))`, where zero means an external holder
    /// pins it, `bytes` is what evicting this entry frees from
    /// `owner_accounted` given `already_selected_shared` sibling copies already
    /// chosen in the same reclaim pass, and `multi_resident` is true when more
    /// than one resident copy in `owner_accounted` currently holds the
    /// allocation.
    #[doc(hidden)]
    fn reclaimable_bytes_as_resident(
        &self,
        _entry_charge: u64,
        _backing: u64,
        _already_selected_shared: usize,
        _owner_accounted: &Arc<AtomicU64>,
    ) -> Option<(u64, bool)> {
        None
    }
    /// Internal hook for pin-aware reclaim: the charge whose `resident_refs`
    /// counts the entries that hold this value. Only a shared allocation has
    /// one.
    #[doc(hidden)]
    fn residency_charge(&self) -> Option<&AllocationCharge> {
        None
    }
}
/// Allowance for cache bookkeeping and one allocation control block.
// Dense System counting measurements found about 160-167 additional requested
// bytes per entry beyond 512 (about 672-680 total). Allow 704 for bookkeeping.
pub const ENTRY_OVERHEAD_BYTES: usize = 704;
/// Frozen metadata allowance for refusing value-flow funding authorities.
/// Their byte admission behavior is outside the evictable-cache conversion.
pub const UNROUNDED_ENTRY_OVERHEAD_BYTES: usize = 512;
impl RetainedBytes for [u8; 32] {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
    }
}
macro_rules! inline_retained_bytes {
    ($($ty:ty),* $(,)?) => {
        $(impl RetainedBytes for $ty {
            fn retained_bytes(&self) -> usize {
                std::mem::size_of::<Self>()
            }
        })*
    };
}
inline_retained_bytes!(
    bool, u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize
);
inline_retained_bytes!(git2::Oid);
inline_retained_bytes!(std::time::SystemTime);
impl RetainedBytes for crate::gitblob::BlobKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + crate::allocation_size::allocation_size(self.lang.capacity())
    }
}
impl RetainedBytes for String {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + crate::allocation_size::allocation_size(self.capacity())
    }
}
impl RetainedBytes for Box<str> {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + crate::allocation_size::allocation_size(self.len())
    }
}
// No impl for a general `Arc<T>`: a cache that stored one would hand out a
// clonable pointer to the value, and a clone that outlives the entry would
// keep the allocation alive after its charge is released. Store `T` and hand
// out `Retained<T>`. A shared string is immutable and small, so keys may use it.
impl RetainedBytes for Arc<str> {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + crate::allocation_size::allocation_size(2 * std::mem::size_of::<usize>() + self.len())
    }
}
impl RetainedBytes for std::path::PathBuf {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + crate::allocation_size::allocation_size(self.capacity())
    }
}
impl<T: RetainedBytes> RetainedBytes for Option<T> {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.as_ref().map_or(0, |value| {
                value
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<T>())
            })
    }
    fn eviction_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.as_ref().map_or(0, |value| {
                value
                    .eviction_bytes()
                    .saturating_sub(std::mem::size_of::<T>())
            })
    }
    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<AtomicU64>,
    ) -> Option<(u64, bool)> {
        self.as_ref()?.reclaimable_bytes_as_resident(
            entry_charge,
            backing,
            already_selected_shared,
            owner_accounted,
        )
    }
    fn residency_charge(&self) -> Option<&AllocationCharge> {
        self.as_ref()?.residency_charge()
    }
}
impl<A: RetainedBytes, B: RetainedBytes> RetainedBytes for (A, B) {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .0
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<A>())
            + self
                .1
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<B>())
    }
}
impl<A: RetainedBytes, B: RetainedBytes, C: RetainedBytes> RetainedBytes for (A, B, C) {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .0
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<A>())
            + self
                .1
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<B>())
            + self
                .2
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<C>())
    }
}
impl<T: RetainedBytes> RetainedBytes for Vec<T> {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + crate::hash::allocated_vec_slot_bytes(self)
            + self
                .iter()
                .map(|item| {
                    item.retained_bytes()
                        .saturating_sub(std::mem::size_of::<T>())
                })
                .sum::<usize>()
    }
}

type ErasedValue = Arc<dyn std::any::Any + Send + Sync>;
struct DeferredDrop {
    value: Option<ErasedValue>,
    callback: Option<Arc<dyn Fn() + Send + Sync>>,
    evicted: bool,
}
#[derive(Clone)]
struct CapMembership {
    lru: Weak<Mutex<CapLru>>,
    generation: u64,
}
const NO_SLOT: usize = usize::MAX;
struct CapNode {
    id: u64,
    bytes: u64,
    generation: u64,
    prev: usize,
    next: usize,
}
/// The caps of one region track exactly the IDs whose current admission is
/// resident in the owner's cache, least recently used first, with O(1)
/// admission, use and removal. A cap eviction removes membership before
/// invalidating the entry. The listener covers all other removals. A revival
/// re-admits the same ID with a fresh generation, so a late notification for
/// an earlier admission removes nothing. Release this lock before calling
/// the cache because the listener takes it.
struct CapLru {
    entry_cap: Option<usize>,
    byte_cap: Option<u64>,
    total_bytes: u64,
    slots: HashMap<u64, usize>,
    nodes: Vec<CapNode>,
    free: Vec<usize>,
    head: usize,
    tail: usize,
    next_generation: u64,
}
impl CapLru {
    fn new(entry_cap: Option<usize>, byte_cap: Option<u64>) -> Self {
        Self {
            entry_cap,
            byte_cap,
            total_bytes: 0,
            slots: HashMap::default(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: NO_SLOT,
            tail: NO_SLOT,
            next_generation: 0,
        }
    }
    fn unlink(&mut self, slot: usize) {
        let (prev, next) = (self.nodes[slot].prev, self.nodes[slot].next);
        match prev {
            NO_SLOT => self.head = next,
            prev => self.nodes[prev].next = next,
        }
        match next {
            NO_SLOT => self.tail = prev,
            next => self.nodes[next].prev = prev,
        }
    }
    fn link_back(&mut self, slot: usize) {
        self.nodes[slot].prev = self.tail;
        self.nodes[slot].next = NO_SLOT;
        match self.tail {
            NO_SLOT => self.head = slot,
            tail => self.nodes[tail].next = slot,
        }
        self.tail = slot;
    }
    /// Make `id` the most recent member under a new generation.
    fn admit(&mut self, id: u64, bytes: u64) -> u64 {
        let generation = self.next_generation;
        self.next_generation += 1;
        if let Some(&slot) = self.slots.get(&id) {
            // Revived before the listener reported its previous admission.
            self.total_bytes = self.total_bytes - self.nodes[slot].bytes + bytes;
            self.nodes[slot].bytes = bytes;
            self.nodes[slot].generation = generation;
            self.unlink(slot);
            self.link_back(slot);
            return generation;
        }
        let node = CapNode {
            id,
            bytes,
            generation,
            prev: NO_SLOT,
            next: NO_SLOT,
        };
        let slot = match self.free.pop() {
            Some(slot) => {
                self.nodes[slot] = node;
                slot
            }
            None => {
                // Grow by doubling, but never past the most members the cap
                // holds at once: a full region plus the incoming ID, plus a
                // replaced member awaiting its invalidation.
                if self.nodes.len() == self.nodes.capacity() {
                    let mut target = (self.nodes.len() * 2).max(4);
                    if let Some(cap) = self.entry_cap {
                        target = target.min(cap.saturating_add(2)).max(self.nodes.len() + 1);
                    }
                    self.nodes.reserve_exact(target - self.nodes.len());
                }
                self.nodes.push(node);
                self.nodes.len() - 1
            }
        };
        self.slots.insert(id, slot);
        self.total_bytes += bytes;
        self.link_back(slot);
        generation
    }
    /// Make the admission `generation` of `id` the most recent member;
    /// false when that admission is not a member.
    fn touch(&mut self, id: u64, generation: u64) -> bool {
        let Some(&slot) = self.slots.get(&id) else {
            return false;
        };
        if self.nodes[slot].generation != generation {
            return false;
        }
        self.unlink(slot);
        self.link_back(slot);
        true
    }
    fn remove(&mut self, id: u64, generation: u64) {
        if let Some(&slot) = self.slots.get(&id)
            && self.nodes[slot].generation == generation
        {
            self.release(slot);
        }
    }
    fn fits_bytes(&self, additional: u64, replacing: Option<u64>) -> bool {
        self.byte_cap.is_none_or(|cap| {
            let leaving = replacing
                .and_then(|id| self.slots.get(&id))
                .map_or(0, |&slot| self.nodes[slot].bytes);
            cap.checked_sub(additional)
                .is_some_and(|limit| self.total_bytes - leaving <= limit)
        })
    }
    fn fits_entries(&self, replacing: Option<u64>) -> bool {
        self.entry_cap.is_none_or(|cap| {
            let leaving = replacing.is_some_and(|id| self.slots.contains_key(&id));
            self.slots.len() - usize::from(leaving) <= cap
        })
    }
    fn pop_oldest(&mut self, incoming: Option<u64>, replacing: Option<u64>) -> u64 {
        let mut slot = self.head;
        while slot != NO_SLOT {
            let id = self.nodes[slot].id;
            if Some(id) != incoming && Some(id) != replacing {
                self.release(slot);
                return id;
            }
            slot = self.nodes[slot].next;
        }
        unreachable!("a candidate that fits by itself leaves a cap eviction victim")
    }
    fn release(&mut self, slot: usize) {
        self.total_bytes -= self.nodes[slot].bytes;
        self.slots.remove(&self.nodes[slot].id);
        self.unlink(slot);
        self.free.push(slot);
        // The structure is not charged; entry overhead covers residents. Once
        // fewer than a quarter of the slots are members, rebuild it at its
        // occupancy: each rebuild follows at least three times as many
        // removals as it copies members, so it is amortized O(1).
        if self.nodes.len() >= 64 && self.slots.len() * 4 < self.nodes.len() {
            self.compact();
        }
    }
    fn compact(&mut self) {
        let mut nodes = Vec::with_capacity(self.slots.len());
        let mut slot = self.head;
        while slot != NO_SLOT {
            let node = &self.nodes[slot];
            let at = nodes.len();
            nodes.push(CapNode {
                id: node.id,
                bytes: node.bytes,
                generation: node.generation,
                prev: at.checked_sub(1).unwrap_or(NO_SLOT),
                next: if node.next == NO_SLOT {
                    NO_SLOT
                } else {
                    at + 1
                },
            });
            slot = node.next;
        }
        debug_assert_eq!(nodes.len(), self.slots.len());
        self.slots = nodes
            .iter()
            .enumerate()
            .map(|(slot, node)| (node.id, slot))
            .collect();
        self.head = if nodes.is_empty() { NO_SLOT } else { 0 };
        self.tail = nodes.len().checked_sub(1).unwrap_or(NO_SLOT);
        self.nodes = nodes;
        self.free = Vec::new();
    }
    #[cfg(test)]
    fn order(&self) -> Vec<u64> {
        let mut order = Vec::with_capacity(self.slots.len());
        let mut slot = self.head;
        while slot != NO_SLOT {
            order.push(self.nodes[slot].id);
            slot = self.nodes[slot].next;
        }
        order
    }
}

/// Which intrusive list a resident entry is currently a member of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ResidentList {
    /// Candidates reclaim may evict, least recently admitted or promoted first.
    Evictable,
    /// Entries reclaim examined and skipped because a holder pins them.
    Parked,
}
#[derive(Clone, Copy)]
struct IntrusiveList {
    head: usize,
    tail: usize,
}
impl IntrusiveList {
    const EMPTY: Self = Self {
        head: NO_SLOT,
        tail: NO_SLOT,
    };
    fn is_empty(self) -> bool {
        self.head == NO_SLOT
    }
}
/// One resident entry's place in the global recency order. The table's `nodes`
/// arena and `free` list recycle these like [`CapLru`] does, so an entry's
/// residency costs no per-entry list allocation.
struct LruNode {
    id: u64,
    /// The use tick this node had when it entered or last moved within
    /// `evictable`. A later read makes it a promotion candidate.
    queued_tick: u64,
    /// The reclaim pass that last examined or promoted this node; one pass
    /// never examines the same node twice.
    last_pass: u64,
    prev: usize,
    next: usize,
    list: ResidentList,
}
/// One resident entry and what its owner needs to remove it. Only the table's
/// owner can reach it, and that owner exposes the table solely through the
/// admission guard, so every mutation of residency happens under admission.
struct ResidentSlot {
    node: usize,
    /// The admission weight, in the same units as the previous cache.
    weight: u32,
    evictions: Arc<AtomicU64>,
    /// The capped region's membership, removed with its generation check.
    cap: Option<Weak<Mutex<CapLru>>>,
    entry: Arc<dyn ResidentEntry>,
    /// The entry's strong handle, moved to the deferred-drop queue on removal.
    value: ErasedValue,
}
/// A removed resident entry, finalized under admission.
struct ResidentRemoval {
    id: u64,
    evictions: Arc<AtomicU64>,
    cap: Option<Weak<Mutex<CapLru>>>,
    entry: Arc<dyn ResidentEntry>,
    value: ErasedValue,
}
/// Packed into `Charged::state` (`AtomicU64`): bit 63 records global residency,
/// bit 62 reserves the entry as a tentative victim during `select_and_evict`,
/// and the low 62 bits count live `Retained<V>` handles. Packing residency and
/// handle count into one atomic lets `BudgetRegion::get` and victim selection
/// synchronize lock-free without a window where a reader pins an already
/// selected victim.
const STATE_RESIDENT: u64 = 1 << 63;
const STATE_EVICTING: u64 = 1 << 62;
const STATE_EXTERNAL_MASK: u64 = (1 << 62) - 1;

/// Whether a reclaim pass commits partial progress or must cover the whole
/// deficit atomically.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReclaimPolicy {
    /// Optional admissions: refuse with zero evictions when unpinned residents
    /// cannot cover the whole deficit.
    Atomic,
    /// Required-memory settlement: evict available unpinned residents even when
    /// pinned entries prevent clearing the full deficit.
    BestEffort,
}

/// Type-erased operations on one [`Charged`] value.
trait ResidentEntry: Send + Sync {
    /// Read-only check of whether this resident entry currently appears
    /// reclaimable for `owner_accounted`, without reserving it for eviction.
    fn reclaimable_bytes_peek(&self, owner_accounted: &Arc<AtomicU64>) -> u64;
    /// Atomically claim this entry for eviction (`STATE_EVICTING` with zero
    /// external handles) and return `(reclaimable_bytes, shared_key)` for
    /// `owner_accounted`. Returns `(0, None)` without holding `STATE_EVICTING`
    /// if a concurrent reader or external allocation holder pins it.
    fn try_select_for_pass(
        &self,
        selected_shared: &HashMap<usize, usize>,
        owner_accounted: &Arc<AtomicU64>,
    ) -> (u64, Option<usize>);
    /// Release `STATE_EVICTING` when an atomic reclaim pass refuses and leaves
    /// this entry resident.
    fn cancel_eviction(&self);
    /// The entry's last recorded use, for lazy tick promotion.
    fn last_used(&self) -> u64;
    /// The capped region's membership generation, used for `CapLru::remove`.
    fn cap_generation(&self) -> u64;
    /// Publish residency (`STATE_RESIDENT`). The owner sets this under
    /// admission.
    fn mark_resident(&self);
    /// Retract residency and any pending `STATE_EVICTING` bit while preserving
    /// any live `Retained` handle count.
    fn clear_resident(&self);
    /// Account this entry as one holder of its shared allocation when that
    /// allocation belongs to `owner_accounted`. Called under admission only.
    fn register_resident(&self, _table: &GlobalResidentTable, owner_accounted: &Arc<AtomicU64>);
    /// Release the entry's shared-allocation reference when that allocation
    /// belongs to `owner_accounted`. Called under admission (or exclusive
    /// teardown) only.
    fn unregister_resident(&self, _table: &GlobalResidentTable, owner_accounted: &Arc<AtomicU64>);
    fn on_evict(&self) -> Option<Arc<dyn Fn() + Send + Sync>>;
}
/// The owner's global resident set, owned by the admission mutex. It replaces
/// the previous cache so reclaim can inspect a value's actual pin state and
/// refuse atomically instead of evicting pinned entries.
struct GlobalResidentTable {
    entries: HashMap<u64, ResidentSlot>,
    evictable: IntrusiveList,
    parked: IntrusiveList,
    nodes: Vec<LruNode>,
    free: Vec<usize>,
    pass_id: u64,
    /// Reclaims that refused because pinned residents could not cover the
    /// deficit. Internal pressure signal; not part of `RetentionSnapshot`.
    pinned_pressure_refusals: u64,
    resident_weight_bytes: u64,
}
impl Default for GlobalResidentTable {
    fn default() -> Self {
        Self::new()
    }
}
impl GlobalResidentTable {
    fn new() -> Self {
        Self {
            entries: HashMap::default(),
            evictable: IntrusiveList::EMPTY,
            parked: IntrusiveList::EMPTY,
            nodes: Vec::new(),
            free: Vec::new(),
            pass_id: 0,
            pinned_pressure_refusals: 0,
            resident_weight_bytes: 0,
        }
    }
    fn list(&self, list: ResidentList) -> IntrusiveList {
        match list {
            ResidentList::Evictable => self.evictable,
            ResidentList::Parked => self.parked,
        }
    }
    fn list_mut(&mut self, list: ResidentList) -> &mut IntrusiveList {
        match list {
            ResidentList::Evictable => &mut self.evictable,
            ResidentList::Parked => &mut self.parked,
        }
    }
    fn unlink(&mut self, node: usize) {
        let list = self.nodes[node].list;
        let prev = self.nodes[node].prev;
        let next = self.nodes[node].next;
        match prev {
            NO_SLOT => self.list_mut(list).head = next,
            prev => self.nodes[prev].next = next,
        }
        match next {
            NO_SLOT => self.list_mut(list).tail = prev,
            next => self.nodes[next].prev = prev,
        }
    }
    fn link_back(&mut self, node: usize, list: ResidentList) {
        let tail = self.list(list).tail;
        self.nodes[node].list = list;
        self.nodes[node].prev = tail;
        self.nodes[node].next = NO_SLOT;
        match tail {
            NO_SLOT => self.list_mut(list).head = node,
            tail => self.nodes[tail].next = node,
        }
        self.list_mut(list).tail = node;
    }
    fn link_front(&mut self, node: usize, list: ResidentList) {
        let head = self.list(list).head;
        self.nodes[node].list = list;
        self.nodes[node].prev = NO_SLOT;
        self.nodes[node].next = head;
        match head {
            NO_SLOT => self.list_mut(list).tail = node,
            head => self.nodes[head].prev = node,
        }
        self.list_mut(list).head = node;
    }
    fn move_to_front(&mut self, node: usize, list: ResidentList) {
        self.unlink(node);
        self.link_front(node, list);
    }
    fn move_to_back(&mut self, node: usize, list: ResidentList) {
        self.unlink(node);
        self.link_back(node, list);
    }
    fn alloc_node(&mut self, id: u64, queued_tick: u64) -> usize {
        let node = LruNode {
            id,
            queued_tick,
            last_pass: 0,
            prev: NO_SLOT,
            next: NO_SLOT,
            list: ResidentList::Evictable,
        };
        match self.free.pop() {
            Some(slot) => {
                self.nodes[slot] = node;
                slot
            }
            None => {
                self.nodes.push(node);
                self.nodes.len() - 1
            }
        }
    }
    /// Admit one resident entry. Called under admission with `entry` not yet
    /// resident and the alias-free id it will be reachable by.
    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        id: u64,
        entry: Arc<dyn ResidentEntry>,
        value: ErasedValue,
        weight: u32,
        cap: Option<Weak<Mutex<CapLru>>>,
        evictions: Arc<AtomicU64>,
        owner_accounted: &Arc<AtomicU64>,
    ) {
        debug_assert!(
            !self.entries.contains_key(&id),
            "resident id reinserted before removal"
        );
        let node = self.alloc_node(id, entry.last_used());
        self.link_back(node, ResidentList::Evictable);
        entry.mark_resident();
        entry.register_resident(self, owner_accounted);
        self.resident_weight_bytes = self.resident_weight_bytes.saturating_add(u64::from(weight));
        self.entries.insert(
            id,
            ResidentSlot {
                node,
                weight,
                evictions,
                cap,
                entry,
                value,
            },
        );
    }
    /// Remove a resident entry that is still linked into a list.
    fn take(&mut self, id: u64) -> Option<ResidentRemoval> {
        let node = self.entries.get(&id)?.node;
        self.unlink(node);
        self.finish_take(id)
    }
    /// Remove a selected entry whose node the current reclaim pass already
    /// unlinked while it was only a candidate.
    fn take_detached(&mut self, id: u64) -> Option<ResidentRemoval> {
        self.finish_take(id)
    }
    fn finish_take(&mut self, id: u64) -> Option<ResidentRemoval> {
        let slot = self.entries.remove(&id)?;
        self.free.push(slot.node);
        self.resident_weight_bytes = self
            .resident_weight_bytes
            .saturating_sub(u64::from(slot.weight));
        slot.entry.clear_resident();
        Some(ResidentRemoval {
            id,
            evictions: slot.evictions,
            cap: slot.cap,
            entry: slot.entry,
            value: slot.value,
        })
    }
    /// Release arena slots and hash buckets once members are sparse, so
    /// high-water eviction or invalidation does not retain peak metadata
    /// allocations after their entry charges drop. Safe only when no selected
    /// candidate sits outside a list.
    fn maybe_compact(&mut self) {
        if self.entries.is_empty() {
            if self.entries.capacity() > 0 {
                self.entries = HashMap::default();
            }
        } else if self.entries.len().saturating_mul(4) <= self.entries.capacity() {
            self.entries.shrink_to_fit();
        }
        let empty_with_retained_arena = self.entries.is_empty()
            && (!self.nodes.is_empty()
                || self.nodes.capacity() >= 64
                || self.free.capacity() >= 64);
        if empty_with_retained_arena
            || (self.nodes.len() >= 64 && self.entries.len() * 4 < self.nodes.len())
        {
            self.compact();
        }
    }
    fn compact(&mut self) {
        let collect = |table: &Self, list: ResidentList| {
            let mut collected = Vec::new();
            let mut node = table.list(list).head;
            while node != NO_SLOT {
                collected.push((
                    table.nodes[node].id,
                    table.nodes[node].queued_tick,
                    table.nodes[node].last_pass,
                ));
                node = table.nodes[node].next;
            }
            collected
        };
        let evictable = collect(self, ResidentList::Evictable);
        let parked = collect(self, ResidentList::Parked);
        if evictable.len() + parked.len() != self.entries.len() {
            // Selected candidates are detached until this pass commits or
            // refuses; rebuilding the arena would orphan their node slots.
            return;
        }
        // Replace both vectors rather than calling `clear()`, so high-water
        // capacity is returned to the allocator when the resident set shrinks.
        self.nodes = Vec::with_capacity(self.entries.len());
        self.free = Vec::new();
        self.evictable = IntrusiveList::EMPTY;
        self.parked = IntrusiveList::EMPTY;
        for (id, queued_tick, last_pass) in evictable {
            let node = self.alloc_node(id, queued_tick);
            self.nodes[node].last_pass = last_pass;
            self.link_back(node, ResidentList::Evictable);
            self.entries
                .get_mut(&id)
                .expect("listed entry is resident")
                .node = node;
        }
        for (id, queued_tick, last_pass) in parked {
            let node = self.alloc_node(id, queued_tick);
            self.nodes[node].last_pass = last_pass;
            self.link_back(node, ResidentList::Parked);
            self.entries
                .get_mut(&id)
                .expect("listed entry is resident")
                .node = node;
        }
    }
    #[cfg(test)]
    fn parked_order(&self) -> Vec<u64> {
        let mut order = Vec::new();
        let mut node = self.parked.head;
        while node != NO_SLOT {
            order.push(self.nodes[node].id);
            node = self.nodes[node].next;
        }
        order
    }
}
trait RegionObserver: Send + Sync {
    fn snapshot(&self) -> RetentionRegionSnapshot;
}

/// Required process-lifetime storage shared by independent retention budgets.
/// This owner never holds services, budgets, or eviction callbacks.
#[derive(Debug)]
pub struct ProcessRequiredMemory {
    owner_id: u64,
    bytes: AtomicU64,
}
impl ProcessRequiredMemory {
    fn new() -> Arc<Self> {
        static NEXT_OWNER_ID: AtomicU64 = AtomicU64::new(1);
        Arc::new(Self {
            owner_id: NEXT_OWNER_ID.fetch_add(1, Ordering::Relaxed),
            bytes: AtomicU64::new(0),
        })
    }
    pub fn global() -> Arc<Self> {
        static GLOBAL: OnceLock<Arc<ProcessRequiredMemory>> = OnceLock::new();
        Arc::clone(GLOBAL.get_or_init(Self::new))
    }
    pub fn owner_id(&self) -> u64 {
        self.owner_id
    }
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Acquire)
    }
    pub(crate) fn grow(&self, bytes: u64) {
        let mut current = self.bytes.load(Ordering::Acquire);
        loop {
            let next = current
                .checked_add(bytes)
                .expect("process required memory accounting overflow");
            match self.bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_tests() -> Arc<Self> {
        Self::new()
    }
}

struct BudgetInner {
    process_required: Arc<ProcessRequiredMemory>,
    owner_id: u64,
    sample_sequence: AtomicU64,
    regions: Mutex<HashMap<u64, Weak<dyn RegionObserver>>>,
    capacity: u64,
    // Charges hold this counter, not the budget: the budget's residents hold
    // the charged values, so a strong budget reference in a charge is a cycle.
    accounted: Arc<AtomicU64>,
    accounted_peak: AtomicU64,
    // Private claims on headroom while deferred victims drain without admission.
    // These are not retained allocations and never enter public/peak accounting.
    reserved: AtomicU64,
    #[cfg(test)]
    after_drain: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    // Lifetime total: request-region snapshots can disappear after eviction.
    evicted_entries: Arc<AtomicU64>,
    next_id: AtomicU64,
    /// Monotonic source of the lock-free `last_used` ticks reads record.
    access_tick: AtomicU64,
    /// The global resident set. Holding this mutex is what makes an operation
    /// an admission, so all residency and `resident_refs` changes happen here.
    admission: Mutex<GlobalResidentTable>,
    deferred: Mutex<Vec<DeferredDrop>>,
    types: Mutex<HashMap<&'static str, (TypeId, TypeId)>>,
    // Weak bookkeeping only; charges never keep BudgetInner or actual owners alive.
    keyed_backings: Mutex<HashMap<usize, Weak<SharedBacking>>>,
}
/// A claim made under admission, retained while destructors run unlocked.
/// Success releases it under the same admission guard the caller accounts with;
/// refusal and unwinding release it automatically without changing accounting.
struct ByteReservation<'a> {
    budget: &'a RetentionBudget,
    bytes: u64,
}

impl Drop for ByteReservation<'_> {
    fn drop(&mut self) {
        self.budget
            .0
            .reserved
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

impl Drop for BudgetInner {
    /// Drop residents and queued drops by exclusive ownership, without taking
    /// the admission lock: a value's destructor must never run from a budget
    /// lock held by the dropping thread.
    fn drop(&mut self) {
        let table = std::mem::take(
            self.admission
                .get_mut()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for slot in table.entries.values() {
            slot.entry.clear_resident();
            slot.entry.unregister_resident(&table, &self.accounted);
        }
        let deferred = std::mem::take(
            self.deferred
                .get_mut()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        drop(table);
        drop(deferred);
    }
}
/// The admission lock. Residency changes and deferred drops run only through
/// this guard: while it is held, `budget.0.admission` owns the resident table,
/// and releasing it destroys values and runs callbacks outside the lock.
struct Admission<'a> {
    budget: &'a RetentionBudget,
    lock: RefCell<Option<MutexGuard<'a, GlobalResidentTable>>>,
    actions: RefCell<Vec<Box<dyn FnOnce()>>>,
}
impl<'a> Admission<'a> {
    fn defer(&self, action: impl FnOnce() + 'static) {
        self.actions.borrow_mut().push(Box::new(action));
    }
    /// The resident table. The guard is held for the admission's lifetime,
    /// except while `drain` runs deferred work.
    fn table(&self) -> Ref<'_, GlobalResidentTable> {
        Ref::map(self.lock.borrow(), |lock| {
            &**lock.as_ref().expect("admission is held")
        })
    }
    fn table_mut(&self) -> RefMut<'_, GlobalResidentTable> {
        RefMut::map(self.lock.borrow_mut(), |lock| {
            &mut **lock.as_mut().expect("admission is held")
        })
    }
    /// Publish one resident entry. The caller has already set its cap
    /// generation and recorded its charge.
    fn insert_resident<V>(
        &self,
        id: u64,
        value: Arc<Charged<V>>,
        weight: u32,
        cap: Option<CapMembership>,
        evictions: Arc<AtomicU64>,
    ) where
        V: Send + Sync + RetainedBytes + 'static,
    {
        let erased: ErasedValue = value.clone();
        let cap_lru = cap.as_ref().map(|cap| cap.lru.clone());
        self.table_mut().insert(
            id,
            value,
            erased,
            weight,
            cap_lru,
            evictions,
            &self.budget.0.accounted,
        );
    }
    /// The hard capacity boundary: shed every resident entry as a size
    /// eviction, pinned ones included. Their charges stay until their holders
    /// drop, but no entry keeps residency past the boundary.
    fn evict_all_resident(&self) {
        let mut table = self.table_mut();
        let ids = table.entries.keys().copied().collect::<Vec<_>>();
        for id in ids {
            if let Some(removal) = table.take(id) {
                self.budget.finalize_removal(&table, removal, true);
            }
        }
        table.maybe_compact();
    }
    /// Run deferred work without admission; false when there was none, so
    /// admission was never released.
    fn drain(&self) -> bool {
        let deferred = std::mem::take(
            &mut *self
                .budget
                .0
                .deferred
                .lock()
                .expect("deferred drops poisoned"),
        );
        let actions = std::mem::take(&mut *self.actions.borrow_mut());
        if deferred.is_empty() && actions.is_empty() {
            return false;
        }
        drop(self.lock.borrow_mut().take());
        for action in actions {
            action();
        }
        for deferred in deferred {
            if deferred.evicted
                && let Some(callback) = &deferred.callback
            {
                callback();
            }
            drop(deferred.value);
        }
        #[cfg(test)]
        {
            let hook = self.budget.0.after_drain.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        *self.lock.borrow_mut() = Some(
            self.budget
                .0
                .admission
                .lock()
                .expect("budget admission poisoned"),
        );
        true
    }
    /// Destroy queued drops until a pass finds nothing deferred. Residency and
    /// accounting then agree, including for entries admitted while a drain had
    /// released admission.
    fn settle(&self) {
        loop {
            if !self.drain() {
                return;
            }
        }
    }
}
impl Drop for Admission<'_> {
    fn drop(&mut self) {
        if self.lock.borrow().is_none() {
            // Unwinding out of `drain` while admission is released: do not
            // re-enter `reclaim_required` (which expects the guard to be held)
            // and trigger a double-panic abort.
            return;
        }
        self.budget.reclaim_required(self, 0);
    }
}
impl BudgetInner {
    fn next_id(&self) -> u64 {
        self.next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .expect("retention region id space exhausted")
    }
    /// A unique use tick; zero is the "never read" value.
    fn next_tick(&self) -> u64 {
        self.access_tick
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }
}

/// Shared across all regions of one independent retention owner.
#[derive(Clone)]
pub struct RetentionBudget(Arc<BudgetInner>);

/// Pointer identity without retaining or reviving a budget owner.
pub struct WeakRetentionBudget(Weak<BudgetInner>);

impl WeakRetentionBudget {
    pub fn ptr_eq(&self, other: &RetentionBudget) -> bool {
        // The Weak pins the allocation's address, so a live budget cannot reuse it.
        std::ptr::eq(self.0.as_ptr(), Arc::as_ptr(&other.0))
    }
}

impl RetentionBudget {
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests() -> Self {
        Self::for_test_capacity(
            crate::analyzer::config::AnalyzerConfig::default().retention_budget_bytes(),
        )
    }
    fn admission(&self) -> Admission<'_> {
        Admission {
            budget: self,
            actions: RefCell::new(Vec::new()),
            lock: RefCell::new(Some(
                self.0.admission.lock().expect("budget admission poisoned"),
            )),
        }
    }
    // Called before the candidate is staged. Draining may release admission;
    // always recheck accounting after destructors and concurrent admissions.
    fn reclaim_for(&self, admission: &Admission<'_>, additional: u64) -> bool {
        self.reclaim_required(admission, 0);
        if self.process_required_bytes() >= self.capacity_bytes() {
            return false;
        }
        let fits = self.reclaim_available(admission, additional);
        if !fits {
            // A drain can grow required process storage reentrantly.
            self.reclaim_required(admission, 0);
        }
        fits
    }
    /// Make room for `additional` bytes for an optional admission. A pass
    /// selects its victims while holding admission and commits them only when
    /// their reclaimable bytes cover the whole deficit; otherwise it evicts
    /// nothing and refuses.
    fn reclaim_available(&self, admission: &Admission<'_>, additional: u64) -> bool {
        self.reclaim_with_policy(admission, additional, ReclaimPolicy::Atomic)
    }
    fn reclaim_with_policy(
        &self,
        admission: &Admission<'_>,
        additional: u64,
        policy: ReclaimPolicy,
    ) -> bool {
        let mut reservation: Option<ByteReservation<'_>> = None;
        loop {
            admission.settle();
            let own_reserved = reservation.as_ref().map_or(0, |claim| claim.bytes);
            let foreign_reserved = if policy == ReclaimPolicy::Atomic {
                self.0
                    .reserved
                    .load(Ordering::Acquire)
                    .saturating_sub(own_reserved)
            } else {
                // Required settlement concerns actual charges, not optional
                // claims whose selected victims may still be in destruction.
                0
            };
            let fits = match policy {
                ReclaimPolicy::Atomic => self.fits_with_reserved(additional, foreign_reserved),
                ReclaimPolicy::BestEffort => self.fits(additional),
            };
            if fits {
                // drain has re-locked admission. The caller accounts immediately
                // under this same guard; no admission can steal the released claim.
                debug_assert!(admission.lock.borrow().is_some());
                drop(reservation);
                return true;
            }
            let process_required = self.process_required_bytes();
            if policy == ReclaimPolicy::Atomic
                && process_required
                    .checked_add(foreign_reserved)
                    .and_then(|bytes| bytes.checked_add(additional))
                    .is_none_or(|min_total| min_total > self.0.capacity)
            {
                return false;
            }
            let Some(needed) = self
                .accounted_bytes()
                .checked_add(process_required)
                .and_then(|bytes| bytes.checked_add(foreign_reserved))
                .and_then(|bytes| bytes.checked_add(additional))
            else {
                return false;
            };
            let deficit = needed.saturating_sub(self.0.capacity);
            if deficit == 0 {
                return true;
            }
            // Continue only after a pass committed an eviction: a pass that
            // evicts nothing cannot make further progress, so retrying would
            // spin.
            if !self.select_and_evict(admission, deficit, policy) {
                return false;
            }
            if policy == ReclaimPolicy::Atomic && reservation.is_none() && additional > 0 {
                // Victims are committed, but their destructors have not run.
                // Claim the full admission before settle can unlock to drain.
                self.0.reserved.fetch_add(additional, Ordering::AcqRel);
                reservation = Some(ByteReservation {
                    budget: self,
                    bytes: additional,
                });
            }
        }
    }
    /// How many parked entries one reclaim pass probes before scanning
    /// `evictable`. A formerly pinned entry is rediscovered within
    /// `ceil(parked / PARKED_PROBE_BOUND)` reclaims that cannot use it, or in
    /// the same pass once `evictable` cannot cover the deficit.
    const PARKED_PROBE_BOUND: usize = 8;
    /// Select and commit one pass of victims. Under [`ReclaimPolicy::Atomic`],
    /// returns false with zero evictions when unpinned candidates cannot cover
    /// `deficit`. Under [`ReclaimPolicy::BestEffort`], commits whatever
    /// unpinned victims exist and returns false only when none are reclaimable.
    fn select_and_evict(
        &self,
        admission: &Admission<'_>,
        deficit: u64,
        policy: ReclaimPolicy,
    ) -> bool {
        let mut selected: Vec<u64> = Vec::new();
        let mut selected_bytes = 0u64;
        // Counts how many resident copies of a multi-region SharedAllocation
        // have already been selected in this pass, so selecting the final copy
        // credits the shared allocation's payload. Stays empty (no allocation)
        // when all candidates are single-owner.
        let mut selected_shared: HashMap<usize, usize> = HashMap::default();
        let owner_accounted = &self.0.accounted;
        {
            let mut table = admission.table_mut();
            table.pass_id = table.pass_id.wrapping_add(1);
            if table.pass_id == 0 {
                table.pass_id = 1;
            }
            let pass = table.pass_id;

            // Bounded parked probe: rotate the window so a formerly pinned
            // entry re-enters the candidate set even while other evictions
            // satisfy each pass.
            let mut probed = 0;
            while probed < Self::PARKED_PROBE_BOUND {
                let node = table.parked.head;
                if node == NO_SLOT || table.nodes[node].last_pass == pass {
                    break;
                }
                probed += 1;
                let id = table.nodes[node].id;
                let reclaimable = table.entries[&id]
                    .entry
                    .reclaimable_bytes_peek(owner_accounted);
                if reclaimable > 0 {
                    // Eligible again. Leave it unstamped so this pass's scan
                    // selects, promotes or parks it like any other candidate.
                    table.move_to_front(node, ResidentList::Evictable);
                } else {
                    table.nodes[node].last_pass = pass;
                    table.move_to_back(node, ResidentList::Parked);
                }
            }

            // Scan candidates from the coldest end. A read since placement
            // earns one promotion; everything else is a victim.
            loop {
                if selected_bytes >= deficit {
                    break;
                }
                let node = table.evictable.head;
                if node == NO_SLOT {
                    break;
                }
                if table.nodes[node].last_pass == pass {
                    // Every remaining candidate was promoted in this pass.
                    break;
                }
                let id = table.nodes[node].id;
                let (peek_reclaimable, last_used) = {
                    let entry = &table.entries[&id].entry;
                    (
                        entry.reclaimable_bytes_peek(owner_accounted),
                        entry.last_used(),
                    )
                };
                table.nodes[node].last_pass = pass;
                if peek_reclaimable == 0 {
                    table.move_to_back(node, ResidentList::Parked);
                } else if last_used > table.nodes[node].queued_tick {
                    table.nodes[node].queued_tick = last_used;
                    table.move_to_back(node, ResidentList::Evictable);
                } else {
                    let (reclaimable, shared_key) = table.entries[&id]
                        .entry
                        .try_select_for_pass(&selected_shared, owner_accounted);
                    if reclaimable == 0 {
                        table.move_to_back(node, ResidentList::Parked);
                    } else {
                        table.unlink(node);
                        selected.push(id);
                        selected_bytes = selected_bytes.saturating_add(reclaimable);
                        if let Some(shared_key) = shared_key {
                            *selected_shared.entry(shared_key).or_default() += 1;
                        }
                    }
                }
            }

            // When promotion consumed every candidate, evict the coldest
            // promoted reads before the hottest ones.
            if selected_bytes < deficit && !table.evictable.is_empty() {
                let mut promoted = Vec::new();
                let mut node = table.evictable.head;
                while node != NO_SLOT {
                    let next = table.nodes[node].next;
                    let id = table.nodes[node].id;
                    let last_used = table.entries[&id].entry.last_used();
                    promoted.push((last_used, id));
                    node = next;
                }
                promoted.sort_unstable();
                for (_, id) in promoted {
                    if selected_bytes >= deficit {
                        break;
                    }
                    let node = table.entries[&id].node;
                    let (reclaimable, shared_key) = table.entries[&id]
                        .entry
                        .try_select_for_pass(&selected_shared, owner_accounted);
                    if reclaimable == 0 {
                        table.move_to_back(node, ResidentList::Parked);
                    } else {
                        table.unlink(node);
                        selected.push(id);
                        selected_bytes = selected_bytes.saturating_add(reclaimable);
                        if let Some(shared_key) = shared_key {
                            *selected_shared.entry(shared_key).or_default() += 1;
                        }
                    }
                }
            }

            // Only when the candidate list cannot cover the deficit does the
            // pass sweep the rest of `parked`, so a stale pin cannot hide an
            // entry forever.
            if selected_bytes < deficit && !table.parked.is_empty() {
                let mut total = 0;
                let mut node = table.parked.head;
                while node != NO_SLOT {
                    total += 1;
                    node = table.nodes[node].next;
                }
                let mut visited = 0;
                while selected_bytes < deficit && visited < total {
                    let node = table.parked.head;
                    if node == NO_SLOT {
                        break;
                    }
                    visited += 1;
                    if table.nodes[node].last_pass == pass {
                        table.move_to_back(node, ResidentList::Parked);
                        continue;
                    }
                    let id = table.nodes[node].id;
                    let (reclaimable, shared_key) = table.entries[&id]
                        .entry
                        .try_select_for_pass(&selected_shared, owner_accounted);
                    table.nodes[node].last_pass = pass;
                    if reclaimable > 0 {
                        table.unlink(node);
                        selected.push(id);
                        selected_bytes = selected_bytes.saturating_add(reclaimable);
                        if let Some(shared_key) = shared_key {
                            *selected_shared.entry(shared_key).or_default() += 1;
                        }
                    } else {
                        table.move_to_back(node, ResidentList::Parked);
                    }
                }
            }

            let must_refuse = match policy {
                ReclaimPolicy::Atomic => selected_bytes < deficit,
                ReclaimPolicy::BestEffort => selected.is_empty(),
            };
            if must_refuse {
                // Atomic refusal (or nothing reclaimable for required work):
                // clear tentative eviction marks and restore every selected
                // candidate in its old order.
                for id in selected.iter().rev() {
                    let slot = &table.entries[id];
                    slot.entry.cancel_eviction();
                    let node = slot.node;
                    table.link_front(node, ResidentList::Evictable);
                }
                if policy == ReclaimPolicy::Atomic {
                    table.pinned_pressure_refusals =
                        table.pinned_pressure_refusals.saturating_add(1);
                }
                table.maybe_compact();
                return false;
            }
            for id in selected {
                let removal = table
                    .take_detached(id)
                    .expect("a selected resident entry is still resident");
                self.finalize_removal(&table, removal, true);
            }
            table.maybe_compact();
        }
        true
    }
    /// Remove one resident entry under admission and hand its value to the
    /// deferred queue. Only a global size eviction sets `evicted`, which
    /// increments the region and owner counters and runs `on_evict` in
    /// [`Admission::drain`]. Explicit invalidation, replacement and per-region
    /// cap eviction pass false.
    fn finalize_removal(
        &self,
        table: &GlobalResidentTable,
        removal: ResidentRemoval,
        evicted: bool,
    ) {
        debug_assert!(
            self.0.admission.try_lock().is_err(),
            "resident removal must hold admission"
        );
        let ResidentRemoval {
            id,
            evictions,
            cap,
            entry,
            value,
        } = removal;
        if let Some(cap) = &cap
            && let Some(lru) = cap.upgrade()
        {
            // A member the cap already popped fails its generation check and
            // removes nothing.
            lru.lock()
                .expect("region cap poisoned")
                .remove(id, entry.cap_generation());
        }
        entry.unregister_resident(table, &self.0.accounted);
        if evicted {
            evictions.fetch_add(1, Ordering::Relaxed);
            self.0.evicted_entries.fetch_add(1, Ordering::Relaxed);
        }
        let callback = entry.on_evict();
        self.0
            .deferred
            .lock()
            .expect("deferred drops poisoned")
            .push(DeferredDrop {
                value: Some(value),
                callback,
                evicted,
            });
    }
    fn remove_resident_locked(
        &self,
        table: &mut GlobalResidentTable,
        id: u64,
        evicted: bool,
    ) -> bool {
        let Some(removal) = table.take(id) else {
            return false;
        };
        self.finalize_removal(table, removal, evicted);
        table.maybe_compact();
        true
    }
    fn remove_resident(&self, admission: &Admission<'_>, id: u64, evicted: bool) -> bool {
        let mut table = admission.table_mut();
        self.remove_resident_locked(&mut table, id, evicted)
    }
    /// Remove a resident entry without draining its deferred drop, so a test
    /// can observe accounting before destruction settles. Test-only.
    #[cfg(test)]
    fn detach_resident_for_test(&self, id: u64) -> bool {
        let mut table = self.0.admission.lock().expect("budget admission poisoned");
        self.remove_resident_locked(&mut table, id, false)
    }
    // Required storage is never refused. Reclaim the possible room and settle
    // destruction outside admission, then recalculate after reentrant growth.
    fn reclaim_required(&self, guard: &Admission<'_>, bytes: u64) {
        let mut refused: Option<u64> = None;
        loop {
            guard.settle();
            let resident = guard.table().resident_weight_bytes;
            let nonresident = self
                .accounted_bytes()
                .saturating_sub(resident)
                .saturating_add(self.process_required_bytes());
            if nonresident >= self.0.capacity {
                if resident == 0 {
                    return;
                }
                // Even pinned values must lose residency; their charges remain
                // until their holders drop them.
                guard.evict_all_resident();
                guard.settle();
                if guard.table().resident_weight_bytes >= resident {
                    return;
                }
                continue;
            }
            let room = bytes.min(self.0.capacity.saturating_sub(nonresident));
            if refused.is_some_and(|refused| room >= refused)
                || self.reclaim_with_policy(guard, room, ReclaimPolicy::BestEffort)
            {
                return;
            }
            refused = Some(room);
        }
    }
    /// A budget that keeps nothing, for a workspace that has no owner to
    /// charge: every admission is refused, so each request computes and drops
    /// its own values.
    pub fn retain_nothing() -> Self {
        Self::new(0)
    }
    /// A budget that shares the process-wide required-memory account, so its
    /// admission room shrinks as anything in the process (such as the global
    /// FqName segment interner) grows required storage. Tests that assert
    /// admission or refusal use `for_test_capacity` for a private account.
    pub fn new(capacity: u64) -> Self {
        Self::with_process_required(capacity, ProcessRequiredMemory::global())
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_process_required_for_test(
        capacity: u64,
        process: Arc<ProcessRequiredMemory>,
    ) -> Self {
        Self::with_process_required(capacity, process)
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test_capacity(capacity: u64) -> Self {
        Self::with_process_required(capacity, ProcessRequiredMemory::for_tests())
    }
    fn with_process_required(capacity: u64, process_required: Arc<ProcessRequiredMemory>) -> Self {
        static NEXT_OWNER_ID: AtomicU64 = AtomicU64::new(1);
        Self(Arc::new(BudgetInner {
            process_required,
            owner_id: NEXT_OWNER_ID
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .expect("retention owner id space exhausted"),
            sample_sequence: AtomicU64::new(0),
            regions: Mutex::new(HashMap::default()),
            capacity,
            accounted: Arc::new(AtomicU64::new(0)),
            accounted_peak: AtomicU64::new(0),
            reserved: AtomicU64::new(0),
            #[cfg(test)]
            after_drain: Mutex::new(None),
            evicted_entries: Arc::new(AtomicU64::new(0)),
            next_id: AtomicU64::new(1),
            access_tick: AtomicU64::new(0),
            admission: Mutex::new(GlobalResidentTable::new()),
            deferred: Mutex::new(Vec::new()),
            types: Mutex::new(HashMap::default()),
            keyed_backings: Mutex::new(HashMap::default()),
        }))
    }
    /// Process-local, never-recycled identity of this retention owner.
    pub fn owner_id(&self) -> u64 {
        self.0.owner_id
    }
    /// Observe owner identity without keeping its caches or budget alive.
    pub fn downgrade(&self) -> WeakRetentionBudget {
        WeakRetentionBudget(Arc::downgrade(&self.0))
    }
    /// Whether both handles are the same owner (one `Arc`), not merely equal capacity.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn capacity_bytes(&self) -> u64 {
        self.0.capacity
    }
    pub fn accounted_bytes(&self) -> u64 {
        self.0.accounted.load(Ordering::Acquire)
    }
    /// Start a budget-wide high-water interval at the current accounted size.
    /// Concurrent requests share the mark: callers must serialize interval
    /// resets when they need a peak for one request rather than the owner.
    pub fn reset_accounted_peak(&self) {
        // Every accounting growth already holds admission through its peak
        // update. Serialize only this interval boundary with that existing
        // lock, so a stale baseline cannot overwrite a concurrent charge.
        let _admission = self.0.admission.lock().expect("budget admission poisoned");
        self.0
            .accounted_peak
            .store(self.accounted_bytes(), Ordering::Relaxed);
    }
    /// Greatest accounted size observed since the last budget-wide reset.
    /// Every accounting growth updates this mark, including transient charges
    /// that are gone before any later snapshot or request cleanup runs.
    pub fn accounted_peak_bytes(&self) -> u64 {
        self.0.accounted_peak.load(Ordering::Relaxed)
    }
    fn account(&self, admission: &Admission<'_>, bytes: u64) {
        debug_assert!(self.ptr_eq(admission.budget));
        debug_assert!(admission.lock.borrow().is_some());
        let total = self.0.accounted.fetch_add(bytes, Ordering::AcqRel) + bytes;
        self.0.accounted_peak.fetch_max(total, Ordering::Relaxed);
    }
    /// Actual resident evictions over this owner's lifetime, including regions
    /// that have since dropped. Explicit invalidation is not an eviction.
    pub fn eviction_count(&self) -> u64 {
        self.0.evicted_entries.load(Ordering::Relaxed)
    }
    fn fits(&self, additional: u64) -> bool {
        self.fits_with_reserved(additional, 0)
    }

    fn fits_with_reserved(&self, additional: u64, foreign_reserved: u64) -> bool {
        self.accounted_bytes()
            .checked_add(self.process_required_bytes())
            .and_then(|bytes| bytes.checked_add(foreign_reserved))
            .and_then(|bytes| bytes.checked_add(additional))
            .is_some_and(|bytes| bytes <= self.capacity_bytes())
    }
    /// Local retained bytes plus the shared process-required account.
    pub fn occupied_bytes(&self) -> u64 {
        self.accounted_bytes()
            .saturating_add(self.process_required_bytes())
    }
    pub fn process_required_bytes(&self) -> u64 {
        self.0.process_required.bytes()
    }
    pub fn region<K, V>(&self, name: &'static str, entry_cap: Option<usize>) -> BudgetRegion<K, V>
    where
        K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
        V: Send + Sync + RetainedBytes + 'static,
    {
        self.region_with_caps(name, entry_cap, None)
    }

    /// A region whose resident entries share a byte ceiling within the owner budget.
    pub fn region_with_byte_cap<K, V>(
        &self,
        name: &'static str,
        byte_cap: u64,
    ) -> BudgetRegion<K, V>
    where
        K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
        V: Send + Sync + RetainedBytes + 'static,
    {
        self.region_with_caps(name, None, Some(byte_cap))
    }

    fn region_with_caps<K, V>(
        &self,
        name: &'static str,
        entry_cap: Option<usize>,
        byte_cap: Option<u64>,
    ) -> BudgetRegion<K, V>
    where
        K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
        V: Send + Sync + RetainedBytes + 'static,
    {
        let mut types = self.0.types.lock().expect("budget type registry poisoned");
        if let Some(previous) = types.insert(name, (TypeId::of::<K>(), TypeId::of::<V>())) {
            assert_eq!(
                previous,
                (TypeId::of::<K>(), TypeId::of::<V>()),
                "region type changed"
            );
        }
        let region = BudgetRegion {
            inner: Arc::new(RegionInner {
                budget: self.clone(),
                name,
                namespace: self.0.next_id(),
                entry_cap,
                byte_cap,
                cap: (entry_cap.is_some() || byte_cap.is_some())
                    .then(|| Arc::new(Mutex::new(CapLru::new(entry_cap, byte_cap)))),
                live: Arc::new(Mutex::new(HashMap::default())),
                tracked: Arc::new(Mutex::new(HashMap::default())),
                accounted: Arc::new(AtomicU64::new(0)),
                peak_accounted: AtomicU64::new(0),
                evictions: Arc::new(AtomicU64::new(0)),
                refused: AtomicU64::new(0),
                full_builds: AtomicU64::new(0),
                backing_refusals: AtomicU64::new(0),
                backing_refused_bytes: AtomicU64::new(0),
                revivals: AtomicU64::new(0),
                #[cfg(any(test, feature = "test-support"))]
                revival_tracker: Mutex::new(RevivalTracker {
                    census: RevivalCensus::default(),
                    seen: HashMap::default(),
                }),
            }),
        };
        let observer: Arc<dyn RegionObserver> = region.inner.clone();
        self.0
            .regions
            .lock()
            .expect("region registry poisoned")
            .insert(region.inner.namespace, Arc::downgrade(&observer));
        region
    }

    /// Settle maintenance before observing this owner's retained allocations.
    /// Rows and cumulative counters can change during concurrent operations;
    /// this is owner-wide occupancy, not allocation attributed to a request.
    /// Shared backing and required state also charge the owner directly, so
    /// the accounted total is deliberately not the sum of the region rows.
    pub fn snapshot(&self) -> RetentionSnapshot {
        self.run_pending_tasks();
        let observers = {
            let mut registry = self.0.regions.lock().expect("region registry poisoned");
            let mut observers = Vec::with_capacity(registry.len());
            registry.retain(|_, weak| {
                if let Some(observer) = weak.upgrade() {
                    observers.push(observer);
                    true
                } else {
                    false
                }
            });
            observers
        };
        // Observers settle their entry caps too. Neither the registry nor the
        // admission lock may be held while maintenance destroys values.
        let mut regions = observers
            .iter()
            .map(|observer| observer.snapshot())
            .collect::<Vec<_>>();
        regions.sort_unstable_by_key(|region| (region.name, region.namespace));
        self.run_pending_tasks();
        let accounted_bytes = self.accounted_bytes();
        let process_required_bytes = self.process_required_bytes();
        RetentionSnapshot {
            owner_id: self.0.owner_id,
            sample_sequence: self.0.sample_sequence.fetch_add(1, Ordering::Relaxed) + 1,
            capacity_bytes: self.capacity_bytes(),
            accounted_bytes,
            process_required_owner_id: self.0.process_required.owner_id(),
            process_required_bytes,
            occupied_bytes: accounted_bytes.saturating_add(process_required_bytes),
            regions,
        }
    }

    pub fn run_pending_tasks(&self) {
        self.reclaim_required(&self.admission(), 0);
    }
    /// Charge one shared allocation once, regardless of the number of leases.
    pub fn shared_backing(&self, bytes: u64) -> Option<SharedBackingLease> {
        let guard = self.admission();
        self.shared_backing_locked(&guard, bytes)
    }
    /// Share a charge for one actual allocation within this budget only.
    ///
    /// The object holding the lease must also pin the actual allocation until
    /// that lease is dropped. The index and lease hold no actual owner. Equal
    /// IDs with different live immutable byte weights are refused. `bytes()`
    /// reports payload bytes; accounting additionally includes one conservative
    /// UNROUNDED_ENTRY_OVERHEAD_BYTES allowance for the weak index and control block.
    pub fn shared_backing_for(&self, allocation: usize, bytes: u64) -> Option<SharedBackingLease> {
        let guard = self.admission();
        if let Some(existing) = self.keyed_backing(allocation) {
            return (existing.bytes == bytes).then_some(SharedBackingLease(existing));
        }
        // This keyed backing API funds the refusing value-flow authorities, not
        // named evictable cache entries. Preserve their master charge exactly.
        let charge = bytes.checked_add(UNROUNDED_ENTRY_OVERHEAD_BYTES as u64)?;
        let fits = self.reclaim_for(&guard, charge);
        // Reclaim drains destructors without admission. A concurrent admission
        // may have published this exact owner while that lock was released.
        if let Some(existing) = self.keyed_backing(allocation) {
            return (existing.bytes == bytes).then_some(SharedBackingLease(existing));
        }
        if !fits {
            return None;
        }
        let mut index = self
            .0
            .keyed_backings
            .lock()
            .expect("shared backing index poisoned");
        // Each entry reserves 512 bytes, covering its weak/control allocation
        // and the hash table's spare buckets. Final removal shrinks the table.
        self.account(&guard, charge);
        if index.try_reserve(1).is_err() {
            self.0.accounted.fetch_sub(charge, Ordering::AcqRel);
            return None;
        }
        let backing = Arc::new(SharedBacking {
            accounted: Arc::clone(&self.0.accounted),
            bytes,
            keyed_owner: Some((Arc::downgrade(&self.0), allocation)),
        });
        index.insert(allocation, Arc::downgrade(&backing));
        drop(index);
        Some(SharedBackingLease(backing))
    }

    fn keyed_backing(&self, allocation: usize) -> Option<Arc<SharedBacking>> {
        // Return the upgraded Arc only AFTER unlocking: dropping a final
        // upgraded holder (including a refused weight mismatch) cleans this index.
        self.0
            .keyed_backings
            .lock()
            .expect("shared backing index poisoned")
            .get(&allocation)
            .and_then(Weak::upgrade)
    }

    /// Charge required state; see [`AllocationCharge::acquire_required`].
    fn required_backing(&self, bytes: u64) -> SharedBackingLease {
        let guard = self.admission();
        self.reclaim_required(&guard, bytes);
        self.account(&guard, bytes);
        SharedBackingLease(Arc::new(SharedBacking {
            accounted: self.0.accounted.clone(),
            bytes,
            keyed_owner: None,
        }))
    }
    /// Charge `bytes` only when they fit beside current charges and other
    /// admissions' reserved claims; evicts nothing.
    fn backing_if_fits(&self, bytes: u64) -> Option<SharedBackingLease> {
        let guard = self.admission();
        if !self.fits_with_reserved(bytes, self.0.reserved.load(Ordering::Acquire)) {
            return None;
        }
        self.account(&guard, bytes);
        Some(SharedBackingLease(Arc::new(SharedBacking {
            accounted: self.0.accounted.clone(),
            bytes,
            keyed_owner: None,
        })))
    }
    fn shared_backing_locked(
        &self,
        _admission: &Admission<'_>,
        bytes: u64,
    ) -> Option<SharedBackingLease> {
        if !self.reclaim_for(_admission, bytes) {
            return None;
        }
        self.account(_admission, bytes);
        Some(SharedBackingLease(Arc::new(SharedBacking {
            accounted: self.0.accounted.clone(),
            bytes,
            keyed_owner: None,
        })))
    }
}
struct SharedBacking {
    accounted: Arc<AtomicU64>,
    bytes: u64,
    keyed_owner: Option<(Weak<BudgetInner>, usize)>,
}
impl Drop for SharedBacking {
    fn drop(&mut self) {
        let mut charge = self.bytes;
        if let Some((budget, allocation)) = &self.keyed_owner {
            charge += UNROUNDED_ENTRY_OVERHEAD_BYTES as u64;
            if let Some(budget) = budget.upgrade() {
                let mut index = budget
                    .keyed_backings
                    .lock()
                    .expect("shared backing index poisoned");
                // A last-strong drop may race a new owner at the same ID. An
                // old destructor must never delete the replacement's record.
                if index
                    .get(allocation)
                    .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), self))
                {
                    index.remove(allocation);
                    if index.is_empty() {
                        *index = HashMap::default();
                    } else {
                        index.shrink_to_fit();
                    }
                }
            }
        }
        self.accounted.fetch_sub(charge, Ordering::AcqRel);
    }
}
#[derive(Clone)]
pub struct SharedBackingLease(Arc<SharedBacking>);
impl SharedBackingLease {
    /// Actual control allocation, distinct from its charged payload bytes.
    /// The address is query-local and valid only while a lease pins this owner.
    pub fn retained_control_allocation(&self) -> (usize, usize) {
        (
            Arc::as_ptr(&self.0) as usize,
            std::mem::size_of::<SharedBacking>() + 2 * std::mem::size_of::<usize>(),
        )
    }

    pub fn bytes(&self) -> u64 {
        self.0.bytes
    }

    /// Bytes this lease releases from `owner_accounted` if dropped now: zero
    /// when charged to another budget or shared with another holder.
    #[doc(hidden)]
    pub fn reclaimable_bytes_for(&self, owner_accounted: &Arc<AtomicU64>) -> u64 {
        if Arc::ptr_eq(&self.0.accounted, owner_accounted) && Arc::strong_count(&self.0) == 1 {
            self.0.bytes
        } else {
            0
        }
    }
}
/// The charge of a value that is shared as an `Arc` beyond one cache's
/// callers, for example through identity handles, snapshots or other caches.
/// The value owns its charge, so every clone of the `Arc` keeps the bytes
/// charged and the last drop releases them. Acquire it once the value is
/// complete, before the value is wrapped in an `Arc`, and keep the `Arc` in a
/// region as a [`SharedAllocation`].
///
/// A cloned value is a new allocation, so a clone of the charge is uncharged.
/// The charge takes no part in equality or hashing.
pub struct AllocationCharge {
    resident_refused: bool,
    lease: Option<SharedBackingLease>,
    /// A separate allocation's charge that evicting this value's entry can
    /// free along with its own bytes, held by [`Self::acquire_over_shared`].
    /// It adds to the eviction weight only: its bytes are charged by its own
    /// lease, whose lifetime this charge never decides.
    shared: Option<AllocationPin>,
    /// Whether one region entry currently carries these bytes in its
    /// eviction weight. Only one does, so entries sharing the allocation do
    /// not weigh it more than once.
    weighed: AtomicBool,
    /// How many resident entries currently hold this allocation. It changes
    /// only under the owner's admission lock, so comparing it with the
    /// allocation's `Arc` strong count under admission tells an external
    /// holder (pinned) from entries that only cache it (reclaimable).
    resident_refs: AtomicU64,
    /// Run when the value that owns this charge drops: regions use them to
    /// forget a revivable registration once nothing can revive it.
    drop_hooks: Mutex<Vec<Box<dyn AllocationDropHook>>>,
}
/// A region registration that must be forgotten when its allocation drops.
trait AllocationDropHook: Send + Sync {
    /// Whether the registration is still the current one for its key; a
    /// replaced or invalidated registration needs no hook.
    fn is_current(&self) -> bool;
    fn forget(&self);
}
impl AllocationCharge {
    /// Charge `bytes`, or stay uncharged when the budget cannot make room. An
    /// uncharged value is request-only: no region or other cross-request cache
    /// may keep it.
    pub fn acquire(budget: &RetentionBudget, bytes: usize) -> Self {
        let lease = budget.shared_backing(bytes as u64);
        if lease.is_none() {
            return Self::refused();
        }
        Self::from_lease(lease)
    }

    /// Keep active request inputs charged even when optional retention is refused.
    pub fn acquire_owner_accounted(budget: &RetentionBudget, bytes: usize) -> Self {
        match budget.shared_backing(bytes as u64) {
            Some(lease) => Self::from_lease(Some(lease)),
            None => {
                let mut charge = Self::refused();
                charge.lease =
                    Some(budget.required_backing(Self::with_control_bytes(bytes) as u64));
                charge
            }
        }
    }

    fn from_lease(lease: Option<SharedBackingLease>) -> Self {
        Self {
            lease,
            resident_refused: false,
            shared: None,
            weighed: AtomicBool::new(false),
            resident_refs: AtomicU64::new(0),
            drop_hooks: Mutex::new(Vec::new()),
        }
    }

    fn refused() -> Self {
        crate::analyzer::carried_context::record_resident_refusal();
        let mut charge = Self::default();
        charge.resident_refused = true;
        charge
    }

    /// Whether acquiring this allocation fell back after resident pressure.
    pub fn resident_refused(&self) -> bool {
        self.resident_refused
    }

    /// Whether this charge's exclusive lease (or shared pin) belongs to
    /// `owner_accounted`.
    fn is_charged_to(&self, owner_accounted: &Arc<AtomicU64>) -> bool {
        self.lease
            .as_ref()
            .is_some_and(|lease| Arc::ptr_eq(&lease.0.accounted, owner_accounted))
            || self
                .shared
                .as_ref()
                .is_some_and(|pin| Arc::ptr_eq(&pin.0.0.accounted, owner_accounted))
    }

    /// Whether this allocation's exclusive payload is charged to this owner.
    #[doc(hidden)]
    pub fn exclusive_is_charged_to(&self, budget: &RetentionBudget) -> bool {
        self.lease
            .as_ref()
            .is_some_and(|lease| Arc::ptr_eq(&lease.0.accounted, &budget.0.accounted))
    }

    /// The bytes this charge's owner releases from `owner_accounted` when it
    /// drops now: its exclusive lease when this charge is that lease's last
    /// holder, plus a shared pin's bytes when dropping the owner drops the last
    /// holders of that pin. When `shared_pin_drops_with_owner` is true, the
    /// owner exclusively holds the container carrying the pin returned by
    /// [`Self::acquire_over_shared`], so two references (this charge's own pin
    /// clone plus the container's) both drop together.
    fn reclaimable_on_drop(
        &self,
        owner_accounted: &Arc<AtomicU64>,
        shared_pin_drops_with_owner: bool,
    ) -> u64 {
        let exclusive = self
            .lease
            .as_ref()
            .filter(|lease| {
                Arc::ptr_eq(&lease.0.accounted, owner_accounted) && Arc::strong_count(&lease.0) == 1
            })
            .map_or(0, SharedBackingLease::bytes);
        let max_shared_refs = if shared_pin_drops_with_owner { 2 } else { 1 };
        let shared = self
            .shared
            .as_ref()
            .filter(|pin| {
                Arc::ptr_eq(&pin.0.0.accounted, owner_accounted)
                    && Arc::strong_count(&pin.0.0) <= max_shared_refs
            })
            .map_or(0, AllocationPin::bytes);
        exclusive.saturating_add(shared)
    }

    /// Charge a value in two parts that live for different lengths of time: a
    /// `shared_bytes` allocation that other holders may keep after the value
    /// drops, and the `exclusive_bytes` only the value holds.
    ///
    /// The result charges the exclusive bytes and the returned pin charges the
    /// shared bytes, as two independent leases: the value's drop releases only
    /// its exclusive bytes, and the shared bytes stay charged until the pin and
    /// every clone of it drop. The caller stores the pin in the allocation it
    /// describes, so the shared bytes live exactly as long as that allocation.
    /// The value's eviction weight is still both parts, because evicting its
    /// entry frees both when the entry is the last holder.
    ///
    /// Both parts are admitted atomically or neither. A refusal evicts nothing
    /// on this pair's behalf. Required-memory settlement can still evict when
    /// required storage has pushed the owner over capacity.
    pub fn acquire_over_shared(
        budget: &RetentionBudget,
        shared_bytes: usize,
        exclusive_bytes: usize,
    ) -> (Self, Option<AllocationPin>) {
        let Some(total) = shared_bytes.checked_add(exclusive_bytes) else {
            return (Self::refused(), None);
        };
        let guard = budget.admission();
        if !budget.reclaim_for(&guard, total as u64) {
            return (Self::refused(), None);
        }
        budget.account(&guard, total as u64);
        let lease = |bytes| {
            SharedBackingLease(Arc::new(SharedBacking {
                accounted: budget.0.accounted.clone(),
                bytes,
                keyed_owner: None,
            }))
        };
        let pin = AllocationPin(lease(shared_bytes as u64));
        let mut charge = Self::from_lease(Some(lease(exclusive_bytes as u64)));
        charge.shared = Some(pin.clone());
        (charge, Some(pin))
    }

    /// Charge `bytes` for state the owner cannot answer correctly without
    /// (an analyzer's active semantic models, say), which no cache may
    /// refuse. Evictable entries are reclaimed first; when the budget still
    /// lacks room it runs over capacity until this value drops, and other
    /// admissions are refused meanwhile.
    pub fn acquire_required(budget: &RetentionBudget, bytes: usize) -> Self {
        Self::from_lease(Some(budget.required_backing(bytes as u64)))
    }
    /// Charge a required allocation together with this charge's own backing.
    /// The control backing is a separate allocation and must not disappear from
    /// accounting when a small provenance payload is the only added storage.
    pub fn acquire_required_with_control(budget: &RetentionBudget, bytes: usize) -> Self {
        Self::acquire_required(budget, Self::with_control_bytes(bytes))
    }

    /// Charge an optional allocation together with this charge's own backing,
    /// or stay uncharged when the budget cannot make room.
    pub fn acquire_with_control(budget: &RetentionBudget, bytes: usize) -> Self {
        Self::acquire(budget, Self::with_control_bytes(bytes))
    }

    /// Charge an optional allocation together with this charge's own backing
    /// only when the owner has headroom for it as is. Unlike
    /// [`Self::acquire_with_control`] this never reclaims, so measurement-only
    /// state cannot evict resident entries to make room for itself. A refusal
    /// turns away no cached answer, so it is not recorded as a resident refusal.
    pub fn acquire_if_fits_with_control(budget: &RetentionBudget, bytes: usize) -> Self {
        Self::from_lease(budget.backing_if_fits(Self::with_control_bytes(bytes) as u64))
    }

    fn with_control_bytes(bytes: usize) -> usize {
        bytes.saturating_add(crate::allocation_size::allocation_size(
            std::mem::size_of::<SharedBacking>() + 2 * std::mem::size_of::<usize>(),
        ))
    }

    /// Control allocation only; the owning value visits its payload separately.
    pub fn retained_control_allocation(&self) -> Option<(usize, usize)> {
        self.lease
            .as_ref()
            .map(SharedBackingLease::retained_control_allocation)
    }

    pub fn is_charged(&self) -> bool {
        self.lease.is_some()
    }
    /// The bytes this charge holds in the budget, without a shared part that
    /// has its own pin.
    pub fn bytes(&self) -> u64 {
        self.lease.as_ref().map_or(0, SharedBackingLease::bytes)
    }
    /// What evicting the owner's entry frees when the entry is its last holder:
    /// its own bytes and the shared part charged by its pin.
    fn eviction_weight_bytes(&self) -> u64 {
        self.bytes()
            .saturating_add(self.shared.as_ref().map_or(0, AllocationPin::bytes))
    }
    fn claim_weight(&self) -> bool {
        self.is_charged()
            && !self.resident_refused
            && self
                .weighed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }
    fn release_weight(&self) {
        self.weighed.store(false, Ordering::Release);
    }
}
/// Holds one allocation's charged bytes in the budget; see
/// [`AllocationCharge::acquire_over_shared`].
#[derive(Clone)]
pub struct AllocationPin(SharedBackingLease);
impl AllocationPin {
    /// The pinned payload bytes.
    pub fn bytes(&self) -> u64 {
        self.0.bytes()
    }
    /// Whether these bytes are charged to `budget`.
    pub fn is_charged_to(&self, budget: &RetentionBudget) -> bool {
        Arc::ptr_eq(&self.0.0.accounted, &budget.0.accounted)
    }
    /// Control allocation only; the pinning owner visits its payload separately.
    pub fn retained_control_allocation(&self) -> (usize, usize) {
        self.0.retained_control_allocation()
    }
}
impl std::fmt::Debug for AllocationPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AllocationPin")
            .field("bytes", &self.0.bytes())
            .finish()
    }
}
impl Default for AllocationCharge {
    fn default() -> Self {
        Self::from_lease(None)
    }
}
impl AllocationCharge {
    /// Register `hook`, pruning hooks whose registrations are gone, so the
    /// list stays bounded by this allocation's current registrations however
    /// often it is invalidated and kept again. Never call it while holding a
    /// region's live map: pruning takes that lock.
    fn on_drop(&self, hook: Box<dyn AllocationDropHook>) {
        let mut hooks = self
            .drop_hooks
            .lock()
            .expect("allocation drop hooks poisoned");
        hooks.retain(|hook| hook.is_current());
        hooks.push(hook);
    }
    fn prune_hooks(&self) {
        self.drop_hooks
            .lock()
            .expect("allocation drop hooks poisoned")
            .retain(|hook| hook.is_current());
    }
}
impl Drop for AllocationCharge {
    fn drop(&mut self) {
        let hooks = std::mem::take(
            self.drop_hooks
                .get_mut()
                .expect("allocation drop hooks poisoned"),
        );
        for hook in hooks {
            hook.forget();
        }
    }
}
impl Clone for AllocationCharge {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl PartialEq for AllocationCharge {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for AllocationCharge {}
impl Hash for AllocationCharge {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}
impl std::fmt::Debug for AllocationCharge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.lease {
            Some(lease) => write!(f, "AllocationCharge({} bytes)", lease.bytes()),
            None => f.write_str("AllocationCharge(uncharged)"),
        }
    }
}
/// Attach a charge when an already shared value first enters a retention budget.
#[derive(Debug, Default)]
pub struct LazyRetentionCharge(OnceLock<(u64, AllocationCharge)>);

impl LazyRetentionCharge {
    pub fn ensure_charged(
        &self,
        owner_id: u64,
        acquire: impl FnOnce() -> AllocationCharge,
    ) -> bool {
        if self.0.get().is_some() {
            return self.is_charged_for(owner_id);
        }
        let charge = acquire();
        if !charge.is_charged() {
            return false;
        }
        // If another caller installed a charge first, drop this one's lease.
        drop(self.0.set((owner_id, charge)));
        self.is_charged_for(owner_id)
    }

    pub fn allocation_charge(&self) -> &AllocationCharge {
        static UNCHARGED: LazyLock<AllocationCharge> = LazyLock::new(AllocationCharge::default);
        self.0.get().map_or(&UNCHARGED, |(_, charge)| charge)
    }

    pub fn is_charged_for(&self, owner_id: u64) -> bool {
        self.0
            .get()
            .is_some_and(|(id, charge)| *id == owner_id && charge.is_charged())
    }
}

impl Clone for LazyRetentionCharge {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for LazyRetentionCharge {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for LazyRetentionCharge {}

impl Hash for LazyRetentionCharge {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}

/// A value that owns the charge for its own allocation.
pub trait SelfCharged {
    fn allocation_charge(&self) -> &AllocationCharge;
    /// Whether dropping this allocation also drops the shared container holding
    /// the [`AllocationPin`] returned by [`AllocationCharge::acquire_over_shared`].
    /// Defaults to `false` (fail-closed: assumes another holder keeps the
    /// shared container alive).
    #[doc(hidden)]
    fn shared_pin_drops_with_owner(&self) -> bool {
        false
    }
}
/// A value that owns its retention charge, for a type that cannot hold an
/// [`AllocationCharge`] field itself (a foreign collection, or a core type
/// built in many places). Share it as `Arc<Accounted<T>>`; it derefs to `T`.
pub struct Accounted<T> {
    value: T,
    charge: AllocationCharge,
}
impl<T: RetainedBytes> Accounted<T> {
    /// Keep required work charged until the value drops, even over capacity.
    /// Optional cache admission may refuse it, but in-flight work cannot go unaccounted.
    pub fn charged_required(budget: &RetentionBudget, value: T) -> Self {
        let charge = AllocationCharge::acquire_required(budget, value.retained_bytes());
        Self { value, charge }
    }

    /// Charge the value's estimated bytes to `budget`. The result is uncharged,
    /// and so request-only, when the budget cannot make room.
    pub fn charged(budget: &RetentionBudget, value: T) -> Self {
        let charge = AllocationCharge::acquire(budget, value.retained_bytes());
        Self { value, charge }
    }
}
impl<T> Accounted<T> {
    /// Charge a value using an existing cache weight when the value does not
    /// implement `RetainedBytes` itself.
    pub fn charged_with_bytes(budget: &RetentionBudget, value: T, bytes: usize) -> Self {
        Self {
            value,
            charge: AllocationCharge::acquire(budget, bytes),
        }
    }
    /// Account for an active owner's value, retaining refusal provenance.
    pub fn owner_accounted_with_bytes(budget: &RetentionBudget, value: T, bytes: usize) -> Self {
        Self {
            value,
            charge: AllocationCharge::acquire_owner_accounted(budget, bytes),
        }
    }
    /// Charge required state using an existing byte estimate, even over capacity.
    pub fn charged_required_with_bytes(budget: &RetentionBudget, value: T, bytes: usize) -> Self {
        Self {
            value,
            charge: AllocationCharge::acquire_required_with_control(budget, bytes),
        }
    }
    /// A value for one request, with no charge; no region keeps it.
    pub fn uncharged(value: T) -> Self {
        Self {
            value,
            charge: AllocationCharge::default(),
        }
    }
    pub fn into_inner(self) -> T {
        self.value
    }
}
impl<T> SelfCharged for Accounted<T> {
    fn allocation_charge(&self) -> &AllocationCharge {
        &self.charge
    }
}
impl<T> Deref for Accounted<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}
impl<T: std::fmt::Debug> std::fmt::Debug for Accounted<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.value.fmt(f)
    }
}
impl<T: PartialEq> PartialEq for Accounted<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}
impl<T: Eq> Eq for Accounted<T> {}

/// A region value for a shared allocation. Its own charge covers only the
/// pointer: the allocation's bytes are charged by the `AllocationCharge` it
/// owns, for as long as any clone of the `Arc` lives. An uncharged allocation
/// weighs more than any budget, so a region always refuses it and it stays
/// request-only, for example as the value a single flight hands its waiters.
pub struct SharedAllocation<T: SelfCharged> {
    value: Arc<T>,
    /// This entry carries the allocation's bytes in its eviction weight.
    weighs_allocation: bool,
}
impl<T: SelfCharged> SharedAllocation<T> {
    pub fn new(value: Arc<T>) -> Self {
        let weighs_allocation = value.allocation_charge().claim_weight();
        Self {
            value,
            weighs_allocation,
        }
    }
    // Wrappers exposing a bare Arc must hold exactly one strong reference per
    // resident and release a successful weight claim when the wrapper drops.
    #[doc(hidden)]
    pub fn claim_weight_for(value: &T) -> bool {
        value.allocation_charge().claim_weight()
    }

    #[doc(hidden)]
    pub fn release_weight_for(value: &T) {
        value.allocation_charge().release_weight();
    }

    #[doc(hidden)]
    pub fn eviction_weight_bytes_for(value: &T) -> usize {
        usize::try_from(value.allocation_charge().eviction_weight_bytes()).unwrap_or(usize::MAX)
    }

    /// Wrappers with independently reclaimable bytes pass zero for entry_charge
    /// and backing to isolate the shared payload, then always add their own
    /// entry_charge + backing, even when another holder pins the payload.
    #[doc(hidden)]
    pub fn reclaimable_bytes_for_arc(
        value: &Arc<T>,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<AtomicU64>,
    ) -> Option<(u64, bool)> {
        let charge = value.allocation_charge();
        let base = entry_charge.saturating_add(backing);
        if !charge.is_charged_to(owner_accounted) {
            // The shared payload is charged to another budget, so evicting this
            // wrapper frees only this budget's entry charge and backing.
            return Some((base, false));
        }
        let strong = Arc::strong_count(value);
        let resident_refs =
            usize::try_from(charge.resident_refs.load(Ordering::Acquire)).unwrap_or(usize::MAX);
        // Every resident entry in this budget holds one strong reference, so a
        // pin is any holder outside this budget's resident set. `resident_refs`
        // is stationary under this budget's admission lock.
        debug_assert!(
            strong >= resident_refs,
            "shared allocation has {strong} strong holders for {resident_refs} resident entries"
        );
        if strong > resident_refs {
            // An external holder pins the allocation, whatever its eviction
            // weight says.
            return Some((0, resident_refs > 1));
        }
        let reclaimable = if already_selected_shared.saturating_add(1) >= strong {
            // Last unpinned copy (sole owner, or final resident copy selected
            // in this pass): evicting it drops the allocation and frees
            // everything the charge still holds in this budget.
            base.saturating_add(
                charge.reclaimable_on_drop(owner_accounted, value.shared_pin_drops_with_owner()),
            )
        } else {
            // Cached in several regions with no external holder: this entry
            // frees its own charge, and the payload frees with the last copy.
            base
        };
        Some((reclaimable, strong > 1))
    }

    /// For a cache that requires every entry to weigh its full allocation.
    /// A concurrent insertion holding the weight claim already owns publication.
    pub fn try_new_weighing(value: Arc<T>) -> Option<Self> {
        let allocation = Self::new(value);
        allocation.weighs_allocation.then_some(allocation)
    }

    pub fn arc(&self) -> &Arc<T> {
        &self.value
    }
}
/// A region value that wraps a self-charged shared allocation. A region that
/// keeps one with [`BudgetRegion::insert_shared`] can rebuild it from the
/// allocation after the entry was evicted, as long as any holder still keeps
/// the allocation alive, instead of making the caller build a second copy.
pub trait SharedValue: Sized + Send + Sync + 'static {
    type Shared: SelfCharged + Send + Sync + 'static;
    fn shared(&self) -> &Arc<Self::Shared>;
    fn rewrap(shared: Arc<Self::Shared>) -> Self;
}
impl<T: SelfCharged + Send + Sync + 'static> SharedValue for SharedAllocation<T> {
    type Shared = T;
    fn shared(&self) -> &Arc<T> {
        &self.value
    }
    fn rewrap(shared: Arc<T>) -> Self {
        Self::new(shared)
    }
}
impl<T: SelfCharged> Drop for SharedAllocation<T> {
    fn drop(&mut self) {
        if self.weighs_allocation {
            Self::release_weight_for(&self.value);
        }
    }
}
impl<T: SelfCharged> Deref for SharedAllocation<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}
impl<T: SelfCharged> RetainedBytes for SharedAllocation<T> {
    fn retained_bytes(&self) -> usize {
        if self.value.allocation_charge().is_charged()
            && !self.value.allocation_charge().resident_refused()
        {
            std::mem::size_of::<Self>()
        } else {
            usize::MAX
        }
    }
    // Evicting the entry frees the allocation when the region holds its last
    // reference, so eviction weighs the allocation even though the entry's
    // own charge is only the pointer, and reclaim counts the bytes as
    // reclaimable instead of pinned. Only one entry weighs a given allocation,
    // so sharing it between entries does not count it twice; the others weigh
    // only their pointer, which errs toward refusing admission.
    fn eviction_bytes(&self) -> usize {
        let allocation = if self.weighs_allocation {
            Self::eviction_weight_bytes_for(&self.value)
        } else {
            0
        };
        self.retained_bytes().saturating_add(allocation)
    }
    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<AtomicU64>,
    ) -> Option<(u64, bool)> {
        Self::reclaimable_bytes_for_arc(
            &self.value,
            entry_charge,
            backing,
            already_selected_shared,
            owner_accounted,
        )
    }
    fn residency_charge(&self) -> Option<&AllocationCharge> {
        Some(self.value.allocation_charge())
    }
}
struct Live<V> {
    id: u64,
    value: Weak<Charged<V>>,
    /// For a value kept with insert_shared: how to re-admit it from its
    /// shared allocation after the entry was evicted.
    revive: Option<Revivable<V>>,
}
struct Revivable<V> {
    /// Rebuilds the region value from the shared allocation while a holder
    /// keeps it. Reclaim can release admission to destroy evictions; publication
    /// rechecks the captured live entry after reclaim to fence invalidation
    /// and replacement while the lock was released.
    rewrap: Rewrap<V>,
    /// Identifies this registration across revivals: a revival re-admits the
    /// value under the same registration, so the allocation keeps one drop
    /// hook and one registration charge however often it is revived.
    registration: u64,
    /// The shared allocation, to prune its drop hook once this registration
    /// is invalidated or replaced.
    allocation: Weak<dyn SelfCharged + Send + Sync>,
    /// The allocation's identity for the revival census.
    #[cfg(any(test, feature = "test-support"))]
    identity: Weak<dyn Any + Send + Sync>,
}
type Rewrap<V> = Arc<dyn Fn() -> Option<V> + Send + Sync>;
impl<V> Clone for Revivable<V> {
    fn clone(&self) -> Self {
        Self {
            rewrap: self.rewrap.clone(),
            registration: self.registration,
            allocation: self.allocation.clone(),
            #[cfg(any(test, feature = "test-support"))]
            identity: self.identity.clone(),
        }
    }
}
impl<V> Revivable<V> {
    /// Drop the allocation's hook for a registration that is no longer
    /// current, releasing its charge. Call it without holding the live map.
    fn prune(&self) {
        if let Some(allocation) = self.allocation.upgrade() {
            allocation.allocation_charge().prune_hooks();
        }
    }
}
// Region bookkeeping is charged per remaining entry. Release unused buckets
// geometrically so a formerly large region cannot keep peak capacity after
// its charges are released, while a run of evictions performs amortized work.
fn shrink_region_index<K: Eq + Hash, V>(index: &mut HashMap<K, V>) {
    if index.len() <= index.capacity() / 4 {
        index.shrink_to_fit();
    }
}

/// Forgets one revivable registration when its shared allocation drops. It
/// owns the registration's charge (key bytes plus the entry overhead): the
/// registration outlives its entry's charge while the allocation is held,
/// so the budget bounds how many registrations can wait for revival.
struct RevivalRegistration<K, V> {
    live: Weak<Mutex<HashMap<Arc<K>, Live<V>>>>,
    /// The live map's own key allocation, shared rather than copied, so the
    /// registration charge covers the only copy.
    key: Arc<K>,
    registration: u64,
    _charge: SharedBackingLease,
}
impl<K, V> RevivalRegistration<K, V>
where
    K: Eq + Hash,
{
    fn current_in(&self, live: &HashMap<Arc<K>, Live<V>>) -> bool {
        live.get(&self.key).is_some_and(|entry| {
            entry
                .revive
                .as_ref()
                .is_some_and(|revive| revive.registration == self.registration)
        })
    }
}
impl<K, V> AllocationDropHook for RevivalRegistration<K, V>
where
    K: Eq + Hash + Send + Sync,
    V: Send + Sync,
{
    fn is_current(&self) -> bool {
        self.live
            .upgrade()
            .is_some_and(|live| self.current_in(&live.lock().expect("region live map poisoned")))
    }
    fn forget(&self) {
        if let Some(live) = self.live.upgrade() {
            let mut live = live.lock().expect("region live map poisoned");
            if self.current_in(&live) {
                live.remove(&self.key);
                shrink_region_index(&mut live);
            }
        }
    }
}
/// Test-only account of successful revivals: `operations` counts every
/// revival, `distinct_values` counts exact `(key, allocation)` pairs, so
/// reviving the same allocation again changes only `operations`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevivalCensus {
    pub operations: u64,
    pub distinct_values: u64,
}
#[cfg(any(test, feature = "test-support"))]
struct RevivalTracker<K> {
    census: RevivalCensus,
    /// Weak identities keep a revived allocation's address from being reused
    /// by another allocation while the census remembers it.
    seen: HashMap<K, Vec<Weak<dyn Any + Send + Sync>>>,
}
struct RegionInner<K, V> {
    budget: RetentionBudget,
    name: &'static str,
    namespace: u64,
    entry_cap: Option<usize>,
    byte_cap: Option<u64>,
    cap: Option<Arc<Mutex<CapLru>>>,
    // The live map and each entry's drop cleanup share one allocation of
    // the key, so the key's charge covers the only copy.
    live: Arc<Mutex<HashMap<Arc<K>, Live<V>>>>,
    tracked: Arc<Mutex<HashMap<u64, Weak<Charged<V>>>>>,
    accounted: Arc<AtomicU64>,
    peak_accounted: AtomicU64,
    evictions: Arc<AtomicU64>,
    refused: AtomicU64,
    full_builds: AtomicU64,
    backing_refusals: AtomicU64,
    backing_refused_bytes: AtomicU64,
    revivals: AtomicU64,
    #[cfg(any(test, feature = "test-support"))]
    revival_tracker: Mutex<RevivalTracker<K>>,
}
impl<K, V> RegionInner<K, V> {
    /// Make room for a candidate before reclaiming from the owner. Remove each
    /// victim outside the cap lock because removal takes it again.
    fn evict_for_byte_cap(
        &self,
        admission: &Admission<'_>,
        charge: u64,
        replacing: Option<u64>,
    ) -> bool {
        let lru = self.cap.as_ref().expect("byte-capped region has an LRU");
        let mut evicted = false;
        loop {
            let oldest = {
                let mut lru = lru.lock().expect("region cap poisoned");
                if lru.fits_bytes(charge, replacing) {
                    return evicted;
                }
                lru.pop_oldest(None, replacing)
            };
            // A per-region cap eviction is not a global size eviction: it
            // increments no eviction counter and runs no `on_evict` callback.
            self.budget.remove_resident(admission, oldest, false);
            evicted = true;
        }
    }

    /// Join the caps before publication. Keep the replaced member resident
    /// until the live map points to the new admission.
    fn admit_cap(
        &self,
        admission: &Admission<'_>,
        id: u64,
        charge: u64,
        replacing: Option<u64>,
    ) -> Option<CapMembership> {
        let lru = self.cap.as_ref()?;
        let generation = lru.lock().expect("region cap poisoned").admit(id, charge);
        loop {
            let oldest = {
                let mut lru = lru.lock().expect("region cap poisoned");
                if lru.fits_entries(replacing) && lru.fits_bytes(0, replacing) {
                    break;
                }
                lru.pop_oldest(Some(id), replacing)
            };
            // The check is defensive: cap members are resident because
            // removal happens under admission and settles before this
            // decision. A member removed without the cap hearing about it
            // would be skipped, not counted.
            let resident = admission.table().entries.contains_key(&oldest);
            #[cfg(test)]
            tests::count_lookup();
            if resident {
                self.budget.remove_resident(admission, oldest, false);
            }
        }
        Some(CapMembership {
            lru: Arc::downgrade(lru),
            generation,
        })
    }
    /// Record a use of the resident admission `value` of `id` in the cap
    /// LRU. Returns false when the region has a cap and that admission is not a
    /// member, for example because an admission has already chosen to evict
    /// it, or the ID has since been revived under a new admission.
    fn touch_cap(&self, id: u64, value: &Charged<V>) -> bool {
        self.cap.as_ref().is_none_or(|lru| {
            let generation = value.cap_generation.load(Ordering::Acquire);
            lru.lock()
                .expect("region cap poisoned")
                .touch(id, generation)
        })
    }
}
impl<K, V> Drop for RegionInner<K, V> {
    /// A dropped region can revive nothing: release the drop hooks, and their
    /// registration charges, that held allocations still carry for it, and
    /// drop the region's resident entries. Without the latter, their charges
    /// stay in the owner's global resident set after the region (and the cache
    /// that owned it) is gone, overstating `accounted_bytes` until capacity
    /// pressure happens to reclaim them (#17085).
    fn drop(&mut self) {
        self.budget
            .0
            .regions
            .lock()
            .expect("region registry poisoned")
            .remove(&self.namespace);
        let entries = std::mem::take(&mut *self.live.lock().expect("region live map poisoned"));
        if entries.is_empty() {
            return;
        }
        let guard = self.budget.admission();
        let mut revives = Vec::new();
        for entry in entries.into_values() {
            self.budget.remove_resident(&guard, entry.id, false);
            if let Some(revive) = entry.revive {
                revives.push(revive);
            }
        }
        // Settle the deferred drops while this region's budget is still alive,
        // then forget the registrations outside admission.
        drop(guard);
        for revive in revives {
            revive.prune();
        }
    }
}
/// A typed, cache-instance-scoped view of the process budget.
pub struct BudgetRegion<K, V> {
    inner: Arc<RegionInner<K, V>>,
}
impl<K, V> Clone for BudgetRegion<K, V> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}
impl<K, V> BudgetRegion<K, V> {
    pub(crate) fn owner(&self) -> &RetentionBudget {
        &self.inner.budget
    }
    /// The retention owner that charges this region.
    pub fn retention_budget(&self) -> &RetentionBudget {
        &self.inner.budget
    }
    pub fn budget_owner_id(&self) -> u64 {
        self.inner.budget.owner_id()
    }

    /// Maximum weight of this region's resident entries, when configured.
    pub fn byte_cap(&self) -> Option<u64> {
        self.inner.byte_cap
    }

    /// A handle that does not keep the region, or the budget behind it, alive.
    ///
    /// Every region holds its budget, and the budget's cache holds the values
    /// of all its regions. A strong region clone held by something that
    /// outlives the region's owner (a project's read recorder, for example)
    /// therefore retains every value the budget caches.
    pub fn downgrade(&self) -> WeakBudgetRegion<K, V> {
        WeakBudgetRegion {
            inner: Arc::downgrade(&self.inner),
        }
    }
}
/// See [`BudgetRegion::downgrade`].
pub struct WeakBudgetRegion<K, V> {
    inner: std::sync::Weak<RegionInner<K, V>>,
}
impl<K, V> WeakBudgetRegion<K, V> {
    pub fn upgrade(&self) -> Option<BudgetRegion<K, V>> {
        self.inner.upgrade().map(|inner| BudgetRegion { inner })
    }
}
pub struct Charged<V> {
    value: V,
    charge: AtomicU64,
    /// Packed `STATE_RESIDENT | STATE_EVICTING | external_retained_count`.
    /// Nonzero external count means a caller pins the entry, so reclaim must
    /// not evict it: this is the pin signal, never the wrapper's `Arc` strong
    /// count, which readers and snapshots transiently raise.
    state: AtomicU64,
    /// Set when a lineage retires this entry while a caller still holds it:
    /// the final drop then reports the entry's bytes into the retired
    /// generation the entry belonged to.
    retired_counter: Mutex<Option<(&'static str, Arc<AtomicU64>)>>,
    weight: u32,
    /// Last use tick, recorded by reads only. Snapshots never write it.
    last_used: AtomicU64,
    /// The capped region's membership generation, so a read can touch the
    /// region cap without consulting the global resident table.
    cap_generation: AtomicU64,
    on_drop: Option<Box<dyn Fn() + Send + Sync>>,
    on_evict: Option<Arc<dyn Fn() + Send + Sync>>,
    _backing: Option<SharedBackingLease>,
    _release: ChargeRelease,
}
impl<V> Charged<V> {
    fn is_resident(&self) -> bool {
        (self.state.load(Ordering::Acquire) & STATE_RESIDENT) != 0
    }
}
impl<V> Charged<V>
where
    V: Send + Sync + RetainedBytes + 'static,
{
    fn reclaimable_bytes_inner(
        &self,
        selected_shared: &HashMap<usize, usize>,
        owner_accounted: &Arc<AtomicU64>,
    ) -> (u64, Option<usize>) {
        let charge = self.charge.load(Ordering::Acquire);
        let backing = self
            ._backing
            .as_ref()
            .filter(|backing| {
                Arc::ptr_eq(&backing.0.accounted, owner_accounted)
                    && Arc::strong_count(&backing.0) == 1
            })
            .map_or(0, SharedBackingLease::bytes);
        let shared_key = self
            .value
            .residency_charge()
            .map(|c| std::ptr::from_ref(c) as usize);
        let already_selected = shared_key
            .and_then(|key| selected_shared.get(&key).copied())
            .unwrap_or(0);
        match self.value.reclaimable_bytes_as_resident(
            charge,
            backing,
            already_selected,
            owner_accounted,
        ) {
            Some((reclaimable, multi_shared)) => {
                (reclaimable, multi_shared.then_some(shared_key).flatten())
            }
            None => (charge.saturating_add(backing), None),
        }
    }
}
impl<V> ResidentEntry for Charged<V>
where
    V: Send + Sync + RetainedBytes + 'static,
{
    fn reclaimable_bytes_peek(&self, owner_accounted: &Arc<AtomicU64>) -> u64 {
        if (self.state.load(Ordering::Acquire) & STATE_EXTERNAL_MASK) > 0 {
            return 0;
        }
        let empty = HashMap::default();
        self.reclaimable_bytes_inner(&empty, owner_accounted).0
    }
    fn try_select_for_pass(
        &self,
        selected_shared: &HashMap<usize, usize>,
        owner_accounted: &Arc<AtomicU64>,
    ) -> (u64, Option<usize>) {
        if self
            .state
            .compare_exchange(
                STATE_RESIDENT,
                STATE_RESIDENT | STATE_EVICTING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return (0, None);
        }
        let (reclaimable, shared_key) =
            self.reclaimable_bytes_inner(selected_shared, owner_accounted);
        if reclaimable == 0 {
            self.cancel_eviction();
            return (0, None);
        }
        (reclaimable, shared_key)
    }
    fn cancel_eviction(&self) {
        self.state.fetch_and(!STATE_EVICTING, Ordering::Release);
    }
    fn last_used(&self) -> u64 {
        self.last_used.load(Ordering::Relaxed)
    }
    fn cap_generation(&self) -> u64 {
        self.cap_generation.load(Ordering::Acquire)
    }
    fn mark_resident(&self) {
        self.state.fetch_or(STATE_RESIDENT, Ordering::AcqRel);
    }
    fn clear_resident(&self) {
        self.state
            .fetch_and(!(STATE_RESIDENT | STATE_EVICTING), Ordering::AcqRel);
    }
    fn register_resident(&self, _table: &GlobalResidentTable, owner_accounted: &Arc<AtomicU64>) {
        if let Some(charge) = self.value.residency_charge()
            && charge.is_charged_to(owner_accounted)
        {
            charge.resident_refs.fetch_add(1, Ordering::AcqRel);
        }
    }
    fn unregister_resident(&self, _table: &GlobalResidentTable, owner_accounted: &Arc<AtomicU64>) {
        if let Some(charge) = self.value.residency_charge()
            && charge.is_charged_to(owner_accounted)
        {
            let previous = charge.resident_refs.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(previous > 0, "resident allocation reference underflow");
        }
    }
    fn on_evict(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.on_evict.clone()
    }
}
struct ChargeRelease {
    accounted: Arc<AtomicU64>,
    region_accounted: Arc<AtomicU64>,
    charge: u64,
}
impl Drop for ChargeRelease {
    fn drop(&mut self) {
        self.region_accounted
            .fetch_sub(self.charge, Ordering::AcqRel);
        self.accounted.fetch_sub(self.charge, Ordering::AcqRel);
    }
}
impl<V> Drop for Charged<V> {
    fn drop(&mut self) {
        if let Some((name, counter)) = self
            .retired_counter
            .get_mut()
            .expect("retirement counter poisoned")
        {
            let bytes = self.charge.load(Ordering::Acquire);
            let total = counter
                .fetch_add(bytes, Ordering::Relaxed)
                .saturating_add(bytes);
            crate::profiling::note_with(|| {
                format!(
                    "generation_cache_reclaimed region={name} entry_bytes={bytes} total_entry_bytes={total}"
                )
            });
        }
        if let Some(cleanup) = self.on_drop.take() {
            cleanup();
        }
    }
}
/// A charged allocation whose final drop releases its charge and its live
/// registration. Values embedded inside it must themselves be retained
/// handles, or be included in this allocation's byte charge.
pub struct Retained<V>(Arc<Charged<V>>);
impl<V> Clone for Retained<V> {
    fn clone(&self) -> Self {
        Self::from_arc(self.0.clone())
    }
}
impl<V> Drop for Retained<V> {
    fn drop(&mut self) {
        let previous = self.0.state.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(
            (previous & STATE_EXTERNAL_MASK) > 0,
            "retained handle count underflow"
        );
    }
}
impl<V> Deref for Retained<V> {
    type Target = V;
    fn deref(&self) -> &V {
        &self.0.value
    }
}
impl<V> AsRef<V> for Retained<V> {
    fn as_ref(&self) -> &V {
        self
    }
}
impl<V> Retained<V> {
    fn from_arc(value: Arc<Charged<V>>) -> Self {
        let previous = value.state.fetch_add(1, Ordering::AcqRel);
        debug_assert!(
            (previous & STATE_EXTERNAL_MASK) < STATE_EXTERNAL_MASK,
            "retained handle count overflow"
        );
        Self(value)
    }
    /// Atomically acquire a `Retained` handle if `value` is resident and not
    /// currently being evicted. If a reclaim pass is deciding this entry's fate
    /// (`STATE_EVICTING`), spin briefly until the pass either commits eviction
    /// (clearing `STATE_RESIDENT`, so this returns `None`) or refuses and
    /// cancels (`STATE_EVICTING` cleared, so this succeeds).
    fn try_acquire_resident(value: Arc<Charged<V>>) -> Option<Self> {
        let mut spins = 0u32;
        let mut state = value.state.load(Ordering::Acquire);
        loop {
            if (state & STATE_RESIDENT) == 0 {
                return None;
            }
            if (state & STATE_EVICTING) != 0 {
                spins += 1;
                if spins < 32 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
                state = value.state.load(Ordering::Acquire);
                continue;
            }
            debug_assert!(
                (state & STATE_EXTERNAL_MASK) < STATE_EXTERNAL_MASK,
                "retained handle count overflow"
            );
            match value.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(value)),
                Err(actual) => state = actual,
            }
        }
    }
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCause {
    RequestOnly,
    NoCapacity,
    EntryCap,
    Oversized,
    WeightOverflow,
    /// The region's owner retired it; nothing is admitted after retirement.
    Closed,
}

/// A complete value for one request, with no cache or live registration.
pub struct RequestOwned<V>(Arc<RequestOwnedInner<V>>);
struct RequestOwnedInner<V> {
    value: V,
    _charge: Option<AllocationCharge>,
}
impl<V> RequestOwned<V> {
    pub fn new(value: V) -> Self {
        Self(Arc::new(RequestOwnedInner {
            value,
            _charge: None,
        }))
    }
    fn charged(value: V, budget: &RetentionBudget) -> Self
    where
        V: RetainedBytes,
    {
        let control = crate::allocation_size::allocation_size(
            std::mem::size_of::<RequestOwnedInner<V>>() + 2 * std::mem::size_of::<usize>(),
        )
        .saturating_sub(std::mem::size_of::<V>());
        let charge = AllocationCharge::acquire_required_with_control(
            budget,
            value.retained_bytes().saturating_add(control),
        );
        Self(Arc::new(RequestOwnedInner {
            value,
            _charge: Some(charge),
        }))
    }
}
impl<V> Clone for RequestOwned<V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<V> Deref for RequestOwned<V> {
    type Target = V;
    fn deref(&self) -> &V {
        &self.0.value
    }
}
impl<V> AsRef<V> for RequestOwned<V> {
    fn as_ref(&self) -> &V {
        self
    }
}

/// An explicit retained or request-only result of an admission attempt.
pub enum BudgetedValue<V> {
    Retained(Retained<V>),
    RequestOwned {
        value: RequestOwned<V>,
        cause: RefusalCause,
    },
}
impl<V> BudgetedValue<V> {
    /// A value computed for one request where no cache applies.
    pub fn request_only(value: V) -> Self {
        Self::RequestOwned {
            value: RequestOwned::new(value),
            cause: RefusalCause::RequestOnly,
        }
    }
    /// Keep a request-only value charged until its final holder drops.
    pub fn request_only_charged(value: V, budget: &RetentionBudget) -> Self
    where
        V: RetainedBytes,
    {
        Self::RequestOwned {
            value: RequestOwned::charged(value, budget),
            cause: RefusalCause::RequestOnly,
        }
    }
}
impl<V> Clone for BudgetedValue<V> {
    fn clone(&self) -> Self {
        match self {
            Self::Retained(value) => Self::Retained(value.clone()),
            Self::RequestOwned { value, cause } => Self::RequestOwned {
                value: value.clone(),
                cause: *cause,
            },
        }
    }
}
impl<V> Deref for BudgetedValue<V> {
    type Target = V;
    fn deref(&self) -> &V {
        match self {
            Self::Retained(value) => value,
            Self::RequestOwned { value, .. } => value,
        }
    }
}

/// A settled observation of one owner. IDs are process-local diagnostics,
/// never cache identities. Required state can exceed `capacity_bytes`.
#[derive(Debug, Clone)]
pub struct RetentionSnapshot {
    pub owner_id: u64,
    pub sample_sequence: u64,
    pub capacity_bytes: u64,
    pub accounted_bytes: u64,
    pub process_required_owner_id: u64,
    pub process_required_bytes: u64,
    pub occupied_bytes: u64,
    pub regions: Vec<RetentionRegionSnapshot>,
}

#[derive(Debug, Clone)]
pub struct RetentionRegionSnapshot {
    pub name: &'static str,
    pub namespace: u64,
    pub stats: RegionStats,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RegionStats {
    pub entries: usize,
    pub accounted_bytes: u64,
    pub deferred_bytes: u64,
    pub evictions: u64,
    pub refused_admissions: u64,
    pub full_builds: u64,
    pub backing_refusals: u64,
    pub backing_refused_bytes: u64,
    /// Shared allocations re-admitted after their entry was evicted.
    pub revivals: u64,
}
impl<K, V> BudgetRegion<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    pub fn name(&self) -> &'static str {
        self.inner.name
    }
    pub fn namespace(&self) -> u64 {
        self.inner.namespace
    }
    /// Record a completed fill submitted for retention.
    pub fn record_full_build(&self) {
        self.inner.full_builds.fetch_add(1, Ordering::Relaxed);
    }

    /// Return the number of completed fills submitted for retention.
    pub fn full_builds(&self) -> u64 {
        self.inner.full_builds.load(Ordering::Relaxed)
    }

    /// Count a refused backing allocation that prevented region admission.
    pub fn record_backing_refusal(&self, bytes: u64) {
        self.inner.refused.fetch_add(1, Ordering::Relaxed);
        self.inner.backing_refusals.fetch_add(1, Ordering::Relaxed);
        self.inner
            .backing_refused_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }
    pub fn get(&self, key: &K) -> Option<Retained<V>> {
        self.get_with(key, |_| true)
    }

    /// Check and update a stored key while holding the region's live-map lock.
    /// The callback must not call back into this region or its budget.
    pub(crate) fn get_with(
        &self,
        key: &K,
        mut accept: impl FnMut(&K) -> bool,
    ) -> Option<Retained<V>> {
        // At most one retry, so a get under sustained replacement of its key
        // still ends; the caller recovers from a miss as from any other.
        let mut lost = None;
        for _ in 0..2 {
            let (id, weak) = {
                let live = self.inner.live.lock().expect("region live map poisoned");
                let (stored_key, entry) = live.get_key_value(key)?;
                if !accept(stored_key) {
                    return None;
                }
                (entry.id, entry.value.clone())
            };
            if lost == Some(id) {
                return None;
            }
            let value = weak.upgrade()?;
            #[cfg(test)]
            tests::count_lookup();
            // Residency and external handle count live in one atomic word, so a
            // hit atomically publishes its pin while confirming residency and
            // cannot race an eviction pass that already claimed this victim.
            let retained = Retained::try_acquire_resident(value)?;
            retained
                .0
                .last_used
                .store(self.inner.budget.0.next_tick(), Ordering::Relaxed);
            // A hit also needs the entry to be a member of the cap; the touch
            // records the use. A read that loses a race with an admission's
            // choice of victim, or with an invalidation (whose removal leaves
            // the cap synchronously), changes no recency, and a read that wins
            // is the most recent member before any later choice. If the key
            // was republished under a new ID meanwhile, read that one instead.
            if self.inner.touch_cap(id, &retained.0) {
                return Some(retained);
            }
            drop(retained);
            lost = Some(id);
        }
        None
    }
    /// Keys currently registered in this region, for retention assertions.
    #[cfg(any(test, feature = "test-support"))]
    pub fn keys_for_test(&self) -> Vec<K> {
        self.inner
            .live
            .lock()
            .expect("region live map poisoned")
            .keys()
            .map(|key| (**key).clone())
            .collect()
    }

    /// Resident keys and cloned values, read under one live-map lock. A caller
    /// that enumerated keys and then read each value separately could lose an
    /// entry to a concurrent eviction between the two steps; this sees one
    /// consistent resident set, and skips an entry whose value is already gone
    /// (an eviction that removed it retains the live entry only transiently).
    #[cfg(any(test, feature = "test-support"))]
    pub fn entries_for_test(&self) -> Vec<(K, V)>
    where
        V: Clone,
    {
        // Upgrade every resident entry under the lock, then release it before
        // cloning values or dropping the upgraded references. Dropping the last
        // strong reference to an evicted entry runs Charged::drop, which takes
        // this same live-map lock; doing that under the lock would deadlock.
        let upgraded = {
            let live = self.inner.live.lock().expect("region live map poisoned");
            live.iter()
                .filter_map(|(key, entry)| {
                    entry.value.upgrade().map(|value| ((**key).clone(), value))
                })
                .collect::<Vec<_>>()
        };
        upgraded
            .into_iter()
            .map(|(key, value)| (key, value.value.clone()))
            .collect()
    }

    pub fn revive(&self, key: &K) -> Option<Retained<V>> {
        self.revive_with(key, |_| true)
    }

    /// Revive like `revive`; `accept` sees the registered key under the live
    /// lock, as in `get_with`, so a caller can record its use on the
    /// registration that supplies the value.
    pub(crate) fn revive_with(
        &self,
        key: &K,
        mut accept: impl FnMut(&K) -> bool,
    ) -> Option<Retained<V>> {
        let (stored_key, id, weak, revivable) = {
            let live = self.inner.live.lock().expect("region live map poisoned");
            let (stored_key, entry) = live.get_key_value(key)?;
            if !accept(stored_key) {
                return None;
            }
            (
                stored_key.clone(),
                entry.id,
                entry.value.clone(),
                entry.revive.clone(),
            )
        };
        // A cold miss has no registration to admit. For a present key,
        // recheck the captured registration after admission and settlement.
        let budget = &self.inner.budget;
        let guard = budget.admission();
        if !budget.reclaim_for(&guard, 0) {
            return None;
        }
        let still_current = self
            .inner
            .live
            .lock()
            .expect("region live map poisoned")
            .get(key)
            .is_some_and(|entry| entry.id == id && Weak::ptr_eq(&entry.value, &weak));
        if !still_current {
            return None;
        }
        let (revived, was_resident) = match weak.upgrade() {
            Some(value) => {
                let was_resident = value.is_resident();
                if was_resident {
                    value
                        .last_used
                        .store(budget.0.next_tick(), Ordering::Relaxed);
                    // Admission excludes cap evictions, so resident means member.
                    let member = self.inner.touch_cap(id, &value);
                    debug_assert!(member, "resident capped entry {id} is not a member");
                } else {
                    let cap_bytes = u64::from(value.weight);
                    if self.byte_cap().is_some_and(|cap| cap_bytes > cap) {
                        guard.defer(move || drop(value));
                        return None;
                    }
                    let cap = self.inner.admit_cap(&guard, id, cap_bytes, None);
                    value.cap_generation.store(
                        cap.as_ref().map_or(0, |cap| cap.generation),
                        Ordering::Release,
                    );
                    value
                        .last_used
                        .store(budget.0.next_tick(), Ordering::Relaxed);
                    guard.insert_resident(
                        id,
                        value.clone(),
                        value.weight,
                        cap,
                        self.inner.evictions.clone(),
                    );
                }
                (Retained::from_arc(value), was_resident)
            }
            // The entry is gone but its shared allocation may still be held.
            None => {
                let revivable = revivable.clone()?;
                let value = (revivable.rewrap)()?;
                // Re-admit under the map's own key allocation, which the
                // registration's charge and drop hook already cover.
                match self.admit(&guard, stored_key, value, None, Some(revivable), None) {
                    Ok((retained, _)) => (retained, false),
                    Err((value, _)) => {
                        guard.defer(move || drop(value));
                        return None;
                    }
                }
            }
        };
        // Final admission cleanup can run more callbacks than pre-publication
        // reclaim. Validate the published wrapper only after those callbacks.
        drop(guard);
        let still_current = self
            .inner
            .live
            .lock()
            .expect("region live map poisoned")
            .get(key)
            .is_some_and(|entry| {
                Weak::ptr_eq(&entry.value, &Arc::downgrade(&revived.0)) && revived.0.is_resident()
            });
        if !still_current {
            return None;
        }
        if was_resident {
            return Some(revived);
        }
        self.inner.revivals.fetch_add(1, Ordering::Relaxed);
        #[cfg(any(test, feature = "test-support"))]
        {
            let identity: Weak<dyn Any + Send + Sync> = match &revivable {
                Some(revivable) => revivable.identity.clone(),
                None => {
                    let charged: Arc<dyn Any + Send + Sync> = revived.0.clone();
                    Arc::downgrade(&charged)
                }
            };
            let mut tracker = self
                .inner
                .revival_tracker
                .lock()
                .expect("region revival tracker poisoned");
            tracker.census.operations += 1;
            let seen = tracker.seen.entry(key.clone()).or_default();
            if !seen.iter().any(|known| Weak::ptr_eq(known, &identity)) {
                seen.push(identity);
                tracker.census.distinct_values += 1;
            }
        }
        Some(revived)
    }
    /// Fund a shared payload after making room in this region's byte cap.
    pub fn acquire_shared_charge_for_key(&self, key: &K, payload_bytes: usize) -> AllocationCharge {
        let entry_bytes = (K::retained_bytes(key) as u64)
            .saturating_add(std::mem::size_of::<V>() as u64)
            .saturating_add(ENTRY_OVERHEAD_BYTES as u64);
        let cap_bytes = entry_bytes.saturating_add(payload_bytes as u64);
        if self.byte_cap().is_some_and(|cap| cap_bytes > cap) {
            return AllocationCharge::default();
        }

        let budget = &self.inner.budget;
        let admission = budget.admission();
        budget.reclaim_required(&admission, 0);
        if self.byte_cap().is_some() {
            loop {
                let replacing = self
                    .inner
                    .live
                    .lock()
                    .expect("region live map poisoned")
                    .get(key)
                    .map(|entry| entry.id);
                if !self
                    .inner
                    .evict_for_byte_cap(&admission, cap_bytes, replacing)
                {
                    break;
                }
                admission.settle();
            }
        }
        AllocationCharge::from_lease(budget.shared_backing_locked(&admission, payload_bytes as u64))
    }

    pub fn insert(&self, key: K, value: V) -> BudgetedValue<V> {
        self.insert_with_backing(key, value, None)
    }
    /// Keep a shared-allocation value so that it stays revivable: after its
    /// entry is evicted, `revive` rebuilds and re-admits it from the shared
    /// allocation for as long as any holder keeps that allocation alive. The
    /// registration is forgotten when the allocation drops.
    pub fn insert_shared(&self, key: K, value: V) -> BudgetedValue<V>
    where
        V: SharedValue,
    {
        let guard = self.inner.budget.admission();
        match self.admit_shared(&guard, key, value) {
            Ok(retained) => BudgetedValue::Retained(retained),
            Err((value, cause)) => Self::refused(value, cause),
        }
    }
    fn admit_shared(
        &self,
        admission: &Admission<'_>,
        key: K,
        value: V,
    ) -> Result<Retained<V>, (V, RefusalCause)>
    where
        V: SharedValue,
    {
        let registration_bytes =
            (key.retained_bytes() as u64).saturating_add(ENTRY_OVERHEAD_BYTES as u64);
        let Some(registration_charge) = self
            .inner
            .budget
            .shared_backing_locked(admission, registration_bytes)
        else {
            // No room for the registration: keep the value without revival.
            return self
                .admit(admission, Arc::new(key), value, None, None, None)
                .map(|(retained, _)| retained);
        };
        let held = value.shared().clone();
        let shared = Arc::downgrade(&held);
        let registration = self.inner.budget.0.next_id();
        let allocation: Arc<dyn SelfCharged + Send + Sync> = held.clone();
        let revivable = Revivable {
            rewrap: Arc::new(move || shared.upgrade().map(V::rewrap)),
            registration,
            allocation: Arc::downgrade(&allocation),
            #[cfg(any(test, feature = "test-support"))]
            identity: {
                let erased: Arc<dyn Any + Send + Sync> = held.clone();
                Arc::downgrade(&erased)
            },
        };
        drop(allocation);
        let (retained, key) =
            self.admit(admission, Arc::new(key), value, None, Some(revivable), None)?;
        held.allocation_charge()
            .on_drop(Box::new(RevivalRegistration {
                live: Arc::downgrade(&self.inner.live),
                key,
                registration,
                _charge: registration_charge,
            }));
        Ok(retained)
    }
    /// Notify the owner when a resident entry is evicted by capacity pressure.
    pub fn insert_with_eviction_callback(
        &self,
        key: K,
        value: V,
        callback: Arc<dyn Fn() + Send + Sync>,
    ) -> BudgetedValue<V> {
        let guard = self.inner.budget.admission();
        match self.admit(&guard, Arc::new(key), value, None, None, Some(callback)) {
            Ok((retained, _)) => BudgetedValue::Retained(retained),
            Err((value, cause)) => Self::refused(value, cause),
        }
    }
    pub fn insert_with_backing(
        &self,
        key: K,
        value: V,
        backing: Option<SharedBackingLease>,
    ) -> BudgetedValue<V> {
        let guard = self.inner.budget.admission();
        match self.admit(&guard, Arc::new(key), value, backing, None, None) {
            Ok((retained, _)) => BudgetedValue::Retained(retained),
            Err((value, cause)) => Self::refused(value, cause),
        }
    }
    pub(crate) fn try_insert(&self, key: K, value: V) -> Result<Retained<V>, (V, RefusalCause)> {
        let guard = self.inner.budget.admission();
        self.admit(&guard, Arc::new(key), value, None, None, None)
            .map(|(retained, _key)| retained)
    }
    /// Admit one entry under the admission lock the caller holds, returning
    /// it with its key allocation, or the value with the refusal cause.
    /// Evicted values and callbacks are deferred until admission is unlocked.
    /// Reclaim may unlock to destroy them, then rechecks all byte charges.
    /// The live map stores exactly `key`, replacing any equal key, so the charge
    /// computed from it covers the allocation the map keeps.
    fn admit(
        &self,
        admission: &Admission<'_>,
        key: Arc<K>,
        value: V,
        backing: Option<SharedBackingLease>,
        revive: Option<Revivable<V>>,
        on_evict: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<(Retained<V>, Arc<K>), (V, RefusalCause)> {
        // A new shared insertion has a fresh registration. A revival carries
        // the live registration it observed before reclaim can unlock admission.
        let expected_entry = revive.as_ref().and_then(|revive| {
            let live = self.inner.live.lock().expect("region live map poisoned");
            live.get(&key)
                .filter(|entry| {
                    entry
                        .revive
                        .as_ref()
                        .is_some_and(|current| current.registration == revive.registration)
                })
                .map(|entry| entry.id)
        });
        // Settle process growth even when this candidate immediately refuses
        // an oversized weight or a zero entry cap.
        self.inner.budget.reclaim_required(admission, 0);
        let Some(charge) = (K::retained_bytes(&key) as u64)
            .checked_add(value.retained_bytes() as u64)
            .and_then(|sum| sum.checked_add(ENTRY_OVERHEAD_BYTES as u64))
        else {
            self.inner.refused.fetch_add(1, Ordering::Relaxed);
            return Err((value, RefusalCause::WeightOverflow));
        };
        let Some(cap_bytes) = (K::retained_bytes(&key) as u64)
            .checked_add(value.eviction_bytes() as u64)
            .and_then(|sum| sum.checked_add(ENTRY_OVERHEAD_BYTES as u64))
        else {
            self.inner.refused.fetch_add(1, Ordering::Relaxed);
            return Err((value, RefusalCause::WeightOverflow));
        };
        let budget = &self.inner.budget;
        if charge > budget.capacity_bytes() || self.byte_cap().is_some_and(|cap| cap_bytes > cap) {
            self.inner.refused.fetch_add(1, Ordering::Relaxed);
            return Err((value, RefusalCause::Oversized));
        }
        if charge > u32::MAX as u64 {
            self.inner.refused.fetch_add(1, Ordering::Relaxed);
            return Err((value, RefusalCause::WeightOverflow));
        }
        // Eviction order weighs what evicting the entry frees, which for a
        // self-charged shared allocation includes bytes charged outside it.
        let weight = cap_bytes.min(u64::from(u32::MAX)) as u32;
        if self.inner.entry_cap == Some(0) {
            self.inner.refused.fetch_add(1, Ordering::Relaxed);
            return Err((value, RefusalCause::EntryCap));
        }
        #[cfg(any(debug_assertions, test, feature = "test-support"))]
        assert!(
            value.eviction_bytes() <= value.retained_bytes()
                || value
                    .reclaimable_bytes_as_resident(0, 0, 0, &budget.0.accounted)
                    .is_some(),
            "value in region {} overrides eviction_bytes ({} > retained_bytes {}) without forwarding reclaimable_bytes_as_resident",
            self.inner.name,
            value.eviction_bytes(),
            value.retained_bytes(),
        );
        let current_id = || {
            self.inner
                .live
                .lock()
                .expect("region live map poisoned")
                .get(&key)
                .map(|entry| entry.id)
        };
        let replacing = loop {
            let replacing = self.inner.cap.as_ref().and_then(|_| current_id());
            if self.byte_cap().is_some()
                && self
                    .inner
                    .evict_for_byte_cap(admission, cap_bytes, replacing)
            {
                admission.settle();
                continue;
            }
            if !budget.reclaim_for(admission, charge) {
                self.inner.refused.fetch_add(1, Ordering::Relaxed);
                return Err((value, RefusalCause::NoCapacity));
            }
            // Reclaim can release admission. Recheck the live key and room in
            // the cap before staging, while global capacity is still reserved.
            let replacing = self.inner.cap.as_ref().and_then(|_| current_id());
            if self.byte_cap().is_none()
                || self
                    .inner
                    .cap
                    .as_ref()
                    .expect("byte-capped region has an LRU")
                    .lock()
                    .expect("region cap poisoned")
                    .fits_bytes(cap_bytes, replacing)
            {
                break replacing;
            }
        };
        if expected_entry.is_some_and(|expected| current_id() != Some(expected)) {
            // Only a revival can reach this refusal. Its caller drops the
            // stale rewrapped value outside admission and returns no hit.
            return Err((value, RefusalCause::RequestOnly));
        }
        let id = budget.0.next_id();
        let weak_live = Arc::downgrade(&self.inner.live);
        let weak_tracked = Arc::downgrade(&self.inner.tracked);
        let drop_key = key.clone();
        let revivable = revive.is_some();
        let cleanup = move || {
            if let Some(live) = weak_live.upgrade() {
                let mut live = live.lock().expect("region live map poisoned");
                // A revivable registration outlives its entry while its shared
                // allocation does; the allocation's drop hook removes it.
                if live
                    .get(&drop_key)
                    .is_some_and(|entry| entry.id == id && !revivable)
                {
                    live.remove(&drop_key);
                    shrink_region_index(&mut live);
                }
            }
            if let Some(tracked) = weak_tracked.upgrade() {
                let mut tracked = tracked.lock().expect("region tracked map poisoned");
                tracked.remove(&id);
                shrink_region_index(&mut tracked);
            }
        };
        let charged = Arc::new(Charged {
            value,
            charge: AtomicU64::new(0),
            state: AtomicU64::new(0),
            retired_counter: Mutex::new(None),
            weight,
            last_used: AtomicU64::new(0),
            cap_generation: AtomicU64::new(0),
            on_drop: Some(Box::new(cleanup)),
            on_evict: on_evict.clone(),
            _backing: backing,
            _release: ChargeRelease {
                accounted: budget.0.accounted.clone(),
                region_accounted: self.inner.accounted.clone(),
                charge,
            },
        });
        let cap = self.inner.admit_cap(admission, id, cap_bytes, replacing);
        charged.cap_generation.store(
            cap.as_ref().map_or(0, |cap| cap.generation),
            Ordering::Release,
        );
        charged.charge.store(charge, Ordering::Release);
        budget.account(admission, charge);
        let region_bytes = self.inner.accounted.fetch_add(charge, Ordering::AcqRel) + charge;
        self.inner
            .peak_accounted
            .fetch_max(region_bytes, Ordering::Relaxed);
        admission.insert_resident(
            id,
            charged.clone(),
            weight,
            cap,
            self.inner.evictions.clone(),
        );
        self.inner
            .tracked
            .lock()
            .expect("region tracked map poisoned")
            .insert(id, Arc::downgrade(&charged));
        let replaced = {
            let mut live = self.inner.live.lock().expect("region live map poisoned");
            // HashMap::insert would keep the old key allocation of an equal
            // key; remove first so the map keeps the one this charge covers.
            let replaced = live.remove(&*key);
            live.insert(
                key.clone(),
                Live {
                    id,
                    value: Arc::downgrade(&charged),
                    revive,
                },
            );
            replaced
        };
        if let Some(replaced) = replaced {
            // The replaced entry can no longer be looked up, so it must not
            // stay resident and charged until eviction. Outside the live map
            // lock: dropping it runs its cleanup, which takes that lock.
            budget.remove_resident(admission, replaced.id, false);
            if let Some(revive) = replaced.revive {
                admission.defer(move || revive.prune());
            }
        }
        Ok((Retained::from_arc(charged), key))
    }
    fn refused(value: V, cause: RefusalCause) -> BudgetedValue<V> {
        BudgetedValue::RequestOwned {
            value: RequestOwned::new(value),
            cause,
        }
    }
    /// Evict every resident entry of this region, as memory pressure would,
    /// keeping live and revivable registrations: unlike invalidation, an
    /// eviction does not make a still-held value wrong.
    #[cfg(any(test, feature = "test-support"))]
    pub fn evict_all_for_test(&self) {
        let ids = self
            .inner
            .live
            .lock()
            .expect("region live map poisoned")
            .values()
            .map(|entry| entry.id)
            .collect::<Vec<_>>();
        let guard = self.inner.budget.admission();
        for id in ids {
            self.inner.budget.remove_resident(&guard, id, false);
        }
        drop(guard);
        self.run_pending_tasks();
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn revival_census_for_test(&self) -> RevivalCensus {
        self.inner
            .revival_tracker
            .lock()
            .expect("region revival tracker poisoned")
            .census
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_revival_census_for_test(&self) {
        let mut tracker = self
            .inner
            .revival_tracker
            .lock()
            .expect("region revival tracker poisoned");
        tracker.census = RevivalCensus::default();
        tracker.seen.clear();
    }
    #[cfg(test)]
    pub fn evict_ready_for_test(&self, key: &K) {
        let id = self
            .inner
            .live
            .lock()
            .expect("region live map poisoned")
            .get(key)
            .map(|entry| entry.id);
        if let Some(id) = id {
            let guard = self.inner.budget.admission();
            self.inner.budget.remove_resident(&guard, id, false);
            drop(guard);
            self.run_pending_tasks();
        }
    }
    /// Remove every entry of this region instance, as a cache that is cleared
    /// on a new snapshot does. Values a caller still holds stay charged until
    /// they drop.
    pub fn invalidate_all(&self) {
        let guard = self.inner.budget.admission();
        let entries =
            std::mem::take(&mut *self.inner.live.lock().expect("region live map poisoned"));
        for entry in entries.into_values() {
            // An explicit invalidation is not a size eviction: it moves no
            // eviction counter and runs no `on_evict` callback.
            self.inner.budget.remove_resident(&guard, entry.id, false);
            if let Some(revive) = entry.revive {
                guard.defer(move || revive.prune());
            }
        }
    }
    pub fn invalidate(&self, key: &K) {
        let guard = self.inner.budget.admission();
        let entry = {
            let mut live = self.inner.live.lock().expect("region live map poisoned");
            let entry = live.remove(key);
            shrink_region_index(&mut live);
            entry
        };
        if let Some(entry) = entry {
            // Explicit invalidation: no eviction counter and no callback.
            self.inner.budget.remove_resident(&guard, entry.id, false);
            if let Some(revive) = entry.revive {
                guard.defer(move || revive.prune());
            }
        }
    }
    /// Invalidate registrations selected under the live-map lock. A held
    /// value stays charged until its last holder releases it.
    pub(crate) fn invalidate_where_counted(
        &self,
        mut predicate: impl FnMut(&K) -> bool,
        reclaimed: &Arc<AtomicU64>,
        retired: &AtomicU64,
    ) {
        let guard = self.inner.budget.admission();
        let entries = {
            let mut live = self.inner.live.lock().expect("region live map poisoned");
            let keys: Vec<_> = live.keys().filter(|key| predicate(key)).cloned().collect();
            let entries: Vec<_> = keys.iter().filter_map(|key| live.remove(key)).collect();
            shrink_region_index(&mut live);
            entries
        };
        for entry in entries {
            if let Some(value) = entry.value.upgrade() {
                retired.fetch_add(value.charge.load(Ordering::Acquire), Ordering::Relaxed);
                *value
                    .retired_counter
                    .lock()
                    .expect("retirement counter poisoned") =
                    Some((self.inner.name, reclaimed.clone()));
            }
            // Retiring is an explicit invalidation, not a size eviction: the
            // entry loses residency (and its pin becomes a deferred drop) but
            // moves no eviction counter and runs no `on_evict` callback.
            self.inner.budget.remove_resident(&guard, entry.id, false);
            if let Some(revive) = entry.revive {
                guard.defer(move || revive.prune());
            }
        }
    }
    pub fn run_pending_tasks(&self) {
        self.inner.budget.run_pending_tasks();
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn allocation_index_capacities(&self) -> (usize, usize) {
        let live = self.inner.live.lock().expect("region live map").capacity();
        let tracked = self
            .inner
            .tracked
            .lock()
            .expect("region tracked map")
            .capacity();
        (live, tracked)
    }

    /// Current charged bytes, including allocations pinned after eviction.
    /// Reading this does not settle pending eviction or walk the region.
    pub fn accounted_bytes(&self) -> u64 {
        self.inner.accounted.load(Ordering::Acquire)
    }

    /// Peak charged bytes since creating this region, including pinned values.
    pub fn peak_accounted_bytes(&self) -> u64 {
        self.inner.peak_accounted.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> RegionStats {
        self.inner.snapshot().stats
    }
}

/// Shared test verifier for a wrapper type `V` that forwards `eviction_bytes()`
/// to a [`SharedAllocation`] or [`SharedBackingLease`]. Asserts that:
/// 1. `wrapped.eviction_bytes() > wrapped.retained_bytes()` and admission passes
///    the hook-forwarding `debug_assert!`.
/// 2. While `pin` is `Some`, reclaim skips the wrapped entry (refusing a
///    deficit larger than its entry charge with zero evictions).
/// 3. Once `pin` drops (or when `pin` is `None`), reclaim evicts `wrapped` and
///    frees its shared backing to satisfy that deficit.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_wrapper_reclaim_forwarding<V, P>(
    budget: &RetentionBudget,
    wrapped: V,
    pin: Option<P>,
    expected_reclaimable_backing_bytes: u64,
) where
    V: RetainedBytes + Send + Sync + 'static,
{
    assert!(
        wrapped.eviction_bytes() > wrapped.retained_bytes(),
        "wrapper must report backing bytes in eviction_bytes() ({} <= {})",
        wrapped.eviction_bytes(),
        wrapped.retained_bytes(),
    );
    assert!(
        expected_reclaimable_backing_bytes > 0,
        "expected_reclaimable_backing_bytes must be positive"
    );
    let entry_charge =
        (std::mem::size_of::<u64>() + wrapped.retained_bytes() + ENTRY_OVERHEAD_BYTES) as u64;
    let region = budget.region::<u64, V>("wrapper-forward-test", None);
    let admitted = region.insert(1, wrapped);
    assert!(
        matches!(admitted, BudgetedValue::Retained(_)),
        "wrapped entry must admit into the test budget"
    );
    drop(admitted);
    budget.run_pending_tasks();

    let free_room = budget
        .capacity_bytes()
        .saturating_sub(budget.occupied_bytes());
    let deficit = entry_charge.saturating_add((expected_reclaimable_backing_bytes / 2).max(1));
    let additional = free_room.saturating_add(deficit);
    let evictions_before = budget.eviction_count();

    if let Some(pin) = pin {
        {
            let guard = budget.admission();
            assert!(
                !budget.reclaim_available(&guard, additional),
                "externally pinned wrapped value must not be evicted"
            );
        }
        assert_eq!(
            budget.eviction_count(),
            evictions_before,
            "refused reclaim while pinned must evict nothing"
        );
        assert!(region.get(&1).is_some());
        drop(pin);
    }

    {
        let guard = budget.admission();
        assert!(
            budget.reclaim_available(&guard, additional),
            "unpinned wrapped value must credit its backing bytes and satisfy reclaim"
        );
    }
    assert!(region.get(&1).is_none());
    assert!(
        budget.eviction_count() > evictions_before,
        "unpinned wrapped value must have been evicted"
    );
}

impl<K, V> RegionObserver for RegionInner<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    fn snapshot(&self) -> RetentionRegionSnapshot {
        self.budget.run_pending_tasks();
        // Collect weak registrations only: upgrading a whole batch would keep
        // every observed value alive at once, so an admission racing this
        // snapshot would see transient strong references. Upgrade and read one
        // entry at a time instead, and never record a use tick: observation
        // must not change eviction order (#9737).
        let values = self
            .tracked
            .lock()
            .expect("region tracked map poisoned")
            .iter()
            .map(|(id, weak)| (*id, weak.clone()))
            .collect::<Vec<_>>();
        let mut stats = RegionStats::default();
        for (_, weak) in values {
            let Some(value) = weak.upgrade() else {
                continue;
            };
            let charge = value.charge.load(Ordering::Acquire);
            let state = value.state.load(Ordering::Acquire);
            stats.accounted_bytes += charge;
            if (state & STATE_RESIDENT) != 0 {
                stats.entries += 1;
            } else if (state & STATE_EXTERNAL_MASK) != 0 {
                stats.deferred_bytes += charge;
            }
            drop(value);
        }
        stats.evictions = self.evictions.load(Ordering::Relaxed);
        stats.refused_admissions = self.refused.load(Ordering::Relaxed);
        stats.full_builds = self.full_builds.load(Ordering::Relaxed);
        stats.backing_refusals = self.backing_refusals.load(Ordering::Relaxed);
        stats.backing_refused_bytes = self.backing_refused_bytes.load(Ordering::Relaxed);
        stats.revivals = self.revivals.load(Ordering::Relaxed);
        RetentionRegionSnapshot {
            name: self.name,
            namespace: self.namespace,
            stats,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a concurrent charge could be overwritten by a stale peak reset"
    )]
    fn accounted_peak_reset_waits_for_in_progress_admission() {
        use std::sync::mpsc;
        use std::time::Duration;

        let budget = RetentionBudget::for_test_capacity(1_000);
        drop(AllocationCharge::acquire_required(&budget, 400));
        assert_eq!(budget.accounted_peak_bytes(), 400);
        assert_eq!(budget.accounted_bytes(), 0);
        // Hold the same lock as all four real accounting-growth paths. A
        // reset must not read/store a baseline until admission finishes.
        let admission = budget.0.admission.lock().unwrap();
        let (started, observing) = mpsc::channel();
        let (finished, reset) = mpsc::channel();
        std::thread::scope(|scope| {
            let budget = &budget;
            scope.spawn(move || {
                started.send(()).unwrap();
                budget.reset_accounted_peak();
                finished.send(()).unwrap();
            });
            observing.recv().unwrap();
            assert!(matches!(
                reset.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            assert_eq!(budget.accounted_peak_bytes(), 400);
            drop(admission);
            reset.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(budget.accounted_peak_bytes(), 0);
        });
        drop(AllocationCharge::acquire_required(&budget, 800));
        assert_eq!(budget.accounted_bytes(), 0);
        assert_eq!(budget.accounted_peak_bytes(), 800);
    }

    use crate::CancellationToken;
    use crate::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
    use std::sync::Barrier;
    use std::thread;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: exhausting the shared namespace counter must not reissue an activation owner identity"
    )]
    fn exhausted_region_counter_refuses_identity_reuse() {
        let budget = RetentionBudget::for_test_capacity(1024);
        budget.0.next_id.store(u64::MAX, Ordering::Relaxed);
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            budget.region::<u64, String>("exhausted_identity", None)
        }));
        assert!(failure.is_err());
        assert_eq!(budget.0.next_id.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a registration's budget identity must not keep its owner alive"
    )]
    fn weak_budget_identity_never_retains_or_matches_another_owner() {
        let budget = RetentionBudget::for_test_capacity(1024);
        let alias = budget.clone();
        let other = RetentionBudget::for_test_capacity(1024);
        let weak = budget.downgrade();
        let observer = Arc::downgrade(&budget.0);
        assert!(weak.ptr_eq(&budget));
        assert!(weak.ptr_eq(&alias));
        assert!(!weak.ptr_eq(&other));
        drop((budget, alias));
        assert!(
            observer.upgrade().is_none(),
            "the weak identity does not retain BudgetInner or its caches"
        );
        assert!(!weak.ptr_eq(&other));
    }

    #[test]
    fn process_required_storage_is_shared_without_duplicating_local_charges() {
        let process = ProcessRequiredMemory::for_tests();
        let first = RetentionBudget::with_process_required_for_test(4_000, process.clone());
        let second = RetentionBudget::with_process_required_for_test(4_000, process.clone());
        let first_region = first.region::<Key, Value>("first", None);
        let second_region = second.region::<Key, Value>("second", None);
        drop(first_region.insert(Key(1), Value(100)));
        drop(second_region.insert(Key(1), Value(100)));
        let before_first = first.snapshot();
        let before_second = second.snapshot();
        assert_ne!(before_first.owner_id, before_second.owner_id);
        process.grow(400);
        for (budget, before) in [(&first, &before_first), (&second, &before_second)] {
            let after = budget.snapshot();
            assert_eq!(after.process_required_owner_id, process.owner_id());
            assert_eq!(after.process_required_bytes, 400);
            assert_eq!(after.accounted_bytes, before.accounted_bytes);
            assert_eq!(after.occupied_bytes, before.occupied_bytes + 400);
            assert_eq!(
                after.capacity_bytes - after.occupied_bytes,
                before.capacity_bytes - before.occupied_bytes - 400
            );
        }
        let first_owner = Arc::downgrade(&first.0);
        let first_accounted = first.0.accounted.clone();
        drop(first_region);
        first.run_pending_tasks();
        drop(first);
        assert!(first_owner.upgrade().is_none());
        assert_eq!(first_accounted.load(Ordering::Acquire), 0);
        assert_eq!(process.bytes(), 400);
        assert_eq!(second.process_required_bytes(), 400);
        assert_eq!(second.accounted_bytes(), before_second.accounted_bytes);
    }

    #[test]
    fn process_required_capacity_boundary_evicts_residents_but_keeps_pins_and_required_work() {
        for required_bytes in [2_000, 2_001] {
            let process = ProcessRequiredMemory::for_tests();
            let budget = RetentionBudget::with_process_required_for_test(2_000, process.clone());
            let region = budget.region::<Key, Value>("boundary", None);
            let held = region.insert(Key(1), Value(100));
            drop(region.insert(Key(2), Value(100)));
            let held_bytes = 812;
            process.grow(required_bytes);
            let snapshot = budget.snapshot();
            assert_eq!(snapshot.regions[0].stats.entries, 0);
            assert_eq!(snapshot.regions[0].stats.evictions, 2);
            assert_eq!(snapshot.accounted_bytes, held_bytes);
            assert_eq!(snapshot.occupied_bytes, held_bytes + required_bytes);
            assert!(region.get(&Key(1)).is_none());
            assert!(region.revive(&Key(1)).is_none());
            assert!(matches!(
                region.insert(Key(3), Value(100)),
                BudgetedValue::RequestOwned { .. }
            ));
            assert!(budget.shared_backing(1).is_none());
            let required = AllocationCharge::acquire_required(&budget, 300);
            assert!(required.is_charged());
            assert_eq!(budget.accounted_bytes(), held_bytes + 300);
            drop(held);
            drop(required);
            assert_eq!(budget.accounted_bytes(), 0);
            assert_eq!(budget.occupied_bytes(), required_bytes);
        }
    }

    #[test]
    fn early_optional_refusals_still_settle_process_growth() {
        for entry_cap in [None, Some(0)] {
            let process = ProcessRequiredMemory::for_tests();
            let budget = RetentionBudget::with_process_required_for_test(2_000, process.clone());
            let resident = budget.region::<Key, Value>("existing", None);
            drop(resident.insert(Key(1), Value(100)));
            budget.run_pending_tasks();
            let candidate = budget.region::<Key, Value>("candidate", entry_cap);
            process.grow(2_000);
            let value = if entry_cap.is_some() {
                Value(100)
            } else {
                Value(3_000)
            };
            assert!(matches!(
                candidate.insert(Key(2), value),
                BudgetedValue::RequestOwned { .. }
            ));
            assert!(resident.get(&Key(1)).is_none());
            assert_eq!(budget.accounted_bytes(), 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "207964c5d9b3: probing an unknown revival key settled the shared owner on every cold miss"
    )]
    fn absent_revival_does_not_settle_the_owner() {
        let process = ProcessRequiredMemory::for_tests();
        let budget = RetentionBudget::with_process_required_for_test(2_000, process.clone());
        let region = budget.region::<Key, Value>("cold-revival", None);
        drop(region.insert(Key(1), Value(100)));
        let accounted = budget.accounted_bytes();
        assert!(accounted > 0);
        process.grow(2_000);

        assert!(region.revive(&Key(2)).is_none());
        assert_eq!(budget.accounted_bytes(), accounted);

        assert!(region.revive(&Key(1)).is_none());
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn reentrant_process_growth_rechecks_occupied_bytes_after_destruction() {
        struct Growing(Arc<ProcessRequiredMemory>);
        impl RetainedBytes for Growing {
            fn retained_bytes(&self) -> usize {
                400
            }
        }
        impl Drop for Growing {
            fn drop(&mut self) {
                self.0.grow(3_000);
            }
        }
        let process = ProcessRequiredMemory::for_tests();
        let budget = RetentionBudget::with_process_required_for_test(3_576, process.clone());
        let growing = budget.region::<Key, Growing>("growing", None);
        let values = budget.region::<Key, Value>("values", None);
        drop(growing.insert(Key(1), Growing(process.clone())));
        let held = values.insert(Key(2), Value(400));
        drop(values.insert(Key(3), Value(400)));
        budget.run_pending_tasks();
        assert_eq!(growing.stats().entries + values.stats().entries, 3);
        process.grow(1_000);
        // The local required charge evicts Growing; its destructor grows the
        // process account while admission is released, forcing more eviction.
        let required = AllocationCharge::acquire_required(&budget, 1_000);
        let snapshot = budget.snapshot();
        assert_eq!(snapshot.process_required_bytes, 4_000);
        assert!(
            snapshot
                .regions
                .iter()
                .all(|region| region.stats.entries == 0)
        );
        assert_eq!(snapshot.accounted_bytes, 1112 + 1_000);
        assert_eq!(snapshot.occupied_bytes, 4_000 + 1112 + 1_000);
        drop(held);
        drop(required);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9737: retention telemetry promoted entries in hash iteration order and changed LRU eviction"
    )]
    fn owner_snapshot_preserves_lru_eviction_order() {
        fn filled() -> (RetentionBudget, BudgetRegion<Key, Value>) {
            let budget = RetentionBudget::for_test_capacity(3 * 812);
            let region = budget.region::<Key, Value>("lru-observation", None);
            for key in 1..=3 {
                drop(region.insert(Key(key), Value(100)));
                budget.run_pending_tasks();
            }
            (budget, region)
        }
        let (observed, observed_region) = filled();
        let (control, control_region) = filled();
        let snapshot = observed.snapshot();
        assert_eq!(snapshot.regions[0].stats.entries, 3);
        // Observation reads only lock-free residency and charge atomics: it
        // records no use tick, so it cannot reorder the candidate list. (The
        // previous cache promoted every entry an observation looked up, in
        // hash iteration order.)
        for key in 1..=3 {
            assert!(observed_region.get(&Key(key)).is_some());
            assert!(control_region.get(&Key(key)).is_some());
        }
        observed.run_pending_tasks();
        control.run_pending_tasks();
        drop(observed_region.insert(Key(9), Value(100)));
        drop(control_region.insert(Key(9), Value(100)));
        observed.run_pending_tasks();
        control.run_pending_tasks();
        // Both budgets read the keys in the same order, so lazy tick promotion
        // falls back to the lowest use tick: the first key is the victim in
        // both, and observation did not change which entry that is.
        for region in [&observed_region, &control_region] {
            assert!(region.get(&Key(1)).is_none());
            assert!(region.get(&Key(2)).is_some());
            assert!(region.get(&Key(3)).is_some());
            assert!(region.get(&Key(9)).is_some());
        }
        assert_eq!(observed.accounted_bytes(), control.accounted_bytes());
    }

    #[test]
    fn owner_snapshot_keeps_held_charges_without_retaining_regions() {
        let budget = RetentionBudget::for_test_capacity(2_000);
        let first = budget.region::<Key, Value>("same-name", None);
        let second = budget.region::<Key, Value>("same-name", None);
        let held = first.insert(Key(1), Value(100));
        let initial = budget.snapshot();
        assert_eq!(initial.regions.len(), 2);
        assert!(initial.regions[0].namespace < initial.regions[1].namespace);
        assert_eq!(initial.regions[0].stats.entries, 1);
        assert_eq!(initial.accounted_bytes, 812);

        first.evict_ready_for_test(&Key(1));
        let evicted = budget.snapshot();
        assert_eq!(evicted.regions[0].stats.entries, 0);
        assert_eq!(evicted.regions[0].stats.deferred_bytes, 812);
        assert_eq!(evicted.accounted_bytes, initial.accounted_bytes);
        assert!(evicted.sample_sequence > initial.sample_sequence);
        assert_eq!(evicted.owner_id, initial.owner_id);
        drop((first, second));
        assert!(budget.0.regions.lock().unwrap().is_empty());
        let orphaned = budget.snapshot();
        assert!(orphaned.regions.is_empty());
        assert_eq!(orphaned.accounted_bytes, 812);
        drop(held);
        assert_eq!(budget.snapshot().accounted_bytes, 0);

        // Required state is charged directly, even above the owner's capacity.
        let required = AllocationCharge::acquire_required(&budget, 3_000);
        let snapshot = budget.snapshot();
        assert!(snapshot.regions.is_empty());
        assert_eq!(snapshot.accounted_bytes, 3_000);
        assert_eq!(snapshot.capacity_bytes, 2_000);
        drop(required);
        for _ in 0..100 {
            drop(budget.region::<Key, Value>("short-lived", None));
            assert!(budget.0.regions.lock().unwrap().is_empty());
        }
        let weak = Arc::downgrade(&budget.0);
        drop(budget);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn reporting_guard_samples_only_when_timing_is_enabled() {
        let budget = RetentionBudget::for_test_capacity(2_000);
        let region = budget.region::<Key, Value>("telemetry-smoke", None);
        drop(region.insert(Key(1), Value(100)));
        {
            let _report = crate::profiling::retention_scope(&budget, "service_request", "smoke");
        }
        assert_eq!(
            budget.0.sample_sequence.load(Ordering::Relaxed),
            u64::from(crate::profiling::enabled())
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#9559: admission evicted a value whose drop re-entered the same budget and deadlocked"
    )]
    #[test]
    fn eviction_destructor_can_invalidate_the_same_budget() {
        struct Reentrant(BudgetRegion<Key, Value>);
        impl RetainedBytes for Reentrant {
            fn retained_bytes(&self) -> usize {
                600
            }
        }
        impl Drop for Reentrant {
            fn drop(&mut self) {
                self.0.invalidate(&Key(1));
            }
        }
        let (send, recv) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let budget = RetentionBudget::for_test_capacity(2000);
            let target = budget.region::<Key, Value>("reentrant-target", None);
            let victims = budget.region::<Key, Reentrant>("reentrant-victim", None);
            let candidates = budget.region::<Key, Value>("reentrant-candidate", None);
            drop(victims.insert(Key(1), Reentrant(target.clone())));
            budget.run_pending_tasks();
            drop(target.insert(Key(1), Value(100)));
            budget.run_pending_tasks();
            let admitted = candidates.insert(Key(1), Value(700));
            budget.run_pending_tasks();
            assert!(matches!(admitted, BudgetedValue::Retained(_)));
            assert!(target.get(&Key(1)).is_none());
            drop(admitted);
            candidates.invalidate_all();
            budget.run_pending_tasks();
            assert_eq!(budget.accounted_bytes(), 0);
            send.send(()).unwrap();
        });
        recv.recv_timeout(std::time::Duration::from_secs(10))
            .expect("admission must finish after reentrant eviction");
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#9559: reclaim unlocked admission and a revival resurrected an invalidated registration"
    )]
    #[test]
    fn revival_rechecks_invalidation_and_replacement_during_deferred_drop() {
        let (send, recv) = std::sync::mpsc::channel();
        thread::spawn(move || {
            struct Shared(AllocationCharge);
            impl SelfCharged for Shared {
                fn allocation_charge(&self) -> &AllocationCharge {
                    &self.0
                }
            }
            struct OnDrop(Option<Box<dyn FnOnce() + Send + Sync>>);
            impl RetainedBytes for OnDrop {
                fn retained_bytes(&self) -> usize {
                    64
                }
            }
            impl Drop for OnDrop {
                fn drop(&mut self) {
                    self.0.take().unwrap()();
                }
            }
            for replacement in [None, Some(())] {
                let budget = RetentionBudget::for_test_capacity(100_000);
                let region = budget.region::<Key, SharedAllocation<Shared>>("revival-fence", None);
                let held = Arc::new(Shared(AllocationCharge::acquire(&budget, 1000)));
                drop(region.insert_shared(Key(1), SharedAllocation::new(held.clone())));
                region.evict_all_for_test();
                let newer = replacement
                    .map(|()| Arc::new(Shared(AllocationCharge::acquire(&budget, 1000))));
                let victim = budget.region::<Key, OnDrop>("revival-drop", None);
                let target = region.clone();
                let replacement_value = newer.clone();
                drop(victim.insert(
                    Key(1),
                    OnDrop(Some(Box::new(move || {
                        target.invalidate_all();
                        if let Some(value) = replacement_value {
                            drop(target.insert_shared(Key(1), SharedAllocation::new(value)));
                        }
                    }))),
                ));
                budget.run_pending_tasks();
                let victim_id = victim.inner.live.lock().unwrap().get(&Key(1)).unwrap().id;
                // Queue the destructor without draining it, so reclaim must
                // release admission after revive has captured the registration.
                assert!(budget.detach_resident_for_test(victim_id));
                assert!(
                    region
                        .inner
                        .live
                        .lock()
                        .unwrap()
                        .get(&Key(1))
                        .unwrap()
                        .value
                        .upgrade()
                        .is_none()
                );
                assert!(region.revive(&Key(1)).is_none());
                match newer {
                    Some(newer) => assert!(Arc::ptr_eq(region.get(&Key(1)).unwrap().arc(), &newer)),
                    None => assert!(region.get(&Key(1)).is_none()),
                }
            }
            send.send(()).unwrap();
        });
        recv.recv_timeout(std::time::Duration::from_secs(10))
            .expect("revival must finish without resurrecting stale state");
    }

    thread_local! {
        /// Lookups of single entries in an owner's cache on this thread.
        /// Thread-local, so timed parallel reads share no counter.
        static LOOKUPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    pub(super) fn count_lookup() {
        LOOKUPS.with(|lookups| lookups.set(lookups.get() + 1));
    }
    fn lookups() -> u64 {
        LOOKUPS.with(std::cell::Cell::get)
    }

    #[derive(Clone, Eq, PartialEq, Hash)]
    struct Key(u64);
    impl RetainedBytes for Key {
        fn retained_bytes(&self) -> usize {
            8
        }
    }
    struct Value(usize);
    impl RetainedBytes for Value {
        fn retained_bytes(&self) -> usize {
            self.0
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#9737: a charge's strong budget reference made the budget own itself, so dropping it leaked every resident value"
    )]
    #[test]
    fn dropping_the_budget_drops_its_resident_values() {
        struct Tracked(Arc<AtomicU64>);
        impl RetainedBytes for Tracked {
            fn retained_bytes(&self) -> usize {
                64
            }
        }
        impl Drop for Tracked {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicU64::new(0));
        let budget = RetentionBudget::for_test_capacity(1_600);
        let region = budget.region::<Key, Tracked>("resident", None);
        let backing = budget.shared_backing(100).expect("backing fits");
        drop(region.insert_with_backing(Key(1), Tracked(dropped.clone()), Some(backing)));
        budget.run_pending_tasks();
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            0,
            "the entry stays resident"
        );
        drop(region);
        drop(budget);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#17085: a dropped region kept its residents' charges in the owner's global resident set"
    )]
    #[test]
    fn dropping_a_region_releases_its_residents_and_keeps_held_values_charged() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(10_000);
        let region = budget.region::<Key, Value>("dropped-region-residents", None);
        drop(region.insert(Key(1), Value(100)));
        drop(region.insert(Key(2), Value(200)));
        budget.run_pending_tasks();
        assert!(budget.accounted_bytes() >= 300);

        let shared_region =
            budget.region::<Key, SharedAllocation<Shared>>("dropped-region-shared", None);
        let held = Arc::new(Shared(AllocationCharge::acquire(&budget, 300)));
        drop(shared_region.insert(Key(3), SharedAllocation::new(Arc::clone(&held))));

        drop(region);
        drop(shared_region);
        assert_eq!(
            budget.accounted_bytes(),
            300,
            "only the still-held shared allocation stays charged"
        );
        drop(held);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn shared_allocation_stays_charged_until_its_last_clone_drops() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(1_600);
        let region = budget.region::<Key, SharedAllocation<Shared>>("shared-allocation", None);
        let held = Arc::new(Shared(AllocationCharge::acquire(&budget, 300)));
        drop(region.insert(Key(1), SharedAllocation::new(held.clone())));
        budget.run_pending_tasks();
        let resident = budget.accounted_bytes();
        assert!(resident >= 300, "{resident}");
        region.evict_ready_for_test(&Key(1));
        budget.run_pending_tasks();
        assert_eq!(
            budget.accounted_bytes(),
            300,
            "the entry's own charge is released; the allocation stays charged"
        );
        drop(held);
        assert_eq!(budget.accounted_bytes(), 0);
        let accounted = Arc::new(Accounted::charged(&budget, Value(200)));
        assert!(accounted.allocation_charge().is_charged());
        assert_eq!(accounted.0, 200);
        drop(accounted);
        let refused = AllocationCharge::acquire(&budget, 1_601);
        assert!(!refused.is_charged());
        let uncharged = Arc::new(Shared(refused));
        assert!(matches!(
            region.insert(Key(2), SharedAllocation::new(uncharged)),
            BudgetedValue::RequestOwned {
                cause: RefusalCause::WeightOverflow,
                ..
            }
        ));
        assert!(!AllocationCharge::acquire(&budget, 10).clone().is_charged());
    }

    #[test]
    fn invalidate_all_clears_one_instance_and_keeps_held_values_charged() {
        let budget = RetentionBudget::for_test_capacity(10_000);
        let cleared = budget.region::<Key, Value>("snapshot-scoped", None);
        let other = budget.region::<Key, Value>("snapshot-scoped", None);
        let held = cleared.insert(Key(1), Value(100));
        drop(cleared.insert(Key(2), Value(100)));
        drop(other.insert(Key(1), Value(100)));
        cleared.invalidate_all();
        budget.run_pending_tasks();
        assert!(cleared.get(&Key(1)).is_none() && cleared.get(&Key(2)).is_none());
        assert!(
            other.get(&Key(1)).is_some(),
            "another instance keeps its entries"
        );
        let stats = cleared.stats();
        assert_eq!(stats.entries, 0);
        assert!(
            stats.deferred_bytes >= 100,
            "the held value stays charged: {stats:?}"
        );
        drop(held);
        assert_eq!(cleared.stats().accounted_bytes, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "ed045af1b6ca: an evicted region kept the capacity of its empty bookkeeping maps"
    )]
    fn evicting_region_entries_releases_its_index_buckets() {
        let budget = RetentionBudget::for_test_capacity(512 * 1024);
        let region = budget.region::<Key, Value>("evicted-indexes", None);
        for id in 0..128 {
            assert!(matches!(
                region.insert(Key(id), Value(100)),
                BudgetedValue::Retained(_)
            ));
        }
        assert!(region.inner.live.lock().unwrap().capacity() >= 128);
        assert!(region.inner.tracked.lock().unwrap().capacity() >= 128);

        region.evict_all_for_test();
        assert_eq!(region.stats().accounted_bytes, 0);
        assert_eq!(region.inner.live.lock().unwrap().capacity(), 0);
        assert_eq!(region.inner.tracked.lock().unwrap().capacity(), 0);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#9737: a resident shared allocation counted as pinned, so admission refused instead of evicting it"
    )]
    #[test]
    fn evicting_a_shared_allocation_entry_makes_room() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(1_600);
        let region = budget.region::<Key, SharedAllocation<Shared>>("evictable-shared", None);
        let resident = Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)));
        assert!(resident.allocation_charge().is_charged());
        drop(region.insert(Key(1), SharedAllocation::new(resident)));
        budget.run_pending_tasks();
        let next = AllocationCharge::acquire(&budget, 700);
        assert!(
            next.is_charged(),
            "evicting the sole holder frees the shared allocation"
        );
        assert!(region.get(&Key(1)).is_none());
        assert!(budget.accounted_bytes() <= 1_600);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15255: byte-cap eviction reclaimed a shared file payload while a cache reader still owned it"
    )]
    #[test]
    fn evicted_lazy_shared_payload_stays_charged_until_its_last_reader_drops() {
        struct Shared(LazyRetentionCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                self.0.allocation_charge()
            }
        }

        const PAYLOAD: usize = 1_000;
        const OWNER_CAP: u64 = 4_000;
        let budget = RetentionBudget::for_test_capacity(OWNER_CAP);
        let region =
            budget.region_with_byte_cap::<Key, SharedAllocation<Shared>>("lazy-shared", 2_500);
        let insert = |key| {
            let value = Arc::new(Shared(LazyRetentionCharge::default()));
            assert!(value.0.ensure_charged(region.budget_owner_id(), || {
                region.acquire_shared_charge_for_key(&key, PAYLOAD)
            }));
            assert!(matches!(
                region.insert(key, SharedAllocation::try_new_weighing(value).unwrap()),
                BudgetedValue::Retained(_)
            ));
        };
        insert(Key(1));
        let first = Arc::clone(region.get(&Key(1)).unwrap().arc());
        assert!(SharedAllocation::try_new_weighing(Arc::clone(&first)).is_none());
        assert!(
            !region
                .acquire_shared_charge_for_key(&Key(2), 2_500)
                .is_charged()
        );
        assert!(
            region.get(&Key(1)).is_some(),
            "oversized request evicted a resident"
        );

        insert(Key(2));
        assert!(region.get(&Key(1)).is_none());
        assert!(region.get(&Key(2)).is_some());
        let before = budget.accounted_bytes();
        assert_eq!(before, region.stats().accounted_bytes + 2 * PAYLOAD as u64);
        let request = OWNER_CAP - PAYLOAD as u64 + 1;
        assert!(budget.shared_backing(request).is_none());

        drop(first);
        assert_eq!(budget.accounted_bytes(), before - PAYLOAD as u64);
        assert!(budget.shared_backing(request).is_some());
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15255: a refused, cloned, or racing lazy charge must not hide a live payload from its owner"
    )]
    #[test]
    fn lazy_charge_retries_and_keeps_only_the_winning_lease() {
        let budget = RetentionBudget::for_test_capacity(4_000);
        let other = RetentionBudget::for_test_capacity(4_000);
        let lazy = LazyRetentionCharge::default();
        assert!(!lazy.ensure_charged(budget.owner_id(), AllocationCharge::default));

        // Interleave successful acquisitions before the first caller can publish.
        assert!(lazy.ensure_charged(budget.owner_id(), || {
            let losing = AllocationCharge::acquire(&budget, 1_000);
            assert!(losing.is_charged());
            assert!(lazy.ensure_charged(budget.owner_id(), || {
                AllocationCharge::acquire(&budget, 1_000)
            }));
            losing
        }));
        assert_eq!(budget.accounted_bytes(), 1_000);
        assert!(!lazy.ensure_charged(other.owner_id(), || panic!(
            "lease belongs to the first owner"
        )));
        let copy = lazy.clone();
        assert_eq!(lazy, copy);
        assert!(!copy.allocation_charge().is_charged());
        assert!(
            copy.ensure_charged(other.owner_id(), || AllocationCharge::acquire(
                &other, 1_000
            ))
        );
        drop(lazy);
        assert_eq!(budget.accounted_bytes(), 0);
        assert_eq!(other.accounted_bytes(), 1_000);
    }

    #[test]
    fn a_shared_allocation_in_two_entries_weighs_once() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(2_500);
        let left = budget.region::<Key, SharedAllocation<Shared>>("shared-left", None);
        let right = budget.region::<Key, SharedAllocation<Shared>>("shared-right", None);
        let shared = Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)));
        drop(left.insert(Key(1), SharedAllocation::new(shared.clone())));
        drop(right.insert(Key(1), SharedAllocation::new(shared.clone())));
        drop(shared);
        budget.run_pending_tasks();
        assert!(
            left.get(&Key(1)).is_some() && right.get(&Key(1)).is_some(),
            "the allocation's bytes count once, so both entries fit"
        );
    }

    #[test]
    fn a_required_charge_evicts_cached_entries_and_may_run_over_capacity() {
        let budget = RetentionBudget::for_test_capacity(2_000);
        let region = budget.region::<Key, Value>("evictable", None);
        drop(region.insert(Key(1), Value(500)));
        budget.run_pending_tasks();
        let required = AllocationCharge::acquire_required(&budget, 3_000);
        budget.run_pending_tasks();
        assert!(required.is_charged());
        assert_eq!(region.stats().entries, 0, "cached entries made room");
        assert_eq!(budget.accounted_bytes(), 3_000);
        assert!(matches!(
            region.insert(Key(2), Value(10)),
            BudgetedValue::RequestOwned { .. }
        ));
        drop(required);
        assert_eq!(budget.accounted_bytes(), 0);
        assert_eq!(budget.eviction_count(), 1);
        drop(region);
        assert!(budget.snapshot().regions.is_empty());
        assert_eq!(
            budget.eviction_count(),
            1,
            "dropped request regions must not erase owner pressure history"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11083: a required charge sized its eviction before destroying queued drops, so it ran over capacity with entries still resident"
    )]
    fn a_required_charge_sizes_eviction_after_queued_drops() {
        let budget = RetentionBudget::for_test_capacity(2_384);
        let region = budget.region::<Key, Value>("queued-drop", None);
        drop(region.insert(Key(1), Value(400)));
        drop(region.insert(Key(2), Value(400)));
        budget.run_pending_tasks();
        assert_eq!(region.stats().entries, 2);
        // Leave Key(1)'s value charged in the deferred queue, as an eviction
        // during another cache operation does.
        let queued = region.inner.live.lock().unwrap().get(&Key(1)).unwrap().id;
        assert!(budget.detach_resident_for_test(queued));
        assert_eq!(budget.0.deferred.lock().unwrap().len(), 1);
        let required = AllocationCharge::acquire_required(&budget, 2_000);
        budget.run_pending_tasks();
        assert!(required.is_charged());
        assert!(
            region.get(&Key(2)).is_none(),
            "the queued drop freed only part of the room; Key(2) must be evicted"
        );
        assert_eq!(budget.accounted_bytes(), 2_000);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11083: a destructor's non-resident charge made the required charge's first room impossible, so it stopped evicting"
    )]
    fn a_required_charge_shrinks_its_room_after_a_reentrant_charge() {
        struct Charging {
            budget: RetentionBudget,
            values: BudgetRegion<Key, Value>,
            kept: Arc<Mutex<Vec<AllocationCharge>>>,
        }
        impl RetainedBytes for Charging {
            fn retained_bytes(&self) -> usize {
                400
            }
        }
        impl Drop for Charging {
            fn drop(&mut self) {
                drop(self.values.insert(Key(9), Value(400)));
                let charge = AllocationCharge::acquire(&self.budget, 1_000);
                self.kept.lock().unwrap().push(charge);
            }
        }
        let budget = RetentionBudget::for_test_capacity(3_000);
        let values = budget.region::<Key, Value>("reentrant-charge-values", None);
        let charging = budget.region::<Key, Charging>("reentrant-charge-victim", None);
        let kept = Arc::new(Mutex::new(Vec::new()));
        drop(charging.insert(
            Key(1),
            Charging {
                budget: budget.clone(),
                values: values.clone(),
                kept: kept.clone(),
            },
        ));
        budget.run_pending_tasks();
        // Reclaiming the first room evicts the charging entry; its destructor
        // admits Key(9) and charges 1,000 non-resident bytes.
        let required = AllocationCharge::acquire_required(&budget, 3_000);
        budget.run_pending_tasks();
        assert!(kept.lock().unwrap()[0].is_charged());
        assert!(
            values.get(&Key(9)).is_none(),
            "Key(9) was evictable within the smaller room"
        );
        assert_eq!(budget.accounted_bytes(), 1_000 + 3_000);
        drop(required);
        drop(kept);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11083: an admission during the unlocked drain refilled the freed bytes, so reclaim gave up with evictable entries resident"
    )]
    fn reclaim_continues_after_an_admission_refills_the_drained_room() {
        struct Refilling(BudgetRegion<Key, Value>);
        impl RetainedBytes for Refilling {
            fn retained_bytes(&self) -> usize {
                400
            }
        }
        impl Drop for Refilling {
            fn drop(&mut self) {
                drop(self.0.insert(Key(9), Value(400)));
            }
        }
        let budget = RetentionBudget::for_test_capacity(3_384);
        let values = budget.region::<Key, Value>("refill-values", None);
        let refilling = budget.region::<Key, Refilling>("refill-victim", None);
        drop(refilling.insert(Key(1), Refilling(values.clone())));
        budget.run_pending_tasks();
        drop(values.insert(Key(2), Value(400)));
        budget.run_pending_tasks();
        let before = budget.accounted_bytes();
        // Required (BestEffort) reclaim remains unreserved: the first round
        // evicts the refilling entry, whose destructor admits a same-size entry.
        // Atomic optional reclaim now reserves this room against that refill.
        let charge = AllocationCharge::acquire_required(&budget, 2_000);
        budget.run_pending_tasks();
        assert!(charge.is_charged(), "Key(2) was still evictable");
        assert!(values.get(&Key(2)).is_none());
        assert!(values.get(&Key(9)).is_some());
        assert_eq!(budget.accounted_bytes(), before / 2 + 2_000);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9737: inserting an existing key left the replaced entry resident and charged"
    )]
    fn reinserting_a_key_releases_the_replaced_entry() {
        let budget = RetentionBudget::for_test_capacity(100_000);
        let region = budget.region::<Key, Value>("reinsert", None);
        drop(region.insert(Key(1), Value(100)));
        budget.run_pending_tasks();
        let one = budget.accounted_bytes();
        for _ in 0..5 {
            drop(region.insert(Key(1), Value(100)));
        }
        budget.run_pending_tasks();
        assert_eq!(region.stats().entries, 1);
        assert_eq!(budget.accounted_bytes(), one);
    }

    #[test]
    fn a_held_shared_allocation_revives_after_eviction_and_is_forgotten_after_drop() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(10_000);
        let region = budget.region::<Key, SharedAllocation<Shared>>("revivable", None);
        let held = Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)));
        drop(region.insert_shared(Key(1), SharedAllocation::new(held.clone())));
        region.evict_all_for_test();
        assert!(region.get(&Key(1)).is_none(), "evicted");
        assert_eq!(
            budget.accounted_bytes(),
            1_000 + (Key(1).retained_bytes() + ENTRY_OVERHEAD_BYTES) as u64,
            "an evicted registration keeps its own charge while it waits"
        );
        let revived = region.revive(&Key(1)).expect("a held allocation revives");
        assert!(
            Arc::ptr_eq(revived.arc(), &held),
            "the same allocation, not a copy"
        );
        assert_eq!(region.stats().revivals, 1);
        drop(revived);
        region.evict_all_for_test();
        drop(held);
        assert!(
            region.revive(&Key(1)).is_none(),
            "a dropped allocation cannot revive"
        );
        assert!(
            region.inner.live.lock().unwrap().is_empty(),
            "registration forgotten"
        );
        // Invalidation, unlike eviction, forgets the value even while it is
        // held, and keeping it again does not accumulate drop hooks.
        let held = Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)));
        for _ in 0..3 {
            drop(region.insert_shared(Key(2), SharedAllocation::new(held.clone())));
            region.invalidate(&Key(2));
            assert!(region.revive(&Key(2)).is_none());
        }
        drop(region.insert_shared(Key(2), SharedAllocation::new(held.clone())));
        assert_eq!(held.0.drop_hooks.lock().unwrap().len(), 1);
        region.invalidate(&Key(2));
        assert!(
            held.0.drop_hooks.lock().unwrap().is_empty(),
            "invalidation releases the registration and its charge"
        );
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 1_000);
        // Revivals keep one registration, so they need no second charge.
        drop(region.insert_shared(Key(2), SharedAllocation::new(held.clone())));
        for _ in 0..3 {
            region.evict_all_for_test();
            drop(region.revive(&Key(2)).expect("revives"));
        }
        assert_eq!(held.0.drop_hooks.lock().unwrap().len(), 1);
        region.invalidate(&Key(2));
        drop(held);
        // Dropping the region releases what held allocations keep for it.
        let held = Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)));
        {
            let dropped = budget.region::<Key, SharedAllocation<Shared>>("dropped", None);
            drop(dropped.insert_shared(Key(4), SharedAllocation::new(held.clone())));
            dropped.evict_all_for_test();
        }
        assert!(held.0.drop_hooks.lock().unwrap().is_empty());
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 1_000);
        drop(held);
        // A caller-held wrapper revives through the live map and counts too.
        let wrapper = region.insert_shared(
            Key(3),
            SharedAllocation::new(Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)))),
        );
        region.evict_all_for_test();
        assert!(region.revive(&Key(3)).is_some());
        assert_eq!(region.stats().revivals, 5);
        assert_eq!(
            region.revival_census_for_test(),
            RevivalCensus {
                operations: 5,
                distinct_values: 3
            }
        );
        drop(wrapper);
        region.invalidate(&Key(3));
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15993: a pinned owner charge kept its exclusive bytes accounted after the owner dropped"
    )]
    fn a_shared_part_outlives_the_exclusive_part_it_was_charged_with() {
        struct Owner(AllocationCharge);
        impl SelfCharged for Owner {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(10_000);
        let region = budget.region::<Key, SharedAllocation<Owner>>("split", None);
        let (charge, pin) = AllocationCharge::acquire_over_shared(&budget, 600, 400);
        let pin = pin.expect("both parts fit");
        assert_eq!((charge.bytes(), pin.bytes()), (400, 600));
        assert!(pin.is_charged_to(&budget));
        assert_eq!(budget.accounted_bytes(), 1_000);

        // Eviction weighs both parts: evicting the entry frees both when it
        // is the last holder.
        let owner = Arc::new(Owner(charge));
        let entry = SharedAllocation::new(owner.clone());
        assert_eq!(
            entry.eviction_bytes(),
            entry.retained_bytes() + 1_000,
            "the entry's eviction weight is both parts"
        );
        drop(region.insert(Key(1), entry));
        budget.run_pending_tasks();

        // The owner drops while the pin lives: only the shared part stays.
        region.invalidate(&Key(1));
        drop(owner);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 600);

        drop(pin);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn a_shared_part_is_released_when_the_exclusive_part_is_refused() {
        let budget = RetentionBudget::for_test_capacity(1_000);
        let (charge, pin) = AllocationCharge::acquire_over_shared(&budget, 600, 600);
        assert!(!charge.is_charged() && pin.is_none());
        assert_eq!(budget.accounted_bytes(), 0);
        let (charge, pin) = AllocationCharge::acquire_over_shared(&budget, 1_100, 10);
        assert!(!charge.is_charged() && pin.is_none());
        assert_eq!(budget.accounted_bytes(), 0);
        let other = RetentionBudget::for_test_capacity(1_000);
        let (_charge, pin) = AllocationCharge::acquire_over_shared(&budget, 100, 100);
        assert!(!pin.expect("fits").is_charged_to(&other));
    }

    #[test]
    fn cross_region_charge_and_caller_held_eviction() {
        let budget = RetentionBudget::for_test_capacity(1_600);
        let left = budget.region::<Key, Value>("left", None);
        let right = budget.region::<Key, Value>("right", None);
        let held = left.insert(Key(1), Value(300));
        let other = right.insert(Key(2), Value(300));
        budget.run_pending_tasks();
        assert!(budget.accounted_bytes() <= 1_600);
        left.evict_ready_for_test(&Key(1));
        budget.run_pending_tasks();
        assert!(left.get(&Key(1)).is_none());
        let held_charge = left.stats().deferred_bytes;
        assert!(held_charge > 0);
        assert_eq!(left.accounted_bytes(), held_charge);
        assert_eq!(left.peak_accounted_bytes(), held_charge);
        let before = budget.accounted_bytes();
        drop(held);
        budget.run_pending_tasks();
        assert!(budget.accounted_bytes() < before);
        assert_eq!(left.stats().deferred_bytes, 0);
        assert_eq!(left.accounted_bytes(), 0);
        assert_eq!(left.peak_accounted_bytes(), held_charge);
        drop(other);
        right.invalidate(&Key(2));
        budget.run_pending_tasks();
        drop(left.insert(Key(3), Value(300)));
        for _ in 0..100 {
            drop(right.insert(Key(4), Value(300)));
            budget.run_pending_tasks();
            if left.stats().evictions + right.stats().evictions > 0 {
                break;
            }
        }
        assert!(budget.accounted_bytes() <= 1_600);
        assert!(left.stats().evictions + right.stats().evictions > 0);
    }

    #[test]
    fn lru_trades_regions_and_pinned_charge_refuses() {
        let budget = RetentionBudget::for_test_capacity(1_600);
        let left = budget.region::<Key, Value>("trade-left", None);
        let right = budget.region::<Key, Value>("trade-right", None);
        drop(left.insert(Key(1), Value(300)));
        budget.run_pending_tasks();
        let admitted = right.insert(Key(2), Value(300));
        budget.run_pending_tasks();
        assert!(matches!(admitted, BudgetedValue::Retained(_)));
        assert!(left.get(&Key(1)).is_none());
        assert!(right.get(&Key(2)).is_some());
        assert_eq!(budget.accounted_bytes(), 1012);

        right.evict_ready_for_test(&Key(2));
        budget.run_pending_tasks();
        let refused = left.insert(Key(3), Value(300));
        assert!(matches!(
            refused,
            BudgetedValue::RequestOwned {
                cause: RefusalCause::NoCapacity,
                ..
            }
        ));
        assert_eq!(refused.0, 300);
        assert!(left.get(&Key(3)).is_none());
        assert!(left.revive(&Key(3)).is_none());
        drop(admitted);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: factory and plan holders must share one charge until final owner release"
    )]
    fn keyed_shared_backing_clones_scopes_refusals_and_final_release() {
        let bytes = 80;
        let charge = bytes + UNROUNDED_ENTRY_OVERHEAD_BYTES as u64;
        let budget = RetentionBudget::for_test_capacity(charge);
        let lease = budget.shared_backing_for(7, bytes).unwrap();
        let alias = budget.shared_backing_for(7, bytes).unwrap();
        assert!(Arc::ptr_eq(&lease.0, &alias.0));
        assert_eq!(lease.bytes(), bytes);
        assert_eq!(budget.accounted_bytes(), charge);
        let capacity = budget.0.keyed_backings.lock().unwrap().capacity();
        assert!(budget.shared_backing_for(7, bytes + 1).is_none());
        assert!(budget.shared_backing_for(8, bytes).is_none());
        assert!(budget.shared_backing_for(8, u64::MAX).is_none());
        {
            let index = budget.0.keyed_backings.lock().unwrap();
            assert_eq!(index.len(), 1);
            assert_eq!(index.capacity(), capacity);
        }
        assert_eq!(budget.accounted_bytes(), charge);
        let other = RetentionBudget::for_test_capacity(charge);
        let independent = other.shared_backing_for(7, bytes).unwrap();
        assert!(!Arc::ptr_eq(&lease.0, &independent.0));
        let clone = alias.clone();
        drop((lease, alias));
        assert_eq!(budget.accounted_bytes(), charge);
        drop(clone);
        assert_eq!(budget.accounted_bytes(), 0);
        assert_eq!(other.accounted_bytes(), charge);
        let index = budget.0.keyed_backings.lock().unwrap();
        assert!(index.is_empty());
        assert_eq!(index.capacity(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: concurrent same-ID holders must not publish multiple charged backing allocations"
    )]
    fn keyed_shared_backing_concurrent_acquisition_and_budget_drop() {
        let budget = RetentionBudget::for_test_capacity(4096);
        let rendezvous = Arc::new(std::sync::Barrier::new(2));
        let holders = std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..2)
                .map(|_| {
                    let budget = &budget;
                    let rendezvous = &rendezvous;
                    scope.spawn(move || {
                        rendezvous.wait();
                        budget.shared_backing_for(11, 100).unwrap()
                    })
                })
                .collect();
            tasks
                .into_iter()
                .map(|task| task.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(
            holders
                .iter()
                .all(|lease| Arc::ptr_eq(&lease.0, &holders[0].0))
        );
        assert_eq!(
            budget.accounted_bytes(),
            100 + UNROUNDED_ENTRY_OVERHEAD_BYTES as u64
        );
        let counter = Arc::clone(&budget.0.accounted);
        let weak_budget = Arc::downgrade(&budget.0);
        drop(budget);
        assert!(
            weak_budget.upgrade().is_none(),
            "leases must not retain BudgetInner"
        );
        assert_eq!(
            counter.load(Ordering::Acquire),
            100 + UNROUNDED_ENTRY_OVERHEAD_BYTES as u64
        );
        drop(holders);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: reclaim may publish the requested shared ID while admission is released for destructors"
    )]
    fn keyed_shared_backing_rechecks_after_reentrant_reclaim() {
        struct PublishOnDrop {
            budget: RetentionBudget,
            holder: Arc<Mutex<Option<SharedBackingLease>>>,
        }
        impl RetainedBytes for PublishOnDrop {
            fn retained_bytes(&self) -> usize {
                1000
            }
        }
        impl Drop for PublishOnDrop {
            fn drop(&mut self) {
                *self.holder.lock().unwrap() =
                    Some(self.budget.shared_backing_for(23, 100).unwrap());
            }
        }
        let budget = RetentionBudget::for_test_capacity(4096);
        let holder = Arc::new(Mutex::new(None));
        let region = budget.region::<Key, PublishOnDrop>("keyed-reentrant", None);
        drop(region.insert(
            Key(1),
            PublishOnDrop {
                budget: budget.clone(),
                holder: holder.clone(),
            },
        ));
        budget.run_pending_tasks();
        let id = region.inner.live.lock().unwrap().get(&Key(1)).unwrap().id;
        // Queue destruction, but leave it to shared_backing_for's reclaim
        // window to release admission and run the reentrant publication.
        assert!(budget.detach_resident_for_test(id));
        let outer = budget.shared_backing_for(23, 100).unwrap();
        let inner = holder.lock().unwrap().take().unwrap();
        assert!(Arc::ptr_eq(&outer.0, &inner.0));
        assert_eq!(
            budget.accounted_bytes(),
            100 + UNROUNDED_ENTRY_OVERHEAD_BYTES as u64
        );
        drop((outer, inner));
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: a delayed final drop must not remove a replacement weak owner at the same ID"
    )]
    fn keyed_shared_backing_delayed_drop_preserves_replacement() {
        let budget = RetentionBudget::for_test_capacity(4096);
        let old = budget.shared_backing_for(19, 70).unwrap();
        let old_weak = Arc::downgrade(&old.0);
        let mut index = budget.0.keyed_backings.lock().unwrap();
        let (finished, completion) = std::sync::mpsc::channel();
        let dropping = std::thread::spawn(move || {
            drop(old);
            finished
                .send(())
                .expect("completion receiver exists unless the test already timed out");
        });
        // Deadlock guards only, not performance assertions. Release the index
        // before failing, and detach rather than join a worker that timed out.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while old_weak.strong_count() != 0 {
            if std::time::Instant::now() >= deadline {
                drop(index);
                drop(dropping);
                panic!("old backing never entered final drop; index released, worker detached");
            }
            std::thread::yield_now();
        }
        // Force the otherwise scheduler-dependent replacement publication
        // between last-strong release and old destructor index cleanup. Use
        // normal admission for the replacement's payload/control charge.
        let mut replacement = budget
            .shared_backing(90 + UNROUNDED_ENTRY_OVERHEAD_BYTES as u64)
            .unwrap();
        let backing = Arc::get_mut(&mut replacement.0).unwrap();
        backing.bytes = 90;
        backing.keyed_owner = Some((Arc::downgrade(&budget.0), 19));
        index.insert(19, Arc::downgrade(&replacement.0));
        drop(index);
        if completion
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_err()
        {
            // A broken worker might still own the index mutex. Do not let
            // failure unwinding drop this lease and block on that same mutex.
            std::mem::forget(replacement);
            drop(dropping);
            panic!("old backing cleanup did not finish; worker detached, test lease leaked");
        }
        dropping
            .join()
            .expect("completed cleanup worker must not panic");
        let retained = budget.shared_backing_for(19, 90).unwrap();
        assert!(Arc::ptr_eq(&retained.0, &replacement.0));
        assert_eq!(
            budget.accounted_bytes(),
            90 + UNROUNDED_ENTRY_OVERHEAD_BYTES as u64
        );
        drop((retained, replacement));
        assert_eq!(budget.accounted_bytes(), 0);
        assert!(budget.0.keyed_backings.lock().unwrap().is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: shrinking a weak owner index must not leave uncharged backing capacity"
    )]
    fn keyed_shared_backing_index_capacity_shrinks_with_owners() {
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let mut leases: Vec<_> = (0..256)
            .map(|id| budget.shared_backing_for(id, 1).unwrap())
            .collect();
        while let Some(lease) = leases.pop() {
            drop(lease);
            let index = budget.0.keyed_backings.lock().unwrap();
            assert_eq!(index.len(), leases.len());
            assert_eq!(
                budget.accounted_bytes(),
                leases.len() as u64 * (1 + UNROUNDED_ENTRY_OVERHEAD_BYTES as u64)
            );
            // Include spare hash buckets, controls, backing/control blocks and
            // the index's fixed header in the per-entry conservative allowance.
            if index.is_empty() {
                assert_eq!(index.capacity(), 0);
            } else {
                let buckets = index
                    .capacity()
                    .saturating_mul(8)
                    .div_ceil(7)
                    .next_power_of_two();
                let metadata = buckets * (std::mem::size_of::<(usize, Weak<SharedBacking>)>() + 1)
                    + 16
                    + std::mem::size_of_val(&*index)
                    + index.len()
                        * (std::mem::size_of::<SharedBacking>() + 2 * std::mem::size_of::<usize>());
                assert!(metadata <= index.len() * UNROUNDED_ENTRY_OVERHEAD_BYTES);
            }
        }
    }

    #[test]
    fn revival_and_shared_backing_charge_once() {
        let budget = RetentionBudget::for_test_capacity(3_000);
        let region = budget.region::<Key, Value>("values", None);
        let lease = budget.shared_backing(400).expect("backing fits");
        let held = region.insert_with_backing(Key(1), Value(100), Some(lease.clone()));
        let charge = budget.accounted_bytes();
        region.evict_ready_for_test(&Key(1));
        budget.run_pending_tasks();
        let revived = region.revive(&Key(1)).expect("caller held live allocation");
        let (BudgetedValue::Retained(held), Some(revived)) = (held, Some(revived)) else {
            panic!("admission did not retain");
        };
        assert!(held.ptr_eq(&revived));
        assert_eq!(budget.accounted_bytes(), charge);
        drop(lease);
        drop(revived);
        drop(held);
        region.invalidate(&Key(1));
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    fn cap_order(region: &BudgetRegion<Key, Value>) -> Vec<u64> {
        let ids = region
            .inner
            .live
            .lock()
            .unwrap()
            .iter()
            .map(|(key, entry)| (entry.id, key.0))
            .collect::<HashMap<_, _>>();
        region
            .inner
            .cap
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .order()
            .into_iter()
            .map(|id| ids[&id])
            .collect()
    }

    #[test]
    fn byte_cap_reclaims_its_own_lru_before_the_owner_reclaims() {
        let charge = (ENTRY_OVERHEAD_BYTES + 8 + 64) as u64;
        let budget = RetentionBudget::for_test_capacity(3 * charge);
        let other = budget.region::<Key, Value>("other", None);
        let capped = budget.region_with_byte_cap::<Key, Value>("capped", 2 * charge);
        assert_eq!(capped.byte_cap(), Some(2 * charge));
        drop(other.insert(Key(0), Value(64)));
        drop(capped.insert(Key(1), Value(64)));
        drop(capped.insert(Key(2), Value(64)));
        assert!(capped.get(&Key(1)).is_some());

        drop(capped.insert(Key(3), Value(64)));

        assert_eq!(cap_order(&capped), [1, 3]);
        assert!(capped.get(&Key(2)).is_none());
        assert!(other.get(&Key(0)).is_some());
        assert_eq!(budget.accounted_bytes(), 3 * charge);
    }

    #[test]
    fn byte_cap_refuses_oversized_entries_without_local_eviction() {
        let charge = (ENTRY_OVERHEAD_BYTES + 8 + 64) as u64;
        let budget = RetentionBudget::for_test_capacity(4 * charge);
        let capped = budget.region_with_byte_cap::<Key, Value>("capped", charge);
        drop(capped.insert(Key(1), Value(64)));

        assert!(matches!(
            capped.insert(Key(2), Value(65)),
            BudgetedValue::RequestOwned {
                cause: RefusalCause::Oversized,
                ..
            }
        ));

        assert_eq!(cap_order(&capped), [1]);
        assert_eq!(capped.stats().refused_admissions, 1);
    }

    #[test]
    fn byte_cap_replacement_preserves_other_members() {
        let charge = (ENTRY_OVERHEAD_BYTES + 8 + 64) as u64;
        let budget = RetentionBudget::for_test_capacity(4 * charge);
        let capped = budget.region_with_byte_cap::<Key, Value>("capped", 2 * charge);
        drop(capped.insert(Key(1), Value(64)));
        drop(capped.insert(Key(2), Value(64)));

        drop(capped.insert(Key(1), Value(63)));

        assert_eq!(cap_order(&capped), [2, 1]);
        assert_eq!((*capped.get(&Key(1)).unwrap()).0, 63);
        assert_eq!(budget.accounted_bytes(), 2 * charge - 1);
    }

    #[test]
    fn owner_pressure_can_evict_byte_capped_members() {
        let charge = (ENTRY_OVERHEAD_BYTES + 8 + 64) as u64;
        let budget = RetentionBudget::for_test_capacity(2 * charge);
        let capped = budget.region_with_byte_cap::<Key, Value>("capped", 2 * charge);
        let other = budget.region::<Key, Value>("other", None);
        let held = capped.insert(Key(1), Value(64));
        drop(capped.insert(Key(2), Value(64)));
        // Pin the evicted wrapper so revival can rejoin with its actual charge.
        capped.evict_ready_for_test(&Key(1));
        assert_eq!(cap_order(&capped), [2]);
        assert!(capped.revive(&Key(1)).is_some());
        assert_eq!(cap_order(&capped), [2, 1]);
        drop(held);

        drop(other.insert(Key(3), Value(64)));

        assert_eq!(cap_order(&capped), [1]);
        assert!(other.get(&Key(3)).is_some());
        assert_eq!(budget.accounted_bytes(), 2 * charge);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14785: every capped admission looked up each retained ID in the owner cache, quadratic until the cap filled"
    )]
    fn entry_cap_admission_makes_constant_cache_lookups() {
        let cap = 4096;
        let budget = RetentionBudget::for_test_capacity(1 << 34);
        let region = budget.region::<Key, Value>("capped", Some(cap));
        let mut most = 0;
        for key in 0..6083u64 {
            let before = lookups();
            drop(region.insert(Key(key), Value(64)));
            let made = lookups() - before;
            // One lookup per cap eviction, none while the cap has room,
            // however many entries the region retains.
            assert_eq!(made, u64::from(key >= cap as u64), "admission {key}");
            most = most.max(made);
        }
        assert_eq!(most, 1);
        let storage = region
            .inner
            .cap
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .nodes
            .capacity();
        assert!(
            storage <= cap + 2,
            "{storage} node slots for a cap of {cap}"
        );
        region.run_pending_tasks();
        assert_eq!(region.stats().entries, cap);
        assert_eq!(
            cap_order(&region),
            (6083 - cap as u64..6083).collect::<Vec<_>>()
        );
    }

    #[test]
    fn entry_cap_evicts_exactly_the_least_recent_member() {
        let budget = RetentionBudget::for_test_capacity(1 << 20);
        let region = budget.region::<Key, Value>("capped", Some(3));
        let held = region.insert(Key(1), Value(64));
        drop(region.insert(Key(2), Value(64)));
        drop(region.insert(Key(3), Value(64)));
        assert!(region.get(&Key(1)).is_some());
        assert_eq!(cap_order(&region), [2, 3, 1]);
        drop(region.insert(Key(4), Value(64)));
        assert!(region.get(&Key(2)).is_none());
        assert_eq!(cap_order(&region), [3, 1, 4]);
        // Invalidation leaves the cap through the cache's listener alone.
        region.invalidate(&Key(3));
        assert_eq!(cap_order(&region), [1, 4]);
        drop(region.insert(Key(5), Value(64)));
        drop(region.insert(Key(6), Value(64)));
        assert_eq!(cap_order(&region), [4, 5, 6]);
        assert!(region.get(&Key(1)).is_none());
        // A held value revives under its old ID as the newest member.
        let id = region.inner.live.lock().unwrap()[&Key(1)].id;
        let lru = region.inner.cap.as_ref().unwrap().clone();
        assert!(region.revive(&Key(1)).is_some());
        assert_eq!(cap_order(&region), [5, 6, 1]);
        // Revived again before the cache reported the previous admission's
        // removal: the late report names the old generation and keeps it.
        let generation_of = |lru: &CapLru, id| lru.nodes[lru.slots[&id]].generation;
        {
            let mut lru = lru.lock().unwrap();
            let previous = generation_of(&lru, id);
            let current = lru.admit(id, 42);
            let total = lru.total_bytes;
            assert_eq!(generation_of(&lru, id), current);
            // A read whose hit came from the earlier admission cannot touch
            // the new one.
            assert!(!lru.touch(id, previous));
            lru.remove(id, previous);
            assert_eq!(lru.total_bytes, total);
        }
        assert_eq!(cap_order(&region), [5, 6, 1]);
        // Reinserting a resident key replaces it without evicting another.
        drop(region.insert(Key(6), Value(64)));
        assert_eq!(cap_order(&region), [5, 1, 6]);
        region.run_pending_tasks();
        assert_eq!(region.stats().entries, 3);
        // A member the cache dropped before its notification arrived is
        // skipped at the front, not counted against the resident members.
        let unreported = u64::MAX;
        let resident = [5, 1, 6].map(|key| region.inner.live.lock().unwrap()[&Key(key)].id);
        {
            let mut lru = lru.lock().unwrap();
            lru.entry_cap = Some(4);
            lru.admit(unreported, 64);
            for id in resident {
                let generation = lru.nodes[lru.slots[&id]].generation;
                assert!(lru.touch(id, generation));
            }
        }
        let before = lookups();
        drop(region.insert(Key(7), Value(64)));
        assert_eq!(lookups() - before, 1);
        assert_eq!(cap_order(&region), [5, 1, 6, 7]);
        region.run_pending_tasks();
        assert_eq!(region.stats().entries, 4);
        // A read racing an admission that has chosen its victim, but not yet
        // invalidated it, misses instead of losing its recency.
        let victim = region.inner.live.lock().unwrap()[&Key(5)].id;
        assert_eq!(lru.lock().unwrap().pop_oldest(None, None), victim);
        {
            // The victim is still resident; only its cap membership is gone.
            let value = region.inner.live.lock().unwrap()[&Key(5)]
                .value
                .upgrade()
                .expect("the victim is still resident");
            assert!(value.is_resident());
        }
        assert!(region.get(&Key(5)).is_none());
        assert_eq!(cap_order(&region), [1, 6, 7]);
        {
            let guard = budget.admission();
            assert!(budget.remove_resident(&guard, victim, false));
        }
        drop(held);
        // The largest cap leaves room for the replaced member too.
        let unbounded = budget.region::<Key, Value>("unbounded", Some(usize::MAX));
        drop(unbounded.insert(Key(1), Value(64)));
        drop(unbounded.insert(Key(1), Value(64)));
        assert!(unbounded.get(&Key(1)).is_some());
        assert_eq!(cap_order(&unbounded), [1]);
    }

    #[test]
    fn entry_cap_storage_shrinks_with_its_members_and_keeps_order() {
        let mut lru = CapLru::new(Some(1000), None);
        let generations = (0..1000u64).map(|id| lru.admit(id, 1)).collect::<Vec<_>>();
        assert!(lru.touch(10, generations[10]));
        // Remove all but ten members, the touched one included among them.
        for id in (0..1000u64).filter(|id| id % 100 != 10) {
            lru.remove(id, generations[id as usize]);
        }
        assert!(
            lru.nodes.len() < 64,
            "storage {} for 10 members",
            lru.nodes.len()
        );
        let mut expected = (0..1000u64)
            .filter(|id| id % 100 == 10 && *id != 10)
            .collect::<Vec<_>>();
        expected.push(10);
        assert_eq!(lru.order(), expected);
        assert!(lru.touch(110, generations[110]));
        lru.admit(5000, 1);
        expected.retain(|id| *id != 110);
        expected.extend([110, 5000]);
        assert_eq!(lru.order(), expected);
        assert_eq!(lru.pop_oldest(None, None), expected[0]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14785: a capped admission promoted every member of its region in the owner's LRU"
    )]
    fn entry_cap_admission_does_not_promote_other_members() {
        let budget = RetentionBudget::for_test_capacity(4 * 812);
        let capped = budget.region::<Key, Value>("capped", Some(8));
        let open = budget.region::<Key, Value>("open", None);
        drop(capped.insert(Key(1), Value(100)));
        budget.run_pending_tasks();
        drop(open.insert(Key(2), Value(100)));
        budget.run_pending_tasks();
        drop(capped.insert(Key(3), Value(100)));
        budget.run_pending_tasks();
        drop(capped.insert(Key(4), Value(100)));
        budget.run_pending_tasks();
        // Owner order by use is 1, 2, 3, 4: the next admission evicts 1.
        drop(open.insert(Key(5), Value(100)));
        budget.run_pending_tasks();
        assert!(capped.get(&Key(1)).is_none());
        assert!(open.get(&Key(2)).is_some());
        assert_eq!(cap_order(&capped), [3, 4]);
    }

    /// Admission cost against the entry cap, and capped reads in parallel.
    /// Run with `--ignored --nocapture` under `--cargo-profile measure`.
    #[test]
    #[ignore]
    fn entry_cap_admission_microbenchmark() {
        for cap in [256usize, 1024, 4096, 32768] {
            let inserts = cap as u64 * 3 / 2;
            for entry_cap in [Some(cap), None] {
                let budget = RetentionBudget::for_test_capacity(1 << 36);
                let region = budget.region::<Key, Value>("bench", entry_cap);
                let started = std::time::Instant::now();
                for key in 0..inserts {
                    drop(region.insert(Key(key), Value(64)));
                }
                let elapsed = started.elapsed();
                eprintln!(
                    "admit entry_cap={entry_cap:?} inserts={inserts} total={elapsed:?} per_admission={:?}",
                    elapsed / inserts as u32
                );
            }
        }
        for entry_cap in [Some(4096usize), None] {
            let budget = RetentionBudget::for_test_capacity(1 << 36);
            let region = budget.region::<Key, Value>("bench", entry_cap);
            for key in 0..4096u64 {
                drop(region.insert(Key(key), Value(64)));
            }
            let threads = 8;
            let reads = 200_000u64;
            let started = std::time::Instant::now();
            thread::scope(|scope| {
                for thread in 0..threads {
                    let region = &region;
                    scope.spawn(move || {
                        for read in 0..reads {
                            let key = (read * 7919 + thread * 131) % 4096;
                            assert!(region.get(&Key(key)).is_some());
                        }
                    });
                }
            });
            let elapsed = started.elapsed();
            eprintln!(
                "parallel get entry_cap={entry_cap:?} threads={threads} reads={} total={elapsed:?} per_read={:?}",
                threads * reads,
                elapsed / (threads * reads) as u32
            );
        }
    }

    #[test]
    fn refusal_and_entry_cap() {
        let budget = RetentionBudget::for_test_capacity(2_000);
        let region = budget.region::<Key, Value>("capped", Some(1));
        let first = region.insert(Key(1), Value(100));
        let second = region.insert(Key(2), Value(100));
        region.run_pending_tasks();
        assert!(region.get(&Key(1)).is_none());
        assert!(region.get(&Key(2)).is_some());
        assert!(matches!(second, BudgetedValue::Retained(_)));
        assert_eq!(region.stats().entries, 1);
        let large = region.insert(Key(3), Value(3_000));
        assert!(matches!(
            large,
            BudgetedValue::RequestOwned {
                cause: RefusalCause::Oversized,
                ..
            }
        ));
        assert_eq!(large.0, 3_000);
        assert!(region.get(&Key(3)).is_none());
        assert!(region.revive(&Key(3)).is_none());
        drop((first, second, large));
        let huge_budget = RetentionBudget::for_test_capacity(u64::MAX);
        let huge = huge_budget.region::<Key, Value>("huge", None);
        let value = huge.insert(Key(4), Value(u32::MAX as usize));
        assert!(matches!(
            value,
            BudgetedValue::RequestOwned {
                cause: RefusalCause::WeightOverflow,
                ..
            }
        ));
        assert!(huge.get(&Key(4)).is_none());
        assert_eq!(huge_budget.accounted_bytes(), 0);
        drop(value);
    }

    #[test]
    fn refused_flight_is_usable_without_retention() {
        let budget = RetentionBudget::for_test_capacity(700);
        let cache = BudgetedValueCache::new(budget.region::<Key, Value>("refused-flight", None));
        let token = CancellationToken::new();
        let (acquired, _) = cache.acquire(&Key(1), &token);
        let BudgetedValueAcquisition::Leader { permit } = acquired else {
            panic!("leader");
        };
        let value = permit.publish_complete(Value(500));
        assert!(matches!(
            value,
            BudgetedValue::RequestOwned {
                cause: RefusalCause::Oversized,
                ..
            }
        ));
        assert_eq!(value.0, 500);
        assert!(cache.get_ready(&Key(1), &token).is_none());
        assert!(cache.region().revive(&Key(1)).is_none());
        assert_eq!(budget.accounted_bytes(), 0);
        let (acquired, _) = cache.acquire(&Key(2), &token);
        let BudgetedValueAcquisition::Leader { permit } = acquired else {
            panic!("leader");
        };
        let value = permit.publish_request_owned(Value(10));
        assert!(matches!(
            value,
            BudgetedValue::RequestOwned {
                cause: RefusalCause::RequestOnly,
                ..
            }
        ));
        assert!(cache.get_ready(&Key(2), &token).is_none());
    }

    #[test]
    fn last_drop_clears_live_and_next_demand_rebuilds() {
        let budget = RetentionBudget::for_test_capacity(2_000);
        let cache = BudgetedValueCache::new(budget.region::<Key, Value>("rebuild", None));
        let token = CancellationToken::new();
        let (acquired, _) = cache.acquire(&Key(1), &token);
        let BudgetedValueAcquisition::Leader { permit } = acquired else {
            panic!("leader");
        };
        permit.publish_complete(Value(100));
        let (acquired, _) = cache.acquire(&Key(1), &token);
        let BudgetedValueAcquisition::Cached { value } = acquired else {
            panic!("cached");
        };
        cache.region().evict_ready_for_test(&Key(1));
        drop(value);
        cache.region().run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
        assert!(cache.region().revive(&Key(1)).is_none());
        let (acquired, _) = cache.acquire(&Key(1), &token);
        assert!(matches!(acquired, BudgetedValueAcquisition::Leader { .. }));
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#9737: a build running across invalidate_all published its old-snapshot value into the cleared cache"
    )]
    #[test]
    fn invalidation_fences_a_running_build() {
        let budget = RetentionBudget::for_test_capacity(4_000);
        let cache = BudgetedValueCache::new(budget.region::<Key, Value>("fenced", None));
        let token = CancellationToken::new();
        for invalidate_all in [true, false] {
            let (acquired, _) = cache.acquire(&Key(1), &token);
            let BudgetedValueAcquisition::Leader { permit } = acquired else {
                panic!("expected leader");
            };
            if invalidate_all {
                cache.invalidate_all();
            } else {
                cache.invalidate(&Key(1));
            }
            // A request after the invalidation starts its own flight rather
            // than joining the fenced one.
            let (fresh, _) = cache.acquire(&Key(1), &token);
            let BudgetedValueAcquisition::Leader { permit: fresh } = fresh else {
                panic!("a new request must not join a fenced flight");
            };
            assert!(matches!(
                permit.publish_complete(Value(100)),
                BudgetedValue::RequestOwned { .. }
            ));
            assert!(
                cache.get_ready(&Key(1), &token).is_none(),
                "the fenced build's value never enters the region"
            );
            assert!(matches!(
                fresh.publish_complete(Value(200)),
                BudgetedValue::Retained(_)
            ));
            assert_eq!(
                cache.get_ready(&Key(1), &token).expect("fresh value").0,
                200
            );
            cache.invalidate(&Key(1));
        }
    }

    #[test]
    fn single_flight_and_registration_cleanup() {
        let budget = RetentionBudget::for_test_capacity(4_000);
        let cache = BudgetedValueCache::new(budget.region::<Key, Value>("flight", None));
        let token = CancellationToken::new();
        let (acquired, _) = cache.acquire(&Key(1), &token);
        let BudgetedValueAcquisition::Leader { permit } = acquired else {
            panic!("expected leader");
        };
        assert!(cache.build_in_flight(&Key(1)));
        let barrier = Arc::new(Barrier::new(2));
        let follower = cache.clone();
        let follower_barrier = barrier.clone();
        let child = thread::spawn(move || {
            follower_barrier.wait();
            follower.acquire(&Key(1), &CancellationToken::new()).0
        });
        barrier.wait();
        while cache.waiters_for_test(&Key(1)) == 0 {
            thread::yield_now();
        }
        permit.publish_complete(Value(100));
        let BudgetedValueAcquisition::Cached { value } = child.join().expect("follower") else {
            panic!("follower missed value");
        };
        assert_eq!(value.0, 100);
        assert!(!cache.build_in_flight(&Key(1)));
        let (acquired, _) = cache.acquire(&Key(2), &token);
        let BudgetedValueAcquisition::Leader { permit } = acquired else {
            panic!("expected leader");
        };
        permit.publish_rejected();
        assert!(!cache.build_in_flight(&Key(2)));
        let (acquired, _) = cache.acquire(&Key(3), &token);
        let BudgetedValueAcquisition::Leader { permit } = acquired else {
            panic!("expected leader");
        };
        drop(permit);
        assert!(!cache.build_in_flight(&Key(3)));
        let cancelled = CancellationToken::new();
        let (acquired, _) = cache.acquire(&Key(4), &cancelled);
        let BudgetedValueAcquisition::Leader { permit } = acquired else {
            panic!("leader");
        };
        cancelled.cancel();
        drop(permit);
        assert!(!cache.build_in_flight(&Key(4)));
        assert!(matches!(
            cache.acquire(&Key(4), &cancelled).0,
            BudgetedValueAcquisition::Cancelled
        ));
    }
    #[test]
    fn probe_accounts_for_deferred_and_resident() {
        let budget = RetentionBudget::for_test_capacity(3_000);
        let region = budget.region::<Key, Value>("probe-regression", None);
        let held = region.insert(Key(1), Value(980)); // charge 1692
        region.evict_ready_for_test(&Key(1));
        drop(region.insert(Key(2), Value(480))); // charge 1192, resident
        region.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 2884);
        let candidate = region.insert(Key(3), Value(480));
        region.run_pending_tasks();
        assert!(matches!(candidate, BudgetedValue::Retained(_)));
        assert!(region.get(&Key(2)).is_none());
        assert_eq!(budget.accounted_bytes(), 2884);
        drop(held);
    }

    #[test]
    fn charge_survives_blocked_value_drop() {
        use std::sync::mpsc;
        struct BlockingValue {
            observed: mpsc::Sender<u64>,
            release: Mutex<mpsc::Receiver<()>>,
            budget: RetentionBudget,
        }
        impl RetainedBytes for BlockingValue {
            fn retained_bytes(&self) -> usize {
                100
            }
        }
        impl Drop for BlockingValue {
            fn drop(&mut self) {
                self.observed.send(self.budget.accounted_bytes()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
            }
        }
        let budget = RetentionBudget::for_test_capacity(2000);
        let region = budget.region::<Key, BlockingValue>("blocked-drop", None);
        let (observed_tx, observed_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let handle = region.insert(
            Key(1),
            BlockingValue {
                observed: observed_tx,
                release: Mutex::new(release_rx),
                budget: budget.clone(),
            },
        );
        region.invalidate(&Key(1));
        region.run_pending_tasks();
        let child = thread::spawn(move || drop(handle));
        assert_eq!(observed_rx.recv().unwrap(), 812);
        assert_eq!(budget.accounted_bytes(), 812);
        release_tx.send(()).unwrap();
        child.join().unwrap();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn rejected_followers_share_failure_wave() {
        let budget = RetentionBudget::for_test_capacity(2000);
        let cache = BudgetedValueCache::new(budget.region::<Key, Value>("failure-wave", None));
        let (first, _) = cache.acquire(&Key(1), &CancellationToken::new());
        let BudgetedValueAcquisition::Leader { permit } = first else {
            panic!("leader")
        };
        let follower = cache.clone();
        let child = thread::spawn(move || follower.acquire(&Key(1), &CancellationToken::new()).0);
        while cache.waiters_for_test(&Key(1)) == 0 {
            thread::yield_now();
        }
        permit.publish_rejected();
        assert!(matches!(
            child.join().unwrap(),
            BudgetedValueAcquisition::Rejected
        ));
        assert!(matches!(
            cache.acquire(&Key(1), &CancellationToken::new()).0,
            BudgetedValueAcquisition::Leader { .. }
        ));
    }

    #[test]
    fn two_owners_keep_shared_backing() {
        let budget = RetentionBudget::for_test_capacity(3000);
        let region = budget.region::<Key, Value>("two-owner", None);
        let lease = budget.shared_backing(400).unwrap();
        let first = region.insert_with_backing(Key(1), Value(100), Some(lease.clone()));
        let second = region.insert_with_backing(Key(2), Value(100), Some(lease.clone()));
        drop(lease);
        region.invalidate(&Key(1));
        region.invalidate(&Key(2));
        region.run_pending_tasks();
        drop(first);
        assert_eq!(budget.accounted_bytes(), 1212);
        drop(second);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn concurrent_admission_drop_stress() {
        let budget = RetentionBudget::for_test_capacity(3000);
        let region = budget.region::<Key, Value>("stress", None);
        thread::scope(|scope| {
            for worker in 0..4 {
                let budget = budget.clone();
                let region = region.clone();
                scope.spawn(move || {
                    for iteration in 0..100 {
                        let key = Key(worker * 100 + iteration);
                        let value = region.insert(key.clone(), Value(100));
                        region.invalidate(&key);
                        drop(value);
                        budget.run_pending_tasks();
                        assert!(budget.accounted_bytes() <= 3000);
                    }
                });
            }
        });
        region.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16637: reclaim evicted externally pinned entries at the eviction frontier, so one deficit evicted the whole unpinned working set behind them"
    )]
    fn pinned_entries_at_the_eviction_frontier_are_skipped() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        // Charges: a 300-byte shared allocation plus its 728-byte entry, and
        // three 812-byte entries. The budget holds exactly these four.
        let budget = RetentionBudget::for_test_capacity(3_464);
        let shared_region = budget.region::<Key, SharedAllocation<Shared>>("pinned-shared", None);
        let value_region = budget.region::<Key, Value>("pinned-values", None);
        let shared = Arc::new(Shared(AllocationCharge::acquire(&budget, 300)));
        let pinned_shared = shared_region.insert(Key(1), SharedAllocation::new(shared.clone()));
        let pinned_value = value_region.insert(Key(2), Value(100));
        drop(value_region.insert(Key(3), Value(100)));
        drop(value_region.insert(Key(4), Value(100)));
        budget.run_pending_tasks();
        assert!(matches!(pinned_shared, BudgetedValue::Retained(_)));
        assert!(matches!(pinned_value, BudgetedValue::Retained(_)));
        assert_eq!(budget.accounted_bytes(), 3_464);

        // The candidate needs 812 bytes. The first two entries are pinned and
        // the third covers the deficit on its own, so reclaim evicts exactly
        // one entry and frees exactly the deficit.
        let admitted = value_region.insert(Key(5), Value(100));
        assert!(matches!(admitted, BudgetedValue::Retained(_)));
        budget.run_pending_tasks();
        assert!(
            value_region.get(&Key(3)).is_none(),
            "the unpinned entry paid"
        );
        assert!(
            value_region.get(&Key(2)).is_some(),
            "the pinned retained value stayed resident"
        );
        assert!(
            value_region.get(&Key(4)).is_some(),
            "an entry behind the pinned ones survived"
        );
        assert!(
            shared_region.get(&Key(1)).is_some(),
            "the pinned shared allocation stayed resident"
        );
        assert_eq!(budget.eviction_count(), 1);
        assert_eq!(value_region.stats().evictions, 1);
        assert_eq!(budget.accounted_bytes(), 3_464);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16637: an unsatisfiable admission evicted every unpinned entry it examined and then still refused"
    )]
    fn unsatisfiable_admission_evicts_nothing() {
        let budget = RetentionBudget::for_test_capacity(3_000);
        let region = budget.region::<Key, Value>("refused-reclaim", None);
        let pinned = region.insert(Key(1), Value(100));
        drop(region.insert(Key(2), Value(100)));
        budget.run_pending_tasks();
        assert!(matches!(pinned, BudgetedValue::Retained(_)));
        assert_eq!(budget.accounted_bytes(), 1_624);

        // The candidate needs 2,712 bytes; the deficit is 1,336, more than the
        // one unpinned entry can free. Pinned entries cannot cover the rest.
        let refused = region.insert(Key(3), Value(2_000));
        assert!(matches!(
            refused,
            BudgetedValue::RequestOwned {
                cause: RefusalCause::NoCapacity,
                ..
            }
        ));
        assert_eq!(budget.eviction_count(), 0, "a refusal evicts nothing");
        assert_eq!(region.stats().entries, 2);
        assert_eq!(region.stats().evictions, 0);
        assert!(region.get(&Key(1)).is_some());
        assert!(region.get(&Key(2)).is_some());
        assert_eq!(budget.accounted_bytes(), 1_624);
        assert_eq!(
            budget.0.admission.lock().unwrap().pinned_pressure_refusals,
            1
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16637: RegionInner::snapshot upgraded every tracked value at once, so a concurrent admission saw them as pinned and refused"
    )]
    fn snapshot_observation_does_not_pin_residents() {
        // A snapshot reads each value through an upgraded handle. Holding that
        // handle must not zero the value's reclaimable bytes, or every entry a
        // snapshot inspects looks pinned to a concurrent admission.
        let budget = RetentionBudget::for_test_capacity(10_000);
        let region = budget.region::<Key, Value>("snapshot-handle", None);
        drop(region.insert(Key(1), Value(100)));
        let id = region.inner.live.lock().unwrap()[&Key(1)].id;
        let weak = region.inner.tracked.lock().unwrap()[&id].clone();
        let held = weak.upgrade().expect("the entry is resident");
        {
            let guard = budget.admission();
            let table = guard.table();
            assert_eq!(
                table.entries[&id]
                    .entry
                    .reclaimable_bytes_peek(&budget.0.accounted),
                812,
                "a snapshot's temporary strong handle must not pin the entry"
            );
        }
        drop(held);

        // Run real region snapshots while admissions keep reclaiming. Four
        // bytes of extra need per byte of charge means one resident covers a
        // deficit; a snapshot that held a whole batch of upgraded handles
        // would pin every resident at once and refuse.
        let budget = RetentionBudget::for_test_capacity(32 * 812);
        let region = budget.region::<Key, Value>("snapshot-pin", None);
        for key in 0..32u64 {
            assert!(matches!(
                region.insert(Key(key), Value(100)),
                BudgetedValue::Retained(_)
            ));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let refused = Arc::new(Mutex::new(Vec::new()));
        thread::scope(|scope| {
            let stop = &stop;
            let observed_region = &region;
            let observer = scope.spawn(move || {
                let mut samples = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let _ = observed_region.inner.snapshot();
                    samples += 1;
                }
                samples
            });
            for key in 100..200u64 {
                if !matches!(
                    region.insert(Key(key), Value(0)),
                    BudgetedValue::Retained(_)
                ) {
                    refused.lock().unwrap().push(key);
                }
            }
            stop.store(true, Ordering::Relaxed);
            observer.join().unwrap()
        });
        assert!(
            refused.lock().unwrap().is_empty(),
            "admissions were refused while a snapshot observed the region: {:?}",
            refused.lock().unwrap()
        );
        assert!(
            region.stats().entries >= 30,
            "the region stayed populated: {}",
            region.stats().entries
        );
    }

    #[test]
    fn touch_order_evicts_untouched_before_newer_ticks() {
        const CHARGE: u64 = 812;
        let budget = RetentionBudget::for_test_capacity(24 * CHARGE);
        let region = budget.region::<Key, Value>("touch-order", None);
        for key in 0..24u64 {
            assert!(matches!(
                region.insert(Key(key), Value(100)),
                BudgetedValue::Retained(_)
            ));
        }
        budget.run_pending_tasks();
        // Key(7) gets the oldest tick, Key(0) the newest.
        for key in (0..8u64).rev() {
            assert!(region.get(&Key(key)).is_some());
        }
        // One candidate needs 17 entries. Sixteen untouched entries cover
        // 12,992 bytes, so the seventeenth victim is the coldest touched read:
        // Key(7) with the oldest tick.
        let admitted = region.insert(Key(99), Value(13_092));
        assert!(matches!(admitted, BudgetedValue::Retained(_)));
        budget.run_pending_tasks();
        assert_eq!(budget.eviction_count(), 17);
        for key in 8..24u64 {
            assert!(
                region.get(&Key(key)).is_none(),
                "untouched Key({key}) was colder than every touched read"
            );
        }
        assert!(
            region.get(&Key(7)).is_none(),
            "the oldest touched read went before the newer ones"
        );
        for key in 0..7u64 {
            assert!(
                region.get(&Key(key)).is_some(),
                "newer touched Key({key}) survived"
            );
        }
        assert!(region.get(&Key(99)).is_some());
    }

    #[test]
    fn parked_reentry_is_bounded() {
        const CHARGE: u64 = 812;
        // Phase 1: a formerly pinned entry is rediscovered within
        // ceil(parked / 8) reclaims even while other evictions cover each
        // deficit, because the bounded probe rotates through the parked list.
        let budget = RetentionBudget::for_test_capacity(31 * CHARGE);
        let region = budget.region::<Key, Value>("parked-reentry", None);
        let mut held = Vec::new();
        for key in 0..24u64 {
            let value = region.insert(Key(key), Value(100));
            assert!(matches!(value, BudgetedValue::Retained(_)));
            held.push(value);
        }
        drop(region.insert(Key(100), Value(100)));
        for key in 101..=105u64 {
            drop(region.insert(Key(key), Value(100)));
        }
        budget.run_pending_tasks();
        let reclaim = |additional: u64| {
            let guard = budget.admission();
            budget.reclaim_available(&guard, additional)
        };
        // Residency checks here read the value's atomic flag instead of
        // `get`, whose use tick would give an entry a promotion and change
        // which pass the probe reaches it in.
        let resident = |key: u64| {
            region
                .inner
                .live
                .lock()
                .unwrap()
                .get(&Key(key))
                .is_some_and(|entry| {
                    entry
                        .value
                        .upgrade()
                        .is_some_and(|value| value.is_resident())
                })
        };
        // Parks the 24 pinned entries and evicts the one unpinned candidate.
        assert!(reclaim(2 * CHARGE));
        assert!(!resident(100));
        let parked = budget.0.admission.lock().unwrap().parked_order();
        assert_eq!(parked.len(), 24);
        let target = region.inner.live.lock().unwrap()[&Key(23)].id;
        assert!(parked.contains(&target));

        // Unpin the entry farthest from the probe window.
        drop(held.remove(23));
        assert!(reclaim(3 * CHARGE));
        assert!(resident(23), "first probe window");
        assert!(!resident(101));
        assert!(reclaim(4 * CHARGE));
        assert!(resident(23), "second probe window");
        assert!(!resident(102));
        assert!(reclaim(5 * CHARGE));
        assert!(
            !resident(23),
            "third probe window reaches the unpinned entry"
        );
        assert!(
            !budget
                .0
                .admission
                .lock()
                .unwrap()
                .parked_order()
                .contains(&target)
        );
        assert!(resident(103));
        assert!(resident(0), "pinned entries stayed resident");

        // Phase 2: with an empty candidate list the same pass sweeps the
        // parked list, so the entry leaves as soon as it becomes evictable.
        let budget = RetentionBudget::for_test_capacity(4 * CHARGE);
        let region = budget.region::<Key, Value>("parked-empty", None);
        let mut held = Vec::new();
        for key in 0..4u64 {
            let value = region.insert(Key(key), Value(100));
            assert!(matches!(value, BudgetedValue::Retained(_)));
            held.push(value);
        }
        let guard = budget.admission();
        assert!(
            !budget.reclaim_available(&guard, 4 * CHARGE),
            "nothing unpinned can cover the deficit"
        );
        assert_eq!(guard.table().parked_order().len(), 4);
        drop(held.pop());
        assert!(budget.reclaim_available(&guard, 1));
        assert!(region.get(&Key(3)).is_none());
        assert_eq!(budget.eviction_count(), 1);
    }

    #[test]
    fn multi_region_shared_allocation_without_external_holders_is_evictable() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        // Two 728-byte entries share one 1,000-byte allocation. The budget
        // holds exactly those two entries and the allocation.
        let budget = RetentionBudget::for_test_capacity(2_456);
        let left = budget.region::<Key, SharedAllocation<Shared>>("shared-left", None);
        let right = budget.region::<Key, SharedAllocation<Shared>>("shared-right", None);
        let candidates = budget.region::<Key, Value>("shared-candidate", None);
        let shared = Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)));
        drop(left.insert(Key(1), SharedAllocation::new(shared.clone())));
        drop(right.insert(Key(1), SharedAllocation::new(shared.clone())));
        drop(shared);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 2_456);
        // Both entries hold the allocation and no one else does, so each frees
        // its own entry charge and stays a candidate.
        let admitted = candidates.insert(Key(2), Value(16));
        assert!(matches!(admitted, BudgetedValue::Retained(_)));
        assert!(left.get(&Key(1)).is_none());
        assert!(
            right.get(&Key(1)).is_some(),
            "only one shared entry had to leave"
        );
        assert_eq!(budget.accounted_bytes(), 2_456);

        // When a single deficit requires freeing the shared payload too, a pass
        // that selects all resident copies credits the shared payload on the
        // final copy instead of falsely refusing.
        let budget = RetentionBudget::for_test_capacity(2_456);
        let left = budget.region::<Key, SharedAllocation<Shared>>("joint-left", None);
        let right = budget.region::<Key, SharedAllocation<Shared>>("joint-right", None);
        let candidates = budget.region::<Key, Value>("joint-candidate", None);
        let shared = Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)));
        drop(left.insert(Key(1), SharedAllocation::new(shared.clone())));
        drop(right.insert(Key(1), SharedAllocation::new(shared.clone())));
        drop(shared);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 2_456);
        let admitted = candidates.insert(Key(2), Value(1_200));
        assert!(
            matches!(admitted, BudgetedValue::Retained(_)),
            "evicting both unpinned resident copies frees the shared payload"
        );
        assert!(left.get(&Key(1)).is_none());
        assert!(right.get(&Key(1)).is_none());
        assert_eq!(budget.eviction_count(), 2);

        // #15993: an external pin contributes no reclaimable bytes. The entry
        // can free its 728-byte charge and the 400-byte exclusive lease, but
        // not the 600-byte shared pin another holder keeps.
        let budget = RetentionBudget::for_test_capacity(1_728);
        let region = budget.region::<Key, SharedAllocation<Shared>>("split", None);
        let (charge, pin) = AllocationCharge::acquire_over_shared(&budget, 600, 400);
        let pin = pin.expect("both parts fit");
        let owner = Arc::new(Shared(charge));
        drop(region.insert(Key(1), SharedAllocation::new(owner.clone())));
        drop(owner);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 1_728);
        let guard = budget.admission();
        assert!(
            !budget.reclaim_available(&guard, 1_200),
            "the shared pin is held elsewhere, so it is not reclaimable"
        );
        assert_eq!(budget.eviction_count(), 0);
        assert!(region.get(&Key(1)).is_some());
        assert!(budget.reclaim_available(&guard, 1_000));
        drop(guard);
        assert!(region.get(&Key(1)).is_none());
        assert_eq!(
            budget.accounted_bytes(),
            600,
            "the externally held shared pin stays charged"
        );
        drop(pin);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn removal_causes_are_distinguished() {
        struct Tracked(Arc<AtomicU64>);
        impl RetainedBytes for Tracked {
            fn retained_bytes(&self) -> usize {
                64
            }
        }
        impl Drop for Tracked {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn callback(counter: &Arc<AtomicU64>) -> Arc<dyn Fn() + Send + Sync> {
            let counter = counter.clone();
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            })
        }

        // Global size eviction: counted, and the callback runs.
        let budget = RetentionBudget::for_test_capacity(812);
        let region = budget.region::<Key, Value>("size-eviction", None);
        let callbacks = Arc::new(AtomicU64::new(0));
        drop(region.insert_with_eviction_callback(Key(1), Value(100), callback(&callbacks)));
        assert!(matches!(
            region.insert(Key(2), Value(100)),
            BudgetedValue::Retained(_)
        ));
        budget.run_pending_tasks();
        assert!(region.get(&Key(1)).is_none());
        assert_eq!(budget.eviction_count(), 1);
        assert_eq!(region.stats().evictions, 1);
        assert_eq!(callbacks.load(Ordering::SeqCst), 1);

        // Explicit invalidation: not counted, no callback.
        let budget = RetentionBudget::for_test_capacity(10_000);
        let region = budget.region::<Key, Value>("explicit", None);
        let callbacks = Arc::new(AtomicU64::new(0));
        drop(region.insert_with_eviction_callback(Key(1), Value(100), callback(&callbacks)));
        budget.run_pending_tasks();
        region.invalidate(&Key(1));
        budget.run_pending_tasks();
        assert!(region.get(&Key(1)).is_none());
        assert_eq!(budget.eviction_count(), 0);
        assert_eq!(region.stats().evictions, 0);
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);

        // Key replacement: not counted, no callback for the replaced value.
        let budget = RetentionBudget::for_test_capacity(10_000);
        let region = budget.region::<Key, Value>("replacement", None);
        let callbacks = Arc::new(AtomicU64::new(0));
        drop(region.insert_with_eviction_callback(Key(1), Value(100), callback(&callbacks)));
        drop(region.insert_with_eviction_callback(Key(1), Value(100), callback(&callbacks)));
        budget.run_pending_tasks();
        assert_eq!(region.stats().entries, 1);
        assert_eq!(budget.eviction_count(), 0);
        assert_eq!(region.stats().evictions, 0);
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);

        // Per-region cap eviction: not counted, no callback, and the victim is
        // removed from the parked list as well as the candidate list.
        let budget = RetentionBudget::for_test_capacity(2 * 812);
        let region = budget.region_with_byte_cap::<Key, Value>("capped-parked", 812);
        let callbacks = Arc::new(AtomicU64::new(0));
        let held = region.insert_with_eviction_callback(Key(1), Value(100), callback(&callbacks));
        budget.run_pending_tasks();
        let capped_id = region.inner.live.lock().unwrap()[&Key(1)].id;
        {
            let guard = budget.admission();
            assert!(!budget.reclaim_available(&guard, 2 * 812));
        }
        assert!(
            budget
                .0
                .admission
                .lock()
                .unwrap()
                .parked_order()
                .contains(&capped_id)
        );
        drop(region.insert(Key(2), Value(100)));
        budget.run_pending_tasks();
        assert!(region.get(&Key(1)).is_none());
        assert_eq!(region.stats().entries, 1);
        assert_eq!(budget.eviction_count(), 0);
        assert_eq!(region.stats().evictions, 0);
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);
        assert!(
            !budget
                .0
                .admission
                .lock()
                .unwrap()
                .parked_order()
                .contains(&capped_id),
            "a cap eviction unlinks the entry from the parked list"
        );
        drop(held);

        // Budget drop: values drop directly, with no eviction or callback.
        let budget = RetentionBudget::for_test_capacity(10_000);
        let dropped = Arc::new(AtomicU64::new(0));
        let callbacks = Arc::new(AtomicU64::new(0));
        let owner_evictions = budget.0.evicted_entries.clone();
        let region = budget.region::<Key, Tracked>("budget-drop", None);
        drop(region.insert_with_eviction_callback(
            Key(1),
            Tracked(dropped.clone()),
            callback(&callbacks),
        ));
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        drop(region);
        drop(budget);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);
        assert_eq!(owner_evictions.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn pinned_pressure_refusals_counts_refused_reclaims() {
        let budget = RetentionBudget::for_test_capacity(812);
        let region = budget.region::<Key, Value>("pressure", None);
        let held = region.insert(Key(1), Value(100));
        budget.run_pending_tasks();
        let refusals =
            |budget: &RetentionBudget| budget.0.admission.lock().unwrap().pinned_pressure_refusals;
        assert_eq!(refusals(&budget), 0);
        assert!(matches!(
            region.insert(Key(2), Value(100)),
            BudgetedValue::RequestOwned {
                cause: RefusalCause::NoCapacity,
                ..
            }
        ));
        assert_eq!(refusals(&budget), 1);
        drop(held);
        assert!(matches!(
            region.insert(Key(2), Value(100)),
            BudgetedValue::Retained(_)
        ));
        assert_eq!(
            refusals(&budget),
            1,
            "a reclaim that evicted does not count as pinned pressure"
        );
    }

    #[test]
    fn required_memory_settlement_reclaims_available_unpinned_entries_under_partial_pinning() {
        // Capacity 3,000 holds one pinned 1,000-byte entry (812 + 188) and one
        // unpinned 1,000-byte entry. Process-required growth to 2,500 puts
        // occupancy at 4,500 (deficit 1,500) while nonresident stays below
        // capacity. Settlement must still evict the available unpinned entry
        // while keeping the pinned one.
        let process = ProcessRequiredMemory::for_tests();
        let budget = RetentionBudget::with_process_required_for_test(3_000, process.clone());
        let region = budget.region::<Key, Value>("required-partial", None);
        let pinned = region.insert(Key(1), Value(288));
        drop(region.insert(Key(2), Value(288)));
        budget.run_pending_tasks();
        assert!(matches!(pinned, BudgetedValue::Retained(_)));
        assert_eq!(budget.accounted_bytes(), 2_000);

        process.grow(2_500);
        budget.run_pending_tasks();
        assert!(
            region.get(&Key(2)).is_none(),
            "the unpinned entry must be reclaimed for required memory"
        );
        assert!(
            region.get(&Key(1)).is_some(),
            "the pinned entry stays resident while nonresident < capacity"
        );
        assert_eq!(budget.accounted_bytes(), 1_000);
        assert_eq!(budget.eviction_count(), 1);
        assert_eq!(
            budget.0.admission.lock().unwrap().pinned_pressure_refusals,
            0,
            "required-memory settlement is not an optional admission refusal"
        );

        // A required allocation on the same budget also reclaims available
        // unpinned residents even when pinned entries prevent clearing the full
        // deficit.
        let budget = RetentionBudget::for_test_capacity(3_000);
        let region = budget.region::<Key, Value>("required-alloc-partial", None);
        let pinned = region.insert(Key(1), Value(288));
        drop(region.insert(Key(2), Value(288)));
        budget.run_pending_tasks();
        assert!(matches!(pinned, BudgetedValue::Retained(_)));
        let required = AllocationCharge::acquire_required(&budget, 2_500);
        assert!(required.is_charged());
        assert!(region.get(&Key(2)).is_none());
        assert!(region.get(&Key(1)).is_some());
        assert_eq!(budget.accounted_bytes(), 3_500);
        drop(required);
        drop(pinned);
    }

    #[test]
    fn cross_budget_shared_allocation_does_not_credit_foreign_budget_bytes() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        // Payload is charged to `foreign`, but its only resident wrapper lives
        // in `local` alongside a pinned entry. Evicting the wrapper frees only
        // its 728-byte entry charge in `local`, not the 2,000-byte payload in
        // `foreign`. An admission requiring 1,500 bytes in `local` must see
        // that 728 < 1,500 and refuse atomically with zero evictions.
        let foreign = RetentionBudget::for_test_capacity(10_000);
        let local = RetentionBudget::for_test_capacity(2_000);
        let local_shared = local.region::<Key, SharedAllocation<Shared>>("foreign-shared", None);
        let local_values = local.region::<Key, Value>("local-values", None);
        let shared = Arc::new(Shared(AllocationCharge::acquire(&foreign, 2_000)));
        drop(local_shared.insert(Key(1), SharedAllocation::new(shared)));
        let pinned = local_values.insert(Key(2), Value(100));
        local.run_pending_tasks();
        assert!(matches!(pinned, BudgetedValue::Retained(_)));
        assert_eq!(foreign.accounted_bytes(), 2_000);
        assert_eq!(local.accounted_bytes(), 728 + 812);

        let refused = local_values.insert(Key(3), Value(1_200));
        assert!(matches!(
            refused,
            BudgetedValue::RequestOwned {
                cause: RefusalCause::NoCapacity,
                ..
            }
        ));
        assert_eq!(
            local.eviction_count(),
            0,
            "foreign payload bytes must not be credited to local reclaim"
        );
        assert!(local_shared.get(&Key(1)).is_some());
        assert_eq!(foreign.accounted_bytes(), 2_000);
        drop(pinned);
    }

    #[test]
    fn concurrent_reads_and_evictions_preserve_atomic_refusal_and_pin_safety() {
        // Hammer `get()` from multiple readers while a writer inserts entries
        // that require reclaiming from a tight budget. Synchronization through
        // `Charged::state` ensures that once an entry is selected for eviction
        // no concurrent `get()` can pin it, and once a `get()` succeeds the
        // entry is never evicted while held.
        const CHARGE: u64 = 812;
        let budget = RetentionBudget::for_test_capacity(8 * CHARGE);
        let region = budget.region::<Key, Value>("concurrent-read-evict", None);
        for key in 0..8u64 {
            assert!(matches!(
                region.insert(Key(key), Value(100)),
                BudgetedValue::Retained(_)
            ));
        }
        let stop = Arc::new(AtomicBool::new(false));
        thread::scope(|scope| {
            for reader in 0..4u64 {
                let stop = &stop;
                let region = &region;
                scope.spawn(move || {
                    let mut i = reader;
                    while !stop.load(Ordering::Relaxed) {
                        if let Some(held) = region.get(&Key(i % 64)) {
                            assert_eq!((*held).0, 100);
                        }
                        i = i.wrapping_add(1);
                    }
                });
            }
            for key in 8..500u64 {
                let _ = region.insert(Key(key % 64), Value(100));
            }
            stop.store(true, Ordering::Relaxed);
        });
        budget.run_pending_tasks();
        assert!(
            budget.accounted_bytes() <= budget.capacity_bytes(),
            "budget stayed within capacity after concurrent reads and evictions"
        );
        region.invalidate_all();
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn option_shared_allocation_forwards_reclaim_hooks() {
        struct Shared(AllocationCharge);
        impl SelfCharged for Shared {
            fn allocation_charge(&self) -> &AllocationCharge {
                &self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let shared = Arc::new(Shared(AllocationCharge::acquire(&budget, 4_096)));
        let wrapped = Some(SharedAllocation::new(Arc::clone(&shared)));
        assert_wrapper_reclaim_forwarding(&budget, wrapped, Some(shared), 4_096);
    }

    #[test]
    #[should_panic(expected = "without forwarding reclaimable_bytes_as_resident")]
    fn wrapper_overriding_eviction_bytes_without_reclaim_hook_panics() {
        struct UnforwardedWrapper(usize);
        impl RetainedBytes for UnforwardedWrapper {
            fn retained_bytes(&self) -> usize {
                std::mem::size_of::<Self>()
            }
            fn eviction_bytes(&self) -> usize {
                std::mem::size_of::<Self>() + self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let region = budget.region::<Key, UnforwardedWrapper>("unforwarded", None);
        drop(region.insert(Key(1), UnforwardedWrapper(4_096)));
    }

    #[test]
    fn resident_table_compaction_releases_high_water_allocations() {
        let budget = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let region = budget.region::<Key, Value>("high-water", None);
        for key in 0..1_000u64 {
            assert!(matches!(
                region.insert(Key(key), Value(16)),
                BudgetedValue::Retained(_)
            ));
        }
        {
            let table = budget.0.admission.lock().unwrap();
            assert!(table.nodes.capacity() >= 1_000);
            assert!(table.entries.capacity() >= 1_000);
        }
        region.invalidate_all();
        budget.run_pending_tasks();
        let table = budget.0.admission.lock().unwrap();
        assert_eq!(table.entries.len(), 0);
        assert_eq!(
            table.entries.capacity(),
            0,
            "empty resident map must release high-water buckets"
        );
        assert_eq!(
            table.nodes.capacity(),
            0,
            "empty resident arena must release high-water node slots"
        );
        assert_eq!(
            table.free.capacity(),
            0,
            "empty resident free list must release high-water capacity"
        );
    }

    #[test]
    fn panicking_eviction_callback_unwinds_without_double_panic() {
        let budget = RetentionBudget::for_test_capacity(812);
        let region = budget.region::<Key, Value>("panicking-callback", None);
        drop(region.insert_with_eviction_callback(
            Key(1),
            Value(100),
            Arc::new(|| panic!("intentional callback panic")),
        ));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(region.insert(Key(2), Value(100)));
        }));
        assert!(
            result.is_err(),
            "the eviction callback panic must unwind cleanly rather than aborting"
        );
        assert_eq!(budget.accounted_bytes(), 0);
        assert!(matches!(
            region.insert(Key(3), Value(100)),
            BudgetedValue::Retained(_)
        ));
    }

    #[test]
    fn oversized_shared_backing_refuses_without_scanning_residents() {
        let process = ProcessRequiredMemory::for_tests();
        let budget = RetentionBudget::with_process_required_for_test(4_000, process.clone());
        let region = budget.region::<Key, Value>("oversized-backing", None);
        drop(region.insert(Key(1), Value(100)));
        drop(region.insert(Key(2), Value(100)));
        budget.run_pending_tasks();
        assert_eq!(region.stats().entries, 2);

        let pass_before = budget.0.admission.lock().unwrap().pass_id;
        let refusals_before = budget.0.admission.lock().unwrap().pinned_pressure_refusals;

        // Reservation larger than capacity refuses in O(1) without scanning.
        assert!(budget.shared_backing(4_001).is_none());
        assert!(budget.shared_backing_for(42, 4_000).is_none());
        // Reservation exceeding capacity minus process_required also refuses
        // without scanning residents.
        process.grow(1_000);
        assert!(budget.shared_backing(3_001).is_none());

        let table = budget.0.admission.lock().unwrap();
        assert_eq!(
            table.pass_id, pass_before,
            "impossible reservation must not scan residents"
        );
        assert_eq!(
            table.pinned_pressure_refusals, refusals_before,
            "impossible reservation is not pinned pressure"
        );
        drop(table);
        assert_eq!(budget.eviction_count(), 0);
        assert!(region.get(&Key(1)).is_some());
        assert!(region.get(&Key(2)).is_some());
    }
}

#[cfg(test)]
mod allocated_charge_pins {
    use super::*;
    #[test]
    fn keyed_refusing_backing_keeps_master_metadata_charge() {
        let budget = RetentionBudget::for_test_capacity(8192);
        let backing = budget.shared_backing_for(7, 128).expect("room");
        assert_eq!(budget.accounted_bytes(), 640);
        assert_eq!(backing.bytes(), 128);
        drop(backing);
        assert_eq!(budget.accounted_bytes(), 0);
    }
}

#[cfg(test)]
mod resident_refusal_execution_tests {
    use super::*;
    use crate::analyzer::carried_context::{CarriedContext, EvaluationExecution};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16582: required settlement counted an optional reservation and evicted an innocent resident during victim destruction"
    )]
    fn required_settlement_ignores_foreign_optional_reservations() {
        struct Value(usize);
        impl RetainedBytes for Value {
            fn retained_bytes(&self) -> usize {
                self.0
            }
        }
        let budget = RetentionBudget::for_test_capacity(4000);
        let region = budget.region::<u64, Value>("pair-reservation-settlement", None);
        let competitor = Arc::new(Mutex::new(None));
        let observed = competitor.clone();
        let competing_budget = budget.clone();
        drop(region.insert_with_eviction_callback(
            1,
            Value(500),
            Arc::new(move || {
                // Before the selected value drops: both original entries' charges
                // still exist. Required settlement must ignore the optional claim.
                assert_eq!(competing_budget.accounted_bytes(), 1924);
                *observed.lock().unwrap() = competing_budget.shared_backing(2000);
            }),
        ));
        drop(region.insert(2, Value(0)));
        drop(region.get(&2));
        // Key8 + header704 + value:1212 and712. Reclaiming only entry1
        // fits the pair beside entry2:3000+712 <=4000.
        assert_eq!(budget.accounted_bytes(), 1924);
        let (charge, pin) = AllocationCharge::acquire_over_shared(&budget, 1800, 1200);
        assert!(charge.is_charged());
        assert!(pin.is_some());
        assert!(competitor.lock().unwrap().is_none());
        assert_eq!(
            budget.eviction_count(),
            1,
            "required settlement evicted an innocent entry"
        );
        assert!(region.get(&2).is_some());
        assert_eq!(budget.accounted_bytes(), 3712);
        assert!(budget.accounted_peak_bytes() <= budget.capacity_bytes());
        assert!(budget.accounted_bytes() <= budget.capacity_bytes());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16582: atomic reclaim released admission while draining, so a concurrent request took the freed bytes"
    )]
    fn shared_pair_reserves_reclaimed_room_during_unlocked_drain() {
        struct Value;
        impl RetainedBytes for Value {
            fn retained_bytes(&self) -> usize {
                500
            }
        }
        let budget = RetentionBudget::for_test_capacity(4000);
        let region = budget.region::<u64, Value>("pair-drain-reservation", None);
        drop(region.insert(1, Value));
        assert_eq!(budget.accounted_bytes(), 1212);
        let competitor = Arc::new(Mutex::new(None));
        let observed = competitor.clone();
        let competing_budget = budget.clone();
        *budget.0.after_drain.lock().unwrap() = Some(Box::new(move || {
            // This is the unlocked interval after victim destruction, before
            // admission is reacquired. Keep a successful competing lease alive.
            *observed.lock().unwrap() = competing_budget.shared_backing(2000);
        }));
        let (charge, pin) = AllocationCharge::acquire_over_shared(&budget, 1800, 1200);
        assert!(
            charge.is_charged(),
            "pair refused after evictions={}, competitor={}",
            budget.eviction_count(),
            competitor.lock().unwrap().is_some()
        );
        assert!(pin.is_some());
        assert!(competitor.lock().unwrap().is_none());
        assert_eq!(budget.eviction_count(), 1);
        assert_eq!(budget.accounted_bytes(), 3000);
        assert!(budget.accounted_peak_bytes() <= budget.capacity_bytes());
        assert!(budget.accounted_bytes() <= budget.capacity_bytes());
        assert_eq!(budget.0.reserved.load(Ordering::Acquire), 0);
        drop(charge);
        drop(pin);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16582: acquire_over_shared reclaimed per half, so a refused pair could evict"
    )]
    fn shared_pair_refusal_does_not_evict_for_its_first_half() {
        struct Value;
        impl RetainedBytes for Value {
            fn retained_bytes(&self) -> usize {
                500
            }
        }
        let budget = RetentionBudget::for_test_capacity(4000);
        let region = budget.region::<u64, Value>("pair-atomic", None);
        drop(region.insert(1, Value));
        drop(region.insert(2, Value));
        let before = budget.accounted_bytes();
        let (charge, pin) = AllocationCharge::acquire_over_shared(&budget, 1800, 2500);
        assert!(!charge.is_charged());
        assert!(pin.is_none());
        assert_eq!(budget.accounted_bytes(), before);
        assert_eq!(budget.eviction_count(), 0);
        assert!(region.get(&1).is_some());
        assert!(region.get(&2).is_some());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16582: acquire_over_shared reclaimed per half, so a refused pair could evict"
    )]
    fn shared_pair_pinned_pressure_refusal_keeps_the_unpinned_resident() {
        struct Value;
        impl RetainedBytes for Value {
            fn retained_bytes(&self) -> usize {
                500
            }
        }
        // Equal halves are a control. The unequal halves are the old defect:
        // 1800 exceeds the initial 1576 free bytes, so its individual admission
        // evicted the unpinned entry before 1200 refused against the pinned one.
        for (shared, exclusive) in [(1500, 1500), (1800, 1200)] {
            let budget = RetentionBudget::for_test_capacity(4000);
            let region = budget.region::<u64, Value>("pair-pinned", None);
            let pinned = region.insert(1, Value);
            drop(region.insert(2, Value));
            let before = budget.accounted_bytes();
            assert_eq!(before, 2424);
            let (charge, pin) = AllocationCharge::acquire_over_shared(&budget, shared, exclusive);
            assert!(!charge.is_charged());
            assert!(pin.is_none());
            assert_eq!(
                budget.accounted_bytes(),
                before,
                "pair=({shared}, {exclusive})"
            );
            assert_eq!(budget.eviction_count(), 0, "pair=({shared}, {exclusive})");
            assert!(region.get(&2).is_some());
            drop(pinned);
        }
    }

    #[test]
    fn refusal_is_sticky_across_transported_work_and_preserves_lane_paid_value() {
        let evaluation = Arc::new(EvaluationExecution::default());
        let _scope = evaluation.install();
        let carried = CarriedContext::current();
        let worker = std::thread::spawn(move || {
            carried.run(|| {
                let owner = RetentionBudget::retain_nothing();
                Accounted::charged_with_bytes(&owner, vec![42u8; 32], 32)
            })
        });
        let fallback = worker.join().expect("transported refusal");
        assert_eq!(fallback.as_slice(), &[42; 32]);
        assert!(fallback.allocation_charge().resident_refused());
        assert!(!fallback.allocation_charge().is_charged());
        assert_eq!(evaluation.resident_refusals(), 1);
        assert!(
            evaluation.verdict().is_content(),
            "a successful fallback stays reusable"
        );
        crate::analyzer::carried_context::mark_budget_refusal();
        assert_eq!(
            evaluation.verdict(),
            crate::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                crate::analyzer::reuse_verdict::ExecutionCause::Other
            )
        );
        let next = EvaluationExecution::default();
        assert_eq!(next.resident_refusals(), 0);
        assert!(next.verdict().is_content());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: backing allocation refusals were missing from region observations"
    )]
    fn backing_refusals_are_distinct_from_region_admission_refusals() {
        use crate::analyzer::carried_context::{EvaluationExecution, ResidentRefusalScope};
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation_guard = evaluation.install();
        let scope = Arc::new(ResidentRefusalScope::default());
        let _scope_guard = scope.install();
        let budget = RetentionBudget::for_test_capacity(4096);
        let region = budget.region::<u64, u64>("22182.backing", Some(0));
        region.record_full_build();
        assert_eq!(region.full_builds(), 1);
        let stats = region.stats();
        assert_eq!(stats.full_builds, 1);
        assert_eq!(
            (
                stats.refused_admissions,
                stats.backing_refusals,
                stats.backing_refused_bytes
            ),
            (0, 0, 0)
        );
        assert!(!scope.refused());
        assert_eq!(evaluation.resident_refusals(), 0);
        region.record_backing_refusal(100);
        let stats = region.stats();
        assert_eq!(
            (
                stats.refused_admissions,
                stats.backing_refusals,
                stats.backing_refused_bytes
            ),
            (1, 1, 100)
        );
        assert!(!scope.refused());
        assert_eq!(evaluation.resident_refusals(), 0);
        drop(region.insert(1, 1));
        let stats = region.stats();
        assert_eq!(
            (
                stats.refused_admissions,
                stats.backing_refusals,
                stats.backing_refused_bytes
            ),
            (2, 1, 100)
        );
    }
}

#[cfg(test)]
mod owner_accounted_scan_tests {
    use super::*;
    use crate::analyzer::carried_context::EvaluationExecution;
    use std::sync::Arc;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: refused scan inputs must remain charged and nonresident"
    )]
    fn owner_accounted_refusal_is_charged_but_cannot_be_admitted() {
        let budget = RetentionBudget::for_test_capacity(1);
        let evaluation = Arc::new(EvaluationExecution::default());
        let _guard = evaluation.install();
        let value = Arc::new(Accounted::owner_accounted_with_bytes(
            &budget,
            vec![0u8; 128],
            128,
        ));
        assert!(value.allocation_charge().is_charged());
        assert!(value.allocation_charge().resident_refused());
        assert!(budget.accounted_bytes() >= 128);
        assert_eq!(evaluation.resident_refusals(), 1);
        let region =
            budget.region::<u64, SharedAllocation<Accounted<Vec<u8>>>>("22182.owner", None);
        drop(region.insert_shared(0, SharedAllocation::new(Arc::clone(&value))));
        assert!(region.get(&0).is_none());
        assert!(region.revive(&0).is_none());
        let roomy = RetentionBudget::for_test_capacity(65536);
        let other =
            roomy.region::<u64, SharedAllocation<Accounted<Vec<u8>>>>("22182.roomy-gate", None);
        drop(other.insert_shared(0, SharedAllocation::new(Arc::clone(&value))));
        assert!(other.get(&0).is_none());
        assert!(other.revive(&0).is_none());
        let admitted = Arc::new(Accounted::owner_accounted_with_bytes(
            &roomy,
            vec![7u8; 32],
            32,
        ));
        assert!(!admitted.allocation_charge().resident_refused());
        drop(other.insert_shared(1, SharedAllocation::new(Arc::clone(&admitted))));
        assert!(other.get(&1).is_some());
        drop(value);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: active owner charges must evict optional residents"
    )]
    fn owner_charge_evicts_optional_residents() {
        let budget = RetentionBudget::for_test_capacity(4096);
        let region = budget.region::<u64, Vec<u8>>("22182.optional", None);
        drop(region.insert(1, vec![0; 512]));
        assert!(region.get(&1).is_some());
        let active = Accounted::owner_accounted_with_bytes(&budget, vec![0u8; 8192], 8192);
        assert!(active.allocation_charge().resident_refused());
        assert!(budget.accounted_bytes() >= 8192);
        assert!(region.get(&1).is_none());
        drop(active);
        assert_eq!(budget.accounted_bytes(), 0);
    }
}
