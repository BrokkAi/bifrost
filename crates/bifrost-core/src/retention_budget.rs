//! Independent retention budgets sharing one process-required memory account.
#[cfg(any(test, feature = "test-support"))]
use std::any::Any;
use std::any::TypeId;
use std::cell::RefCell;
use std::hash::Hash;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, Weak};

use crate::hash::HashMap;
use moka::policy::EvictionPolicy;
use moka::sync::Cache;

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
            + crate::allocation_size::allocation_size(
                self.capacity().saturating_mul(std::mem::size_of::<T>()),
            )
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
struct Ready {
    // All moka clones share this slot. The listener detaches its value so a
    // later epoch cleanup cannot become the value's final owner under admission.
    value: Option<Arc<Mutex<Option<DeferredDrop>>>>,
    weight: u32,
    evictions: Arc<AtomicU64>,
    /// The capped region's membership of this admission. The cache listener
    /// removes it if the cap has not already selected it for eviction.
    cap: Option<CapMembership>,
}
impl Clone for Ready {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            weight: self.weight,
            evictions: self.evictions.clone(),
            cap: self.cap.clone(),
        }
    }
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
    // Charges hold this counter, not the budget: the budget's cache holds the
    // charged values, so a strong budget reference in a charge is a cycle.
    accounted: Arc<AtomicU64>,
    accounted_peak: AtomicU64,
    // Lifetime total: request-region snapshots can disappear after eviction.
    evicted_entries: Arc<AtomicU64>,
    next_id: AtomicU64,
    admission: Mutex<()>,
    deferred: Arc<Mutex<Vec<DeferredDrop>>>,
    types: Mutex<HashMap<&'static str, (TypeId, TypeId)>>,
    entries: Cache<u64, Ready>,
    // Weak bookkeeping only; charges never keep BudgetInner or actual owners alive.
    keyed_backings: Mutex<HashMap<usize, Weak<SharedBacking>>>,
}
// Moka can destroy values while processing any cache operation. Its listener
// transfers ownership here; callbacks and final value drops run without admission.
struct Admission<'a> {
    budget: &'a RetentionBudget,
    lock: RefCell<Option<MutexGuard<'a, ()>>>,
    actions: RefCell<Vec<Box<dyn FnOnce()>>>,
}
impl Admission<'_> {
    fn defer(&self, action: impl FnOnce() + 'static) {
        self.actions.borrow_mut().push(Box::new(action));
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
        *self.lock.borrow_mut() = Some(
            self.budget
                .0
                .admission
                .lock()
                .expect("budget admission poisoned"),
        );
        true
    }
    /// Apply pending cache writes and destroy evicted values until a pass
    /// finds nothing deferred. Residency and accounting then agree, including
    /// for entries admitted while a drain had released admission.
    fn settle(&self) {
        loop {
            self.budget.0.entries.run_pending_tasks();
            if !self.drain() {
                return;
            }
        }
    }
}
impl Drop for Admission<'_> {
    fn drop(&mut self) {
        self.budget.reclaim_required(self, 0);
    }
}
/// Shared across all regions of one independent retention owner.
#[derive(Clone)]
pub struct RetentionBudget(Arc<BudgetInner>);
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
    fn reclaim_for(
        &self,
        admission: &Admission<'_>,
        additional: u64,
        evictions: Arc<AtomicU64>,
    ) -> bool {
        self.reclaim_required(admission, 0);
        if self.process_required_bytes() >= self.capacity_bytes() {
            return false;
        }
        let fits = self.reclaim_available(admission, additional, evictions);
        if !fits {
            // A drain can grow required process storage reentrantly.
            self.reclaim_required(admission, 0);
        }
        fits
    }
    fn reclaim_available(
        &self,
        admission: &Admission<'_>,
        additional: u64,
        evictions: Arc<AtomicU64>,
    ) -> bool {
        loop {
            admission.settle();
            let resident = self.0.entries.weighted_size();
            let nonresident = self
                .accounted_bytes()
                .saturating_sub(resident)
                .saturating_add(self.process_required_bytes());
            let Some(required) = nonresident.checked_add(additional) else {
                return false;
            };
            if required > self.0.capacity {
                return false;
            }
            if self.fits(additional) {
                return true;
            }
            self.probe_eviction(required, evictions.clone());
            // Judge progress by residency while admission is still held:
            // accounting can rise during the unlocked drain when another
            // admission refills the freed bytes.
            if self.0.entries.weighted_size() >= resident {
                admission.drain();
                return self.fits(additional);
            }
        }
    }
    // Moka weights are u32, so large reservations need several probes.
    fn probe_eviction(&self, required: u64, evictions: Arc<AtomicU64>) {
        let mut probes = Vec::new();
        let mut remaining = required;
        while remaining > 0 {
            let weight = remaining.min(u64::from(u32::MAX));
            let probe = self.0.next_id.fetch_add(1, Ordering::Relaxed);
            self.0.entries.insert(
                probe,
                Ready {
                    value: None,
                    weight: weight as u32,
                    evictions: evictions.clone(),
                    cap: None,
                },
            );
            probes.push(probe);
            remaining -= weight;
        }
        self.0.entries.run_pending_tasks();
        for probe in probes {
            self.0.entries.invalidate(&probe);
        }
        self.0.entries.run_pending_tasks();
    }
    // Required storage is never refused. Reclaim the possible room and settle
    // destruction outside admission, then recalculate after reentrant growth.
    fn reclaim_required(&self, guard: &Admission<'_>, bytes: u64) {
        let mut refused: Option<u64> = None;
        loop {
            guard.settle();
            let resident = self.0.entries.weighted_size();
            let nonresident = self
                .accounted_bytes()
                .saturating_sub(resident)
                .saturating_add(self.process_required_bytes());
            if nonresident >= self.0.capacity {
                if resident == 0 {
                    return;
                }
                self.probe_eviction(self.0.capacity.max(1), Arc::new(AtomicU64::new(0)));
                // Even pinned values must lose residency; their charges remain.
                guard.settle();
                if self.0.entries.weighted_size() >= resident {
                    return;
                }
                continue;
            }
            let room = bytes.min(self.0.capacity.saturating_sub(nonresident));
            if refused.is_some_and(|refused| room >= refused)
                || self.reclaim_available(guard, room, Arc::new(AtomicU64::new(0)))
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
        let deferred = Arc::new(Mutex::new(Vec::new()));
        let evicted_entries = Arc::new(AtomicU64::new(0));
        let observed_evictions = evicted_entries.clone();
        Self(Arc::new(BudgetInner {
            process_required,
            owner_id: NEXT_OWNER_ID.fetch_add(1, Ordering::Relaxed),
            sample_sequence: AtomicU64::new(0),
            regions: Mutex::new(HashMap::default()),
            capacity,
            accounted: Arc::new(AtomicU64::new(0)),
            accounted_peak: AtomicU64::new(0),
            evicted_entries,
            next_id: AtomicU64::new(1),
            admission: Mutex::new(()),
            deferred: deferred.clone(),
            types: Mutex::new(HashMap::default()),
            keyed_backings: Mutex::new(HashMap::default()),
            entries: Cache::builder()
                .max_capacity(capacity.max(1))
                .eviction_policy(EvictionPolicy::lru())
                .weigher(|_, ready: &Ready| ready.weight)
                .eviction_listener(move |id: Arc<u64>, ready: Ready, cause| {
                    if let Some(cap) = &ready.cap
                        && let Some(lru) = cap.lru.upgrade()
                    {
                        lru.lock()
                            .expect("region cap poisoned")
                            .remove(*id, cap.generation);
                    }
                    if let Some(mut value) = ready
                        .value
                        .as_ref()
                        .and_then(|slot| slot.lock().expect("resident value poisoned").take())
                    {
                        value.evicted = cause.was_evicted();
                        if value.evicted {
                            ready.evictions.fetch_add(1, Ordering::Relaxed);
                            observed_evictions.fetch_add(1, Ordering::Relaxed);
                        }
                        deferred
                            .lock()
                            .expect("deferred drops poisoned")
                            .push(value);
                    }
                })
                .build(),
        }))
    }
    /// Whether both handles are the same owner (one `Arc`), not merely equal capacity.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub fn owner_id(&self) -> u64 {
        self.0.owner_id
    }

    pub fn capacity_bytes(&self) -> u64 {
        self.0.capacity
    }
    /// The resident admission of `id`, as a use: it promotes the entry.
    fn use_resident(&self, id: u64) -> Option<Ready> {
        #[cfg(test)]
        tests::count_lookup();
        self.0.entries.get(&id)
    }
    /// Whether `id` is resident, without promoting it: moka does not treat
    /// `contains_key` as a read.
    fn is_resident(&self, id: u64) -> bool {
        #[cfg(test)]
        tests::count_lookup();
        self.0.entries.contains_key(&id)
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
        self.accounted_bytes()
            .checked_add(self.process_required_bytes())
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
                namespace: self.0.next_id.fetch_add(1, Ordering::Relaxed),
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
        let fits = self.reclaim_for(&guard, charge, Arc::new(AtomicU64::new(0)));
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
    fn shared_backing_locked(
        &self,
        _admission: &Admission<'_>,
        bytes: u64,
    ) -> Option<SharedBackingLease> {
        self.0.entries.run_pending_tasks();
        if !self.reclaim_for(_admission, bytes, Arc::new(AtomicU64::new(0))) {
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
    lease: Option<SharedBackingLease>,
    /// Whether one region entry currently carries these bytes in its
    /// eviction weight. Only one does, so entries sharing the allocation do
    /// not weigh it more than once.
    weighed: AtomicBool,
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
        Self::from_lease(budget.shared_backing(bytes as u64))
    }

    fn from_lease(lease: Option<SharedBackingLease>) -> Self {
        Self {
            lease,
            weighed: AtomicBool::new(false),
            drop_hooks: Mutex::new(Vec::new()),
        }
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
        Self::acquire_required(
            budget,
            bytes.saturating_add(crate::allocation_size::allocation_size(
                std::mem::size_of::<SharedBacking>() + 2 * std::mem::size_of::<usize>(),
            )),
        )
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
    pub fn bytes(&self) -> u64 {
        self.lease.as_ref().map_or(0, SharedBackingLease::bytes)
    }
    fn claim_weight(&self) -> bool {
        self.is_charged()
            && self
                .weighed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }
    fn release_weight(&self) {
        self.weighed.store(false, Ordering::Release);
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
            self.value.allocation_charge().release_weight();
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
        if self.value.allocation_charge().is_charged() {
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
            usize::try_from(self.value.allocation_charge().bytes()).unwrap_or(usize::MAX)
        } else {
            0
        };
        self.retained_bytes().saturating_add(allocation)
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
    revivals: AtomicU64,
    #[cfg(any(test, feature = "test-support"))]
    revival_tracker: Mutex<RevivalTracker<K>>,
}
impl<K, V> RegionInner<K, V> {
    /// Make room for a candidate before reclaiming from the owner. Invalidate
    /// each victim outside the cap lock because the listener also takes it.
    fn evict_for_byte_cap(&self, charge: u64, replacing: Option<u64>) -> bool {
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
            self.budget.0.entries.invalidate(&oldest);
            evicted = true;
        }
    }

    /// Join the caps before publication. Keep the replaced member resident
    /// until the live map points to the new admission.
    fn admit_cap(&self, id: u64, charge: u64, replacing: Option<u64>) -> Option<CapMembership> {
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
            // The check is defensive. Every insert into the owner's cache
            // happens under admission, and admission settles the cache
            // (moka's `run_pending_tasks` waits for housekeeping running on
            // any thread) before this decision, so no eviction can be
            // pending and every member is resident. A member the cache
            // dropped without reporting it yet would be skipped, not counted.
            if self.budget.is_resident(oldest) {
                self.budget.0.entries.invalidate(&oldest);
            }
        }
        Some(CapMembership {
            lru: Arc::downgrade(lru),
            generation,
        })
    }
    /// Record a use of the resident admission `ready` of `id` in the cap
    /// LRU. Returns false when the region has a cap and that admission is not a
    /// member, for example because an admission has already chosen to evict
    /// it, or the ID has since been revived under a new admission.
    fn touch_cap(&self, id: u64, ready: &Ready) -> bool {
        self.cap.as_ref().is_none_or(|lru| {
            let generation = ready
                .cap
                .as_ref()
                .expect("a capped region's entry carries its membership")
                .generation;
            lru.lock()
                .expect("region cap poisoned")
                .touch(id, generation)
        })
    }
}
impl<K, V> Drop for RegionInner<K, V> {
    /// A dropped region can revive nothing: release the drop hooks, and their
    /// registration charges, that held allocations still carry for it.
    fn drop(&mut self) {
        self.budget
            .0
            .regions
            .lock()
            .expect("region registry poisoned")
            .remove(&self.namespace);
        let entries = std::mem::take(&mut *self.live.lock().expect("region live map poisoned"));
        for entry in entries.into_values() {
            if let Some(revive) = entry.revive {
                revive.prune();
            }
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
    external: AtomicU64,
    weight: u32,
    on_drop: Option<Box<dyn Fn() + Send + Sync>>,
    on_evict: Option<Arc<dyn Fn() + Send + Sync>>,
    _backing: Option<SharedBackingLease>,
    _release: ChargeRelease,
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
        self.0.external.fetch_sub(1, Ordering::AcqRel);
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
        value.external.fetch_add(1, Ordering::AcqRel);
        Self(value)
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
pub struct RequestOwned<V>(Arc<V>);
impl<V> RequestOwned<V> {
    pub fn new(value: V) -> Self {
        Self(Arc::new(value))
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
        &self.0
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
    pub fn get(&self, key: &K) -> Option<Retained<V>> {
        // At most one retry, so a get under sustained replacement of its key
        // still ends; the caller recovers from a miss as from any other.
        let mut lost = None;
        for _ in 0..2 {
            let (id, weak) = {
                let live = self.inner.live.lock().expect("region live map poisoned");
                let entry = live.get(key)?;
                (entry.id, entry.value.clone())
            };
            if lost == Some(id) {
                return None;
            }
            let value = weak.upgrade()?;
            let ready = self.inner.budget.use_resident(id)?;
            // A hit also needs the entry to be a member of the cap after the
            // residency read; the touch records the use. A read that loses a
            // race with an admission's choice of victim, or with an
            // invalidation (whose listener leaves the cap synchronously),
            // changes no recency, and a read that wins is the most recent
            // member before any later choice. If the key was republished
            // under a new ID meanwhile, read that one instead.
            if self.inner.touch_cap(id, &ready) {
                return Some(Retained::from_arc(value));
            }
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

    pub fn revive(&self, key: &K) -> Option<Retained<V>> {
        let (stored_key, id, weak, revivable) = {
            let live = self.inner.live.lock().expect("region live map poisoned");
            let (stored_key, entry) = live.get_key_value(key)?;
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
        if !budget.reclaim_for(&guard, 0, self.inner.evictions.clone()) {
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
                let resident = budget.use_resident(id);
                let was_resident = resident.is_some();
                if let Some(ready) = resident {
                    // Admission excludes cap evictions, so resident means member.
                    let member = self.inner.touch_cap(id, &ready);
                    debug_assert!(member, "resident capped entry {id} is not a member");
                } else {
                    let cap_bytes = u64::from(value.weight);
                    if self.byte_cap().is_some_and(|cap| cap_bytes > cap) {
                        guard.defer(move || drop(value));
                        return None;
                    }
                    let cap = self.inner.admit_cap(id, cap_bytes, None);
                    budget.0.entries.insert(
                        id,
                        Ready {
                            value: Some(Arc::new(Mutex::new(Some(DeferredDrop {
                                value: Some(value.clone()),
                                callback: value.on_evict.clone(),
                                evicted: false,
                            })))),
                            weight: value.weight,
                            evictions: self.inner.evictions.clone(),
                            cap,
                        },
                    );
                    budget.0.entries.run_pending_tasks();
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
                Weak::ptr_eq(&entry.value, &Arc::downgrade(&revived.0))
                    && budget.is_resident(entry.id)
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
                if !self.inner.evict_for_byte_cap(cap_bytes, replacing) {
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
        let registration = self.inner.budget.0.next_id.fetch_add(1, Ordering::Relaxed);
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
        _admission: &Admission<'_>,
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
        self.inner.budget.reclaim_required(_admission, 0);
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
        budget.0.entries.run_pending_tasks();
        if self.inner.entry_cap == Some(0) {
            self.inner.refused.fetch_add(1, Ordering::Relaxed);
            return Err((value, RefusalCause::EntryCap));
        }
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
            if self.byte_cap().is_some() && self.inner.evict_for_byte_cap(cap_bytes, replacing) {
                _admission.settle();
                continue;
            }
            if !budget.reclaim_for(_admission, charge, self.inner.evictions.clone()) {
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
        let id = budget.0.next_id.fetch_add(1, Ordering::Relaxed);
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
            external: AtomicU64::new(0),
            weight,
            on_drop: Some(Box::new(cleanup)),
            on_evict: on_evict.clone(),
            _backing: backing,
            _release: ChargeRelease {
                accounted: budget.0.accounted.clone(),
                region_accounted: self.inner.accounted.clone(),
                charge,
            },
        });
        let cap = self.inner.admit_cap(id, cap_bytes, replacing);
        budget.0.entries.insert(
            id,
            Ready {
                value: Some(Arc::new(Mutex::new(Some(DeferredDrop {
                    value: Some(charged.clone()),
                    callback: on_evict,
                    evicted: false,
                })))),
                weight,
                evictions: self.inner.evictions.clone(),
                cap,
            },
        );
        charged.charge.store(charge, Ordering::Release);
        budget.account(_admission, charge);
        let region_bytes = self.inner.accounted.fetch_add(charge, Ordering::AcqRel) + charge;
        self.inner
            .peak_accounted
            .fetch_max(region_bytes, Ordering::Relaxed);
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
            budget.0.entries.invalidate(&replaced.id);
            if let Some(revive) = replaced.revive {
                _admission.defer(move || revive.prune());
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
        for id in ids {
            self.inner.budget.0.entries.invalidate(&id);
        }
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
            self.inner.budget.0.entries.invalidate(&id);
            self.run_pending_tasks();
        }
    }
    /// Remove every entry of this region instance, as a cache that is cleared
    /// on a new snapshot does. Values a caller still holds stay charged until
    /// they drop.
    pub fn invalidate_all(&self) {
        let _guard = self.inner.budget.admission();
        let entries =
            std::mem::take(&mut *self.inner.live.lock().expect("region live map poisoned"));
        for entry in entries.into_values() {
            self.inner.budget.0.entries.invalidate(&entry.id);
            if let Some(revive) = entry.revive {
                _guard.defer(move || revive.prune());
            }
        }
    }
    pub fn invalidate(&self, key: &K) {
        let _guard = self.inner.budget.admission();
        let entry = {
            let mut live = self.inner.live.lock().expect("region live map poisoned");
            let entry = live.remove(key);
            shrink_region_index(&mut live);
            entry
        };
        if let Some(entry) = entry {
            self.inner.budget.0.entries.invalidate(&entry.id);
            if let Some(revive) = entry.revive {
                _guard.defer(move || revive.prune());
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

impl<K, V> RegionObserver for RegionInner<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    fn snapshot(&self) -> RetentionRegionSnapshot {
        self.budget.run_pending_tasks();
        let values = self
            .tracked
            .lock()
            .expect("region tracked map poisoned")
            .iter()
            .filter_map(|(id, weak)| weak.upgrade().map(|value| (*id, value)))
            .collect::<Vec<_>>();
        let mut stats = RegionStats::default();
        for (id, value) in values {
            let charge = value.charge.load(Ordering::Acquire);
            stats.accounted_bytes += charge;
            if self.budget.is_resident(id) {
                stats.entries += 1;
            } else if value.external.load(Ordering::Acquire) != 0 {
                stats.deferred_bytes += charge;
            }
        }
        stats.evictions = self.evictions.load(Ordering::Relaxed);
        stats.refused_admissions = self.refused.load(Ordering::Relaxed);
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
        // Choose an LRU order opposite to the observer's hash traversal, so
        // promoting membership checks would deterministically reverse it.
        let traversal = observed_region
            .inner
            .tracked
            .lock()
            .unwrap()
            .keys()
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(traversal.len(), 3);
        for id in traversal.iter().rev() {
            assert!(observed.0.entries.get(id).is_some());
            assert!(control.0.entries.get(id).is_some());
        }
        observed.run_pending_tasks();
        control.run_pending_tasks();
        let oldest = *traversal.last().unwrap();
        let snapshot = observed.snapshot();
        assert_eq!(snapshot.regions[0].stats.entries, 3);
        drop(observed_region.insert(Key(9), Value(100)));
        drop(control_region.insert(Key(9), Value(100)));
        observed.run_pending_tasks();
        control.run_pending_tasks();
        assert!(!control.0.entries.contains_key(&oldest));
        assert!(
            !observed.0.entries.contains_key(&oldest),
            "observing occupancy must not change the next LRU victim"
        );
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
            let old_id = victims.inner.live.lock().unwrap().get(&Key(1)).unwrap().id;
            let stale_moka_clone = budget.0.entries.get(&old_id).unwrap();
            drop(target.insert(Key(1), Value(100)));
            budget.run_pending_tasks();
            let admitted = candidates.insert(Key(1), Value(700));
            budget.run_pending_tasks();
            assert!(matches!(admitted, BudgetedValue::Retained(_)));
            assert!(target.get(&Key(1)).is_none());
            {
                let _guard = budget.admission();
                drop(stale_moka_clone);
            }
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
                budget.0.entries.invalidate(&victim_id);
                // Queue the destructor without draining it, so reclaim must
                // release admission after revive has captured the registration.
                budget.0.entries.run_pending_tasks();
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
        budget.0.entries.invalidate(&queued);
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
        // The first round evicts only the refilling entry; its destructor
        // admits an entry of the same size while admission is unlocked.
        let charge = AllocationCharge::acquire(&budget, 2_000);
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
        let budget = RetentionBudget::new(charge);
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
        let other = RetentionBudget::new(charge);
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
        let budget = RetentionBudget::new(4096);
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
        let budget = RetentionBudget::new(4096);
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
        budget.0.entries.invalidate(&id);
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
        let budget = RetentionBudget::new(4096);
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
        let budget = RetentionBudget::new(1_000_000);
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
        assert!(budget.is_resident(victim));
        assert!(region.get(&Key(5)).is_none());
        assert_eq!(cap_order(&region), [1, 6, 7]);
        budget.0.entries.invalidate(&victim);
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
