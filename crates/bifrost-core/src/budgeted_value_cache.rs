//! Single-flight construction on a typed retention-budget region.
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::cancellation::CancellationToken;
use crate::complete_value_cache::{CompleteValueWait, Flight, FlightMap, Follow};
use crate::hash::{HashMap, HashSet};
use crate::retention_budget::{
    BudgetRegion, BudgetedValue, RefusalCause, RequestOwned, RetainedBytes,
};
use crate::util::elapsed_ns;

/// A resident session's private sequence of installed snapshots.
#[derive(Clone, Debug)]
pub struct GenerationLineage(Arc<GenerationLineageInner>);

#[derive(Debug)]
struct GenerationLineageInner {
    id: u64,
    current: std::sync::atomic::AtomicU64,
}

/// The session lineage and install epoch captured by one snapshot. Clones of
/// that snapshot inherit this value, even after the session installs another.
#[derive(Clone, Debug)]
pub struct GenerationSnapshot {
    lineage: GenerationLineage,
    epoch: u64,
}

impl Default for GenerationLineage {
    fn default() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_ne!(id, 0, "generation lineage identity exhausted");
        Self(Arc::new(GenerationLineageInner {
            id,
            current: std::sync::atomic::AtomicU64::new(0),
        }))
    }
}

impl GenerationLineage {
    pub fn snapshot(&self) -> GenerationSnapshot {
        GenerationSnapshot {
            lineage: self.clone(),
            epoch: self.0.current.load(std::sync::atomic::Ordering::Acquire),
        }
    }
    fn advance(&self) -> GenerationSnapshot {
        let previous = self
            .0
            .current
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |current| current.checked_add(1),
            )
            .expect("generation epoch exhausted");
        GenerationSnapshot {
            lineage: self.clone(),
            epoch: previous + 1,
        }
    }
}

impl GenerationSnapshot {
    pub fn lineage(&self) -> GenerationLineage {
        self.lineage.clone()
    }
    pub fn lineage_id(&self) -> u64 {
        self.lineage.0.id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn is_retired(&self) -> bool {
        self.epoch.saturating_add(1)
            < self
                .lineage
                .0
                .current
                .load(std::sync::atomic::Ordering::Acquire)
    }
}

/// A key scoped to one resident lineage; the optional stamp is absent on a
/// lookup probe, so a hit does not allocate. Inserted keys and their flights
/// share a stamp.
pub struct GenerationKey<K> {
    lineage: u64,
    key: K,
    touch: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl<K: Clone> Clone for GenerationKey<K> {
    fn clone(&self) -> Self {
        Self {
            lineage: self.lineage,
            key: self.key.clone(),
            touch: self.touch.clone(),
        }
    }
}
impl<K: PartialEq> PartialEq for GenerationKey<K> {
    fn eq(&self, other: &Self) -> bool {
        self.lineage == other.lineage && self.key == other.key
    }
}
impl<K: Eq> Eq for GenerationKey<K> {}
impl<K: Hash> Hash for GenerationKey<K> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.lineage.hash(state);
        self.key.hash(state);
    }
}
impl<K: RetainedBytes> RetainedBytes for GenerationKey<K> {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.key.retained_bytes() - std::mem::size_of::<K>()
            + crate::allocation_size::allocation_size(
                std::mem::size_of::<std::sync::atomic::AtomicU64>()
                    + 2 * std::mem::size_of::<usize>(),
            )
    }
}
impl<K> GenerationKey<K> {
    pub fn key(&self) -> &K {
        &self.key
    }
    fn probe(key: K, snapshot: &GenerationSnapshot) -> Self {
        Self {
            lineage: snapshot.lineage_id(),
            key,
            touch: None,
        }
    }
    fn stamp(&self) -> &std::sync::atomic::AtomicU64 {
        self.touch
            .as_deref()
            .expect("registered generation key has a stamp")
    }
}

/// A single-flight region whose entries retire with a resident session's
/// installed snapshots. Separate lineages share the owner budget.
pub struct GenerationScopedValueCache<K: Eq + Hash, V> {
    inner: BudgetedValueCache<GenerationKey<K>, V>,
    legacy: GenerationLineage,
    refusals: Arc<std::sync::atomic::AtomicU64>,
    reclaimed: Arc<std::sync::atomic::AtomicU64>,
    hits: Arc<std::sync::atomic::AtomicU64>,
    fills: Arc<std::sync::atomic::AtomicU64>,
    retired_hit_preventions: Arc<std::sync::atomic::AtomicU64>,
    retired_bytes_total: Arc<std::sync::atomic::AtomicU64>,
    refill_after_retire: Arc<std::sync::atomic::AtomicU64>,
    last_retired: Arc<Mutex<HashMap<u64, RetiredGeneration<K>>>>,
}

struct RetiredGeneration<K> {
    lineage: std::sync::Weak<GenerationLineageInner>,
    epoch: u64,
    keys: HashSet<K>,
    _charge: crate::retention_budget::AllocationCharge,
}

impl<K: Eq + Hash, V> Clone for GenerationScopedValueCache<K, V> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            legacy: self.legacy.clone(),
            refusals: self.refusals.clone(),
            reclaimed: self.reclaimed.clone(),
            hits: self.hits.clone(),
            fills: self.fills.clone(),
            retired_hit_preventions: self.retired_hit_preventions.clone(),
            retired_bytes_total: self.retired_bytes_total.clone(),
            refill_after_retire: self.refill_after_retire.clone(),
            last_retired: self.last_retired.clone(),
        }
    }
}

impl<K, V> GenerationScopedValueCache<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    pub fn new(region: BudgetRegion<GenerationKey<K>, V>) -> Self {
        Self {
            inner: BudgetedValueCache::new(region),
            legacy: GenerationLineage::default(),
            refusals: Arc::default(),
            reclaimed: Arc::default(),
            hits: Arc::default(),
            fills: Arc::default(),
            retired_hit_preventions: Arc::default(),
            retired_bytes_total: Arc::default(),
            refill_after_retire: Arc::default(),
            last_retired: Arc::default(),
        }
    }
    pub fn region(&self) -> &BudgetRegion<GenerationKey<K>, V> {
        self.inner.region()
    }
    pub fn install_generation(&self, lineage: &GenerationLineage) -> GenerationSnapshot {
        let mut flights = self
            .inner
            .in_flight
            .lock()
            .expect("budgeted flight map poisoned");
        let next = lineage.advance();
        self.retire_locked(&next, &mut flights);
        next
    }
    /// Apply an already installed epoch to a previous store's cache.
    pub fn retire_generation(&self, snapshot: &GenerationSnapshot) {
        let mut flights = self
            .inner
            .in_flight
            .lock()
            .expect("budgeted flight map poisoned");
        self.retire_locked(snapshot, &mut flights);
    }
    // `GenerationKey` hashes and compares only its immutable lineage and key;
    // the shared touch stamp is mutable retirement metadata. Moving that stamp
    // out would change both the retained-region and single-flight key types.
    #[allow(clippy::mutable_key_type)]
    fn retire_locked(
        &self,
        next: &GenerationSnapshot,
        flights: &mut HashMap<GenerationKey<K>, Arc<Flight<BudgetedValue<V>>>>,
    ) {
        let epoch = next
            .lineage
            .0
            .current
            .load(std::sync::atomic::Ordering::Acquire);
        let floor = epoch.saturating_sub(1);
        if self
            .last_retired
            .lock()
            .expect("generation observations poisoned")
            .get(&next.lineage_id())
            .is_some_and(|last| last.epoch == epoch)
        {
            return;
        }
        // A key can be both in flight and resident; the set records it once
        // and gives refill leaders a constant-time membership probe.
        let mut retired_keys = HashSet::default();
        flights.retain(|key, flight| {
            let retired = key.lineage == next.lineage_id()
                && key.stamp().load(std::sync::atomic::Ordering::Acquire) < floor;
            if retired {
                flight.fence();
                retired_keys.insert(key.key.clone());
            }
            !retired
        });
        self.region().invalidate_where_counted(
            |key| {
                let retired = key.lineage == next.lineage_id()
                    && key.stamp().load(std::sync::atomic::Ordering::Acquire) < floor;
                if retired {
                    retired_keys.insert(key.key.clone());
                }
                retired
            },
            &self.reclaimed,
            &self.retired_bytes_total,
        );
        self.region().run_pending_tasks();
        let retired_key_count = retired_keys.len();
        // The key set serves only the refill counter, so it takes optional
        // budget without reclaiming: under pressure the observation is dropped
        // rather than evicting cached data, which would also inflate the
        // refill count it measures, or running the owner over capacity.
        let retired = if retired_keys.is_empty() {
            None
        } else {
            let key_bytes = retired_keys
                .iter()
                .map(|key| {
                    key.retained_bytes()
                        .saturating_sub(std::mem::size_of::<K>())
                })
                .sum::<usize>();
            let allocation = crate::domain_memo::hash_table_allocation_bytes(
                retired_keys.capacity(),
                std::mem::size_of::<K>(),
            )
            .saturating_add(key_bytes)
            .saturating_add(crate::retention_budget::ENTRY_OVERHEAD_BYTES);
            let charge = crate::retention_budget::AllocationCharge::acquire_if_fits_with_control(
                self.region().owner(),
                allocation,
            );
            charge.is_charged().then(|| RetiredGeneration {
                lineage: Arc::downgrade(&next.lineage.0),
                epoch,
                keys: retired_keys,
                _charge: charge,
            })
        };
        let mut last = self
            .last_retired
            .lock()
            .expect("generation observations poisoned");
        last.retain(|_, entry| entry.lineage.strong_count() != 0);
        if let Some(retired) = retired {
            last.insert(next.lineage_id(), retired);
        } else {
            last.remove(&next.lineage_id());
        }
        drop(last);
        crate::profiling::note_with(|| {
            let (hits, fills, refusals, prevented, reclaimed, outstanding, refills) =
                self.observations();
            format!(
                "generation_cache_retire region={} lineage={} floor={} retired_keys={} hits={} fill_leaders={} retired_refusals={} retired_hit_preventions={} reclaimed_entry_bytes={} outstanding_retired_entry_bytes={} refill_after_retire={}",
                self.region().name(),
                next.lineage_id(),
                floor,
                retired_key_count,
                hits,
                fills,
                refusals,
                prevented,
                reclaimed,
                outstanding,
                refills,
            )
        });
    }
    pub fn retired_bytes(&self) -> u64 {
        self.reclaimed.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn retired_refusals(&self) -> u64 {
        self.refusals.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// Record a new fill leader for a key retired at this lineage's last install.
    pub fn record_refill_after_retire(&self, key: &K, snapshot: &GenerationSnapshot) {
        if self
            .last_retired
            .lock()
            .expect("generation observations poisoned")
            .get(&snapshot.lineage_id())
            .is_some_and(|last| last.keys.contains(key))
        {
            self.refill_after_retire
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    pub fn observations(&self) -> (u64, u64, u64, u64, u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.hits.load(Relaxed),
            self.fills.load(Relaxed),
            self.retired_refusals(),
            self.retired_hit_preventions.load(Relaxed),
            self.retired_bytes(),
            self.retired_bytes_total
                .load(Relaxed)
                .saturating_sub(self.retired_bytes()),
            self.refill_after_retire.load(Relaxed),
        )
    }
    /// Remove this key's values and flights across every installed generation.
    /// Values still held by callers remain charged until their last handle drops.
    pub fn invalidate(&self, key: &K) {
        let mut flights = self
            .inner
            .in_flight
            .lock()
            .expect("budgeted flight map poisoned");
        flights.retain(|registered, flight| {
            if registered.key() == key {
                flight.fence();
                false
            } else {
                true
            }
        });
        self.inner.region.invalidate_where_counted(
            |registered| registered.key() == key,
            &self.reclaimed,
            &self.retired_bytes_total,
        );
        self.inner.region.run_pending_tasks();
    }
    pub fn invalidate_all(&self) {
        self.inner.invalidate_all();
    }
    /// Publish a fenced fill into a private request-owned region.
    pub fn insert_for_request(
        &self,
        key: K,
        value: V,
        budget: &crate::retention_budget::RetentionBudget,
    ) -> BudgetedValue<V> {
        let mut registered = GenerationKey::probe(key, &self.legacy.snapshot());
        registered.touch = Some(Arc::new(std::sync::atomic::AtomicU64::new(0)));
        match self.region().try_insert(registered, value) {
            Ok(value) => BudgetedValue::Retained(value),
            Err((value, _)) => BudgetedValue::request_only_charged(value, budget),
        }
    }
    pub fn get_ready(&self, key: &K, cancellation: &CancellationToken) -> Option<BudgetedValue<V>> {
        self.get_ready_in_generation(key, &self.legacy.snapshot(), cancellation)
    }
    pub fn get_ready_in_generation(
        &self,
        key: &K,
        snapshot: &GenerationSnapshot,
        cancellation: &CancellationToken,
    ) -> Option<BudgetedValue<V>> {
        self.get_ready_in_generation_while(key, snapshot, &|| !cancellation.is_cancelled())
    }
    /// Ready lookup inside one generation, gated by an operation-scoped
    /// predicate so a fill can share the acquisition loop's cancellation.
    fn get_ready_in_generation_while(
        &self,
        key: &K,
        snapshot: &GenerationSnapshot,
        keep_going: &impl Fn() -> bool,
    ) -> Option<BudgetedValue<V>> {
        if !keep_going() {
            return None;
        }
        let probe = GenerationKey::probe(key.clone(), snapshot);
        // Both paths stamp the registration that supplies the value: a fill
        // can register the key between the two lookups. A retired snapshot
        // rejects the registration on either path; the lookup counts that once.
        let rejected = std::cell::Cell::new(false);
        let touch = |stored: &GenerationKey<K>| {
            if snapshot.is_retired() {
                rejected.set(true);
                return false;
            }
            stored
                .stamp()
                .fetch_max(snapshot.epoch, std::sync::atomic::Ordering::AcqRel);
            true
        };
        let result = self
            .region()
            .get_with(&probe, touch)
            .or_else(|| self.region().revive_with(&probe, touch))
            .map(BudgetedValue::Retained);
        if rejected.get() || (result.is_some() && snapshot.is_retired()) {
            self.retired_hit_preventions
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return None;
        }
        if result.is_some() {
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        result
    }
    pub fn acquire(
        &self,
        key: &K,
        cancellation: &CancellationToken,
    ) -> (
        BudgetedValueAcquisition<GenerationKey<K>, V>,
        CompleteValueWait,
    ) {
        self.acquire_in_generation(key, &self.legacy.snapshot(), cancellation)
            .expect("legacy lineage never advances")
    }
    pub fn acquire_in_generation(
        &self,
        key: &K,
        snapshot: &GenerationSnapshot,
        cancellation: &CancellationToken,
    ) -> Option<(
        BudgetedValueAcquisition<GenerationKey<K>, V>,
        CompleteValueWait,
    )> {
        let probe = GenerationKey::probe(key.clone(), snapshot);
        self.inner.acquire_with_policy(
            &probe,
            cancellation,
            &GenerationFlightPolicy {
                cache: self,
                snapshot,
                closed: None,
            },
        )
    }
    /// Acquire in the legacy lineage unless `closed` is set. The flag is read
    /// under the flight-map lock where a leader registers, so a closer that sets
    /// it and then calls `invalidate_all` fences every flight registered before
    /// the flag was seen and admits none after. A waiting follower holds no lock
    /// of the caller. Returns `None` once closed.
    pub fn acquire_unless_closed(
        &self,
        key: &K,
        cancellation: &CancellationToken,
        closed: &std::sync::atomic::AtomicBool,
    ) -> Option<BudgetedValueAcquisition<GenerationKey<K>, V>> {
        let snapshot = self.legacy.snapshot();
        let probe = GenerationKey::probe(key.clone(), &snapshot);
        self.inner
            .acquire_with_policy(
                &probe,
                cancellation,
                &GenerationFlightPolicy {
                    cache: self,
                    snapshot: &snapshot,
                    closed: Some(closed),
                },
            )
            .map(|(acquisition, _)| acquisition)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn waiters_for_test(&self, key: &K) -> usize {
        self.inner
            .waiters_for_test(&GenerationKey::probe(key.clone(), &self.legacy.snapshot()))
    }
}

impl<K, V> std::fmt::Debug for GenerationScopedValueCache<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

pub enum BudgetedValueAcquisition<K, V>
where
    K: Eq + Hash,
{
    Cached { value: BudgetedValue<V> },
    Leader { permit: BudgetedValuePermit<K, V> },
    Rejected,
    Cancelled,
}

pub struct BudgetedValueCache<K, V>
where
    K: Eq + Hash,
{
    region: BudgetRegion<K, V>,
    in_flight: FlightMap<K, BudgetedValue<V>>,
}

/// Policies are monomorphized into the common acquisition loop. The default
/// policy keeps the ordinary cache's lookup and admission unchanged.
trait FlightPolicy<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    fn admit(&self) -> bool {
        true
    }
    fn ready(
        &self,
        cache: &BudgetedValueCache<K, V>,
        key: &K,
        keep_going: &impl Fn() -> bool,
    ) -> Option<BudgetedValue<V>> {
        cache.get_ready_while(key, keep_going)
    }
    fn on_join(&self, _stored_key: &K) {}
    fn leader_key(&self, key: &K) -> K {
        key.clone()
    }
    fn on_leader(&self, _key: &K) {}
}

struct PlainFlightPolicy;
impl<K, V> FlightPolicy<K, V> for PlainFlightPolicy
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
}

struct GenerationFlightPolicy<'a, K: Eq + Hash, V> {
    cache: &'a GenerationScopedValueCache<K, V>,
    snapshot: &'a GenerationSnapshot,
    closed: Option<&'a std::sync::atomic::AtomicBool>,
}
impl<K, V> FlightPolicy<GenerationKey<K>, V> for GenerationFlightPolicy<'_, K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    fn admit(&self) -> bool {
        if self
            .closed
            .is_some_and(|closed| closed.load(std::sync::atomic::Ordering::Acquire))
        {
            return false;
        }
        if self.snapshot.is_retired() {
            self.cache
                .refusals
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            false
        } else {
            true
        }
    }
    fn ready(
        &self,
        _cache: &BudgetedValueCache<GenerationKey<K>, V>,
        key: &GenerationKey<K>,
        keep_going: &impl Fn() -> bool,
    ) -> Option<BudgetedValue<V>> {
        self.cache
            .get_ready_in_generation_while(&key.key, self.snapshot, keep_going)
    }
    fn on_join(&self, key: &GenerationKey<K>) {
        key.stamp()
            .fetch_max(self.snapshot.epoch, std::sync::atomic::Ordering::AcqRel);
    }
    fn leader_key(&self, key: &GenerationKey<K>) -> GenerationKey<K> {
        let mut registered = key.clone();
        registered.touch = Some(Arc::new(std::sync::atomic::AtomicU64::new(
            self.snapshot.epoch,
        )));
        registered
    }
    fn on_leader(&self, key: &GenerationKey<K>) {
        self.cache
            .record_refill_after_retire(&key.key, self.snapshot);
        self.cache
            .fills
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}
impl<K, V> std::fmt::Debug for BudgetedValueCache<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BudgetedValueCache")
            .field("region", &self.region.name())
            .field("namespace", &self.region.namespace())
            .field("stats", &self.region.stats())
            .field(
                "in_flight",
                &self
                    .in_flight
                    .lock()
                    .expect("budgeted flight map poisoned")
                    .len(),
            )
            .finish()
    }
}
impl<K, V> Clone for BudgetedValueCache<K, V>
where
    K: Eq + Hash,
{
    fn clone(&self) -> Self {
        Self {
            region: self.region.clone(),
            in_flight: self.in_flight.clone(),
        }
    }
}
impl<K, V> BudgetedValueCache<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    pub fn new(region: BudgetRegion<K, V>) -> Self {
        Self {
            region,
            in_flight: Arc::new(Mutex::new(HashMap::default())),
        }
    }
    pub fn region(&self) -> &BudgetRegion<K, V> {
        &self.region
    }
    fn get_ready_unchecked(&self, key: &K) -> Option<BudgetedValue<V>> {
        self.region
            .get(key)
            .or_else(|| self.region.revive(key))
            .map(BudgetedValue::Retained)
    }
    pub fn get_ready(&self, key: &K, cancellation: &CancellationToken) -> Option<BudgetedValue<V>> {
        self.get_ready_while(key, &|| !cancellation.is_cancelled())
    }
    pub fn get_ready_while(
        &self,
        key: &K,
        keep_going: &impl Fn() -> bool,
    ) -> Option<BudgetedValue<V>> {
        if !keep_going() {
            return None;
        }
        self.get_ready_unchecked(key)
    }
    pub fn build_in_flight(&self, key: &K) -> bool {
        self.in_flight
            .lock()
            .expect("budgeted flight map poisoned")
            .contains_key(key)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn waiters_for_test(&self, key: &K) -> usize {
        self.in_flight
            .lock()
            .expect("budgeted flight map poisoned")
            .get(key)
            .map_or(0, |flight| flight.waiters())
    }
    /// Drop the key's value and fence a build of it that is still running,
    /// so that build cannot publish into the region and new requests start a
    /// fresh flight instead of joining it. Fencing comes first: a publication
    /// that wins the race is then removed by the region invalidation.
    ///
    /// The flight map stays locked until the region is cleared, so no flight
    /// can register in between: a flight registered earlier is fenced, and
    /// one registered later belongs to the state after the invalidation.
    /// Values are valid for their key, so a caller whose requests can outlive
    /// a snapshot keys by snapshot or uses a fresh cache per snapshot; this
    /// cache cannot tell which snapshot an acquiring request computes from.
    pub fn invalidate(&self, key: &K) {
        let mut flights = self.in_flight.lock().expect("budgeted flight map poisoned");
        if let Some(flight) = flights.remove(key) {
            flight.fence();
        }
        self.region.invalidate(key);
    }
    /// Drop every value of this cache instance and fence every running build,
    /// as a cache cleared on a new snapshot must. The same boundary as
    /// [`Self::invalidate`] applies.
    pub fn invalidate_all(&self) {
        let mut flights = self.in_flight.lock().expect("budgeted flight map poisoned");
        for (_, flight) in flights.drain() {
            flight.fence();
        }
        self.region.invalidate_all();
    }
    pub fn acquire(
        &self,
        key: &K,
        cancellation: &CancellationToken,
    ) -> (BudgetedValueAcquisition<K, V>, CompleteValueWait) {
        self.acquire_with_policy(key, cancellation, &PlainFlightPolicy)
            .expect("the default flight policy never refuses")
    }
    /// Acquire with an operation-scoped cancellation predicate. Unlike
    /// [`Self::acquire`], the caller need not hold a token: the predicate is
    /// consulted at every step, including while waiting on a running flight.
    pub fn acquire_while(
        &self,
        key: &K,
        keep_going: &impl Fn() -> bool,
    ) -> (BudgetedValueAcquisition<K, V>, CompleteValueWait) {
        self.acquire_while_with_policy(key, keep_going, &PlainFlightPolicy)
            .expect("the default flight policy never refuses")
    }
    fn acquire_with_policy<P: FlightPolicy<K, V>>(
        &self,
        key: &K,
        cancellation: &CancellationToken,
        policy: &P,
    ) -> Option<(BudgetedValueAcquisition<K, V>, CompleteValueWait)> {
        self.acquire_while_with_policy(key, &|| !cancellation.is_cancelled(), policy)
    }
    /// The one acquisition loop shared by every entry point and flight policy.
    /// `keep_going` is the operation-scoped cancellation check; the policy
    /// contributes generation and closure admission plus the ready lookup.
    fn acquire_while_with_policy<P: FlightPolicy<K, V>>(
        &self,
        key: &K,
        keep_going: &impl Fn() -> bool,
        policy: &P,
    ) -> Option<(BudgetedValueAcquisition<K, V>, CompleteValueWait)> {
        let mut wait = CompleteValueWait::default();
        loop {
            if !keep_going() {
                return Some((BudgetedValueAcquisition::Cancelled, wait));
            }
            if !policy.admit() {
                return None;
            }
            if let Some(value) = policy.ready(self, key, keep_going) {
                return Some((BudgetedValueAcquisition::Cached { value }, wait));
            }
            let (ready, flight, leader_key) = {
                let mut flights = self.in_flight.lock().expect("budgeted flight map poisoned");
                if !keep_going() {
                    return Some((BudgetedValueAcquisition::Cancelled, wait));
                }
                if !policy.admit() {
                    return None;
                }
                if let Some(value) = policy.ready(self, key, keep_going) {
                    (Some(value), None, None)
                } else if let Some((stored_key, flight)) = flights.get_key_value(key) {
                    policy.on_join(stored_key);
                    (None, Some(flight.clone()), None)
                } else {
                    let flight = Arc::new(Flight::new());
                    let registered = policy.leader_key(key);
                    policy.on_leader(&registered);
                    flights.insert(registered.clone(), flight.clone());
                    (None, Some(flight), Some(registered))
                }
            };
            if let Some(value) = ready {
                return Some((BudgetedValueAcquisition::Cached { value }, wait));
            }
            let flight = flight.expect("non-ready acquisition has flight");
            if let Some(leader_key) = leader_key {
                return Some((
                    BudgetedValueAcquisition::Leader {
                        permit: BudgetedValuePermit {
                            key: leader_key,
                            flight,
                            region: self.region.clone(),
                            in_flight: self.in_flight.clone(),
                        },
                    },
                    wait,
                ));
            }
            let started = Instant::now();
            let followed = flight.wait_while(keep_going);
            wait.waits = wait.waits.saturating_add(1);
            wait.wait_ns = wait.wait_ns.saturating_add(elapsed_ns(started));
            match followed {
                Follow::Completed(value) => {
                    return Some((BudgetedValueAcquisition::Cached { value }, wait));
                }
                Follow::Rejected => return Some((BudgetedValueAcquisition::Rejected, wait)),
                Follow::Cancelled => return Some((BudgetedValueAcquisition::Cancelled, wait)),
                Follow::Retry => {}
            }
        }
    }
}

pub struct BudgetedValuePermit<K, V>
where
    K: Eq + Hash,
{
    key: K,
    flight: Arc<Flight<BudgetedValue<V>>>,
    region: BudgetRegion<K, V>,
    in_flight: FlightMap<K, BudgetedValue<V>>,
}
impl<K, V> BudgetedValuePermit<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
{
    /// The key this permit's flight publishes under.
    pub fn key(&self) -> &K {
        &self.key
    }
    /// Publish a complete value. An admission refusal still completes this
    /// flight, but leaves no cross-request ready value.
    pub fn publish_complete(self, value: V) -> BudgetedValue<V> {
        // Published under the flight lock, so an invalidation either fences
        // this flight first or removes the inserted value after it.
        self.flight.complete_with(|fenced| {
            if fenced {
                BudgetedValue::request_only(value)
            } else {
                self.region.insert(self.key.clone(), value)
            }
        })
    }
    /// Publish into a request-private region if retirement fenced this flight.
    /// That value stays with this leader's request: the fenced flight's
    /// followers retry acquisition and use their own request regions.
    pub fn publish_complete_with_fallback(
        self,
        value: V,
        budget: &crate::retention_budget::RetentionBudget,
        fallback: impl FnOnce(V) -> BudgetedValue<V>,
    ) -> BudgetedValue<V> {
        self.flight.complete_unshared_if_fenced(|fenced| {
            if fenced {
                fallback(value)
            } else {
                match self.region.try_insert(self.key.clone(), value) {
                    Ok(retained) => BudgetedValue::Retained(retained),
                    Err((value, _)) => BudgetedValue::request_only_charged(value, budget),
                }
            }
        })
    }
    pub fn publish_request_owned_accounted(
        self,
        value: V,
        budget: &crate::retention_budget::RetentionBudget,
    ) -> BudgetedValue<V> {
        self.flight
            .complete_with(|_| BudgetedValue::request_only_charged(value, budget))
    }
    /// Publish only if the value can be retained. Return ownership on refusal
    /// so the producer can use its result and followers can proceed on their own.
    pub fn publish_retained(self, value: V) -> Result<BudgetedValue<V>, V> {
        self.flight.try_complete_with(|fenced| {
            if fenced {
                return Err(value);
            }
            self.region
                .try_insert(self.key.clone(), value)
                .map(BudgetedValue::Retained)
                .map_err(|(value, _cause)| value)
        })
    }
    /// Publish a complete shared-allocation value that stays revivable after
    /// eviction while a holder keeps its allocation (`BudgetRegion::insert_shared`).
    pub fn publish_shared(self, value: V) -> BudgetedValue<V>
    where
        V: crate::retention_budget::SharedValue,
    {
        self.flight.complete_with(|fenced| {
            if fenced {
                BudgetedValue::request_only(value)
            } else {
                self.region.insert_shared(self.key.clone(), value)
            }
        })
    }
    /// Complete this flight for current callers without cross-request retention.
    pub fn publish_request_owned(self, value: V) -> BudgetedValue<V> {
        self.flight.complete_with(|_| BudgetedValue::RequestOwned {
            value: RequestOwned::new(value),
            cause: RefusalCause::RequestOnly,
        })
    }
    pub fn publish_rejected(self) {
        self.flight.reject();
    }
}
impl<K, V> Drop for BudgetedValuePermit<K, V>
where
    K: Eq + Hash,
{
    fn drop(&mut self) {
        let mut flights = self.in_flight.lock().expect("budgeted flight map poisoned");
        if flights
            .get(&self.key)
            .is_some_and(|flight| Arc::ptr_eq(flight, &self.flight))
        {
            flights.remove(&self.key);
        }
        drop(flights);
        self.flight.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention_budget::{
        AllocationCharge, RetentionBudget, SelfCharged, SharedAllocation,
    };
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    #[derive(Clone, Eq, Hash, PartialEq)]
    struct Key(u64);

    impl RetainedBytes for Key {
        fn retained_bytes(&self) -> usize {
            std::mem::size_of::<Self>()
        }
    }

    struct Shared(AllocationCharge);

    #[test]
    fn installed_generation_retires_entries_and_fences_late_fills() {
        let empty_budget = RetentionBudget::for_test_capacity(0);
        let empty = GenerationScopedValueCache::new(
            empty_budget.region::<GenerationKey<Key>, String>("empty-generation", None),
        );
        empty.install_generation(&GenerationLineage::default());
        assert_eq!(
            empty_budget.accounted_bytes(),
            0,
            "an empty install keeps no observation"
        );
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let cache = GenerationScopedValueCache::new(
            budget.region::<GenerationKey<Key>, String>("generations", None),
        );
        let lineage = GenerationLineage::default();
        let independent = GenerationLineage::default();
        let token = CancellationToken::new();
        let first = cache.install_generation(&lineage);
        let other = cache.install_generation(&independent);
        let fill = |key, epoch: &GenerationSnapshot| {
            let Some((BudgetedValueAcquisition::Leader { permit }, _)) =
                cache.acquire_in_generation(&Key(key), epoch, &token)
            else {
                panic!("expected leader");
            };
            permit.publish_complete("x".repeat(1024))
        };
        let held = fill(1, &first);
        drop(fill(2, &first));
        drop(fill(3, &first));
        drop(fill(4, &other));
        let Some((BudgetedValueAcquisition::Leader { permit: late }, _)) =
            cache.acquire_in_generation(&Key(5), &first, &token)
        else {
            panic!("late leader");
        };
        let second = cache.install_generation(&lineage);
        assert!(
            cache
                .get_ready_in_generation(&Key(3), &second, &token)
                .is_some()
        );
        let before = budget.accounted_bytes();
        let third = cache.install_generation(&lineage);
        assert!(
            cache
                .get_ready_in_generation(&Key(1), &first, &token)
                .is_none()
        );
        assert!(
            cache
                .get_ready_in_generation(&Key(2), &third, &token)
                .is_none()
        );
        assert!(
            cache
                .get_ready_in_generation(&Key(3), &third, &token)
                .is_some()
        );
        assert!(
            cache
                .get_ready_in_generation(&Key(4), &other, &token)
                .is_some()
        );
        assert!(
            cache
                .acquire_in_generation(&Key(5), &first, &token)
                .is_none()
        );
        let private = GenerationScopedValueCache::new(
            budget.region::<GenerationKey<Key>, String>("request-generations", None),
        );
        let late_value = late.publish_complete_with_fallback("late".into(), &budget, |value| {
            private.insert_for_request(Key(5), value, &budget)
        });
        assert_eq!(&*late_value, "late");
        assert_eq!(private.region().stats().entries, 1);
        drop(late_value);
        private.invalidate_all();
        budget.run_pending_tasks();
        let after = budget.accounted_bytes();
        let reclaimed_before_drop = cache.retired_bytes();
        assert!(
            after < before,
            "unheld retired entry must release its charge"
        );
        assert_eq!(held.len(), 1024);
        drop(held);
        budget.run_pending_tasks();
        assert!(
            budget.accounted_bytes() < after,
            "held retired entry stays charged until drop"
        );
        assert!(cache.retired_refusals() > 0);
        assert!(cache.retired_bytes() > reclaimed_before_drop);
        cache.record_refill_after_retire(&Key(2), &first);
        assert_eq!(cache.observations().6, 1);
        let Some((BudgetedValueAcquisition::Leader { permit }, _)) =
            cache.acquire_in_generation(&Key(2), &third, &token)
        else {
            panic!("retired key must refill");
        };
        drop(permit);
        assert_eq!(cache.observations().6, 2);
        let fourth = cache.install_generation(&lineage);
        let Some((BudgetedValueAcquisition::Leader { permit }, _)) =
            cache.acquire_in_generation(&Key(2), &fourth, &token)
        else {
            panic!("abandoned fill must retry");
        };
        drop(permit);
        assert_eq!(
            cache.observations().6,
            2,
            "only the most recent retirement is tracked"
        );

        // Two retired entries share one allocation. Its owner charge remains
        // once, not once per entry, until the last held value drops.
        let shared_budget = RetentionBudget::for_test_capacity(32 * 1024);
        let shared_cache = GenerationScopedValueCache::new(
            shared_budget.region::<GenerationKey<Key>, String>("shared-generations", None),
        );
        let shared_lineage = GenerationLineage::default();
        let shared_first = shared_cache.install_generation(&shared_lineage);
        let baseline = shared_budget.accounted_bytes();
        let backing = shared_budget
            .shared_backing(2_000)
            .expect("shared backing admitted");
        let backing_bytes = backing.bytes();
        let insert = |key| {
            let mut scoped = GenerationKey::probe(Key(key), &shared_first);
            scoped.touch = Some(Arc::new(std::sync::atomic::AtomicU64::new(
                shared_first.epoch(),
            )));
            shared_cache
                .region()
                .insert_with_backing(scoped, "value".into(), Some(backing.clone()))
        };
        let shared_held = insert(1);
        drop(insert(2));
        shared_budget.run_pending_tasks();
        assert_eq!(
            shared_budget.accounted_bytes(),
            baseline + backing_bytes + shared_cache.region().accounted_bytes(),
            "two entries charge their shared backing once"
        );
        drop(backing);
        shared_cache.install_generation(&shared_lineage);
        shared_cache.install_generation(&shared_lineage);
        shared_budget.run_pending_tasks();
        let held_charge = shared_budget.accounted_bytes();
        assert!(
            held_charge >= backing_bytes,
            "held entry keeps shared backing charged"
        );
        drop(shared_held);
        shared_budget.run_pending_tasks();
        assert!(
            held_charge - shared_budget.accounted_bytes() >= backing_bytes,
            "last holder releases the shared charge once"
        );

        // A newer snapshot joining an older build makes that flight live in
        // the newer epoch before the following install chooses victims.
        let flight_budget = RetentionBudget::for_test_capacity(32 * 1024);
        let flights = GenerationScopedValueCache::new(
            flight_budget.region::<GenerationKey<Key>, String>("joined-generations", None),
        );
        let flight_lineage = GenerationLineage::default();
        let first = flights.install_generation(&flight_lineage);
        let Some((BudgetedValueAcquisition::Leader { permit }, _)) =
            flights.acquire_in_generation(&Key(7), &first, &token)
        else {
            panic!("first snapshot leads");
        };
        let second = flights.install_generation(&flight_lineage);
        std::thread::scope(|scope| {
            let follower = scope.spawn(|| flights.acquire_in_generation(&Key(7), &second, &token));
            let probe = GenerationKey::probe(Key(7), &second);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while flights.inner.waiters_for_test(&probe) == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "new snapshot did not join flight"
                );
                std::thread::yield_now();
            }
            let third = flights.install_generation(&flight_lineage);
            let held = permit.publish_complete("joined".into());
            assert!(matches!(held, BudgetedValue::Retained(_)));
            assert!(matches!(
                follower.join().unwrap(),
                Some((BudgetedValueAcquisition::Cached { .. }, _))
            ));
            assert!(
                flights
                    .get_ready_in_generation(&Key(7), &third, &token)
                    .is_some()
            );
        });
    }

    #[test]
    fn retirement_tally_takes_only_existing_headroom() {
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let cache = GenerationScopedValueCache::new(
            budget.region::<GenerationKey<Key>, String>("tally-generations", None),
        );
        let resident = budget.region::<Key, String>("tally-resident", None);
        let lineage = GenerationLineage::default();
        let token = CancellationToken::new();
        let first = cache.install_generation(&lineage);
        let held = (1..=2)
            .map(|key| {
                let Some((BudgetedValueAcquisition::Leader { permit }, _)) =
                    cache.acquire_in_generation(&Key(key), &first, &token)
                else {
                    panic!("expected leader");
                };
                permit.publish_complete("x".repeat(64))
            })
            .collect::<Vec<_>>();
        cache.install_generation(&lineage);
        for key in 0..4 {
            drop(resident.insert(Key(key), "r".repeat(1024)));
        }
        budget.run_pending_tasks();
        // Required bytes leave less headroom than the tally needs; only the
        // resident entries above could make room for it.
        let headroom = budget.capacity_bytes() - budget.occupied_bytes();
        let pad = AllocationCharge::acquire_required(&budget, headroom as usize - 16);
        let evictions = budget.eviction_count();
        let third = cache.install_generation(&lineage);
        assert_eq!(budget.eviction_count(), evictions, "the tally evicted");
        assert_eq!(resident.stats().entries, 4);
        cache.record_refill_after_retire(&Key(1), &third);
        assert_eq!(cache.observations().6, 0, "a refused tally records no keys");
        drop((pad, held));
    }

    #[test]
    fn retired_lookup_blocked_from_live_entry_counts_once_per_lookup() {
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let cache = GenerationScopedValueCache::new(
            budget.region::<GenerationKey<Key>, String>("prevented-generations", None),
        );
        let lineage = GenerationLineage::default();
        let token = CancellationToken::new();
        let first = cache.install_generation(&lineage);
        let Some((BudgetedValueAcquisition::Leader { permit }, _)) =
            cache.acquire_in_generation(&Key(1), &first, &token)
        else {
            panic!("expected leader");
        };
        drop(permit.publish_complete("live".into()));
        let second = cache.install_generation(&lineage);
        assert!(
            cache
                .get_ready_in_generation(&Key(1), &second, &token)
                .is_some()
        );
        let third = cache.install_generation(&lineage);
        assert!(
            cache
                .get_ready_in_generation(&Key(1), &third, &token)
                .is_some(),
            "the newer snapshot keeps the entry resident"
        );
        for _ in 0..2 {
            assert!(
                cache
                    .get_ready_in_generation(&Key(1), &first, &token)
                    .is_none()
            );
        }
        assert!(
            cache
                .get_ready_in_generation(&Key(2), &first, &token)
                .is_none()
        );
        let (hits, _, _, prevented, ..) = cache.observations();
        assert_eq!(hits, 2);
        assert_eq!(
            prevented, 2,
            "each blocked lookup counts once; a miss does not"
        );
    }

    #[test]
    fn fenced_flight_followers_retry_instead_of_taking_the_leaders_request_value() {
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let cache = GenerationScopedValueCache::new(
            budget.region::<GenerationKey<Key>, String>("fenced-generations", None),
        );
        let leader_private = GenerationScopedValueCache::new(
            budget.region::<GenerationKey<Key>, String>("leader-request", None),
        );
        let lineage = GenerationLineage::default();
        let token = CancellationToken::new();
        let first = cache.install_generation(&lineage);
        let Some((BudgetedValueAcquisition::Leader { permit }, _)) =
            cache.acquire_in_generation(&Key(1), &first, &token)
        else {
            panic!("expected leader");
        };
        thread::scope(|scope| {
            let follower = scope.spawn(|| cache.acquire_in_generation(&Key(1), &first, &token));
            let probe = GenerationKey::probe(Key(1), &first);
            let deadline = Instant::now() + Duration::from_secs(30);
            while cache.inner.waiters_for_test(&probe) == 0 {
                assert!(Instant::now() < deadline, "follower did not join");
                thread::yield_now();
            }
            cache.install_generation(&lineage);
            cache.install_generation(&lineage);
            let refusals = cache.retired_refusals();
            let value = permit.publish_complete_with_fallback("leader".into(), &budget, |value| {
                leader_private.insert_for_request(Key(1), value, &budget)
            });
            assert_eq!(&*value, "leader");
            assert_eq!(leader_private.region().stats().entries, 1);
            assert!(
                follower.join().expect("follower").is_none(),
                "the follower retries with its retired snapshot instead of taking the leader's value"
            );
            assert_eq!(cache.retired_refusals(), refusals + 1);
        });
    }

    impl SelfCharged for Shared {
        fn allocation_charge(&self) -> &AllocationCharge {
            &self.0
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "ed045af1b6ca: refused Rust flow fills could duplicate large values under local memory pressure"
    )]
    fn retained_publication_returns_the_original_value_under_local_pressure() {
        let budget = RetentionBudget::for_test_capacity(4_096);
        let cache = BudgetedValueCache::new(budget.region::<Key, String>("retained-only", None));
        let key = Key(1);
        let token = CancellationToken::new();
        let required = AllocationCharge::acquire_required(&budget, 3_900);
        let (BudgetedValueAcquisition::Leader { permit }, _) = cache.acquire(&key, &token) else {
            panic!("first request must lead");
        };
        let result = "the original value".to_owned();
        let address = result.as_ptr();
        let returned = match permit.publish_retained(result) {
            Ok(_) => panic!("the required allocation leaves no room for a cache entry"),
            Err(returned) => returned,
        };
        assert_eq!(returned.as_ptr(), address);
        assert!(cache.get_ready(&key, &token).is_none());
        drop(required);
        let (BudgetedValueAcquisition::Leader { permit }, _) = cache.acquire(&key, &token) else {
            panic!("the refused flight must permit a new leader");
        };
        assert!(permit.publish_retained(returned).is_ok());
        assert_eq!(cache.get_ready(&key, &token).unwrap().as_ptr(), address);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#10202: cache-level shared publication and ready lookup lacked an eviction revival witness"
    )]
    #[test]
    fn published_shared_allocation_revives_for_ready_lookup_after_eviction() {
        let budget = RetentionBudget::for_test_capacity(10_000);
        let cache = BudgetedValueCache::new(
            budget.region::<Key, SharedAllocation<Shared>>("shared-cache-revival", None),
        );
        let key = Key(1);
        let token = CancellationToken::new();
        let held = Arc::new(Shared(AllocationCharge::acquire(&budget, 1_000)));
        let weak = Arc::downgrade(&held);
        let (BudgetedValueAcquisition::Leader { permit }, _) = cache.acquire(&key, &token) else {
            panic!("first request must lead");
        };
        let published = permit.publish_shared(SharedAllocation::new(Arc::clone(&held)));
        assert!(matches!(published, BudgetedValue::Retained(_)));
        assert!(Arc::ptr_eq(
            cache
                .get_ready(&key, &token)
                .expect("ready before eviction")
                .arc(),
            &held
        ));
        drop(published);

        cache.region().evict_all_for_test();
        // The original charged wrapper is the only other strong holder. Moka
        // can remove it logically before physically reclaiming it.
        let original_reclaimed = crate::test_support::wait_for_epoch_reclamation(|| {
            cache.region().run_pending_tasks();
            Arc::strong_count(&held) == 1
        });
        if !original_reclaimed {
            cache.invalidate(&key);
            drop(held);
            panic!("original resident wrapper was not reclaimed");
        }
        let revived = cache
            .get_ready(&key, &token)
            .expect("held allocation revives");
        assert!(Arc::ptr_eq(revived.arc(), &held));
        drop(revived);

        cache.region().evict_all_for_test();
        drop(held);
        let allocation_reclaimed = crate::test_support::wait_for_epoch_reclamation(|| {
            cache.region().run_pending_tasks();
            weak.strong_count() == 0
        });
        if !allocation_reclaimed {
            cache.invalidate(&key);
            panic!("last shared allocation was not reclaimed");
        }
        assert!(
            cache.get_ready(&key, &token).is_none(),
            "last holder dropped"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a cancelled capture leader must not poison a live follower"
    )]
    fn cancelled_leader_is_abandoned_and_follower_recomputes_complete_value() {
        let budget = RetentionBudget::for_test_capacity(4_096);
        let cache =
            BudgetedValueCache::new(budget.region::<Key, Vec<u64>>("cancelled-leader", None));
        let key = Key(7);
        let leader_token = CancellationToken::new();
        let (BudgetedValueAcquisition::Leader { permit }, _) = cache.acquire(&key, &leader_token)
        else {
            panic!("first capture must lead");
        };
        let follower_cache = cache.clone();
        let follower_key = key.clone();
        let follower = thread::spawn(move || {
            let own_token = CancellationToken::new();
            let (BudgetedValueAcquisition::Leader { permit }, wait) =
                follower_cache.acquire(&follower_key, &own_token)
            else {
                panic!("a live follower must retry the abandoned capture under its own token");
            };
            assert!(!own_token.is_cancelled());
            let complete = vec![11, 22, 33];
            drop(permit.publish_complete(complete.clone()));
            (complete, wait)
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while cache.waiters_for_test(&key) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "follower did not join the in-flight capture"
            );
            thread::yield_now();
        }
        // Cancellation/incompleteness belongs to this leader. Do not publish
        // it as a value or deterministic rejection; dropping retries followers.
        leader_token.cancel();
        drop(permit);
        let (complete, wait) = follower.join().expect("follower capture");
        assert_eq!(complete, vec![11, 22, 33]);
        assert_eq!(wait.waits, 1);
        let (BudgetedValueAcquisition::Cached { value }, _) =
            cache.acquire(&key, &CancellationToken::new())
        else {
            panic!("the follower's full answer must be ready");
        };
        assert_eq!(&*value, &vec![11, 22, 33]);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#10202: a registered budgeted-cache follower's cancellation was not covered"
    )]
    #[test]
    fn cancelled_follower_returns_while_leader_remains_live() {
        let budget = RetentionBudget::for_test_capacity(4_000);
        let cache = BudgetedValueCache::new(budget.region::<Key, Key>("cancelled-follower", None));
        let key = Key(1);
        let (BudgetedValueAcquisition::Leader { permit }, _) =
            cache.acquire(&key, &CancellationToken::new())
        else {
            panic!("first request must lead");
        };

        let cancellation = CancellationToken::new();
        let follower_token = cancellation.clone();
        let follower_cache = cache.clone();
        let follower_key = key.clone();
        let (sent, received) = mpsc::channel();
        let follower = thread::spawn(move || {
            let outcome = follower_cache.acquire(&follower_key, &follower_token).0;
            sent.send(matches!(outcome, BudgetedValueAcquisition::Cancelled))
                .expect("parent receives follower outcome");
        });
        let registration_deadline = Instant::now() + Duration::from_secs(2);
        let registered = loop {
            if cache.waiters_for_test(&key) != 0 {
                break true;
            }
            if follower.is_finished() || Instant::now() >= registration_deadline {
                break false;
            }
            thread::yield_now();
        };
        cancellation.cancel();
        let outcome = registered.then(|| received.recv_timeout(Duration::from_secs(2)));
        // Either watchdog must not strand the follower behind a live permit.
        drop(permit);
        follower.join().expect("follower thread");
        assert!(registered, "follower did not register before the watchdog");
        assert!(
            matches!(outcome, Some(Ok(true))),
            "cancelled follower did not return before leader completion: {outcome:?}"
        );

        let already_cancelled = CancellationToken::new();
        already_cancelled.cancel();
        assert!(matches!(
            cache.acquire(&key, &already_cancelled).0,
            BudgetedValueAcquisition::Cancelled
        ));
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#16358: a follower waiting in a request-private cache blocked its close"
    )]
    #[test]
    fn close_while_follower_waits_refuses_new_flights_and_releases_follower() {
        let budget = RetentionBudget::for_test_capacity(4_000);
        let cache: GenerationScopedValueCache<Key, Key> =
            GenerationScopedValueCache::new(budget.region("close-follower", None));
        let closed = std::sync::atomic::AtomicBool::new(false);
        let key = Key(1);
        let token = CancellationToken::new();
        let Some(BudgetedValueAcquisition::Leader { permit }) =
            cache.acquire_unless_closed(&key, &token, &closed)
        else {
            panic!("first request must lead");
        };
        thread::scope(|scope| {
            let follower = scope.spawn(|| cache.acquire_unless_closed(&key, &token, &closed));
            let deadline = Instant::now() + Duration::from_secs(10);
            while cache.waiters_for_test(&key) == 0 {
                assert!(Instant::now() < deadline, "follower did not join");
                thread::yield_now();
            }
            // Closing takes no lock the waiting follower holds.
            closed.store(true, std::sync::atomic::Ordering::Release);
            cache.invalidate_all();
            assert!(
                cache
                    .acquire_unless_closed(&Key(2), &token, &closed)
                    .is_none(),
                "no flight registers after close"
            );
            drop(permit);
            assert!(
                follower.join().expect("follower").is_none(),
                "the released follower retries into the closed cache"
            );
        });
    }
}
