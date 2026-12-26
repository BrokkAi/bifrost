//! Process configuration and request/policy execution memory accounting.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// Identity-bearing record of an artifact construction dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactReceiptEntry {
    pub key_fingerprint: [u8; 32],
    pub construction_peak: u64,
    pub live_offset_bytes: i64,
}

static NEXT_SELF_PEAK_ORIGIN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfPeakReceiptEntry {
    pub origin_id: u64,
    pub construction_peak: u64,
    pub live_offset_bytes: i64,
}

#[derive(Debug)]
pub struct ArtifactConstructionReceipt {
    pub entries: Box<[ArtifactReceiptEntry]>,
    pub self_entries: Box<[SelfPeakReceiptEntry]>,
    pub unproven: bool,
}

impl ArtifactConstructionReceipt {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.self_entries.is_empty() && !self.unproven
    }
    pub fn heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + 2 * std::mem::size_of::<usize>()
            + self
                .entries
                .len()
                .saturating_mul(std::mem::size_of::<ArtifactReceiptEntry>())
            + self
                .self_entries
                .len()
                .saturating_mul(std::mem::size_of::<SelfPeakReceiptEntry>())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ArtifactConstructionReceiptBuilder {
    entries: std::collections::BTreeMap<[u8; 32], ArtifactReceiptEntry>,
    self_entries: std::collections::BTreeMap<u64, SelfPeakReceiptEntry>,
    pub unproven: bool,
}
impl ArtifactConstructionReceiptBuilder {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.self_entries.is_empty() && !self.unproven
    }
    pub fn entry_count(&self) -> usize {
        self.entries.len() + self.self_entries.len()
    }
    pub fn contains_artifact(&self, key: &[u8; 32]) -> bool {
        self.entries.contains_key(key)
    }
    pub fn contains_self(&self, origin_id: u64) -> bool {
        self.self_entries.contains_key(&origin_id)
    }
    pub fn merge_builder(&mut self, other: &Self) {
        self.unproven |= other.unproven;
        for &entry in other.self_entries.values() {
            self.record_self(entry);
        }
        for &entry in other.entries.values() {
            self.record(entry);
        }
    }
    pub fn record(&mut self, entry: ArtifactReceiptEntry) {
        self.entries.entry(entry.key_fingerprint).or_insert(entry);
    }
    pub fn record_self(&mut self, entry: SelfPeakReceiptEntry) {
        self.self_entries.entry(entry.origin_id).or_insert(entry);
    }
    pub fn merge(&mut self, receipt: &ArtifactConstructionReceipt, offset: i64) {
        if receipt.is_empty() {
            return;
        }
        self.unproven |= receipt.unproven;
        for &entry in &*receipt.self_entries {
            self.record_self(SelfPeakReceiptEntry {
                live_offset_bytes: (i128::from(offset) + i128::from(entry.live_offset_bytes))
                    .clamp(i64::MIN as i128, i64::MAX as i128)
                    as i64,
                ..entry
            });
        }
        for &entry in &*receipt.entries {
            self.record(ArtifactReceiptEntry {
                live_offset_bytes: (i128::from(offset) + i128::from(entry.live_offset_bytes))
                    .clamp(i64::MIN as i128, i64::MAX as i128)
                    as i64,
                ..entry
            });
        }
    }
    pub fn finish(&self) -> Arc<ArtifactConstructionReceipt> {
        Arc::new(ArtifactConstructionReceipt {
            entries: self.entries.values().copied().collect(),
            self_entries: self.self_entries.values().copied().collect(),
            unproven: self.unproven,
        })
    }
}

pub const POLICY_LIMIT_ENV: &str = "BIFROST_POLICY_EXECUTION_MEMORY_LIMIT_BYTES";
pub const REQUEST_LIMIT_ENV: &str = "BIFROST_REQUEST_EXECUTION_MEMORY_LIMIT_BYTES";
pub const DEFAULT_POLICY_EXECUTION_MEMORY_LIMIT_BYTES: usize = 4 * 1024 * 1024 * 1024;
pub const DEFAULT_REQUEST_EXECUTION_MEMORY_LIMIT_BYTES: usize = 10 * 1024 * 1024 * 1024;
const SHARED_CHUNK_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionMemoryLimitsConfig {
    pub policy_limit_bytes: usize,
    pub request_limit_bytes: usize,
}

static CONFIG: OnceLock<ExecutionMemoryLimitsConfig> = OnceLock::new();

pub fn parse_limit_bytes(
    env_name: &str,
    value: Option<&OsStr>,
    default: usize,
) -> Result<usize, String> {
    let Some(value) = value else {
        return Ok(default);
    };
    let text = value.to_str().ok_or_else(|| {
        format!("{env_name} must be a positive decimal byte count, got {value:?}")
    })?;
    let parsed = text
        .parse::<usize>()
        .map_err(|_| format!("{env_name} must be a positive decimal byte count, got {text:?}"))?;
    if parsed == 0 {
        return Err(format!("{env_name} must be greater than zero"));
    }
    Ok(parsed)
}

fn parse_env() -> Result<ExecutionMemoryLimitsConfig, String> {
    Ok(ExecutionMemoryLimitsConfig {
        policy_limit_bytes: parse_limit_bytes(
            POLICY_LIMIT_ENV,
            std::env::var_os(POLICY_LIMIT_ENV).as_deref(),
            DEFAULT_POLICY_EXECUTION_MEMORY_LIMIT_BYTES,
        )?,
        request_limit_bytes: parse_limit_bytes(
            REQUEST_LIMIT_ENV,
            std::env::var_os(REQUEST_LIMIT_ENV).as_deref(),
            DEFAULT_REQUEST_EXECUTION_MEMORY_LIMIT_BYTES,
        )?,
    })
}

pub fn configure_from_env() -> Result<ExecutionMemoryLimitsConfig, String> {
    let requested = parse_env()?;
    if let Some(configured) = CONFIG.get() {
        if *configured != requested {
            return Err(format!(
                "execution memory limits were already configured as {configured:?}, cannot change them to {requested:?}"
            ));
        }
        return Ok(*configured);
    }
    let configured = *CONFIG.get_or_init(|| requested);
    if configured != requested {
        return Err(format!(
            "execution memory limits were already configured as {configured:?}, cannot change them to {requested:?}"
        ));
    }
    Ok(configured)
}

pub fn configured_limits() -> ExecutionMemoryLimitsConfig {
    *CONFIG.get_or_init(|| {
        parse_env().unwrap_or(ExecutionMemoryLimitsConfig {
            policy_limit_bytes: DEFAULT_POLICY_EXECUTION_MEMORY_LIMIT_BYTES,
            request_limit_bytes: DEFAULT_REQUEST_EXECUTION_MEMORY_LIMIT_BYTES,
        })
    })
}

/// Optional cache memory that may be dropped before refusing execution.
pub trait MemoryPressureEvictor: fmt::Debug + Send + Sync {
    fn evict(&self);

    fn evict_more(&self) {}
}

#[derive(Debug)]
pub struct RequestMemoryBudget {
    capacity_bytes: usize,
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    children: Mutex<Vec<Weak<ExecutionMemoryBudget>>>,
    evictors: Mutex<Vec<Weak<dyn MemoryPressureEvictor>>>,
    reclaimable_evictors: Mutex<RequestRegistry>,
}

impl RequestMemoryBudget {
    pub fn new(capacity_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity_bytes,
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            children: Mutex::new(Vec::new()),
            evictors: Mutex::new(Vec::new()),
            reclaimable_evictors: Mutex::new(RequestRegistry::default()),
        })
    }
    fn register(&self, child: &Arc<ExecutionMemoryBudget>) {
        let mut children = self
            .children
            .lock()
            .expect("request memory budget lock poisoned");
        children.retain(|child| child.strong_count() > 0);
        children.push(Arc::downgrade(child));
    }

    fn reclaim_unused_credit(&self) {
        let live_children = {
            let mut children = self
                .children
                .lock()
                .expect("request memory budget lock poisoned");
            let mut live_children = Vec::new();
            children.retain(|child| {
                let Some(child) = child.upgrade() else {
                    return false;
                };
                live_children.push(child);
                true
            });
            live_children
        };
        for child in live_children {
            child.reclaim_unused_credit();
        }
    }
    /// Register optional request data without keeping its owner alive.
    pub fn register_evictor(&self, evictor: Weak<dyn MemoryPressureEvictor>) {
        let mut evictors = self
            .evictors
            .lock()
            .expect("request memory evictors poisoned");
        evictors.retain(|old| old.strong_count() > 0);
        if !evictors.iter().any(|old| old.ptr_eq(&evictor)) {
            evictors.push(evictor);
        }
    }

    pub fn set_evictor(&self, evictor: Weak<dyn MemoryPressureEvictor>) {
        self.register_evictor(evictor);
    }

    fn live_evictors(&self) -> Vec<Arc<dyn MemoryPressureEvictor>> {
        let mut evictors = self
            .evictors
            .lock()
            .expect("request memory evictors poisoned");
        let mut live = Vec::new();
        evictors.retain(|weak| {
            if let Some(owner) = weak.upgrade() {
                live.push(owner);
                true
            } else {
                false
            }
        });
        live
    }

    fn evict_reclaimable(&self) {
        {
            let mut registry = self
                .reclaimable_evictors
                .lock()
                .expect("request owner registry poisoned");
            if registry.scanning {
                return;
            }
            registry.scanning = true;
            registry.pending = registry.head.take();
            let mut cursor = registry.pending.as_mut();
            let mut _visits = 0;
            while let Some(link) = cursor {
                _visits += 1;
                link.node.scan_ceiling = link.node.max_local_id;
                cursor = link.node.next.as_mut();
            }
            #[cfg(test)]
            {
                registry.scan_visits += _visits;
            }
        }
        let _scan = RequestScan(self);
        loop {
            let next = {
                let mut registry = self
                    .reclaimable_evictors
                    .lock()
                    .expect("request owner registry poisoned");
                let Some(mut link) = registry.pending.take() else {
                    break;
                };
                registry.pending = link.node.next.take();
                #[cfg(test)]
                {
                    registry.scan_visits += 1;
                }
                let next = (link.node.budget.clone(), link.node.scan_ceiling);
                registry.inflight = Some(link);
                next
            };
            if let Some(budget) = next.0.upgrade() {
                budget.evict_reclaimable_through(next.1);
            }
            drop(next);
            let mut registry = self
                .reclaimable_evictors
                .lock()
                .expect("request owner registry poisoned");
            if let Some(mut link) = registry.inflight.take() {
                link.node.next = registry.done.take();
                registry.done = Some(link);
            }
        }
    }

    fn evict_optional(&self) {
        // Request-wide optional owners have separate local peak baselines.
        // Invoke outside the registration lock: callbacks release reservations.
        for evictor in self.live_evictors() {
            evictor.evict();
        }
    }

    fn evict_remaining_optional(&self) {
        for evictor in self.live_evictors() {
            evictor.evict_more();
        }
    }

    pub fn try_reserve(&self, bytes: usize) -> bool {
        if self.try_reserve_credit(bytes) {
            return true;
        }
        self.reclaim_unused_credit();
        if self.try_reserve_credit(bytes) {
            return true;
        }
        self.evict_reclaimable();
        self.reclaim_unused_credit();
        if self.try_reserve_credit(bytes) {
            return true;
        }
        self.evict_optional();
        self.reclaim_unused_credit();
        if self.try_reserve_credit(bytes) {
            return true;
        }
        self.evict_remaining_optional();
        self.reclaim_unused_credit();
        self.try_reserve_credit(bytes)
    }

    fn try_reserve_credit(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut cur = self.live_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return false;
            };
            if next > self.capacity_bytes {
                return false;
            }
            match self.live_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.peak_bytes.fetch_max(next, Ordering::Relaxed);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }
    pub fn release(&self, bytes: usize) {
        if bytes > 0 {
            self.live_bytes.fetch_sub(bytes, Ordering::AcqRel);
        }
    }
    pub fn live_bytes(&self) -> usize {
        self.live_bytes.load(Ordering::Acquire)
    }
    pub fn peak_bytes(&self) -> usize {
        self.peak_bytes.load(Ordering::Relaxed)
    }
    pub fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryBudgetScope {
    Policy,
    Request,
    /// The cap on serialized result bytes of an interactive request.
    RenderedOutput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryBudgetExceeded {
    pub scope: MemoryBudgetScope,
    pub attempted_bytes: usize,
    pub live_bytes: usize,
    pub capacity_bytes: usize,
}

impl crate::analyzer::reuse_verdict::CarriesReuseVerdict for MemoryBudgetExceeded {
    fn reuse_verdict(&self) -> crate::analyzer::reuse_verdict::ReuseVerdict {
        use crate::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
    }
}

impl fmt::Display for MemoryBudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let subject = match self.scope {
            MemoryBudgetScope::RenderedOutput => "Rendered output limit".to_string(),
            scope => format!("{scope:?} execution memory budget"),
        };
        write!(
            f,
            "{subject} exceeded: attempted {} bytes with {} of {} bytes live",
            self.attempted_bytes, self.live_bytes, self.capacity_bytes
        )
    }
}
impl std::error::Error for MemoryBudgetExceeded {}

#[derive(Debug)]
pub struct ExecutionMemoryBudget {
    local_capacity_bytes: usize,
    shared_backed_live_bytes: AtomicUsize,
    shared_artifact_transient_live_bytes: AtomicUsize,
    local_only_live_bytes: AtomicUsize,
    evictors: Mutex<Vec<Weak<dyn MemoryPressureEvictor>>>,
    reclaimable_evictors: Mutex<OwnerRegistry>,
    local_peak_bytes: AtomicUsize,
    tracks_scoped_peaks: AtomicBool,
    scoped_peaks: Mutex<Vec<ScopedPeakEntry>>,
    next_scope_sequence: AtomicU64,
    reclaimable_sequence: AtomicU64,
    shared: Option<Arc<RequestMemoryBudget>>,
    shared_credit_bytes: AtomicUsize,
    shared_lock: Mutex<()>,
}

impl ExecutionMemoryBudget {
    pub fn new(local_capacity_bytes: usize, shared: Option<Arc<RequestMemoryBudget>>) -> Arc<Self> {
        let child = Arc::new(Self {
            local_capacity_bytes,
            shared_backed_live_bytes: AtomicUsize::new(0),
            shared_artifact_transient_live_bytes: AtomicUsize::new(0),
            local_only_live_bytes: AtomicUsize::new(0),
            evictors: Mutex::new(Vec::new()),
            reclaimable_evictors: Mutex::new(OwnerRegistry::default()),
            local_peak_bytes: AtomicUsize::new(0),
            tracks_scoped_peaks: AtomicBool::new(false),
            scoped_peaks: Mutex::new(Vec::new()),
            next_scope_sequence: AtomicU64::new(1),
            reclaimable_sequence: AtomicU64::new(0),
            shared,
            shared_credit_bytes: AtomicUsize::new(0),
            shared_lock: Mutex::new(()),
        });
        if let Some(shared) = &child.shared {
            shared.register(&child);
        }
        child
    }
    pub fn unlimited() -> Arc<Self> {
        Self::new(usize::MAX, None)
    }
    pub fn try_reserve(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<MemoryReservation, MemoryBudgetExceeded> {
        let mut reservation = MemoryReservation::new(self.clone());
        reservation.reserve(bytes)?;
        Ok(reservation)
    }
    pub fn register_evictor(&self, evictor: Weak<dyn MemoryPressureEvictor>) {
        let mut evictors = self
            .evictors
            .lock()
            .expect("policy memory evictors poisoned");
        evictors.retain(|old| old.strong_count() > 0);
        if !evictors.iter().any(|old| old.ptr_eq(&evictor)) {
            evictors.push(evictor);
        }
    }

    /// Register an optional owner under a unique removal token. All allocation
    /// charges are admitted before the factory runs or either list is published.
    pub fn try_register_reclaimable_owner<T: ReclaimableMemoryOwner>(
        self: &Arc<Self>,
        make: impl FnOnce() -> T,
    ) -> Result<ReclaimableRegistration<T>, MemoryBudgetExceeded> {
        let header_bytes = std::alloc::Layout::new::<[usize; 2]>()
            .extend(std::alloc::Layout::new::<T>())
            .map_err(|_| self.local_error(usize::MAX))?
            .0
            .pad_to_align()
            .size();
        let allocation_charge = |bytes| {
            let rounded = crate::allocation_size::allocation_size(bytes);
            if rounded == usize::MAX {
                Err(self.local_error(bytes))
            } else {
                self.try_reserve_reclaimable_optional(rounded)
            }
        };
        let header = allocation_charge(header_bytes)?;
        let local_charge = allocation_charge(std::mem::size_of::<OwnerNode>())?;
        let weak_budget = Arc::downgrade(self);
        let needs_group = self.shared.as_ref().is_some_and(|shared| {
            shared
                .reclaimable_evictors
                .lock()
                .expect("request owner registry poisoned")
                .group_mut(&weak_budget)
                .is_none()
        });
        let make_group = || -> Result<RequestLink, MemoryBudgetExceeded> {
            let charge = allocation_charge(std::mem::size_of::<RequestNode>())?;
            Ok(RequestLink {
                node: Box::new(RequestNode {
                    id: 0,
                    max_local_id: 0,
                    scan_ceiling: 0,
                    members: 0,
                    budget: weak_budget.clone(),
                    next: None,
                }),
                _charge: charge,
            })
        };
        let mut prepared_group = if needs_group {
            Some(make_group()?)
        } else {
            None
        };
        let owner = Arc::new(make());
        let callback: Arc<dyn ReclaimableMemoryOwner> = owner.clone();
        let erased: Arc<dyn std::any::Any + Send + Sync> = owner;
        let mut link = OwnerLink {
            node: Box::new(OwnerNode {
                id: 0,
                request_id: None,
                owner: erased,
                callback,
                header: Some(header),
                pins: 0,
                evicting: false,
                closing: false,
                next: None,
            }),
            _charge: local_charge,
        };
        loop {
            let mut local = self
                .reclaimable_evictors
                .lock()
                .expect("owner registry poisoned");
            let Some(id) = local.next_id.checked_add(1) else {
                drop(local);
                drop(link);
                drop(prepared_group);
                return Err(self.local_error(usize::MAX));
            };
            let mut request = self.shared.as_ref().map(|shared| {
                shared
                    .reclaimable_evictors
                    .lock()
                    .expect("request owner registry poisoned")
            });
            let existing = request
                .as_mut()
                .and_then(|registry| registry.group_mut(&weak_budget))
                .map(|node| (node.id, node.members));
            if request.is_some() && existing.is_none() && prepared_group.is_none() {
                drop(request);
                drop(local);
                match make_group() {
                    Ok(group) => {
                        prepared_group = Some(group);
                        continue;
                    }
                    Err(error) => {
                        drop(link);
                        return Err(error);
                    }
                }
            }
            if existing.is_some_and(|(_, count)| count == usize::MAX) {
                drop(request);
                drop(local);
                drop(link);
                drop(prepared_group);
                return Err(self.local_error(usize::MAX));
            }
            let request_id = if let Some(registry) = request.as_mut() {
                if let Some((group_id, _)) = existing {
                    Some(group_id)
                } else {
                    let Some(group_id) = registry.next_id.checked_add(1) else {
                        drop(request);
                        drop(local);
                        drop(link);
                        drop(prepared_group);
                        return Err(self.local_error(usize::MAX));
                    };
                    Some(group_id)
                }
            } else {
                None
            };
            // Resolve every fallible invariant before publishing either list.
            enum GroupTarget<'a> {
                Existing(&'a mut RequestNode),
                New(&'a mut RequestRegistry, RequestLink, u64),
                None,
            }
            let target = match (request.as_mut(), existing, request_id) {
                (Some(registry), Some(_), Some(_)) => GroupTarget::Existing(
                    registry
                        .group_mut(&weak_budget)
                        .expect("group checked under request lock"),
                ),
                (Some(registry), None, Some(group_id)) => GroupTarget::New(
                    registry,
                    prepared_group.take().expect("group preflight completed"),
                    group_id,
                ),
                (None, None, None) => GroupTarget::None,
                _ => unreachable!("request group state checked before publication"),
            };
            // This unique rollback guard exists before either registration is published.
            let token = ReclaimableRegistration {
                budget: self.clone(),
                id,
                active: true,
                _type: std::marker::PhantomData,
            };
            link.node.id = id;
            link.node.request_id = request_id;
            local.next_id = id;
            link.node.next = local.head.take();
            local.head = Some(link);
            match target {
                GroupTarget::Existing(group) => {
                    group.members += 1;
                    group.max_local_id = id;
                }
                GroupTarget::New(registry, mut group, group_id) => {
                    group.node.id = group_id;
                    group.node.max_local_id = id;
                    group.node.members = 1;
                    registry.next_id = group_id;
                    group.node.next = registry.head.take();
                    registry.head = Some(group);
                }
                GroupTarget::None => {}
            }
            drop(request);
            drop(local);
            drop(prepared_group);
            return Ok(token);
        }
    }
    fn remove_request_owner(&self, id: Option<u64>) {
        self.remove_request_members(id, 1);
    }
    fn remove_request_members(&self, id: Option<u64>, count: usize) {
        if let (Some(shared), Some(id)) = (&self.shared, id) {
            let removed = {
                let mut registry = shared
                    .reclaimable_evictors
                    .lock()
                    .expect("request owner registry poisoned");
                let Some(group) = registry.get_mut(id) else {
                    return;
                };
                assert!(group.members >= count);
                group.members -= count;
                if group.members == 0 {
                    registry.remove(id)
                } else {
                    None
                }
            };
            drop(removed);
        }
    }

    fn close_owner(&self, id: u64) {
        let (removed, request_id) = {
            let mut registry = self
                .reclaimable_evictors
                .lock()
                .expect("owner registry poisoned");
            let Some(node) = registry.get_mut(id) else {
                return;
            };
            node.closing = true;
            let request_id = node.request_id.take();
            let removable = node.pins == 0 && !node.evicting;
            (
                if removable { registry.remove(id) } else { None },
                request_id,
            )
        };
        self.remove_request_owner(request_id);
        drop(removed);
    }
    fn unpin_owner(&self, id: u64) {
        let removed = {
            let mut registry = self
                .reclaimable_evictors
                .lock()
                .expect("owner registry poisoned");
            let Some(node) = registry.get_mut(id) else {
                return;
            };
            assert!(node.pins > 0);
            node.pins -= 1;
            if node.closing && node.pins == 0 && !node.evicting {
                registry.remove(id)
            } else {
                None
            }
        };
        drop(removed);
    }
    fn finish_owner_eviction(&self, id: u64, evicted: bool) -> (Option<OwnerLink>, Option<u64>) {
        let (removed, request_id) = {
            let mut registry = self
                .reclaimable_evictors
                .lock()
                .expect("owner registry poisoned");
            let Some(node) = registry
                .inflight
                .as_mut()
                .filter(|link| link.node.id == id)
                .map(|link| &mut link.node)
            else {
                return (None, None);
            };
            node.evicting = false;
            if evicted {
                node.closing = true;
            }
            let request_id = if node.closing {
                node.request_id.take()
            } else {
                None
            };
            if node.closing && node.pins == 0 {
                (registry.inflight.take(), request_id)
            } else {
                let mut link = registry.inflight.take().expect("claimed owner");
                link.node.next = registry.done.take();
                registry.done = Some(link);
                (None, request_id)
            }
        };
        (removed, request_id)
    }
    fn evict_reclaimable(&self) {
        self.evict_reclaimable_through(u64::MAX);
    }
    fn evict_reclaimable_through(&self, ceiling: u64) {
        {
            let mut registry = self
                .reclaimable_evictors
                .lock()
                .expect("owner registry poisoned");
            if registry.scanning {
                return;
            }
            registry.scanning = true;
            // Split once so registrations newer than the request sweep's
            // entry-time ceiling are left active and cannot be evicted.
            let mut all = registry.head.take();
            while let Some(mut link) = all {
                #[cfg(test)]
                {
                    registry.scan_visits += 1;
                }
                all = link.node.next.take();
                if link.node.id <= ceiling {
                    link.node.next = registry.pending.take();
                    registry.pending = Some(link);
                } else {
                    link.node.next = registry.head.take();
                    registry.head = Some(link);
                }
            }
        }
        let mut scan = OwnerScan {
            budget: self,
            request_id: None,
            removed_members: 0,
        };
        loop {
            let callback = {
                let mut registry = self
                    .reclaimable_evictors
                    .lock()
                    .expect("owner registry poisoned");
                let Some(mut link) = registry.pending.take() else {
                    break;
                };
                registry.pending = link.node.next.take();
                #[cfg(test)]
                {
                    registry.scan_visits += 1;
                }
                if link.node.closing || link.node.pins != 0 || link.node.evicting {
                    link.node.next = registry.done.take();
                    registry.done = Some(link);
                    None
                } else {
                    link.node.evicting = true;
                    let callback = (link.node.id, link.node.callback.clone());
                    registry.inflight = Some(link);
                    Some(callback)
                }
            };
            let Some((id, callback)) = callback else {
                continue;
            };
            let mut claim = EvictionClaim {
                scan: &mut scan,
                id,
                callback: Some(callback),
                finished: false,
            };
            let evicted = claim.callback.as_ref().expect("claimed callback").evict();
            drop(claim.callback.take());
            let (removed, request_id) = self.finish_owner_eviction(id, evicted);
            claim.scan.record_removed(request_id);
            claim.finished = true;
            // Record the membership before invoking any owner destructor, so
            // its unwind cannot strand the request group.
            drop(removed);
        }
    }

    fn evict_optional(&self) {
        // Releasing an optional charge below a unit's starting baseline
        // would hide part of its replay peak. Relational folds run after unit
        // execution scopes finish, when their optional copies may be dropped.
        if self.tracks_scoped_peaks.load(Ordering::SeqCst) {
            return;
        }
        let evictors = self
            .evictors
            .lock()
            .expect("policy memory evictors poisoned")
            .iter()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        for evictor in evictors {
            evictor.evict();
        }
    }

    pub fn try_reserve_raw(&self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
        self.try_reserve_raw_kind(bytes, false)
    }

    fn try_reserve_raw_kind(
        &self,
        bytes: usize,
        transient: bool,
    ) -> Result<(), MemoryBudgetExceeded> {
        let reserve = || {
            self.reserve_once(
                bytes,
                &self.shared_backed_live_bytes,
                self.shared(),
                transient,
            )
        };
        if reserve().is_ok() {
            return Ok(());
        }
        // A callback can drop reservations. Run it outside every accounting lock.
        self.evict_reclaimable();
        if reserve().is_ok() {
            return Ok(());
        }
        self.evict_optional();
        let retry = reserve();
        if let (Err(error), Some(shared)) = (&retry, &self.shared)
            && error.scope == MemoryBudgetScope::Request
        {
            shared.reclaim_unused_credit();
            if reserve().is_ok() {
                return Ok(());
            }
            shared.evict_reclaimable();
            shared.reclaim_unused_credit();
            if reserve().is_ok() {
                return Ok(());
            }
            shared.evict_optional();
            shared.reclaim_unused_credit();
            if reserve().is_ok() {
                return Ok(());
            }
            shared.evict_remaining_optional();
            shared.reclaim_unused_credit();
            return reserve();
        }
        retry
    }

    /// Cache insertions are opportunistic and must leave existing caches alone.
    pub fn try_reserve_optional(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<MemoryReservation, MemoryBudgetExceeded> {
        self.reserve_once(bytes, &self.shared_backed_live_bytes, self.shared(), false)?;
        Ok(MemoryReservation {
            budget: Some(self.clone()),
            bytes,
            shared_artifact_transient: false,
        })
    }

    /// An optional, fixed-size lease whose release can be accounted during an
    /// active scoped peak. A refusal never invokes memory-pressure callbacks.
    pub fn try_reserve_reclaimable_optional(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<ReclaimableMemoryReservation, MemoryBudgetExceeded> {
        if bytes == 0 {
            return Ok(ReclaimableMemoryReservation {
                budget: self.clone(),
                bytes,
                sequence: 0,
            });
        }
        // The established order is shared_lock then scoped_peaks. Holding
        // both makes the lease publication atomic with scope baseline capture.
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let sequence = self
            .reclaimable_sequence
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or_else(|| self.local_error(bytes))?;
        let next = self
            .local_live_bytes()
            .checked_add(bytes)
            .filter(|next| *next <= self.local_capacity_bytes)
            .ok_or_else(|| self.local_error(bytes))?;
        let lane_next = self.shared_backed_live_bytes.load(Ordering::Relaxed) + bytes;
        if let Some(shared) = &self.shared {
            let credit = self.shared_credit_bytes.load(Ordering::Relaxed);
            let needed = lane_next.saturating_sub(credit);
            if needed > 0 {
                let speculative = SHARED_CHUNK_BYTES.min(shared.capacity_bytes() / 16);
                let chunk = needed
                    .max(speculative)
                    .min(self.local_capacity_bytes - credit);
                let granted = if shared.try_reserve_credit(chunk) {
                    chunk
                } else if chunk != needed && shared.try_reserve_credit(needed) {
                    needed
                } else {
                    return Err(MemoryBudgetExceeded {
                        scope: MemoryBudgetScope::Request,
                        attempted_bytes: bytes,
                        live_bytes: shared.live_bytes(),
                        capacity_bytes: shared.capacity_bytes(),
                    });
                };
                self.shared_credit_bytes
                    .store(credit + granted, Ordering::Release);
            }
        }
        // A scope starting during credit admission sees neither the lease's
        // live bytes nor its sequence; publish both under this lock.
        let mut peaks = self.scoped_peaks.lock().expect("memory peak lock poisoned");
        self.shared_backed_live_bytes
            .store(lane_next, Ordering::SeqCst);
        self.local_peak_bytes.fetch_max(next, Ordering::Relaxed);
        record_physical_sample(&mut peaks, self.unit_owned_live_bytes());
        self.reclaimable_sequence.store(sequence, Ordering::Relaxed);
        Ok(ReclaimableMemoryReservation {
            budget: self.clone(),
            bytes,
            sequence,
        })
    }

    pub fn try_reserve_local_only(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<LocalOnlyMemoryReservation, MemoryBudgetExceeded> {
        if self
            .reserve_once(bytes, &self.local_only_live_bytes, None, false)
            .is_err()
        {
            self.evict_optional();
            self.reserve_once(bytes, &self.local_only_live_bytes, None, false)?;
        }
        Ok(LocalOnlyMemoryReservation {
            budget: self.clone(),
            bytes,
        })
    }

    fn reserve_once(
        &self,
        bytes: usize,
        live: &AtomicUsize,
        shared: Option<&Arc<RequestMemoryBudget>>,
        transient: bool,
    ) -> Result<(), MemoryBudgetExceeded> {
        if bytes == 0 {
            return Ok(());
        }
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let next = self
            .local_live_bytes()
            .checked_add(bytes)
            .filter(|next| *next <= self.local_capacity_bytes)
            .ok_or_else(|| self.local_error(bytes))?;
        let lane_next = live.load(Ordering::Relaxed) + bytes;
        if let Some(shared) = shared {
            let credit = self.shared_credit_bytes.load(Ordering::Relaxed);
            let needed = lane_next.saturating_sub(credit);
            if needed > 0 {
                let speculative = SHARED_CHUNK_BYTES.min(shared.capacity_bytes() / 16);
                let chunk = needed
                    .max(speculative)
                    .min(self.local_capacity_bytes - credit);
                let granted = if shared.try_reserve_credit(chunk) {
                    chunk
                } else if chunk != needed && shared.try_reserve_credit(needed) {
                    needed
                } else {
                    return Err(MemoryBudgetExceeded {
                        scope: MemoryBudgetScope::Request,
                        attempted_bytes: bytes,
                        live_bytes: shared.live_bytes(),
                        capacity_bytes: shared.capacity_bytes(),
                    });
                };
                self.shared_credit_bytes
                    .store(credit + granted, Ordering::Release);
            }
        }
        live.store(lane_next, Ordering::SeqCst);
        if transient {
            self.shared_artifact_transient_live_bytes
                .fetch_add(bytes, Ordering::SeqCst);
        }
        self.local_peak_bytes.fetch_max(next, Ordering::Relaxed);
        if !transient && self.tracks_scoped_peaks.load(Ordering::SeqCst) {
            let mut peaks = self.scoped_peaks.lock().expect("memory peak lock poisoned");
            record_physical_sample(&mut peaks, self.unit_owned_live_bytes());
        }
        Ok(())
    }

    pub fn can_admit_peak_bytes(&self, peak_bytes: usize) -> bool {
        match self.peak_fits(peak_bytes) {
            None => false,
            Some(true) => true,
            Some(false) => {
                self.shared
                    .as_ref()
                    .expect("shared peak refusal needs a request")
                    .reclaim_unused_credit();
                self.peak_fits(peak_bytes).unwrap_or(false)
            }
        }
    }

    /// Conservative upper bound on optional bytes that can currently be
    /// buffered without evicting other caches or exceeding local/shared caps.
    pub fn available_optional_bytes(&self) -> usize {
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let local_remaining = self
            .local_capacity_bytes
            .saturating_sub(self.local_live_bytes());
        match &self.shared {
            Some(shared) => {
                let backed = self.shared_backed_live_bytes.load(Ordering::Acquire);
                let credit = self.shared_credit_bytes.load(Ordering::Acquire);
                let own_unused = credit.saturating_sub(backed);
                let shared_remaining = shared
                    .capacity_bytes()
                    .saturating_sub(shared.live_bytes())
                    .saturating_add(own_unused);
                local_remaining.min(shared_remaining)
            }
            None => local_remaining,
        }
    }

    // None means the local cap already excludes this peak.
    fn peak_fits(&self, peak_bytes: usize) -> Option<bool> {
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        self.local_live_bytes()
            .checked_add(peak_bytes)
            .filter(|total| *total <= self.local_capacity_bytes)?;
        Some(self.shared.as_ref().is_none_or(|shared| {
            let backed = self.shared_backed_live_bytes.load(Ordering::Acquire);
            let credit = self.shared_credit_bytes.load(Ordering::Acquire);
            let needed = peak_bytes.saturating_sub(credit.saturating_sub(backed));
            shared
                .live_bytes()
                .checked_add(needed)
                .is_some_and(|total| total <= shared.capacity_bytes())
        }))
    }

    fn local_error(&self, bytes: usize) -> MemoryBudgetExceeded {
        MemoryBudgetExceeded {
            scope: MemoryBudgetScope::Policy,
            attempted_bytes: bytes,
            live_bytes: self.local_live_bytes(),
            capacity_bytes: self.local_capacity_bytes,
        }
    }
    pub fn release_raw(&self, bytes: usize) {
        self.release_raw_kind(bytes, false);
    }

    fn release_raw_kind(&self, bytes: usize, transient: bool) {
        if bytes == 0 {
            return;
        }
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        if transient {
            let previous = self
                .shared_artifact_transient_live_bytes
                .fetch_sub(bytes, Ordering::SeqCst);
            assert!(previous >= bytes);
        }
        let live = self
            .shared_backed_live_bytes
            .fetch_sub(bytes, Ordering::AcqRel)
            - bytes;
        if let Some(shared) = &self.shared {
            let credit = self.shared_credit_bytes.load(Ordering::Relaxed);
            if live == 0 {
                self.trim_credit(shared, credit, 0);
            } else if credit.saturating_sub(live) >= 2 * SHARED_CHUNK_BYTES {
                self.trim_credit(shared, credit, live.saturating_add(SHARED_CHUNK_BYTES));
            }
        }
    }

    fn reclaim_unused_credit(&self) {
        let Some(shared) = &self.shared else { return };
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let live = self.shared_backed_live_bytes.load(Ordering::Relaxed);
        let credit = self.shared_credit_bytes.load(Ordering::Relaxed);
        self.trim_credit(shared, credit, live);
    }

    // The caller holds shared_lock.
    fn trim_credit(&self, shared: &RequestMemoryBudget, credit: usize, keep: usize) {
        if credit > keep {
            self.shared_credit_bytes.store(keep, Ordering::Release);
            shared.release(credit - keep);
        }
    }

    /// Measure additional live bytes above this scope's starting charge,
    /// independently of the policy's lifetime high-water mark.
    pub fn begin_scope_peak(self: &Arc<Self>) -> ExecutionMemoryPeak {
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let mut peaks = self.scoped_peaks.lock().expect("memory peak lock poisoned");
        // Publish interest before sampling live bytes. A reservation racing
        // this boundary is either reflected in the baseline or sees interest
        // and takes this lock after the scope is registered.
        self.tracks_scoped_peaks.store(true, Ordering::SeqCst);
        let peak = Arc::new(ScopedMemoryPeak {
            baseline: AtomicUsize::new(self.unit_owned_live_bytes()),
            reclaimable_sequence: self.reclaimable_sequence.load(Ordering::Relaxed),
            additional_bytes: AtomicUsize::new(0),
            replay_unproven: AtomicBool::new(false),
            direct_physical_peak: AtomicUsize::new(0),
        });
        peaks.push(ScopedPeakEntry {
            peak: peak.clone(),
            observed_artifacts: HashSet::new(),
            scope_sequence: self.next_scope_sequence.fetch_add(1, Ordering::Relaxed),
            observed_self_origins: HashSet::new(),
            captured_entries: Vec::new(),
            captured_self_entries: Vec::new(),
            own_physical_touched: false,
            unaligned_child_physical: false,
            finalized_child_count: 0,
            minted_origin: None,
            work_after_mint: false,
        });
        ExecutionMemoryPeak {
            budget: self.clone(),
            peak,
        }
    }

    pub fn unit_owned_live_bytes(&self) -> usize {
        self.local_live_bytes().saturating_sub(
            self.shared_artifact_transient_live_bytes
                .load(Ordering::SeqCst),
        )
    }

    pub fn record_scoped_artifact_peak(&self, key_fingerprint: [u8; 32], logical_bytes: u64) {
        if logical_bytes == 0 || !self.tracks_scoped_peaks.load(Ordering::SeqCst) {
            return;
        }
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let mut peaks = self.scoped_peaks.lock().expect("memory peak lock poisoned");
        let live = self.unit_owned_live_bytes();
        for scope in &mut *peaks {
            if !scope.observed_artifacts.insert(key_fingerprint) {
                continue;
            }
            let offset = (live as i128) - (scope.baseline.load(Ordering::Relaxed) as i128);
            scope.additional_bytes.fetch_max(
                live.saturating_add(usize::try_from(logical_bytes).unwrap_or(usize::MAX))
                    .saturating_sub(scope.baseline.load(Ordering::Relaxed)),
                Ordering::Relaxed,
            );
            scope.captured_entries.push(ArtifactReceiptEntry {
                key_fingerprint,
                construction_peak: logical_bytes,
                live_offset_bytes: offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
            });
        }
    }

    pub fn record_scoped_construction_receipt(&self, receipt: &ArtifactConstructionReceipt) {
        if !self.tracks_scoped_peaks.load(Ordering::SeqCst) || receipt.is_empty() {
            return;
        }
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let mut peaks = self.scoped_peaks.lock().expect("memory peak lock poisoned");
        let live = self.unit_owned_live_bytes();
        for scope in &mut *peaks {
            if receipt.unproven {
                scope.replay_unproven.store(true, Ordering::Release);
            }
            let offset = live as i128 - scope.baseline.load(Ordering::Relaxed) as i128;
            for &entry in &*receipt.self_entries {
                if !scope.observed_self_origins.insert(entry.origin_id) {
                    continue;
                }
                let local_offset = offset.saturating_add(i128::from(entry.live_offset_bytes));
                let projected = usize::try_from(
                    local_offset
                        .saturating_add(i128::from(entry.construction_peak))
                        .max(0),
                )
                .unwrap_or(usize::MAX);
                scope
                    .additional_bytes
                    .fetch_max(projected, Ordering::Relaxed);
                scope.captured_self_entries.push(SelfPeakReceiptEntry {
                    live_offset_bytes: local_offset.clamp(i64::MIN as i128, i64::MAX as i128)
                        as i64,
                    ..entry
                });
            }
            for &entry in &*receipt.entries {
                if !scope.observed_artifacts.insert(entry.key_fingerprint) {
                    continue;
                }
                let local_offset = offset.saturating_add(i128::from(entry.live_offset_bytes));
                let projected = usize::try_from(
                    local_offset
                        .saturating_add(i128::from(entry.construction_peak))
                        .max(0),
                )
                .unwrap_or(usize::MAX);
                scope
                    .additional_bytes
                    .fetch_max(projected, Ordering::Relaxed);
                scope.captured_entries.push(ArtifactReceiptEntry {
                    live_offset_bytes: local_offset.clamp(i64::MIN as i128, i64::MAX as i128)
                        as i64,
                    ..entry
                });
            }
        }
    }

    pub fn mark_scoped_replay_peak_unproven(&self) {
        if !self.tracks_scoped_peaks.load(Ordering::SeqCst) {
            return;
        }
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let peaks = self.scoped_peaks.lock().expect("memory peak lock poisoned");
        for peak in &*peaks {
            peak.replay_unproven.store(true, Ordering::Release);
        }
    }

    pub fn local_live_bytes(&self) -> usize {
        self.shared_backed_live_bytes
            .load(Ordering::SeqCst)
            .saturating_add(self.local_only_live_bytes.load(Ordering::SeqCst))
    }
    pub fn local_peak_bytes(&self) -> usize {
        self.local_peak_bytes.load(Ordering::Relaxed)
    }
    pub fn local_capacity_bytes(&self) -> usize {
        self.local_capacity_bytes
    }
    pub fn shared(&self) -> Option<&Arc<RequestMemoryBudget>> {
        self.shared.as_ref()
    }
}

impl Drop for ExecutionMemoryBudget {
    fn drop(&mut self) {
        if let Some(shared) = &self.shared {
            shared.release(self.shared_credit_bytes.load(Ordering::Acquire));
        }
    }
}

#[derive(Debug)]
struct ScopedPeakEntry {
    peak: Arc<ScopedMemoryPeak>,
    observed_artifacts: HashSet<[u8; 32]>,
    scope_sequence: u64,
    observed_self_origins: HashSet<u64>,
    captured_entries: Vec<ArtifactReceiptEntry>,
    captured_self_entries: Vec<SelfPeakReceiptEntry>,
    own_physical_touched: bool,
    unaligned_child_physical: bool,
    finalized_child_count: usize,
    minted_origin: Option<(u64, u64)>,
    work_after_mint: bool,
}
impl std::ops::Deref for ScopedPeakEntry {
    type Target = ScopedMemoryPeak;
    fn deref(&self) -> &Self::Target {
        &self.peak
    }
}

#[derive(Debug)]
struct ScopedMemoryPeak {
    baseline: AtomicUsize,
    reclaimable_sequence: u64,
    additional_bytes: AtomicUsize,
    replay_unproven: AtomicBool,
    direct_physical_peak: AtomicUsize,
}

/// An optional owner may decline eviction while it is internally busy.
pub trait ReclaimableMemoryOwner: fmt::Debug + Send + Sync + 'static {
    fn evict(&self) -> bool;
}

#[derive(Debug, Default)]
struct OwnerRegistry {
    next_id: u64,
    head: Option<OwnerLink>,
    pending: Option<OwnerLink>,
    done: Option<OwnerLink>,
    inflight: Option<OwnerLink>,
    scanning: bool,
    #[cfg(test)]
    scan_visits: usize,
}
#[derive(Debug)]
struct OwnerLink {
    node: Box<OwnerNode>,
    _charge: ReclaimableMemoryReservation,
}
struct OwnerNode {
    id: u64,
    request_id: Option<u64>,
    owner: Arc<dyn std::any::Any + Send + Sync>,
    callback: Arc<dyn ReclaimableMemoryOwner>,
    header: Option<ReclaimableMemoryReservation>,
    pins: usize,
    evicting: bool,
    closing: bool,
    next: Option<OwnerLink>,
}
impl fmt::Debug for OwnerNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerNode")
            .field("id", &self.id)
            .field("pins", &self.pins)
            .field("evicting", &self.evicting)
            .field("closing", &self.closing)
            .finish_non_exhaustive()
    }
}
#[derive(Debug, Default)]
struct RequestRegistry {
    next_id: u64,
    head: Option<RequestLink>,
    pending: Option<RequestLink>,
    done: Option<RequestLink>,
    inflight: Option<RequestLink>,
    scanning: bool,
    #[cfg(test)]
    scan_visits: usize,
}
#[derive(Debug)]
struct RequestLink {
    node: Box<RequestNode>,
    _charge: ReclaimableMemoryReservation,
}
#[derive(Debug)]
struct RequestNode {
    id: u64,
    max_local_id: u64,
    scan_ceiling: u64,
    members: usize,
    budget: Weak<ExecutionMemoryBudget>,
    next: Option<RequestLink>,
}

fn owner_find(head: &mut Option<OwnerLink>, id: u64) -> Option<&mut OwnerNode> {
    let mut cursor = head.as_mut();
    while let Some(link) = cursor {
        if link.node.id == id {
            return Some(&mut link.node);
        }
        cursor = link.node.next.as_mut();
    }
    None
}
fn owner_remove(head: &mut Option<OwnerLink>, id: u64) -> Option<OwnerLink> {
    let mut cursor = head;
    loop {
        if cursor.as_ref()?.node.id == id {
            let mut link = cursor.take().unwrap();
            *cursor = link.node.next.take();
            return Some(link);
        }
        cursor = &mut cursor.as_mut().unwrap().node.next;
    }
}
fn owner_prepend_list(head: &mut Option<OwnerLink>, mut list: Option<OwnerLink>) -> usize {
    if list.is_none() {
        return 0;
    }
    let mut visits = 1;
    let mut tail = &mut list;
    while tail.as_ref().unwrap().node.next.is_some() {
        visits += 1;
        tail = &mut tail.as_mut().unwrap().node.next;
    }
    tail.as_mut().unwrap().node.next = head.take();
    *head = list;
    visits
}
impl OwnerRegistry {
    // Lookup and removal are O(M); policy receipt providers normally have one
    // registration on a local budget. A pressure traversal itself is O(M).
    fn get_mut(&mut self, id: u64) -> Option<&mut OwnerNode> {
        owner_find(&mut self.head, id)
            .or_else(|| owner_find(&mut self.pending, id))
            .or_else(|| owner_find(&mut self.done, id))
            .or_else(|| owner_find(&mut self.inflight, id))
    }
    fn remove(&mut self, id: u64) -> Option<OwnerLink> {
        owner_remove(&mut self.head, id)
            .or_else(|| owner_remove(&mut self.pending, id))
            .or_else(|| owner_remove(&mut self.done, id))
            .or_else(|| owner_remove(&mut self.inflight, id))
    }
    fn finish_scan(&mut self) {
        let _visits = owner_prepend_list(&mut self.head, self.inflight.take())
            + owner_prepend_list(&mut self.head, self.pending.take())
            + owner_prepend_list(&mut self.head, self.done.take());
        #[cfg(test)]
        {
            self.scan_visits += _visits;
        }
        self.scanning = false;
    }
}
fn request_find(head: &mut Option<RequestLink>, id: u64) -> Option<&mut RequestNode> {
    let mut cursor = head.as_mut();
    while let Some(link) = cursor {
        if link.node.id == id {
            return Some(&mut link.node);
        }
        cursor = link.node.next.as_mut();
    }
    None
}
fn request_find_budget<'a>(
    head: &'a mut Option<RequestLink>,
    budget: &Weak<ExecutionMemoryBudget>,
) -> Option<&'a mut RequestNode> {
    let mut cursor = head.as_mut();
    while let Some(link) = cursor {
        if Weak::ptr_eq(&link.node.budget, budget) {
            return Some(&mut link.node);
        }
        cursor = link.node.next.as_mut();
    }
    None
}
fn request_remove(head: &mut Option<RequestLink>, id: u64) -> Option<RequestLink> {
    let mut cursor = head;
    loop {
        if cursor.as_ref()?.node.id == id {
            let mut link = cursor.take().unwrap();
            *cursor = link.node.next.take();
            return Some(link);
        }
        cursor = &mut cursor.as_mut().unwrap().node.next;
    }
}
fn request_prepend_list(head: &mut Option<RequestLink>, mut list: Option<RequestLink>) -> usize {
    if list.is_none() {
        return 0;
    }
    let mut visits = 1;
    let mut tail = &mut list;
    while tail.as_ref().unwrap().node.next.is_some() {
        visits += 1;
        tail = &mut tail.as_mut().unwrap().node.next;
    }
    tail.as_mut().unwrap().node.next = head.take();
    *head = list;
    visits
}
impl RequestRegistry {
    fn get_mut(&mut self, id: u64) -> Option<&mut RequestNode> {
        request_find(&mut self.inflight, id)
            .or_else(|| request_find(&mut self.head, id))
            .or_else(|| request_find(&mut self.pending, id))
            .or_else(|| request_find(&mut self.done, id))
    }
    fn group_mut(&mut self, budget: &Weak<ExecutionMemoryBudget>) -> Option<&mut RequestNode> {
        request_find_budget(&mut self.head, budget)
            .or_else(|| request_find_budget(&mut self.pending, budget))
            .or_else(|| request_find_budget(&mut self.done, budget))
            .or_else(|| request_find_budget(&mut self.inflight, budget))
    }
    fn remove(&mut self, id: u64) -> Option<RequestLink> {
        request_remove(&mut self.inflight, id)
            .or_else(|| request_remove(&mut self.head, id))
            .or_else(|| request_remove(&mut self.pending, id))
            .or_else(|| request_remove(&mut self.done, id))
    }
    fn finish_scan(&mut self) {
        let _visits = request_prepend_list(&mut self.head, self.inflight.take())
            + request_prepend_list(&mut self.head, self.pending.take())
            + request_prepend_list(&mut self.head, self.done.take());
        #[cfg(test)]
        {
            self.scan_visits += _visits;
        }
        self.scanning = false;
    }
}

struct OwnerScan<'a> {
    budget: &'a ExecutionMemoryBudget,
    request_id: Option<u64>,
    removed_members: usize,
}
impl OwnerScan<'_> {
    fn record_removed(&mut self, id: Option<u64>) {
        if let Some(id) = id {
            assert!(
                self.request_id.is_none_or(|old| old == id),
                "one request group per local budget"
            );
            self.request_id = Some(id);
            self.removed_members += 1;
        }
    }
}
impl Drop for OwnerScan<'_> {
    fn drop(&mut self) {
        self.budget
            .reclaimable_evictors
            .lock()
            .expect("owner registry poisoned")
            .finish_scan();
        self.budget
            .remove_request_members(self.request_id, self.removed_members);
    }
}
struct RequestScan<'a>(&'a RequestMemoryBudget);
impl Drop for RequestScan<'_> {
    fn drop(&mut self) {
        self.0
            .reclaimable_evictors
            .lock()
            .expect("request owner registry poisoned")
            .finish_scan();
    }
}

/// Unique registration guard. The registry may temporarily own an owner whose
/// leases refer back to the budget. No owner or callback may own this token:
/// its Drop breaks the cycle on ordinary return and unwind, including when a
/// pin or callback must finish the deferred removal.
#[derive(Debug)]
pub struct ReclaimableRegistration<T: ReclaimableMemoryOwner> {
    budget: Arc<ExecutionMemoryBudget>,
    id: u64,
    active: bool,
    _type: std::marker::PhantomData<fn() -> T>,
}
#[derive(Debug)]
pub struct ReclaimableOwnerPin<T: ReclaimableMemoryOwner> {
    budget: Arc<ExecutionMemoryBudget>,
    id: u64,
    owner: Option<Arc<T>>,
}
/// A detached captured owner. No weak owner references are published; the
/// Arc is dropped before the header reservation on every release path.
#[derive(Debug)]
pub struct ReclaimableOwned<T: ReclaimableMemoryOwner> {
    owner: Arc<T>,
    _header: ReclaimableMemoryReservation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimableDetachError {
    BusyOrGone,
}

impl<T: ReclaimableMemoryOwner> ReclaimableRegistration<T> {
    pub fn pin(&self) -> Option<ReclaimableOwnerPin<T>> {
        if !self.active {
            return None;
        }
        let mut registry = self
            .budget
            .reclaimable_evictors
            .lock()
            .expect("owner registry poisoned");
        let node = registry.get_mut(self.id)?;
        if node.closing || node.evicting {
            return None;
        }
        let owner = Arc::downcast::<T>(node.owner.clone()).ok()?;
        node.pins = node.pins.checked_add(1)?;
        Some(ReclaimableOwnerPin {
            budget: self.budget.clone(),
            id: self.id,
            owner: Some(owner),
        })
    }
}
impl<T: ReclaimableMemoryOwner> Drop for ReclaimableRegistration<T> {
    fn drop(&mut self) {
        if self.active {
            self.budget.close_owner(self.id);
        }
    }
}
impl<T: ReclaimableMemoryOwner> std::ops::Deref for ReclaimableOwnerPin<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.owner.as_deref().expect("detached pin")
    }
}
impl<T: ReclaimableMemoryOwner> std::ops::Deref for ReclaimableOwned<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.owner
    }
}
impl<T: ReclaimableMemoryOwner> ReclaimableOwnerPin<T> {
    /// On refusal this consumes and releases the pin; the registration remains active.
    pub fn detach(
        mut self,
        registration: &mut ReclaimableRegistration<T>,
    ) -> Result<ReclaimableOwned<T>, ReclaimableDetachError> {
        if !registration.active
            || self.id != registration.id
            || !Arc::ptr_eq(&self.budget, &registration.budget)
        {
            return Err(ReclaimableDetachError::BusyOrGone);
        }
        let mut registry = self
            .budget
            .reclaimable_evictors
            .lock()
            .expect("owner registry poisoned");
        let node = registry
            .get_mut(self.id)
            .ok_or(ReclaimableDetachError::BusyOrGone)?;
        if node.closing || node.evicting || node.pins != 1 {
            return Err(ReclaimableDetachError::BusyOrGone);
        }
        let mut link = registry.remove(self.id).expect("checked owner");
        let header = link.node.header.take().expect("registered header");
        let request_id = link.node.request_id;
        registration.active = false;
        let owner = self.owner.take().expect("live pin");
        drop(registry);
        self.budget.remove_request_owner(request_id);
        drop(link);
        Ok(ReclaimableOwned {
            owner,
            _header: header,
        })
    }
}
impl<T: ReclaimableMemoryOwner> Drop for ReclaimableOwnerPin<T> {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            drop(owner);
            self.budget.unpin_owner(self.id);
        }
    }
}

struct EvictionClaim<'a, 'b> {
    scan: &'a mut OwnerScan<'b>,
    id: u64,
    callback: Option<Arc<dyn ReclaimableMemoryOwner>>,
    finished: bool,
}
impl Drop for EvictionClaim<'_, '_> {
    fn drop(&mut self) {
        if !self.finished {
            drop(self.callback.take());
            let (removed, request_id) = self.scan.budget.finish_owner_eviction(self.id, false);
            self.scan.record_removed(request_id);
            drop(removed);
        }
    }
}

/// Fixed optional ownership. The lease is deliberately neither cloneable nor
/// splittable: only its final owner may release the represented allocation.
#[derive(Debug)]
pub struct ReclaimableMemoryReservation {
    budget: Arc<ExecutionMemoryBudget>,
    bytes: usize,
    sequence: u64,
}

impl ReclaimableMemoryReservation {
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for ReclaimableMemoryReservation {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let budget = &self.budget;
        let _guard = budget
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let peaks = budget
            .scoped_peaks
            .lock()
            .expect("memory peak lock poisoned");
        for peak in &*peaks {
            if self.sequence <= peak.reclaimable_sequence {
                let previous = peak.baseline.fetch_sub(self.bytes, Ordering::Relaxed);
                assert!(
                    previous >= self.bytes,
                    "scope baseline contains this live lease"
                );
            }
        }
        let live = budget
            .shared_backed_live_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel)
            - self.bytes;
        if let Some(shared) = &budget.shared {
            let credit = budget.shared_credit_bytes.load(Ordering::Relaxed);
            if live == 0 {
                budget.trim_credit(shared, credit, 0);
            } else if credit.saturating_sub(live) >= 2 * SHARED_CHUNK_BYTES {
                budget.trim_credit(shared, credit, live.saturating_add(SHARED_CHUNK_BYTES));
            }
        }
    }
}

#[derive(Debug)]
pub struct ExecutionMemoryPeak {
    budget: Arc<ExecutionMemoryBudget>,
    peak: Arc<ScopedMemoryPeak>,
}

fn record_physical_sample(peaks: &mut [ScopedPeakEntry], unit_owned_live: usize) {
    let Some((youngest, outers)) = peaks.split_last_mut() else {
        return;
    };
    youngest.own_physical_touched = true;
    let youngest_baseline = youngest.peak.baseline.load(Ordering::Relaxed);
    let additional = unit_owned_live.saturating_sub(youngest_baseline);
    youngest
        .peak
        .additional_bytes
        .fetch_max(additional, Ordering::Relaxed);
    youngest
        .peak
        .direct_physical_peak
        .fetch_max(additional, Ordering::Relaxed);
    for outer in outers {
        let baseline = outer.peak.baseline.load(Ordering::Relaxed);
        let additional = unit_owned_live.saturating_sub(baseline);
        outer
            .peak
            .additional_bytes
            .fetch_max(additional, Ordering::Relaxed);
        outer
            .peak
            .direct_physical_peak
            .fetch_max(additional, Ordering::Relaxed);
        if baseline != youngest_baseline {
            outer.unaligned_child_physical = true;
        }
    }
    note_physical_work_after_mint(peaks);
}

fn has_minted_growth(entry: &ScopedPeakEntry) -> bool {
    entry.minted_origin.is_some_and(|(_, peak)| {
        entry.peak.direct_physical_peak.load(Ordering::Relaxed) as u64 > peak
    })
}

fn note_physical_work_after_mint(peaks: &mut [ScopedPeakEntry]) {
    for entry in peaks
        .iter_mut()
        .filter(|entry| entry.minted_origin.is_some())
    {
        entry.work_after_mint = true;
    }
    if let Some(last) = peaks
        .iter()
        .filter(|entry| entry.work_after_mint)
        .map(|entry| entry.scope_sequence)
        .max()
    {
        for entry in peaks.iter_mut().filter(|entry| entry.scope_sequence < last) {
            entry.own_physical_touched = true;
        }
    }
}

fn has_inseparable_child_overlap(entry: &ScopedPeakEntry) -> bool {
    entry.finalized_child_count > 0
        && entry.own_physical_touched
        && entry.peak.direct_physical_peak.load(Ordering::Relaxed) > 0
}

fn has_unsettled_younger_physical(peaks: &[ScopedPeakEntry], seq: u64) -> bool {
    peaks.iter().any(|younger| {
        younger.scope_sequence > seq
            && (younger.work_after_mint
                || has_minted_growth(younger)
                || has_inseparable_child_overlap(younger)
                || younger.unaligned_child_physical
                || (younger.minted_origin.is_none()
                    && (younger.own_physical_touched
                        || (younger.finalized_child_count == 0
                            && younger.peak.direct_physical_peak.load(Ordering::Relaxed) > 0))))
    })
}

fn is_entry_receipt_unproven(peaks: &[ScopedPeakEntry], entry: &ScopedPeakEntry) -> bool {
    entry.peak.replay_unproven.load(Ordering::Acquire)
        || has_inseparable_child_overlap(entry)
        || entry.unaligned_child_physical
        || has_minted_growth(entry)
        || entry.work_after_mint
        || has_unsettled_younger_physical(peaks, entry.scope_sequence)
}

impl ExecutionMemoryPeak {
    pub fn additional_bytes(&self) -> usize {
        self.peak.additional_bytes.load(Ordering::Relaxed)
    }
    pub fn replay_unproven(&self) -> bool {
        self.peak.replay_unproven.load(Ordering::Acquire)
    }
    pub fn is_receipt_unproven(&self) -> bool {
        let peaks = self
            .budget
            .scoped_peaks
            .lock()
            .expect("memory peak lock poisoned");
        let entry = peaks
            .iter()
            .find(|entry| Arc::ptr_eq(&entry.peak, &self.peak))
            .expect("scope is active");
        is_entry_receipt_unproven(&peaks, entry)
    }
    pub fn finalize_construction_receipt(&self) -> Arc<ArtifactConstructionReceipt> {
        let _guard = self
            .budget
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let mut peaks = self
            .budget
            .scoped_peaks
            .lock()
            .expect("memory peak lock poisoned");
        let index = peaks
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.peak, &self.peak))
            .expect("scope is active");
        let mut unproven = is_entry_receipt_unproven(&peaks, &peaks[index]);
        let entry = &mut peaks[index];
        let direct = entry.peak.direct_physical_peak.load(Ordering::Relaxed) as u64;
        let seq = entry.scope_sequence;
        let mut self_entries = entry.captured_self_entries.clone();
        let entries = entry.captured_entries.clone();
        let mut notify = None;
        let mut poison_outer = false;
        if let Some((origin_id, minted_peak)) = entry.minted_origin {
            if direct > minted_peak || entry.work_after_mint {
                unproven = true;
                poison_outer = true;
            }
            self_entries.push(SelfPeakReceiptEntry {
                origin_id,
                construction_peak: minted_peak,
                live_offset_bytes: 0,
            });
        } else if !unproven
            && entry.own_physical_touched
            && entry.finalized_child_count == 0
            && direct > 0
        {
            let origin_id = NEXT_SELF_PEAK_ORIGIN_ID
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
                .expect("self peak identity exhausted");
            entry.minted_origin = Some((origin_id, direct));
            entry.observed_self_origins.insert(origin_id);
            self_entries.push(SelfPeakReceiptEntry {
                origin_id,
                construction_peak: direct,
                live_offset_bytes: 0,
            });
            notify = Some((origin_id, direct));
        }
        for outer in peaks.iter_mut().filter(|outer| outer.scope_sequence < seq) {
            if poison_outer {
                outer.own_physical_touched = true;
            }
            if let Some((origin_id, construction_peak)) = notify {
                outer.observed_self_origins.insert(origin_id);
                outer.captured_self_entries.push(SelfPeakReceiptEntry {
                    origin_id,
                    construction_peak,
                    live_offset_bytes: 0,
                });
                outer.finalized_child_count += 1;
            }
        }
        Arc::new(ArtifactConstructionReceipt {
            entries: entries.into_boxed_slice(),
            self_entries: self_entries.into_boxed_slice(),
            unproven,
        })
    }
}
impl Drop for ExecutionMemoryPeak {
    fn drop(&mut self) {
        let _guard = self
            .budget
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        let mut peaks = self
            .budget
            .scoped_peaks
            .lock()
            .expect("memory peak lock poisoned");
        let index = peaks
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.peak, &self.peak))
            .expect("scope is active");
        let entry = peaks.remove(index);
        if entry.work_after_mint
            || entry.unaligned_child_physical
            || has_minted_growth(&entry)
            || has_inseparable_child_overlap(&entry)
            || entry.minted_origin.is_none()
                && (entry.own_physical_touched
                    || (entry.finalized_child_count == 0
                        && entry.peak.direct_physical_peak.load(Ordering::Relaxed) > 0))
        {
            for outer in peaks
                .iter_mut()
                .filter(|outer| outer.scope_sequence < entry.scope_sequence)
            {
                outer.own_physical_touched = true;
            }
        }
        self.budget
            .tracks_scoped_peaks
            .store(!peaks.is_empty(), Ordering::SeqCst);
    }
}

#[derive(Debug)]
pub struct LocalOnlyMemoryReservation {
    budget: Arc<ExecutionMemoryBudget>,
    bytes: usize,
}

impl Drop for LocalOnlyMemoryReservation {
    fn drop(&mut self) {
        let _guard = self
            .budget
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
        self.budget
            .local_only_live_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

#[derive(Debug, Default)]
pub struct MemoryReservation {
    budget: Option<Arc<ExecutionMemoryBudget>>,
    bytes: usize,
    shared_artifact_transient: bool,
}

impl MemoryReservation {
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn new(budget: Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            budget: Some(budget),
            bytes: 0,
            shared_artifact_transient: false,
        }
    }
    pub fn new_shared_artifact_transient(budget: Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            budget: Some(budget),
            bytes: 0,
            shared_artifact_transient: true,
        }
    }
    pub fn reserve(&mut self, delta: usize) -> Result<(), MemoryBudgetExceeded> {
        if delta == 0 {
            return Ok(());
        }
        if let Some(budget) = &self.budget {
            budget.try_reserve_raw_kind(delta, self.shared_artifact_transient)?;
            self.bytes += delta;
        }
        Ok(())
    }
    pub fn release(&mut self, delta: usize) {
        let actual = delta.min(self.bytes);
        if actual > 0 {
            self.bytes -= actual;
            if let Some(budget) = &self.budget {
                budget.release_raw_kind(actual, self.shared_artifact_transient);
            }
        }
    }
    pub fn release_all(&mut self) {
        self.release(self.bytes);
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    /// Whether this reservation is admitted against the given request budget.
    pub fn belongs_to(&self, budget: &Arc<ExecutionMemoryBudget>) -> bool {
        self.budget
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, budget))
    }
    pub fn take_into(&mut self, other: &mut Self) {
        self.transfer_to(self.bytes, other);
    }

    /// Move a charge to the destination's budget, keeping the source
    /// charged on refusal. Reservations under one budget only change owners.
    pub fn move_charge_to(
        &mut self,
        bytes: usize,
        other: &mut Self,
    ) -> Result<(), MemoryBudgetExceeded> {
        assert!(bytes <= self.bytes);
        if matches!((&self.budget, &other.budget), (Some(a), Some(b)) if Arc::ptr_eq(a, b)) {
            self.transfer_to(bytes, other);
        } else {
            other.reserve(bytes)?;
            self.release(bytes);
        }
        Ok(())
    }

    /// Move a live charge within one budget without changing its total.
    pub fn transfer_to(&mut self, bytes: usize, other: &mut Self) {
        assert!(bytes <= self.bytes);
        if bytes == 0 {
            return;
        }
        if other.bytes == 0 && other.budget.is_none() {
            other.shared_artifact_transient = self.shared_artifact_transient;
            other.budget = self.budget.clone();
        } else {
            assert!(
                match (&self.budget, &other.budget) {
                    (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                    (None, None) => true,
                    _ => false,
                },
                "cannot combine reservations from different budgets"
            );
        }
        if self.shared_artifact_transient != other.shared_artifact_transient
            && let Some(budget) = &self.budget
        {
            let _guard = budget
                .shared_lock
                .lock()
                .expect("execution memory budget lock poisoned");
            if other.shared_artifact_transient {
                budget
                    .shared_artifact_transient_live_bytes
                    .fetch_add(bytes, Ordering::SeqCst);
            } else {
                let previous = budget
                    .shared_artifact_transient_live_bytes
                    .fetch_sub(bytes, Ordering::SeqCst);
                assert!(previous >= bytes);
                if budget.tracks_scoped_peaks.load(Ordering::SeqCst) {
                    let mut peaks = budget
                        .scoped_peaks
                        .lock()
                        .expect("memory peak lock poisoned");
                    record_physical_sample(&mut peaks, budget.unit_owned_live_bytes());
                }
            }
        }
        other.bytes += bytes;
        self.bytes -= bytes;
    }
}
impl Drop for MemoryReservation {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::ffi::OsStr;

    #[test]
    #[hardwon("#21670: artifact hydration leadership changed replay admission peaks")]
    fn execution_memory_transient_peak_and_lease_transfer() {
        let budget = ExecutionMemoryBudget::new(100, None);
        let baseline = budget.try_reserve_reclaimable_optional(20).unwrap();
        let outer = budget.begin_scope_peak();
        let mut artifact = MemoryReservation::new_shared_artifact_transient(budget.clone());
        artifact.reserve(60).unwrap();
        assert_eq!(outer.additional_bytes(), 0);
        assert_eq!(budget.local_peak_bytes(), 80);
        assert!(artifact.reserve(21).is_err());
        let inner = budget.begin_scope_peak();
        budget.record_scoped_artifact_peak([1; 32], 60);
        assert_eq!(outer.additional_bytes(), 60);
        assert_eq!(inner.additional_bytes(), 60);
        drop(baseline);
        budget.record_scoped_artifact_peak([1; 32], 60);
        assert_eq!(outer.additional_bytes(), 60);
        assert_eq!(inner.additional_bytes(), 60);
        let mut pool = MemoryReservation::empty();
        artifact.take_into(&mut pool);
        let mut unit = MemoryReservation::new(budget.clone());
        let transfer_peak = budget.begin_scope_peak();
        pool.transfer_to(30, &mut unit);
        assert_eq!(transfer_peak.additional_bytes(), 30);
        assert_eq!(budget.unit_owned_live_bytes(), 30);
        unit.take_into(&mut pool);
        assert_eq!(budget.unit_owned_live_bytes(), 0);
        assert_eq!(budget.local_live_bytes(), 60);
        drop(pool);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    #[hardwon(
        "#21670: partially overlapping memo dependencies must replay only unpaid artifact peaks"
    )]
    fn receipt_replay_deduplicates_partial_overlap() {
        let cold = ExecutionMemoryBudget::new(1000, None);
        let cold_scope = cold.begin_scope_peak();
        cold.record_scoped_artifact_peak([1; 32], 100);
        let _cold_live = cold.try_reserve(20).unwrap();
        cold.record_scoped_artifact_peak([2; 32], 90);
        assert_eq!(cold_scope.additional_bytes(), 110);
        let budget = ExecutionMemoryBudget::new(1000, None);
        let scope = budget.begin_scope_peak();
        budget.record_scoped_artifact_peak([1; 32], 100);
        let mut builder = ArtifactConstructionReceiptBuilder::default();
        builder.record(ArtifactReceiptEntry {
            key_fingerprint: [1; 32],
            construction_peak: 100,
            live_offset_bytes: 0,
        });
        builder.record(ArtifactReceiptEntry {
            key_fingerprint: [2; 32],
            construction_peak: 90,
            live_offset_bytes: 0,
        });
        builder.record_self(SelfPeakReceiptEntry {
            origin_id: 999,
            construction_peak: 30,
            live_offset_bytes: 0,
        });
        builder.unproven = true;
        let receipt = builder.finish();
        let live = budget.try_reserve(20).unwrap();
        budget.record_scoped_construction_receipt(&receipt);
        assert_eq!(scope.additional_bytes(), cold_scope.additional_bytes());
        assert!(scope.replay_unproven());
        let nested = scope.finalize_construction_receipt();
        assert!(nested.unproven);
        assert_eq!(nested.entries.len(), 2);
        assert_eq!(nested.self_entries[0].live_offset_bytes, 20);
        budget.record_scoped_construction_receipt(&receipt);
        assert_eq!(scope.additional_bytes(), 110);
        drop(live);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: repeated receipt self work was charged again after retaining memory"
    )]
    fn repeated_receipt_self_peak_is_not_reprojected() {
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        let mut builder = ArtifactConstructionReceiptBuilder::default();
        builder.record_self(SelfPeakReceiptEntry {
            origin_id: 999,
            construction_peak: 100,
            live_offset_bytes: 0,
        });
        let receipt = builder.finish();
        memory.record_scoped_construction_receipt(&receipt);
        let _held = memory.try_reserve(40).unwrap();
        let nested = memory.begin_scope_peak();
        memory.record_scoped_construction_receipt(&receipt);
        assert_eq!(outer.additional_bytes(), 100);
        assert_eq!(nested.additional_bytes(), 100);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: released baseline bytes must remain signed in construction receipts"
    )]
    fn receipt_preserves_negative_live_offset() {
        for (cost, expected) in [(100, 60), (30, 0)] {
            let cold = ExecutionMemoryBudget::unlimited();
            let baseline = cold.try_reserve(40).unwrap();
            let scope = cold.begin_scope_peak();
            drop(baseline);
            cold.record_scoped_artifact_peak([1; 32], cost);
            assert_eq!(scope.additional_bytes(), expected);
            let receipt = scope.finalize_construction_receipt();
            assert_eq!(receipt.entries[0].live_offset_bytes, -40);
            let warm = ExecutionMemoryBudget::unlimited();
            let warm_scope = warm.begin_scope_peak();
            warm.record_scoped_construction_receipt(&receipt);
            assert_eq!(warm_scope.additional_bytes(), expected);
            if cost == 100 {
                let outer = ExecutionMemoryBudget::unlimited();
                let _base = outer.try_reserve(20).unwrap();
                let outer_scope = outer.begin_scope_peak();
                let _extra = outer.try_reserve(30).unwrap();
                outer.record_scoped_construction_receipt(&receipt);
                assert_eq!(outer_scope.additional_bytes(), 90);
            }
        }
    }

    #[test]
    #[hardwon("#21670: growth after child finalization must poison enclosing captures")]
    fn minted_child_growth_is_immediately_unproven() {
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        let child = memory.begin_scope_peak();
        drop(memory.try_reserve(100).unwrap());
        let first = child.finalize_construction_receipt();
        assert!(!first.unproven);
        assert!(!outer.is_receipt_unproven());
        drop(memory.try_reserve(200).unwrap());
        assert!(child.is_receipt_unproven());
        assert!(outer.is_receipt_unproven());
        drop(child);
        assert!(outer.finalize_construction_receipt().unproven);
    }

    #[test]
    #[hardwon("#21670: a cold physical peak and its local replay must be charged once")]
    fn cold_self_peak_then_local_reuse_has_exact_grant() {
        for capacity in [99, 100] {
            let memory = ExecutionMemoryBudget::new(capacity, None);
            let outer = memory.begin_scope_peak();
            let child = memory.begin_scope_peak();
            let scratch = memory.try_reserve(100);
            if capacity == 99 {
                assert!(scratch.is_err());
                continue;
            }
            drop(scratch.unwrap());
            let held = memory.try_reserve(40).unwrap();
            let receipt = child.finalize_construction_receipt();
            drop(child);
            memory.record_scoped_construction_receipt(&receipt);
            assert_eq!(outer.additional_bytes(), 100);
            drop(held);
        }
    }

    #[test]
    #[hardwon("#21670: later work after mint needs its own proof even below the earlier peak")]
    fn post_mint_work_below_old_peak_is_unproven() {
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        let child = memory.begin_scope_peak();
        drop(memory.try_reserve(100).unwrap());
        let receipt = child.finalize_construction_receipt();
        assert!(!receipt.unproven);
        drop(memory.try_reserve(80).unwrap());
        assert!(child.is_receipt_unproven());
        assert!(outer.is_receipt_unproven());
        drop(child);
        assert!(outer.finalize_construction_receipt().unproven);
    }

    #[test]
    #[hardwon("#21670: mixed parent and finalized child work cannot be decomposed")]
    fn overlap_is_refused_before_finalization() {
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        drop(memory.try_reserve(20).unwrap());
        let child = memory.begin_scope_peak();
        drop(memory.try_reserve(100).unwrap());
        let first = child.finalize_construction_receipt();
        let second = child.finalize_construction_receipt();
        assert_eq!(first.self_entries, second.self_entries);
        assert!(outer.is_receipt_unproven());
        assert!(!outer.replay_unproven());
        assert!(outer.finalize_construction_receipt().unproven);
    }

    #[test]
    #[hardwon("#21670: forwarded origins must not be charged a second time")]
    fn wrappers_preserve_origins_and_distinct_captures() {
        let cold = ExecutionMemoryBudget::unlimited();
        let first_scope = cold.begin_scope_peak();
        drop(cold.try_reserve(100).unwrap());
        let first = first_scope.finalize_construction_receipt();
        drop(first_scope);
        let second_scope = cold.begin_scope_peak();
        drop(cold.try_reserve(100).unwrap());
        let second = second_scope.finalize_construction_receipt();
        assert_ne!(
            first.self_entries[0].origin_id,
            second.self_entries[0].origin_id
        );
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        memory.record_scoped_construction_receipt(&first);
        let wrapper_scope = memory.begin_scope_peak();
        memory.record_scoped_construction_receipt(&first);
        let wrapper = wrapper_scope.finalize_construction_receipt();
        drop(wrapper_scope);
        let _held = memory.try_reserve(40).unwrap();
        memory.record_scoped_construction_receipt(&wrapper);
        assert_eq!(outer.additional_bytes(), 100);
        memory.record_scoped_construction_receipt(&second);
        assert_eq!(outer.additional_bytes(), 140);
    }

    #[test]
    #[hardwon("#21670: empty and unproven receipts must remain distinguishable")]
    fn empty_and_unproven_receipts() {
        let memory = ExecutionMemoryBudget::unlimited();
        let scope = memory.begin_scope_peak();
        let empty = ArtifactConstructionReceiptBuilder::default().finish();
        for _ in 0..100 {
            memory.record_scoped_construction_receipt(&empty);
        }
        let receipt = scope.finalize_construction_receipt();
        assert!(receipt.is_empty());
        {
            let peaks = memory.scoped_peaks.lock().unwrap();
            assert!(peaks[0].observed_artifacts.is_empty());
            assert!(peaks[0].observed_self_origins.is_empty());
        }
        let b = ArtifactConstructionReceiptBuilder {
            unproven: true,
            ..Default::default()
        };
        memory.record_scoped_construction_receipt(&b.finish());
        assert!(scope.finalize_construction_receipt().unproven);
    }

    #[test]
    #[hardwon("#21670: reclaimable baseline changes cannot reconstruct child physical offsets")]
    fn unaligned_reclaimable_children_are_unproven() {
        for extra in [0, 20] {
            let memory = ExecutionMemoryBudget::unlimited();
            let outer = memory.begin_scope_peak();
            let first = memory.begin_scope_peak();
            let lease = memory.try_reserve_reclaimable_optional(100).unwrap();
            assert!(!first.finalize_construction_receipt().unproven);
            drop(first);
            let second = memory.begin_scope_peak();
            let _fifty = memory.try_reserve(50).unwrap();
            drop(lease);
            let _extra = memory.try_reserve(extra).unwrap();
            let receipt = second.finalize_construction_receipt();
            assert!(!receipt.unproven);
            assert_eq!(receipt.self_entries.len(), 1);
            assert_eq!(
                (
                    receipt.self_entries[0].construction_peak,
                    receipt.self_entries[0].live_offset_bytes
                ),
                (50 + extra as u64, 0)
            );
            assert_eq!(outer.additional_bytes(), 150);
            assert!(outer.is_receipt_unproven());
            assert!(outer.finalize_construction_receipt().unproven);
        }
    }

    #[test]
    #[hardwon("#21670: an earlier larger child peak must not mask an unaligned later child")]
    fn unaligned_child_is_not_hidden_by_larger_earlier_peak() {
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        let first = memory.begin_scope_peak();
        drop(memory.try_reserve(200).unwrap());
        let lease = memory.try_reserve_reclaimable_optional(100).unwrap();
        assert!(!first.finalize_construction_receipt().unproven);
        drop(first);
        let second = memory.begin_scope_peak();
        let _held = memory.try_reserve(50).unwrap();
        assert!(!second.finalize_construction_receipt().unproven);
        drop(second);
        assert_eq!(outer.additional_bytes(), 200);
        assert!(outer.is_receipt_unproven());
        assert!(outer.finalize_construction_receipt().unproven);
        drop(lease);
    }

    #[test]
    #[hardwon(
        "#21670: releasing an ordinary baseline before a child makes its physical peak unaligned"
    )]
    fn released_ordinary_baseline_is_unaligned() {
        let memory = ExecutionMemoryBudget::unlimited();
        let baseline = memory.try_reserve(40).unwrap();
        let outer = memory.begin_scope_peak();
        drop(baseline);
        let child = memory.begin_scope_peak();
        let _held = memory.try_reserve(50).unwrap();
        assert!(!child.finalize_construction_receipt().unproven);
        assert!(outer.is_receipt_unproven());
        assert!(outer.finalize_construction_receipt().unproven);
    }

    #[test]
    #[hardwon(
        "#21670: exporting an outer scope before a younger physical capture must fail closed"
    )]
    fn unfinished_physical_child_blocks_outer_export() {
        for prior in [false, true] {
            let memory = ExecutionMemoryBudget::unlimited();
            let outer = memory.begin_scope_peak();
            if prior {
                let child = memory.begin_scope_peak();
                drop(memory.try_reserve(10).unwrap());
                assert!(!child.finalize_construction_receipt().unproven);
            }
            let child = memory.begin_scope_peak();
            let _held = memory.try_reserve(200).unwrap();
            assert!(outer.is_receipt_unproven());
            let provisional = outer.finalize_construction_receipt();
            assert!(provisional.unproven);
            assert_eq!(provisional.self_entries.len(), usize::from(prior));
            let child_receipt = child.finalize_construction_receipt();
            assert!(!child_receipt.unproven);
            if !prior {
                assert_ne!(
                    outer.finalize_construction_receipt().self_entries[0].origin_id,
                    0
                );
            }
        }
    }

    #[test]
    #[hardwon("#21670: empty nested observers must not block proven physical child receipts")]
    fn empty_nested_observer_does_not_block_wrapper() {
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        let _observer = memory.begin_scope_peak();
        let child = memory.begin_scope_peak();
        drop(memory.try_reserve(10).unwrap());
        let child_receipt = child.finalize_construction_receipt();
        assert!(!child_receipt.unproven);
        assert!(!outer.is_receipt_unproven());
        let receipt = outer.finalize_construction_receipt();
        assert!(!receipt.unproven);
        assert_eq!(receipt.self_entries.len(), 1);
        assert_eq!(
            (
                receipt.self_entries[0].construction_peak,
                receipt.self_entries[0].live_offset_bytes
            ),
            (10, 0)
        );
    }

    #[test]
    #[hardwon("#21670: aligned nested physical captures must preserve exact reusable peaks")]
    fn aligned_physical_children_remain_proven() {
        let memory = ExecutionMemoryBudget::unlimited();
        let lease = memory.try_reserve_reclaimable_optional(100).unwrap();
        let outer = memory.begin_scope_peak();
        let child = memory.begin_scope_peak();
        let _fifty = memory.try_reserve(50).unwrap();
        drop(lease);
        let _twenty = memory.try_reserve(20).unwrap();
        let a = child.finalize_construction_receipt();
        let b = outer.finalize_construction_receipt();
        for receipt in [&a, &b] {
            assert!(!receipt.unproven);
            assert_eq!(receipt.self_entries.len(), 1);
            assert_eq!(
                (
                    receipt.self_entries[0].construction_peak,
                    receipt.self_entries[0].live_offset_bytes
                ),
                (70, 0)
            );
        }
        assert_eq!(a.self_entries, b.self_entries);
    }

    #[test]
    #[hardwon("#21670: aligned wrapper chains and sequential children preserve origin identity")]
    fn aligned_chains_and_sequential_children_are_proven() {
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        let middle = memory.begin_scope_peak();
        let child = memory.begin_scope_peak();
        drop(memory.try_reserve(50).unwrap());
        let c = child.finalize_construction_receipt();
        let m = middle.finalize_construction_receipt();
        let o = outer.finalize_construction_receipt();
        for receipt in [&c, &m, &o] {
            assert!(!receipt.unproven);
            assert_eq!(receipt.self_entries.len(), 1);
            assert_eq!(
                (
                    receipt.self_entries[0].construction_peak,
                    receipt.self_entries[0].live_offset_bytes
                ),
                (50, 0)
            );
        }
        assert_eq!(c.self_entries, m.self_entries);
        assert_eq!(c.self_entries, o.self_entries);
        drop(child);
        drop(middle);
        drop(outer);
        let memory = ExecutionMemoryBudget::unlimited();
        let outer = memory.begin_scope_peak();
        for bytes in [100, 50] {
            let child = memory.begin_scope_peak();
            let allocation = memory.try_reserve(bytes).unwrap();
            assert!(!child.finalize_construction_receipt().unproven);
            drop(allocation);
            drop(child);
        }
        let receipt = outer.finalize_construction_receipt();
        assert!(!receipt.unproven);
        assert_eq!(
            receipt
                .self_entries
                .iter()
                .map(|entry| (entry.construction_peak, entry.live_offset_bytes))
                .collect::<Vec<_>>(),
            [(100, 0), (50, 0)]
        );
        let replay = ExecutionMemoryBudget::unlimited();
        let scope = replay.begin_scope_peak();
        replay.record_scoped_construction_receipt(&receipt);
        assert_eq!(scope.additional_bytes(), 100);
    }

    use std::thread;

    #[test]
    fn reclaimable_release_adjusts_only_scopes_that_included_the_lease() {
        let budget = ExecutionMemoryBudget::new(500, None);
        let baseline = budget.try_reserve(40).unwrap();
        let before_outer = budget.try_reserve_reclaimable_optional(30).unwrap();
        let outer = budget.begin_scope_peak();
        let before_inner = budget.try_reserve_reclaimable_optional(20).unwrap();
        let inner = budget.begin_scope_peak();
        drop(before_outer);
        let first = budget.try_reserve(25).unwrap();
        assert_eq!(outer.additional_bytes(), 45);
        assert_eq!(inner.additional_bytes(), 25);
        drop(before_inner);
        let second = budget.try_reserve(10).unwrap();
        assert_eq!(
            outer.additional_bytes(),
            45,
            "post-scope lease must not reduce outer baseline"
        );
        assert_eq!(inner.additional_bytes(), 35);
        drop((first, second, baseline));
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn scope_and_reclaimable_release_race_preserves_peak() {
        for _ in 0..128 {
            let budget = ExecutionMemoryBudget::new(200, None);
            let baseline = budget.try_reserve(10).unwrap();
            let lease = budget.try_reserve_reclaimable_optional(60).unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let other = Arc::clone(&barrier);
            let thread = thread::spawn(move || {
                other.wait();
                drop(lease);
            });
            barrier.wait();
            let peak = budget.begin_scope_peak();
            thread.join().unwrap();
            let required = budget.try_reserve(30).unwrap();
            assert_eq!(peak.additional_bytes(), 30);
            drop((required, baseline));
            assert_eq!(budget.local_live_bytes(), 0);
        }
    }

    #[derive(Debug)]
    struct ReclaimTestOwner {
        evictions: Arc<AtomicUsize>,
    }
    impl ReclaimableMemoryOwner for ReclaimTestOwner {
        fn evict(&self) -> bool {
            self.evictions.fetch_add(1, Ordering::SeqCst);
            true
        }
    }

    #[test]
    fn reclaimable_registration_pins_and_refunds_owner_at_exact_cap() {
        let budget = ExecutionMemoryBudget::new(4096, None);
        let caller = budget.try_reserve(17).unwrap();
        let evictions = Arc::new(AtomicUsize::new(0));
        let token = budget
            .try_register_reclaimable_owner(|| ReclaimTestOwner {
                evictions: evictions.clone(),
            })
            .unwrap();
        let pin = token.pin().unwrap();
        let weak_owner = Arc::downgrade(pin.owner.as_ref().unwrap());
        let scope = budget.begin_scope_peak();
        assert!(
            budget.try_reserve(4096 - 17).is_err(),
            "pin makes the owner non-evictable"
        );
        assert_eq!(evictions.load(Ordering::SeqCst), 0);
        drop(pin);
        let required = budget.try_reserve(4096 - 17).unwrap();
        assert_eq!(evictions.load(Ordering::SeqCst), 1);
        assert!(token.pin().is_none());
        assert!(weak_owner.upgrade().is_none());
        assert_eq!(budget.local_live_bytes(), 4096);
        assert_eq!(scope.additional_bytes(), 4096 - 17);
        drop((required, token, scope));
        assert_eq!(
            budget.local_live_bytes(),
            17,
            "caller reservation survives eviction"
        );
        drop(caller);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn reclaimable_detach_transfers_header_and_breaks_cycles() {
        let request = RequestMemoryBudget::new(4096);
        let budget = ExecutionMemoryBudget::new(4096, Some(request.clone()));
        let weak_budget = Arc::downgrade(&budget);
        let evictions = Arc::new(AtomicUsize::new(0));
        let mut token = budget
            .try_register_reclaimable_owner(|| ReclaimTestOwner { evictions })
            .unwrap();
        let pin = token.pin().unwrap();
        let weak_owner = Arc::downgrade(pin.owner.as_ref().unwrap());
        let other_pin = token.pin().unwrap();
        assert!(pin.detach(&mut token).is_err());
        drop(other_pin);
        let owned = token.pin().unwrap().detach(&mut token).unwrap();
        assert!(token.pin().is_none());
        assert_eq!(budget.local_live_bytes(), owned._header.bytes());
        assert!(request.reclaimable_evictors.lock().unwrap().head.is_none());
        drop((token, budget));
        assert!(weak_budget.upgrade().is_some());
        assert!(weak_owner.upgrade().is_some());
        drop(owned);
        assert!(weak_owner.upgrade().is_none());
        assert!(weak_budget.upgrade().is_none());
        assert_eq!(request.live_bytes(), 0);
        let weak_request = Arc::downgrade(&request);
        drop(request);
        assert!(weak_request.upgrade().is_none());
    }

    #[test]
    fn registration_drop_releases_owner_request_and_budget() {
        let request = RequestMemoryBudget::new(4096);
        let budget = ExecutionMemoryBudget::new(4096, Some(request.clone()));
        let weak_budget = Arc::downgrade(&budget);
        let token = budget
            .try_register_reclaimable_owner(|| ReclaimTestOwner {
                evictions: Arc::new(AtomicUsize::new(0)),
            })
            .unwrap();
        let pin = token.pin().unwrap();
        let weak_owner = Arc::downgrade(pin.owner.as_ref().unwrap());
        drop(token);
        assert!(
            weak_owner.upgrade().is_some(),
            "in-flight pin owns the header"
        );
        assert!(request.reclaimable_evictors.lock().unwrap().head.is_none());
        drop(budget);
        assert!(weak_budget.upgrade().is_some());
        drop(pin);
        assert!(weak_owner.upgrade().is_none());
        assert!(weak_budget.upgrade().is_none());
        assert_eq!(request.live_bytes(), 0);
    }

    #[test]
    fn callback_unwind_releases_claim_and_registration_can_drop() {
        #[derive(Debug)]
        struct Panics;
        impl ReclaimableMemoryOwner for Panics {
            fn evict(&self) -> bool {
                panic!("deliberate eviction panic")
            }
        }
        let budget = ExecutionMemoryBudget::new(4096, None);
        let weak_budget = Arc::downgrade(&budget);
        let token = budget.try_register_reclaimable_owner(|| Panics).unwrap();
        let pin = token.pin().unwrap();
        let weak_owner = Arc::downgrade(pin.owner.as_ref().unwrap());
        drop(pin);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| budget.try_reserve(4096)))
                .is_err()
        );
        assert!(token.pin().is_some(), "unwind clears the claim");
        drop((token, budget));
        assert!(weak_owner.upgrade().is_none());
        assert!(weak_budget.upgrade().is_none());
    }

    #[test]
    fn reclaimable_partial_registration_refunds_and_never_publishes() {
        let header = std::alloc::Layout::new::<[usize; 2]>()
            .extend(std::alloc::Layout::new::<ReclaimTestOwner>())
            .unwrap()
            .0
            .pad_to_align()
            .size();
        let capacity = 9
            + crate::allocation_size::allocation_size(header)
            + crate::allocation_size::allocation_size(std::mem::size_of::<OwnerNode>())
            + crate::allocation_size::allocation_size(std::mem::size_of::<RequestNode>())
            - 1;
        let request = RequestMemoryBudget::new(capacity);
        let budget = ExecutionMemoryBudget::new(capacity, Some(request.clone()));
        let caller = budget.try_reserve(9).unwrap();
        let made = AtomicBool::new(false);
        let result = budget.try_register_reclaimable_owner(|| {
            made.store(true, Ordering::SeqCst);
            ReclaimTestOwner {
                evictions: Arc::new(AtomicUsize::new(0)),
            }
        });
        assert!(result.is_err());
        assert!(!made.load(Ordering::SeqCst));
        assert_eq!(budget.local_live_bytes(), 9);
        budget.reclaim_unused_credit();
        assert_eq!(request.live_bytes(), 9);
        assert!(budget.reclaimable_evictors.lock().unwrap().head.is_none());
        assert!(request.reclaimable_evictors.lock().unwrap().head.is_none());
        let weak_budget = Arc::downgrade(&budget);
        drop((caller, budget));
        assert!(weak_budget.upgrade().is_none());
        assert_eq!(request.live_bytes(), 0);
    }

    #[test]
    fn reclaimable_request_pressure_reclaims_other_budget_inside_scopes() {
        let request = RequestMemoryBudget::new(4096);
        let optional = ExecutionMemoryBudget::new(4096, Some(request.clone()));
        let evictions = Arc::new(AtomicUsize::new(0));
        let token = optional
            .try_register_reclaimable_owner(|| ReclaimTestOwner {
                evictions: evictions.clone(),
            })
            .unwrap();
        let scope = optional.begin_scope_peak();
        let required = ExecutionMemoryBudget::new(4096, Some(request.clone()));
        let grant = required.try_reserve(4096).unwrap();
        assert_eq!(evictions.load(Ordering::SeqCst), 1);
        assert_eq!(optional.local_live_bytes(), 0);
        assert_eq!(scope.additional_bytes(), 0);
        assert_eq!(request.live_bytes(), 4096);
        drop((grant, token, scope, optional, required));
        assert_eq!(request.live_bytes(), 0);
    }

    #[test]
    fn reclaimable_callback_is_bounded_and_runs_outside_locks() {
        use std::sync::mpsc;
        use std::time::Duration;
        #[derive(Debug)]
        struct BlockingOwner {
            entered: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
            budget: Weak<ExecutionMemoryBudget>,
        }
        impl ReclaimableMemoryOwner for BlockingOwner {
            fn evict(&self) -> bool {
                let budget = self.budget.upgrade().unwrap();
                drop(budget.try_reserve_optional(1).unwrap());
                self.entered.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
                true
            }
        }
        let budget = ExecutionMemoryBudget::new(4096, None);
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let token = budget
            .try_register_reclaimable_owner(|| BlockingOwner {
                entered: entered_tx,
                release: Mutex::new(release_rx),
                budget: Arc::downgrade(&budget),
            })
            .unwrap();
        let pin = token.pin().unwrap();
        let weak_owner = Arc::downgrade(pin.owner.as_ref().unwrap());
        drop(pin);
        let worker_budget = budget.clone();
        let worker = thread::spawn(move || worker_budget.try_reserve(4096).unwrap());
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            budget.try_reserve(4096).is_err(),
            "busy owner is visited once and not spun on"
        );
        drop(token);
        assert!(weak_owner.upgrade().is_some());
        release_tx.send(()).unwrap();
        let grant = worker.join().unwrap();
        assert!(weak_owner.upgrade().is_none());
        assert_eq!(budget.local_live_bytes(), 4096);
        drop(grant);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn reclaimable_scope_race_sees_lease_before_or_after_baseline() {
        for _ in 0..128 {
            let request = RequestMemoryBudget::new(256);
            let budget = ExecutionMemoryBudget::new(256, Some(request));
            let caller = budget.try_reserve(10).unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let other = barrier.clone();
            let worker_budget = budget.clone();
            let worker = thread::spawn(move || {
                other.wait();
                worker_budget.try_reserve_reclaimable_optional(60).unwrap()
            });
            barrier.wait();
            let scope = budget.begin_scope_peak();
            let lease = worker.join().unwrap();
            drop(lease);
            let required = budget.try_reserve(30).unwrap();
            assert!([30, 60].contains(&scope.additional_bytes()));
            drop((required, caller, scope));
            assert_eq!(budget.local_live_bytes(), 0);
        }
    }

    #[test]
    fn grouped_request_registration_unlinks_only_after_last_owner() {
        let raw_header = std::alloc::Layout::new::<[usize; 2]>()
            .extend(std::alloc::Layout::new::<ReclaimTestOwner>())
            .unwrap()
            .0
            .pad_to_align()
            .size();
        let header = crate::allocation_size::allocation_size(raw_header);
        let node = crate::allocation_size::allocation_size(std::mem::size_of::<OwnerNode>());
        let group = crate::allocation_size::allocation_size(std::mem::size_of::<RequestNode>());
        let cap = 2 * (header + node) + group;
        let request = RequestMemoryBudget::new(cap);
        let budget = ExecutionMemoryBudget::new(cap, Some(request.clone()));
        let make = || ReclaimTestOwner {
            evictions: Arc::new(AtomicUsize::new(0)),
        };
        let first = budget.try_register_reclaimable_owner(make).unwrap();
        let second = budget.try_register_reclaimable_owner(make).unwrap();
        assert_eq!(
            budget.local_live_bytes(),
            cap,
            "two owners share exactly one charged request group"
        );
        {
            let registry = request.reclaimable_evictors.lock().unwrap();
            let node = &registry.head.as_ref().unwrap().node;
            assert_eq!(node.members, 2);
            assert!(node.next.is_none());
        }
        let weak_budget = Arc::downgrade(&budget);
        drop(first);
        assert_eq!(
            request
                .reclaimable_evictors
                .lock()
                .unwrap()
                .head
                .as_ref()
                .unwrap()
                .node
                .members,
            1
        );
        assert!(second.pin().is_some());
        drop((second, budget));
        assert!(weak_budget.upgrade().is_none());
        assert!(request.reclaimable_evictors.lock().unwrap().head.is_none());
        assert_eq!(request.live_bytes(), 0);
    }

    #[test]
    fn request_scan_leaves_late_group_member_untouched() {
        use std::sync::mpsc;
        use std::time::Duration;
        #[derive(Debug)]
        struct Blocking {
            entered: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }
        impl ReclaimableMemoryOwner for Blocking {
            fn evict(&self) -> bool {
                self.entered.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
                true
            }
        }
        let request = RequestMemoryBudget::new(4096);
        let budget = ExecutionMemoryBudget::new(4096, Some(request.clone()));
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let first = budget
            .try_register_reclaimable_owner(|| Blocking {
                entered: entered_tx,
                release: Mutex::new(release_rx),
            })
            .unwrap();
        let required = ExecutionMemoryBudget::new(4096, Some(request.clone()));
        let thread = thread::spawn(move || required.try_reserve(4096));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let evictions = Arc::new(AtomicUsize::new(0));
        let late = budget
            .try_register_reclaimable_owner(|| ReclaimTestOwner {
                evictions: evictions.clone(),
            })
            .unwrap();
        release_tx.send(()).unwrap();
        assert!(thread.join().unwrap().is_err());
        assert!(first.pin().is_none());
        assert!(late.pin().is_some());
        assert_eq!(
            evictions.load(Ordering::SeqCst),
            0,
            "newer local ID was not in the request sweep"
        );
        drop((first, late, budget));
        assert_eq!(request.live_bytes(), 0);
    }

    #[test]
    fn request_scan_unwind_restores_other_groups_and_refunds() {
        #[derive(Debug)]
        struct Panics;
        impl ReclaimableMemoryOwner for Panics {
            fn evict(&self) -> bool {
                panic!("sweep panic")
            }
        }
        let request = RequestMemoryBudget::new(8192);
        let sibling = ExecutionMemoryBudget::new(8192, Some(request.clone()));
        let sibling_token = sibling
            .try_register_reclaimable_owner(|| ReclaimTestOwner {
                evictions: Arc::new(AtomicUsize::new(0)),
            })
            .unwrap();
        let panicking = ExecutionMemoryBudget::new(8192, Some(request.clone()));
        let panic_token = panicking.try_register_reclaimable_owner(|| Panics).unwrap();
        let required = ExecutionMemoryBudget::new(8192, Some(request.clone()));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| required.try_reserve(8192)))
                .is_err()
        );
        assert!(panic_token.pin().is_some());
        assert!(sibling_token.pin().is_some());
        assert!(!request.reclaimable_evictors.lock().unwrap().scanning);
        drop((panic_token, sibling_token, panicking, sibling, required));
        assert!(request.reclaimable_evictors.lock().unwrap().head.is_none());
        assert_eq!(request.live_bytes(), 0);
    }

    #[test]
    fn owner_destructor_unwind_refunds_group_membership() {
        #[derive(Debug)]
        struct PanickingDrop;
        impl ReclaimableMemoryOwner for PanickingDrop {
            fn evict(&self) -> bool {
                true
            }
        }
        impl Drop for PanickingDrop {
            fn drop(&mut self) {
                panic!("owner drop panic");
            }
        }
        let request = RequestMemoryBudget::new(4096);
        let budget = ExecutionMemoryBudget::new(4096, Some(request.clone()));
        let owner = budget
            .try_register_reclaimable_owner(|| PanickingDrop)
            .unwrap();
        let required = ExecutionMemoryBudget::new(4096, Some(request.clone()));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| required.try_reserve(4096)))
                .is_err()
        );
        assert!(owner.pin().is_none());
        assert!(request.reclaimable_evictors.lock().unwrap().head.is_none());
        assert_eq!(budget.local_live_bytes(), 0);
        drop((owner, budget, required));
        assert_eq!(request.live_bytes(), 0);
    }

    #[test]
    fn declined_owners_are_visited_once_per_sweep() {
        #[derive(Debug)]
        struct Declines(Arc<AtomicUsize>);
        impl ReclaimableMemoryOwner for Declines {
            fn evict(&self) -> bool {
                self.0.fetch_add(1, Ordering::SeqCst);
                false
            }
        }
        let budget = ExecutionMemoryBudget::new(1 << 20, None);
        let attempts = Arc::new(AtomicUsize::new(0));
        let owners: Vec<_> = (0..8)
            .map(|_| {
                budget
                    .try_register_reclaimable_owner(|| Declines(attempts.clone()))
                    .unwrap()
            })
            .collect();
        budget.evict_reclaimable();
        assert_eq!(attempts.load(Ordering::SeqCst), 8);
        assert_eq!(budget.reclaimable_evictors.lock().unwrap().scan_visits, 24);
        budget.evict_reclaimable();
        assert_eq!(attempts.load(Ordering::SeqCst), 16);
        drop(owners);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn pressure_scans_visit_each_node_linearly() {
        for n in [8, 256] {
            let local = ExecutionMemoryBudget::new(1 << 22, None);
            let owners: Vec<_> = (0..n)
                .map(|_| {
                    local
                        .try_register_reclaimable_owner(|| ReclaimTestOwner {
                            evictions: Arc::new(AtomicUsize::new(0)),
                        })
                        .unwrap()
                })
                .collect();
            let pins: Vec<_> = owners.iter().map(|owner| owner.pin().unwrap()).collect();
            local.evict_reclaimable();
            assert_eq!(
                local.reclaimable_evictors.lock().unwrap().scan_visits,
                3 * n,
                "local pinned scan"
            );
            drop(pins);
            local.reclaimable_evictors.lock().unwrap().scan_visits = 0;
            local.evict_reclaimable();
            assert_eq!(
                local.reclaimable_evictors.lock().unwrap().scan_visits,
                2 * n,
                "local successful scan"
            );
            drop(owners);
            assert_eq!(local.local_live_bytes(), 0);

            let request = RequestMemoryBudget::new(1 << 22);
            let budgets: Vec<_> = (0..n)
                .map(|_| ExecutionMemoryBudget::new(1 << 22, Some(request.clone())))
                .collect();
            let owners: Vec<_> = budgets
                .iter()
                .map(|budget| {
                    let owner = budget
                        .try_register_reclaimable_owner(|| ReclaimTestOwner {
                            evictions: Arc::new(AtomicUsize::new(0)),
                        })
                        .unwrap();
                    budget.reclaim_unused_credit();
                    owner
                })
                .collect();
            let pins: Vec<_> = owners.iter().map(|owner| owner.pin().unwrap()).collect();
            request.evict_reclaimable();
            assert_eq!(
                request.reclaimable_evictors.lock().unwrap().scan_visits,
                3 * n,
                "request pinned scan"
            );
            drop(pins);
            request.reclaimable_evictors.lock().unwrap().scan_visits = 0;
            request.evict_reclaimable();
            assert_eq!(
                request.reclaimable_evictors.lock().unwrap().scan_visits,
                2 * n,
                "request successful scan"
            );
            drop((owners, budgets));
            assert_eq!(request.live_bytes(), 0);

            let request = RequestMemoryBudget::new(1 << 22);
            let shared_local = ExecutionMemoryBudget::new(1 << 22, Some(request.clone()));
            let owners: Vec<_> = (0..n)
                .map(|_| {
                    shared_local
                        .try_register_reclaimable_owner(|| ReclaimTestOwner {
                            evictions: Arc::new(AtomicUsize::new(0)),
                        })
                        .unwrap()
                })
                .collect();
            request.evict_reclaimable();
            assert_eq!(
                request.reclaimable_evictors.lock().unwrap().scan_visits,
                2,
                "one shared-budget request group"
            );
            assert_eq!(
                shared_local
                    .reclaimable_evictors
                    .lock()
                    .unwrap()
                    .scan_visits,
                2 * n,
                "each local member scanned once"
            );
            drop((owners, shared_local));
            assert_eq!(request.live_bytes(), 0);
        }
    }

    #[test]
    fn parses_limits() {
        assert_eq!(parse_limit_bytes("LIMIT", None, 17).unwrap(), 17);
        assert_eq!(
            parse_limit_bytes("LIMIT", Some(OsStr::new("42")), 17).unwrap(),
            42
        );
        for bad in ["0", "-1", "nope", " 2"] {
            assert!(parse_limit_bytes("LIMIT", Some(OsStr::new(bad)), 17).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(parse_limit_bytes("LIMIT", Some(OsStr::from_bytes(b"\xff")), 17).is_err());
        }
    }

    #[test]
    #[hardwon("#15244: a per-unit peak inherited the previous unit's lifetime high-water mark")]
    fn scoped_peak_measures_only_new_live_bytes() {
        let budget = ExecutionMemoryBudget::new(100, None);
        drop(budget.try_reserve(100).unwrap());
        let resident = budget.try_reserve(20).unwrap();
        let outer = budget.begin_scope_peak();
        let outer_rows = budget.try_reserve(15).unwrap();
        let inner = budget.begin_scope_peak();
        drop(budget.try_reserve(30).unwrap());
        assert_eq!(inner.additional_bytes(), 30);
        assert_eq!(outer.additional_bytes(), 45);
        drop(inner);
        drop(outer_rows);
        assert_eq!(budget.local_live_bytes(), resident.bytes());
        assert_eq!(budget.local_peak_bytes(), 100);
    }

    #[test]
    #[hardwon(
        "#15808: request pressure must evict every optional owner during selector scoped peaks"
    )]
    fn request_pressure_evicts_multiple_optional_owners_during_scoped_peak() {
        #[derive(Debug)]
        struct OptionalOwner {
            retained: Mutex<Option<MemoryReservation>>,
            calls: AtomicUsize,
        }
        impl MemoryPressureEvictor for OptionalOwner {
            fn evict(&self) {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.retained.lock().unwrap().take();
            }
        }
        let request = RequestMemoryBudget::new(100);
        let owners = [40, 40].map(|bytes| {
            let budget = ExecutionMemoryBudget::new(100, Some(request.clone()));
            Arc::new(OptionalOwner {
                retained: Mutex::new(Some(budget.try_reserve_optional(bytes).unwrap())),
                calls: AtomicUsize::new(0),
            })
        });
        for owner in &owners {
            let evictor: Arc<dyn MemoryPressureEvictor> = owner.clone();
            // Preserve the existing UnitBuffers entry point and deduplicate it.
            request.set_evictor(Arc::downgrade(&evictor));
            request.register_evictor(Arc::downgrade(&evictor));
        }
        assert_eq!(request.live_bytes(), 80);
        assert_eq!(request.peak_bytes(), 80);
        let required = ExecutionMemoryBudget::new(100, Some(request.clone()));
        let peak = required.begin_scope_peak();
        let rows = required
            .try_reserve(90)
            .expect("both optional owners release");
        for owner in &owners {
            assert_eq!(owner.calls.load(Ordering::SeqCst), 1);
            assert!(owner.retained.lock().unwrap().is_none());
        }
        assert_eq!(request.live_bytes(), 90);
        assert_eq!(request.peak_bytes(), 90);
        assert_eq!(peak.additional_bytes(), 90);
        drop(rows);
        assert_eq!(request.live_bytes(), 0);
        drop(owners);
        request.evict_optional();
        assert!(
            request.evictors.lock().unwrap().is_empty(),
            "dead owners are pruned"
        );
    }

    #[test]
    fn local_cap_peak_rejection_and_raii() {
        let b = ExecutionMemoryBudget::new(10, None);
        let r = b.try_reserve(8).unwrap();
        assert_eq!(b.local_peak_bytes(), 8);
        assert_eq!(
            b.try_reserve(3).unwrap_err().scope,
            MemoryBudgetScope::Policy
        );
        assert_eq!(b.local_peak_bytes(), 8);
        drop(r);
        assert_eq!(b.local_live_bytes(), 0);
    }

    #[test]
    fn shared_credit_returns_when_live_reaches_zero() {
        let req = RequestMemoryBudget::new(4 * SHARED_CHUNK_BYTES);
        let b = ExecutionMemoryBudget::new(4 * SHARED_CHUNK_BYTES, Some(req.clone()));
        let r = b.try_reserve(2 * SHARED_CHUNK_BYTES).unwrap();
        assert_eq!(req.live_bytes(), 2 * SHARED_CHUNK_BYTES);
        drop(r);
        assert_eq!(req.live_bytes(), 0);
    }

    #[test]
    #[hardwon("#15244: one speculative child grant consumed the entire small request limit")]
    fn small_request_credit_leaves_room_for_concurrent_policies() {
        let limit = SHARED_CHUNK_BYTES;
        let request = RequestMemoryBudget::new(limit);
        let a = ExecutionMemoryBudget::new(limit, Some(request.clone()));
        let b = ExecutionMemoryBudget::new(limit, Some(request.clone()));
        thread::scope(|scope| {
            let left = scope.spawn(|| a.try_reserve(4 * 1024).unwrap());
            let right = scope.spawn(|| b.try_reserve(4 * 1024).unwrap());
            let _both = [left.join().unwrap(), right.join().unwrap()];
            assert_eq!(a.local_live_bytes() + b.local_live_bytes(), 8 * 1024);
        });
        assert_eq!(request.live_bytes(), 0);
    }

    #[test]
    #[hardwon("#15244: unused credit held by another policy caused a false request refusal")]
    fn request_refusal_reclaims_idle_policy_credit_before_retrying() {
        let limit = 2 * SHARED_CHUNK_BYTES;
        let request = RequestMemoryBudget::new(limit);
        let a = ExecutionMemoryBudget::new(limit, Some(request.clone()));
        let b = ExecutionMemoryBudget::new(limit, Some(request.clone()));
        let large = 3 * SHARED_CHUNK_BYTES / 2;
        let mut left = a.try_reserve(large).unwrap();
        left.release(large - 100 * 1024);
        assert_eq!(request.live_bytes(), large);
        let _right = b.try_reserve(large).unwrap();
        assert_eq!(request.live_bytes(), large + 100 * 1024);
    }

    #[test]
    #[hardwon("#15280: local-only subject rows must constrain replay without taking shared credit")]
    fn replay_peak_admission_accounts_for_local_only_rows_under_contention() {
        let request = RequestMemoryBudget::new(160);
        let a = ExecutionMemoryBudget::new(100, Some(request.clone()));
        let b = ExecutionMemoryBudget::new(160, Some(request.clone()));
        let mut a_backed = a.try_reserve(20).unwrap();
        a_backed.release(15);
        let scope = a.begin_scope_peak();
        let local = a.try_reserve_local_only(70).unwrap();
        let mut b_backed = b.try_reserve(140).unwrap();
        b_backed.release(5);

        assert_eq!(a.local_live_bytes(), 75);
        assert_eq!(scope.additional_bytes(), 70);
        assert_eq!(request.live_bytes(), 160);
        assert!(a.can_admit_peak_bytes(20));
        assert_eq!(request.live_bytes(), 140);
        assert!(!a.can_admit_peak_bytes(21));
        assert!(!a.can_admit_peak_bytes(26));
        drop(local);
        assert_eq!(a.local_live_bytes(), 5);
        assert_eq!(request.live_bytes(), 140);
    }

    #[test]
    fn concurrent_request_cap_and_policy_isolation() {
        let req = RequestMemoryBudget::new(8 * SHARED_CHUNK_BYTES);
        let budgets = (0..8)
            .map(|_| ExecutionMemoryBudget::new(4 * SHARED_CHUNK_BYTES, Some(req.clone())))
            .collect::<Vec<_>>();
        let joins = budgets
            .into_iter()
            .map(|b| thread::spawn(move || b.try_reserve(2 * SHARED_CHUNK_BYTES).ok()))
            .collect::<Vec<_>>();
        let reservations = joins
            .into_iter()
            .map(|j| j.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(reservations.iter().filter(|r| r.is_some()).count(), 4);
        assert!(req.live_bytes() <= req.capacity_bytes());
        drop(reservations);
        assert_eq!(req.live_bytes(), 0);
        let a = ExecutionMemoryBudget::new(10, None);
        let b = ExecutionMemoryBudget::new(10, None);
        a.try_reserve_raw(10).unwrap();
        b.try_reserve_raw(10).unwrap();
        assert_eq!(a.local_live_bytes(), b.local_live_bytes());
    }
}
