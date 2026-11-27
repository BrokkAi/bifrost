//! Process configuration and request/policy execution memory accounting.

use std::ffi::OsStr;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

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
    evictor: OnceLock<Weak<dyn MemoryPressureEvictor>>,
}

impl RequestMemoryBudget {
    pub fn new(capacity_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity_bytes,
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            children: Mutex::new(Vec::new()),
            evictor: OnceLock::new(),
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
    pub fn set_evictor(&self, evictor: Weak<dyn MemoryPressureEvictor>) {
        self.evictor
            .set(evictor)
            .expect("one request memory evictor");
    }

    fn evict_optional(&self) {
        if let Some(evictor) = self.evictor.get().and_then(Weak::upgrade) {
            evictor.evict();
        }
    }

    fn evict_remaining_optional(&self) {
        if let Some(evictor) = self.evictor.get().and_then(Weak::upgrade) {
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryBudgetExceeded {
    pub scope: MemoryBudgetScope,
    pub attempted_bytes: usize,
    pub live_bytes: usize,
    pub capacity_bytes: usize,
}

impl fmt::Display for MemoryBudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} execution memory budget exceeded: attempted {} bytes with {} of {} bytes live",
            self.scope, self.attempted_bytes, self.live_bytes, self.capacity_bytes
        )
    }
}
impl std::error::Error for MemoryBudgetExceeded {}

#[derive(Debug)]
pub struct ExecutionMemoryBudget {
    local_capacity_bytes: usize,
    shared_backed_live_bytes: AtomicUsize,
    local_only_live_bytes: AtomicUsize,
    evictors: Mutex<Vec<Weak<dyn MemoryPressureEvictor>>>,
    local_peak_bytes: AtomicUsize,
    tracks_scoped_peaks: AtomicBool,
    scoped_peaks: Mutex<Vec<Arc<ScopedMemoryPeak>>>,
    shared: Option<Arc<RequestMemoryBudget>>,
    shared_credit_bytes: AtomicUsize,
    shared_lock: Mutex<()>,
}

impl ExecutionMemoryBudget {
    pub fn new(local_capacity_bytes: usize, shared: Option<Arc<RequestMemoryBudget>>) -> Arc<Self> {
        let child = Arc::new(Self {
            local_capacity_bytes,
            shared_backed_live_bytes: AtomicUsize::new(0),
            local_only_live_bytes: AtomicUsize::new(0),
            evictors: Mutex::new(Vec::new()),
            local_peak_bytes: AtomicUsize::new(0),
            tracks_scoped_peaks: AtomicBool::new(false),
            scoped_peaks: Mutex::new(Vec::new()),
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
        let reserve = || self.reserve_once(bytes, &self.shared_backed_live_bytes, self.shared());
        if reserve().is_ok() {
            return Ok(());
        }
        // A callback can drop reservations. Run it outside every accounting lock.
        self.evict_optional();
        let retry = reserve();
        if let (Err(error), Some(shared)) = (&retry, &self.shared)
            && error.scope == MemoryBudgetScope::Request
        {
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
        self.reserve_once(bytes, &self.shared_backed_live_bytes, self.shared())?;
        Ok(MemoryReservation {
            budget: Some(self.clone()),
            bytes,
        })
    }

    pub fn try_reserve_local_only(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<LocalOnlyMemoryReservation, MemoryBudgetExceeded> {
        if self
            .reserve_once(bytes, &self.local_only_live_bytes, None)
            .is_err()
        {
            self.evict_optional();
            self.reserve_once(bytes, &self.local_only_live_bytes, None)?;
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
        self.local_peak_bytes.fetch_max(next, Ordering::Relaxed);
        if self.tracks_scoped_peaks.load(Ordering::SeqCst) {
            let peaks = self.scoped_peaks.lock().expect("memory peak lock poisoned");
            for peak in &*peaks {
                peak.additional_bytes
                    .fetch_max(next.saturating_sub(peak.baseline), Ordering::Relaxed);
            }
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
        if bytes == 0 {
            return;
        }
        let _guard = self
            .shared_lock
            .lock()
            .expect("execution memory budget lock poisoned");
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
        let mut peaks = self.scoped_peaks.lock().expect("memory peak lock poisoned");
        // Publish interest before sampling live bytes. A reservation racing
        // this boundary is either reflected in the baseline or sees interest
        // and takes this lock after the scope is registered.
        self.tracks_scoped_peaks.store(true, Ordering::SeqCst);
        let peak = Arc::new(ScopedMemoryPeak {
            baseline: self.local_live_bytes(),
            additional_bytes: AtomicUsize::new(0),
        });
        peaks.push(peak.clone());
        ExecutionMemoryPeak {
            budget: self.clone(),
            peak,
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
struct ScopedMemoryPeak {
    baseline: usize,
    additional_bytes: AtomicUsize,
}

#[derive(Debug)]
pub struct ExecutionMemoryPeak {
    budget: Arc<ExecutionMemoryBudget>,
    peak: Arc<ScopedMemoryPeak>,
}

impl ExecutionMemoryPeak {
    pub fn additional_bytes(&self) -> usize {
        self.peak.additional_bytes.load(Ordering::Relaxed)
    }
}

impl Drop for ExecutionMemoryPeak {
    fn drop(&mut self) {
        let mut peaks = self
            .budget
            .scoped_peaks
            .lock()
            .expect("memory peak lock poisoned");
        peaks.retain(|peak| !Arc::ptr_eq(peak, &self.peak));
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
}

impl MemoryReservation {
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn new(budget: Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            budget: Some(budget),
            bytes: 0,
        }
    }
    pub fn reserve(&mut self, delta: usize) -> Result<(), MemoryBudgetExceeded> {
        if delta == 0 {
            return Ok(());
        }
        if let Some(budget) = &self.budget {
            budget.try_reserve_raw(delta)?;
            self.bytes += delta;
        }
        Ok(())
    }
    pub fn release(&mut self, delta: usize) {
        let actual = delta.min(self.bytes);
        if actual > 0 {
            self.bytes -= actual;
            if let Some(budget) = &self.budget {
                budget.release_raw(actual);
            }
        }
    }
    pub fn release_all(&mut self) {
        self.release(self.bytes);
    }
    pub fn bytes(&self) -> usize {
        self.bytes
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
        if other.bytes == 0 {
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
    use std::thread;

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
