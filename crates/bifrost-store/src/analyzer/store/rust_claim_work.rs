//! Request-owned counters for the incremental ownership cost gate.
//! No production telemetry or cross-request ownership inventory lives here.
use super::*;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RustClaimWork {
    pub claim_payload_rows: usize,
    pub structured_source_rows: usize,
    pub claim_path_bytes_hashed: usize,
    pub unavailable_walks: usize,
    pub membership_probes: usize,
}

#[derive(Debug, Default)]
pub struct RustClaimWorkCounters {
    active: std::sync::atomic::AtomicBool,
    rows: Mutex<BTreeMap<String, RustClaimWork>>,
}

impl RustClaimWorkCounters {
    pub fn into_inner(self) -> std::sync::LockResult<BTreeMap<String, RustClaimWork>> {
        self.rows.into_inner()
    }
}

thread_local! {
    // Scope exit deactivates every weak observer propagated to readers.
    static OBSERVER: RefCell<Option<Weak<RustClaimWorkCounters>>> = const { RefCell::new(None) };
}

pub(super) fn observe(owner: &str, record: impl FnOnce(&mut RustClaimWork)) {
    OBSERVER.with(|slot| {
        if let Some(counters) = slot.borrow().as_ref().and_then(Weak::upgrade)
            && counters.active.load(std::sync::atomic::Ordering::Acquire)
        {
            record(
                counters
                    .rows
                    .lock()
                    .unwrap()
                    .entry(owner.to_owned())
                    .or_default(),
            );
        }
    });
}

// Updates may enter a Rayon worker before reconciling. Every reader checkout
// selects its store's scoped observer; no workspace data is retained by a worker.
pub(super) fn select_observer(store: &AnalyzerStore) {
    OBSERVER.with(|slot| *slot.borrow_mut() = store.claim_work_observer());
}

pub(super) struct ObserverScope(Option<Weak<RustClaimWorkCounters>>);

impl ObserverScope {
    pub(super) fn new(observer: Option<Weak<RustClaimWorkCounters>>) -> Self {
        Self(OBSERVER.with(|slot| slot.replace(observer)))
    }
}

impl Drop for ObserverScope {
    fn drop(&mut self) {
        OBSERVER.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}

struct Measurement<'a>(&'a AnalyzerStore);
impl Drop for Measurement<'_> {
    fn drop(&mut self) {
        let mut slot = self.0.rust_claim_work_counter.lock().unwrap();
        slot.take()
            .expect("active claim measurement")
            .active
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

impl AnalyzerStore {
    pub(super) fn claim_work_observer(&self) -> Option<Weak<RustClaimWorkCounters>> {
        self.rust_claim_work_counter
            .lock()
            .unwrap()
            .as_ref()
            .map(Arc::downgrade)
    }

    /// Measure one update/reconcile operation, including its writer work.
    /// Counters belong to this call and are released on success or unwind.
    #[doc(hidden)]
    pub fn measure_rust_claim_work<T>(
        &self,
        counters: Arc<RustClaimWorkCounters>,
        operation: impl FnOnce() -> T,
    ) -> T {
        let mut slot = self.rust_claim_work_counter.lock().unwrap();
        assert!(
            slot.is_none(),
            "claim measurements cannot nest on one store"
        );
        assert!(
            !counters
                .active
                .swap(true, std::sync::atomic::Ordering::AcqRel),
            "claim observer already active"
        );
        *slot = Some(counters.clone());
        drop(slot);
        let _measurement = Measurement(self);
        let _observer = ObserverScope::new(Some(Arc::downgrade(&counters)));
        operation()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#13926: reconciliation jobs on a shared writer used the wrong measurement")]
    fn shared_writer_records_only_the_observer_attached_to_each_job() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let first = AnalyzerStore::open_persistent(&path).unwrap();
        let second = AnalyzerStore::open_persistent(&path).unwrap();
        let first_writer = first.execute_selection_publication(|_| std::thread::current().id());
        let second_writer = second.execute_selection_publication(|_| std::thread::current().id());
        assert_eq!(first_writer, second_writer);

        fn record(store: &AnalyzerStore, owner: &'static str) {
            store.execute_rust_claim_publication(move |_| {
                observe(owner, |work| work.claim_path_bytes_hashed += 1);
            });
        }

        let first_counts = Arc::new(RustClaimWorkCounters::default());
        let second_counts = Arc::new(RustClaimWorkCounters::default());
        first.measure_rust_claim_work(first_counts.clone(), || {
            record(&first, "first");
            record(&second, "unmeasured");
            second.measure_rust_claim_work(second_counts.clone(), || {
                record(&first, "first");
                record(&second, "second");
            });
            record(&first, "first");
            record(&second, "unmeasured");
        });
        record(&first, "unmeasured");

        for (counts, owner, bytes) in [(first_counts, "first", 3), (second_counts, "second", 1)] {
            let counts = Arc::try_unwrap(counts).unwrap().into_inner().unwrap();
            assert_eq!(
                counts,
                BTreeMap::from([(
                    owner.to_owned(),
                    RustClaimWork {
                        claim_path_bytes_hashed: bytes,
                        ..Default::default()
                    },
                )])
            );
        }
    }
}
