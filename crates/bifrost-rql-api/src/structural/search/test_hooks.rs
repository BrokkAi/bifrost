use brokk_bifrost_core::hash::HashSet;
use std::sync::Arc;
/// Test-only counts of binding candidates and cold target-range lookups.
/// The owning query scope carries this probe across execution workers.
#[derive(Debug, Clone, Default)]
pub struct CallBindingCandidateProbe {
    candidates: Arc<std::sync::atomic::AtomicU64>,
    target_lookups: Arc<std::sync::atomic::AtomicU64>,
}

impl CallBindingCandidateProbe {
    pub fn count(&self) -> u64 {
        self.candidates.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn target_lookup_count(&self) -> u64 {
        self.target_lookups
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn target_lookup_counter(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.target_lookups)
    }

    #[doc(hidden)]
    pub fn record(&self, count: usize) {
        self.candidates.fetch_add(
            u64::try_from(count).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// Test-only work counters for one demand-filled endpoint membership table.
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct CallReachabilityDemandProbe {
    counters: Arc<[std::sync::atomic::AtomicUsize; 4]>,
}

impl CallReachabilityDemandProbe {
    /// Fills, lookups, charged sink pipeline rows, charged sink scanned files.
    pub fn snapshot(&self) -> [usize; 4] {
        std::array::from_fn(|index| self.counters[index].load(std::sync::atomic::Ordering::Relaxed))
    }

    #[doc(hidden)]
    pub fn filled(&self, rows: usize, files: usize) {
        for (counter, amount) in [(0, 1), (2, rows), (3, files)] {
            self.counters[counter].fetch_add(amount, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[doc(hidden)]
    pub fn lookup(&self) {
        self.counters[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

// The reference strategy is available only to test-support callers and is
// keyed by the exact test workspace, so parallel unrelated tests cannot
// accidentally switch strategy. No CLI option or production mode exists.
static GLOBAL_REFERENCE_ROOTS: std::sync::LazyLock<std::sync::Mutex<HashSet<std::path::PathBuf>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashSet::default()));

#[doc(hidden)]
pub fn with_global_call_reachability_reference<T>(
    root: &std::path::Path,
    run: impl FnOnce() -> T,
) -> T {
    let root = root
        .canonicalize()
        .expect("reference test workspace exists");
    assert!(
        GLOBAL_REFERENCE_ROOTS
            .lock()
            .expect("reference roots poisoned")
            .insert(root.clone())
    );
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            assert!(
                GLOBAL_REFERENCE_ROOTS
                    .lock()
                    .expect("reference roots poisoned")
                    .remove(&self.0)
            );
        }
    }
    let _remove = Remove(root);
    run()
}

#[doc(hidden)]
pub fn call_reachability_global_reference_active(root: &std::path::Path) -> bool {
    let roots = GLOBAL_REFERENCE_ROOTS
        .lock()
        .expect("reference roots poisoned");
    !roots.is_empty() && root.canonicalize().is_ok_and(|root| roots.contains(&root))
}
