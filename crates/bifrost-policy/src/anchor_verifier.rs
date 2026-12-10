//! Runtime checks for the independently observed producer of a primary row.
//!
//! These counters are process-local evidence, not part of a policy report or a
//! reusable product. In particular, an absent producer is never a successful
//! membership check: old unit products do not retain this provenance.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use brokk_bifrost_analysis::analyzer::structural::selected_host_languages::{
    has_unsupported_reference_embedding, selected_host_languages_for_pinned_row,
};
use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language, ProjectFile};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::retention_budget::{BudgetedValue, RetainedBytes, RetentionBudget};
use brokk_bifrost_rql_api::structural::search::scope::{
    NativeProducerObserver, NativeProducerProvenance,
};

static INTERRUPTED: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static ANCHOR_CHECKS: AtomicU64 = AtomicU64::new(0);
static HOST_CHECKS: AtomicU64 = AtomicU64::new(0);
static HOST_UNKNOWN: AtomicU64 = AtomicU64::new(0);
static UNVERIFIABLE: AtomicU64 = AtomicU64::new(0);
static FRESH_MISSING: AtomicU64 = AtomicU64::new(0);
static ANCHOR_VIOLATIONS: AtomicU64 = AtomicU64::new(0);
static HOST_VIOLATIONS: AtomicU64 = AtomicU64::new(0);
static DISJOINT_VIOLATIONS: AtomicU64 = AtomicU64::new(0);

/// Monotonic process-wide counts. Read after an R10 process exits its work;
/// independent runs in the same process contribute to the same totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AnchorVerificationCounts {
    pub interrupted: u64,
    pub checked: u64,
    pub anchor_checks: u64,
    pub host_checks: u64,
    pub host_unknown: u64,
    pub unverifiable: u64,
    pub fresh_missing: u64,
    pub anchor_violations: u64,
    pub host_violations: u64,
    pub disjoint_violations: u64,
}

pub(crate) fn counts() -> AnchorVerificationCounts {
    AnchorVerificationCounts {
        interrupted: INTERRUPTED.load(Ordering::Relaxed),
        checked: CHECKED.load(Ordering::Relaxed),
        anchor_checks: ANCHOR_CHECKS.load(Ordering::Relaxed),
        host_checks: HOST_CHECKS.load(Ordering::Relaxed),
        host_unknown: HOST_UNKNOWN.load(Ordering::Relaxed),
        unverifiable: UNVERIFIABLE.load(Ordering::Relaxed),
        fresh_missing: FRESH_MISSING.load(Ordering::Relaxed),
        anchor_violations: ANCHOR_VIOLATIONS.load(Ordering::Relaxed),
        host_violations: HOST_VIOLATIONS.load(Ordering::Relaxed),
        disjoint_violations: DISJOINT_VIOLATIONS.load(Ordering::Relaxed),
    }
}

/// Emit cumulative evidence at a policy evaluation boundary, independently of
/// profiling. The R10 runner sets this environment variable on the process and
/// keeps its stderr; no report or persisted row acquires these counters.
pub(crate) fn emit_counts_if_requested() {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if !*ENABLED.get_or_init(|| std::env::var_os("BIFROST_ANCHOR_VERIFICATION").is_some()) {
        return;
    }
    let counts = counts();
    eprintln!(
        "bifrost_anchor_verification interrupted_observations={} candidate_checks={} anchor_checks={} host_checks={} host_unknown={} unverifiable_replay_rows={} fresh_missing={} anchor_violations={} host_violations={} disjoint_violations={}",
        counts.interrupted,
        counts.checked,
        counts.anchor_checks,
        counts.host_checks,
        counts.host_unknown,
        counts.unverifiable,
        counts.fresh_missing,
        counts.anchor_violations,
        counts.host_violations,
        counts.disjoint_violations,
    );
}

/// Rows accepted from persistent unit replay for a proved primary binding.
/// In-process shared-query reuse is not persistent replay and must not call it.
fn record_replayed_rows(count: usize) {
    UNVERIFIABLE.fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
}

/// This is a ceiling within the existing retention owner, not a new budget.
const HOST_CACHE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct AnchorVerifier {
    anchor: Option<BTreeSet<Language>>,
    hosts: Arc<AnchorHostCache>,
}

/// One optional memo per pinned policy batch, charged to the host's existing
/// retention owner. An ownerless execution retains nothing.
#[derive(Debug)]
pub(crate) struct AnchorHostCache {
    values: Option<BudgetedValueCache<ProjectFile, HostBound>>,
    #[cfg(test)]
    flight_acquisitions: std::sync::atomic::AtomicUsize,
}

#[derive(Debug)]
// None is reserved for the categorical unsupported-embedding verdict. Other
// unknowns are retryable and never enter the cache.
struct HostBound(Option<BTreeSet<Language>>);

impl RetainedBytes for HostBound {
    fn retained_bytes(&self) -> usize {
        // Charge conservatively per element plus a node allowance; this also
        // scales if the language domain grows.
        std::mem::size_of::<Self>()
            .saturating_add(256)
            .saturating_add(
                self.0
                    .as_ref()
                    .map_or(0, |languages| languages.len().saturating_mul(128)),
            )
    }
}

enum HostLanguages {
    Retained(BudgetedValue<HostBound>),
    Uncached(HostBound),
}

impl std::ops::Deref for HostLanguages {
    type Target = BTreeSet<Language>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Retained(value) => value.0.as_ref().expect("only known bounds are exposed"),
            Self::Uncached(value) => value.0.as_ref().expect("only known bounds are exposed"),
        }
    }
}

impl HostLanguages {
    fn retained(value: BudgetedValue<HostBound>) -> Option<Self> {
        value.0.as_ref()?;
        Some(Self::Retained(value))
    }

    fn uncached(value: HostBound) -> Option<Self> {
        value.0.as_ref()?;
        Some(Self::Uncached(value))
    }
}

impl AnchorHostCache {
    pub(crate) fn new(owner: Option<&RetentionBudget>) -> Arc<Self> {
        Arc::new(Self {
            values: owner.map(|owner| {
                BudgetedValueCache::new(
                    owner.region_with_byte_cap("policy.anchor_host_verification", HOST_CACHE_BYTES),
                )
            }),
            #[cfg(test)]
            flight_acquisitions: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn lookup(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Option<HostLanguages>, ()> {
        self.lookup_using(
            file,
            cancellation,
            || analyzer.selected_host_generation_complete(),
            || {
                let (host, closed) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::with_quiet_read_verification(
                        analyzer,
                        || {
                            brokk_bifrost_core::analyzer::project_reads::without_project_reads(
                                || selected_host_languages_for_pinned_row(analyzer, file),
                            )
                        },
                    );
                if closed { host } else { None }
            },
        )
    }

    // Ready hits avoid the inventory preflight. Incomplete inventory is
    // retryable and never allocates a cache flight or a quiet capture.
    fn lookup_using(
        &self,
        file: &ProjectFile,
        cancellation: Option<&CancellationToken>,
        generation_complete: impl FnOnce() -> bool,
        quiet_probe: impl FnOnce() -> Option<BTreeSet<Language>>,
    ) -> Result<Option<HostLanguages>, ()> {
        if is_cancelled(cancellation) {
            return Err(());
        }
        if let Some(values) = &self.values
            && let Some(value) = values.get_ready_while(file, &|| !is_cancelled(cancellation))
        {
            return if is_cancelled(cancellation) {
                Err(())
            } else {
                Ok(HostLanguages::retained(value))
            };
        }
        if is_cancelled(cancellation) {
            return Err(());
        }
        let unsupported = has_unsupported_reference_embedding(file);
        if !unsupported && !generation_complete() {
            return if is_cancelled(cancellation) {
                Err(())
            } else {
                Ok(None)
            };
        }
        self.get_or_compute(file, cancellation, || {
            if unsupported {
                Some(HostBound(None))
            } else {
                quiet_probe().map(|languages| HostBound(Some(languages)))
            }
        })
    }

    fn get_or_compute(
        &self,
        file: &ProjectFile,
        cancellation: Option<&CancellationToken>,
        compute: impl FnOnce() -> Option<HostBound>,
    ) -> Result<Option<HostLanguages>, ()> {
        if is_cancelled(cancellation) {
            return Err(());
        }
        let Some(values) = &self.values else {
            let result = compute();
            return if is_cancelled(cancellation) {
                Err(())
            } else {
                Ok(result.and_then(HostLanguages::uncached))
            };
        };
        #[cfg(test)]
        self.flight_acquisitions.fetch_add(1, Ordering::Relaxed);
        let (acquisition, _) = values.acquire_while(file, &|| !is_cancelled(cancellation));
        match acquisition {
            BudgetedValueAcquisition::Cancelled => Err(()),
            BudgetedValueAcquisition::Cached { value } => {
                if is_cancelled(cancellation) {
                    Err(())
                } else {
                    Ok(HostLanguages::retained(value))
                }
            }
            BudgetedValueAcquisition::Leader { permit } => {
                if is_cancelled(cancellation) {
                    permit.publish_rejected();
                    return Err(());
                }
                let result = compute();
                if is_cancelled(cancellation) {
                    permit.publish_rejected();
                    return Err(());
                }
                match result {
                    Some(bound) => Ok(match permit.publish_retained(bound) {
                        Ok(value) => HostLanguages::retained(value),
                        Err(bound) => HostLanguages::uncached(bound),
                    }),
                    None => {
                        permit.publish_rejected();
                        Ok(None)
                    }
                }
            }
            BudgetedValueAcquisition::Rejected => {
                if is_cancelled(cancellation) {
                    return Err(());
                }
                let result = compute();
                if is_cancelled(cancellation) {
                    Err(())
                } else {
                    Ok(result.and_then(HostLanguages::uncached))
                }
            }
        }
    }
}

impl Drop for AnchorHostCache {
    fn drop(&mut self) {
        if let Some(values) = &self.values {
            values.invalidate_all();
        }
    }
}

fn is_cancelled(cancellation: Option<&CancellationToken>) -> bool {
    cancellation.is_some_and(CancellationToken::is_cancelled)
}

impl AnchorVerifier {
    pub(crate) fn with_host_cache(
        anchor: Option<BTreeSet<Language>>,
        hosts: Arc<AnchorHostCache>,
    ) -> Self {
        Self { anchor, hosts }
    }

    pub(crate) fn has_anchor(&self) -> bool {
        self.anchor.is_some()
    }

    #[cfg(test)]
    pub(crate) fn host_cache(&self) -> &Arc<AnchorHostCache> {
        &self.hosts
    }

    /// Account one admitted persisted primary-binding row. A native file is
    /// optional because older rows may not preserve a portable file identity.
    pub(crate) fn record_interrupted() {
        INTERRUPTED.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_replay(
        &self,
        analyzer: &dyn IAnalyzer,
        file: Option<&ProjectFile>,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        if is_cancelled(cancellation) {
            Self::record_interrupted();
            return false;
        }
        let host = match file {
            Some(file) => match self.hosts.lookup(analyzer, file, cancellation) {
                Ok(host) => host,
                Err(()) => {
                    Self::record_interrupted();
                    return false;
                }
            },
            None => None,
        };
        if is_cancelled(cancellation) {
            Self::record_interrupted();
            return false;
        }
        self.record_replay_with_host(host.as_deref());
        true
    }

    fn record_replay_with_host(&self, host: Option<&BTreeSet<Language>>) {
        if self.anchor.is_some() || host.is_some() {
            record_replayed_rows(1);
        }
        let disjoint = self
            .anchor
            .as_ref()
            .zip(host)
            .is_some_and(|(a, h)| a.is_disjoint(h));
        if disjoint {
            DISJOINT_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
        }
        debug_assert!(
            !disjoint,
            "replayed primary has disjoint anchor and host bounds: {:?}, {:?}",
            self.anchor, host,
        );
    }

    /// Check each distinct policy bound against the same native row. Callers
    /// deduplicate bounds first. One pinned host lookup is shared even when it
    /// returns unknown or the request owner refuses optional retention.
    pub(crate) fn observe_many(
        verifiers: &[Arc<Self>],
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        producer: NativeProducerProvenance,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        let Some(first) = verifiers.first() else {
            return true;
        };
        Self::observe_many_using(verifiers, producer, cancellation, || {
            first.hosts.lookup(analyzer, file, cancellation)
        })
    }

    fn observe_many_using(
        verifiers: &[Arc<Self>],
        producer: NativeProducerProvenance,
        cancellation: Option<&CancellationToken>,
        lookup: impl FnOnce() -> Result<Option<HostLanguages>, ()>,
    ) -> bool {
        let Some(first) = verifiers.first() else {
            return true;
        };
        for verifier in verifiers {
            if is_cancelled(cancellation) {
                Self::record_interrupted();
                return false;
            }
            assert!(
                Arc::ptr_eq(&first.hosts, &verifier.hosts),
                "one shared query must use one pinned host cache"
            );
        }
        let host = match producer {
            NativeProducerProvenance::Unavailable => None,
            NativeProducerProvenance::Observed(_) | NativeProducerProvenance::Replayed => {
                match lookup() {
                    Ok(host) => host,
                    Err(()) => {
                        Self::record_interrupted();
                        return false;
                    }
                }
            }
        };
        for verifier in verifiers {
            if is_cancelled(cancellation) {
                Self::record_interrupted();
                return false;
            }
            verifier.observe_with_host(producer, host.as_deref());
        }
        true
    }

    fn observe_with_host(
        &self,
        producer: NativeProducerProvenance,
        host: Option<&BTreeSet<Language>>,
    ) {
        match producer {
            NativeProducerProvenance::Observed(producer) => {
                if self.anchor.is_some() {
                    ANCHOR_CHECKS.fetch_add(1, Ordering::Relaxed);
                }
                if host.is_some() {
                    HOST_CHECKS.fetch_add(1, Ordering::Relaxed);
                } else {
                    HOST_UNKNOWN.fetch_add(1, Ordering::Relaxed);
                }
                verify(Some(producer), self.anchor.as_ref(), host);
            }
            NativeProducerProvenance::Replayed => {
                self.record_replay_with_host(host);
            }
            NativeProducerProvenance::Unavailable => {
                FRESH_MISSING.fetch_add(1, Ordering::Relaxed);
                debug_assert!(
                    self.anchor.is_none(),
                    "bounded fresh candidate lost its native producer"
                );
            }
        }
    }
}

impl NativeProducerObserver for AnchorVerifier {
    fn observe(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        producer: NativeProducerProvenance,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        if is_cancelled(cancellation) {
            Self::record_interrupted();
            return false;
        }
        let host = match producer {
            NativeProducerProvenance::Unavailable => None,
            NativeProducerProvenance::Observed(_) | NativeProducerProvenance::Replayed => {
                match self.hosts.lookup(analyzer, file, cancellation) {
                    Ok(host) => host,
                    Err(()) => {
                        Self::record_interrupted();
                        return false;
                    }
                }
            }
        };
        if is_cancelled(cancellation) {
            Self::record_interrupted();
            return false;
        }
        self.observe_with_host(producer, host.as_deref());
        true
    }

    fn interrupted(&self) {
        Self::record_interrupted();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Assessment {
    checked: bool,
    unverifiable: bool,
    anchor_violation: bool,
    host_violation: bool,
    disjoint_violation: bool,
}

fn assess(
    producer: Option<Language>,
    anchor: Option<&BTreeSet<Language>>,
    host: Option<&BTreeSet<Language>>,
) -> Assessment {
    let bounded = anchor.is_some() || host.is_some();
    Assessment {
        checked: bounded && producer.is_some(),
        unverifiable: bounded && producer.is_none(),
        anchor_violation: producer
            .is_some_and(|language| anchor.is_some_and(|a| !a.contains(&language))),
        host_violation: producer
            .is_some_and(|language| host.is_some_and(|h| !h.contains(&language))),
        disjoint_violation: producer.is_none()
            && anchor.zip(host).is_some_and(|(a, h)| a.is_disjoint(h)),
    }
}

/// Check one retained primary finding against each available independent bound.
/// `producer` must come from the representative row's actual structural
/// provider, never from its filename, rendered display language, or the query.
fn verify(
    producer: Option<Language>,
    anchor: Option<&BTreeSet<Language>>,
    host: Option<&BTreeSet<Language>>,
) {
    let result = assess(producer, anchor, host);
    if result.checked {
        CHECKED.fetch_add(1, Ordering::Relaxed);
    }
    if result.unverifiable {
        UNVERIFIABLE.fetch_add(1, Ordering::Relaxed);
    }
    if result.anchor_violation {
        ANCHOR_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
    }
    if result.host_violation {
        HOST_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
    }
    if result.disjoint_violation {
        DISJOINT_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
    }
    debug_assert!(
        !result.anchor_violation,
        "primary producer {producer:?} outside positive anchor bound {anchor:?}"
    );
    debug_assert!(
        !result.host_violation,
        "primary producer {producer:?} outside primary-file host bound {host:?}"
    );
    debug_assert!(
        !result.disjoint_violation,
        "unverifiable primary has disjoint anchor and host bounds: {anchor:?}, {host:?}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn multiple_bounds_share_one_unknown_or_replayed_host_lookup() {
        let hosts = AnchorHostCache::new(None);
        let verifiers = [
            Arc::new(AnchorVerifier::with_host_cache(
                Some(BTreeSet::from([Language::Rust])),
                Arc::clone(&hosts),
            )),
            Arc::new(AnchorVerifier::with_host_cache(
                Some(BTreeSet::from([Language::Rust, Language::Python])),
                hosts,
            )),
        ];
        let lookups = AtomicUsize::new(0);
        AnchorVerifier::observe_many_using(
            &verifiers,
            NativeProducerProvenance::Observed(Language::Rust),
            None,
            || {
                lookups.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            },
        );
        assert_eq!(lookups.load(Ordering::Relaxed), 1);
        AnchorVerifier::observe_many_using(
            &verifiers,
            NativeProducerProvenance::Replayed,
            None,
            || {
                lookups.fetch_add(1, Ordering::Relaxed);
                Ok(HostLanguages::uncached(HostBound(Some(BTreeSet::from([
                    Language::Rust,
                ])))))
            },
        );
        assert_eq!(lookups.load(Ordering::Relaxed), 2);
        AnchorVerifier::observe_many_using(
            &verifiers,
            NativeProducerProvenance::Replayed,
            None,
            || {
                lookups.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            },
        );
        assert_eq!(lookups.load(Ordering::Relaxed), 3);
    }

    #[test]
    #[should_panic(expected = "one shared query must use one pinned host cache")]
    fn multiple_bounds_reject_different_host_caches() {
        let verifiers = [
            Arc::new(AnchorVerifier::with_host_cache(
                None,
                AnchorHostCache::new(None),
            )),
            Arc::new(AnchorVerifier::with_host_cache(
                None,
                AnchorHostCache::new(None),
            )),
        ];
        AnchorVerifier::observe_many_using(
            &verifiers,
            NativeProducerProvenance::Observed(Language::Rust),
            None,
            || panic!("mismatched caches must be rejected before lookup"),
        );
    }

    #[test]
    fn saturated_owner_and_ownerless_observers_verify_without_retention() {
        let owner = RetentionBudget::for_test_capacity(8192);
        let mandatory =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(&owner, 7500);
        let before = owner.occupied_bytes();
        assert!(before >= 7500);
        let cache = AnchorHostCache::new(Some(&owner));
        let ownerless = AnchorHostCache::new(None);
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "first.rs",
        );
        let calls = AtomicUsize::new(0);
        let host = || {
            calls.fetch_add(1, Ordering::Relaxed);
            Some(HostBound(Some(BTreeSet::from([Language::Rust]))))
        };
        for _ in 0..64 {
            let verifier = AnchorVerifier::with_host_cache(
                Some(BTreeSet::from([Language::Rust])),
                Arc::clone(&cache),
            );
            assert!(
                verifier
                    .hosts
                    .get_or_compute(&file, None, host)
                    .unwrap()
                    .unwrap()
                    .contains(&Language::Rust)
            );
            assert_eq!(owner.occupied_bytes(), before);
        }
        for _ in 0..2 {
            assert!(
                ownerless
                    .get_or_compute(&file, None, host)
                    .unwrap()
                    .unwrap()
                    .contains(&Language::Rust)
            );
        }
        assert_eq!(
            calls.load(Ordering::Relaxed),
            66,
            "refusal and ownerless execution recompute"
        );
        assert_eq!(
            owner.occupied_bytes(),
            before,
            "optional verifier cannot displace mandatory work"
        );
        drop(mandatory);
    }

    #[test]
    fn unsupported_embedding_is_memoized_once_and_skips_quiet_capture() {
        let owner = RetentionBudget::for_test_capacity(8192);
        let cache = AnchorHostCache::new(Some(&owner));
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "view.VUE",
        );
        let verifiers = [Arc::new(AnchorVerifier::with_host_cache(
            Some(BTreeSet::from([Language::Rust])),
            Arc::clone(&cache),
        ))];
        for _ in 0..1024 {
            assert!(AnchorVerifier::observe_many_using(
                &verifiers,
                NativeProducerProvenance::Observed(Language::Rust),
                None,
                || cache.lookup_using(
                    &file,
                    None,
                    || panic!("embedding needs no generation probe"),
                    || panic!("embedding needs no quiet capture")
                ),
            ));
        }
        assert_eq!(cache.flight_acquisitions.load(Ordering::Relaxed), 1);
        assert!(owner.accounted_bytes() > 0);
        drop(verifiers);
        drop(cache);
        owner.run_pending_tasks();
        assert_eq!(owner.accounted_bytes(), 0);
    }

    #[test]
    fn incomplete_inventory_and_transient_quiet_failure_are_retried() {
        use std::cell::Cell;
        let owner = RetentionBudget::for_test_capacity(8192);
        let cache = AnchorHostCache::new(Some(&owner));
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "main.rs",
        );
        let complete = Cell::new(false);
        let close_receipt = Cell::new(false);
        let inventory_probes = Cell::new(0);
        let quiet_probes = Cell::new(0);
        let probe = || {
            cache.lookup_using(
                &file,
                None,
                || {
                    inventory_probes.set(inventory_probes.get() + 1);
                    assert!(!cache.values.as_ref().unwrap().build_in_flight(&file));
                    complete.get()
                },
                || {
                    quiet_probes.set(quiet_probes.get() + 1);
                    close_receipt
                        .get()
                        .then(|| BTreeSet::from([Language::Rust]))
                },
            )
        };
        for _ in 0..32 {
            assert!(probe().unwrap().is_none());
        }
        assert_eq!(inventory_probes.get(), 32);
        assert_eq!(quiet_probes.get(), 0);
        assert_eq!(cache.flight_acquisitions.load(Ordering::Relaxed), 0);
        complete.set(true);
        assert!(probe().unwrap().is_none());
        assert_eq!(quiet_probes.get(), 1);
        close_receipt.set(true);
        assert!(probe().unwrap().unwrap().contains(&Language::Rust));
        assert!(
            cache
                .lookup_using(
                    &file,
                    None,
                    || panic!("ready hit ran preflight"),
                    || panic!("ready hit opened quiet capture")
                )
                .unwrap()
                .is_some()
        );
        assert_eq!(quiet_probes.get(), 2);
    }

    #[test]
    fn unavailable_without_owner_or_admission_is_not_retained() {
        let owner = RetentionBudget::for_test_capacity(0);
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "view.erb",
        );
        for cache in [
            AnchorHostCache::new(None),
            AnchorHostCache::new(Some(&owner)),
        ] {
            for _ in 0..4 {
                assert!(
                    cache
                        .lookup_using(
                            &file,
                            None,
                            || panic!("unexpected inventory probe"),
                            || panic!("unexpected quiet capture")
                        )
                        .unwrap()
                        .is_none()
                );
            }
            if cache.values.is_some() {
                assert_eq!(cache.flight_acquisitions.load(Ordering::Relaxed), 4);
            }
        }
        assert_eq!(owner.accounted_bytes(), 0);
    }

    #[test]
    fn cancelled_unsupported_probe_does_not_publish() {
        let owner = RetentionBudget::for_test_capacity(8192);
        let cache = AnchorHostCache::new(Some(&owner));
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "view.erb",
        );
        let token = CancellationToken::new();
        assert!(
            cache
                .get_or_compute(&file, Some(&token), || {
                    token.cancel();
                    Some(HostBound(None))
                })
                .is_err()
        );
        let probes = AtomicUsize::new(0);
        assert!(
            cache
                .get_or_compute(&file, None, || {
                    probes.fetch_add(1, Ordering::Relaxed);
                    Some(HostBound(None))
                })
                .unwrap()
                .is_none()
        );
        assert_eq!(probes.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn generation_preflight_does_not_record_outer_reads_or_incompleteness() {
        use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{QueryReadReceipt, capture_query_reads};
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("main.py", "def f(): pass\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let WorkspaceAnalyzer::Multi(multi) = &workspace else {
            panic!("fixture requires the Python delegate");
        };
        let python = multi.delegates().get(&Language::Python).unwrap().analyzer();
        let ((_, empty), empty_outer) =
            capture_query_reads(analyzer, || QueryReadReceipt::capture(analyzer, || ()));
        // Measure and capture the cold preflight, including lazy listing state.
        let (((complete, observed), outer), io) =
            brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
                capture_query_reads(analyzer, || {
                    QueryReadReceipt::capture(analyzer, || {
                        analyzer.selected_host_generation_complete()
                    })
                })
            });
        assert!(complete);
        assert_eq!(io, Default::default());
        assert_eq!(observed.digest(), empty.digest());
        assert_eq!(observed.incomplete_reasons(), empty.incomplete_reasons());
        assert_eq!(outer.keys(), empty_outer.keys());
        assert_eq!(outer.channels(), empty_outer.channels());
        assert_eq!(
            format!("{:?}", outer.first_refusal()),
            format!("{:?}", empty_outer.first_refusal())
        );
        analyzer
            .test_hooks()
            .mark_workspace_inventory_unaccounted_for_test();
        assert!(!python.indexed_source_inventory_is_complete());
        assert!(!analyzer.indexed_source_inventory_is_complete());
        let (((complete, incomplete), outer), io) =
            brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
                capture_query_reads(analyzer, || {
                    QueryReadReceipt::capture(analyzer, || {
                        analyzer.selected_host_generation_complete()
                    })
                })
            });
        assert!(!complete);
        assert_eq!(io, Default::default());
        assert_eq!(incomplete.digest(), empty.digest());
        assert_eq!(incomplete.incomplete_reasons(), empty.incomplete_reasons());
        assert_eq!(outer.keys(), empty_outer.keys());
        assert_eq!(outer.channels(), empty_outer.channels());
        assert_eq!(
            format!("{:?}", outer.first_refusal()),
            format!("{:?}", empty_outer.first_refusal())
        );
    }

    #[test]
    fn cancelled_before_lookup_does_not_compute() {
        let owner = RetentionBudget::for_test_capacity(8192);
        let cache = AnchorHostCache::new(Some(&owner));
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "before.rs",
        );
        let token = CancellationToken::new();
        token.cancel();
        let result =
            cache.get_or_compute(&file, Some(&token), || panic!("cancelled lookup computed"));
        assert!(result.is_err());
    }

    #[test]
    fn cancelled_shared_wait_does_not_recompute() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};
        let owner = RetentionBudget::for_test_capacity(8192);
        let cache = AnchorHostCache::new(Some(&owner));
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "wait.rs",
        );
        let token = CancellationToken::new();
        let calls = AtomicUsize::new(0);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let cache_ref = &cache;
            let file_ref = &file;
            scope.spawn(move || {
                let _ = cache_ref.get_or_compute(file_ref, None, || {
                    started_tx.send(()).unwrap();
                    let _ = release_rx.recv();
                    Some(HostBound(Some(BTreeSet::from([Language::Rust]))))
                });
            });
            started_rx.recv().unwrap();
            let cache_ref = &cache;
            let file_ref = &file;
            let token_ref = &token;
            let calls_ref = &calls;
            scope.spawn(move || {
                let result = cache_ref.get_or_compute(file_ref, Some(token_ref), || {
                    calls_ref.fetch_add(1, Ordering::Relaxed);
                    Some(HostBound(Some(BTreeSet::from([Language::Rust]))))
                });
                result_tx.send(result.is_err()).unwrap();
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while cache.values.as_ref().unwrap().waiters_for_test(&file) == 0
                && Instant::now() < deadline
            {
                std::thread::yield_now();
            }
            let waiting = cache.values.as_ref().unwrap().waiters_for_test(&file) > 0;
            token.cancel();
            let result = result_rx.recv_timeout(Duration::from_secs(2));
            let recomputations = calls.load(Ordering::Relaxed);
            let _ = release_tx.send(());
            assert!(waiting, "waiter did not join the in-flight lookup");
            assert!(result.unwrap());
            assert_eq!(recomputations, 0);
        });
    }

    #[test]
    fn cancelled_before_shared_bounds_does_not_lookup() {
        let hosts = AnchorHostCache::new(None);
        let verifiers = [Arc::new(AnchorVerifier::with_host_cache(
            Some(BTreeSet::from([Language::Rust])),
            hosts,
        ))];
        let token = CancellationToken::new();
        token.cancel();
        assert!(!AnchorVerifier::observe_many_using(
            &verifiers,
            NativeProducerProvenance::Observed(Language::Rust),
            Some(&token),
            || panic!("cancelled observer looked up host")
        ));
    }

    #[test]
    fn cancellation_between_shared_bounds_stops_remaining_checks() {
        let hosts = AnchorHostCache::new(None);
        let verifiers = [
            Arc::new(AnchorVerifier::with_host_cache(
                Some(BTreeSet::from([Language::Rust])),
                Arc::clone(&hosts),
            )),
            // Would violate the bound and panic if the second verifier ran.
            Arc::new(AnchorVerifier::with_host_cache(
                Some(BTreeSet::from([Language::Python])),
                hosts,
            )),
        ];
        // Two cache identity checks, then one check before each bound.
        let token = CancellationToken::cancel_after_checks_for_test(4);
        let lookups = AtomicUsize::new(0);
        assert!(!AnchorVerifier::observe_many_using(
            &verifiers,
            NativeProducerProvenance::Observed(Language::Rust),
            Some(&token),
            || {
                lookups.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
        ));
        assert!(token.cancel_after_checks_tripped_for_test());
        assert_eq!(lookups.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn host_cache_coalesces_concurrent_consumers() {
        let owner = RetentionBudget::for_test_capacity(64 * 1024);
        let cache = AnchorHostCache::new(Some(&owner));
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "src/main.rs",
        );
        let calls = AtomicUsize::new(0);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    barrier.wait();
                    assert!(
                        cache
                            .get_or_compute(&file, None, || {
                                calls.fetch_add(1, Ordering::Relaxed);
                                Some(HostBound(Some(BTreeSet::from([Language::Rust]))))
                            })
                            .unwrap()
                            .is_some()
                    );
                });
            }
        });
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(owner.accounted_bytes() > 0);
        drop(cache);
        owner.run_pending_tasks();
        assert_eq!(
            owner.accounted_bytes(),
            0,
            "request-private region must retire"
        );
    }

    #[test]
    fn evicted_host_bound_is_recomputed_under_the_same_owner() {
        let owner = RetentionBudget::for_test_capacity(4096);
        let cache = AnchorHostCache::new(Some(&owner));
        let calls = AtomicUsize::new(0);
        let host = || {
            calls.fetch_add(1, Ordering::Relaxed);
            Some(HostBound(Some(BTreeSet::from([Language::Rust]))))
        };
        for index in 0..8 {
            let file = ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("project"),
                format!("{index}.rs"),
            );
            assert!(
                cache
                    .get_or_compute(&file, None, host)
                    .unwrap()
                    .unwrap()
                    .contains(&Language::Rust)
            );
            owner.run_pending_tasks();
        }
        let first = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("project"),
            "0.rs",
        );
        assert!(
            cache
                .get_or_compute(&first, None, host)
                .unwrap()
                .unwrap()
                .contains(&Language::Rust)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 9);
        assert!(owner.accounted_bytes() <= owner.capacity_bytes());
    }

    #[test]
    fn many_request_regions_share_the_same_owner_limit() {
        let cap = 32 * 1024;
        let owner = RetentionBudget::for_test_capacity(cap);
        let caches: Vec<_> = (0..64)
            .map(|_| AnchorHostCache::new(Some(&owner)))
            .collect();
        let mut held = Vec::new();
        for (index, cache) in caches.iter().enumerate() {
            let file = ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("project"),
                format!("src/{index}.rs"),
            );
            held.push(
                cache
                    .get_or_compute(&file, None, || {
                        Some(HostBound(Some(BTreeSet::from([Language::Rust]))))
                    })
                    .unwrap()
                    .unwrap(),
            );
            assert!(owner.accounted_bytes() <= cap);
        }
        assert!(held.iter().all(|bound| bound.contains(&Language::Rust)));
        drop(caches);
        drop(held);
        owner.run_pending_tasks();
        assert_eq!(owner.accounted_bytes(), 0);
    }

    #[test]
    fn concurrent_request_regions_remain_within_the_owner_limit() {
        let cap = 8192;
        let owner = RetentionBudget::for_test_capacity(cap);
        let start = std::sync::Barrier::new(17);
        let held = std::sync::Barrier::new(17);
        std::thread::scope(|scope| {
            for index in 0..16 {
                let owner = &owner;
                let start = &start;
                let held = &held;
                scope.spawn(move || {
                    let cache = AnchorHostCache::new(Some(owner));
                    let verifier = AnchorVerifier::with_host_cache(
                        Some(BTreeSet::from([Language::Rust])),
                        cache,
                    );
                    let file = ProjectFile::new(
                        brokk_bifrost_core::test_support::absolute_test_root("project"),
                        format!("src/{index}.rs"),
                    );
                    start.wait();
                    let bound = verifier.hosts.get_or_compute(&file, None, || {
                        Some(HostBound(Some(BTreeSet::from([Language::Rust]))))
                    });
                    held.wait();
                    assert!(bound.unwrap().unwrap().contains(&Language::Rust));
                    assert!(owner.occupied_bytes() <= cap);
                });
            }
            start.wait();
            held.wait();
        });
        owner.run_pending_tasks();
        assert_eq!(owner.accounted_bytes(), 0);
    }

    #[test]
    fn fresh_and_replayed_primary_checks_do_not_read_project_sources() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "mod other; pub fn first() {}\n")
            .file("src/other.rs", "pub fn second() {}\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(Default::default());
        let first = fixture.file("src/lib.rs");
        let second = fixture.file("src/other.rs");
        let hosts = AnchorHostCache::new(Some(workspace.retention_budget()));
        let verifier = AnchorVerifier::with_host_cache(
            Some(BTreeSet::from([Language::Rust])),
            Arc::clone(&hosts),
        );
        let saturated_owner = RetentionBudget::for_test_capacity(0);
        let saturated_hosts = AnchorHostCache::new(Some(&saturated_owner));
        let saturated_verifier = AnchorVerifier::with_host_cache(
            Some(BTreeSet::from([Language::Rust])),
            Arc::clone(&saturated_hosts),
        );
        let ((fresh, replay, saturated), io) =
            brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
                verifier.observe(
                    workspace.analyzer(),
                    &first,
                    NativeProducerProvenance::Observed(Language::Rust),
                    None,
                );
                verifier.record_replay(workspace.analyzer(), Some(&second), None);
                saturated_verifier.observe(
                    workspace.analyzer(),
                    &first,
                    NativeProducerProvenance::Observed(Language::Rust),
                    None,
                );
                saturated_verifier.record_replay(workspace.analyzer(), Some(&second), None);
                (
                    hosts.lookup(workspace.analyzer(), &first, None).unwrap(),
                    hosts.lookup(workspace.analyzer(), &second, None).unwrap(),
                    saturated_hosts
                        .lookup(workspace.analyzer(), &first, None)
                        .unwrap(),
                )
            });
        assert!(fresh.is_some_and(|languages| languages.contains(&Language::Rust)));
        assert!(replay.is_some_and(|languages| languages.contains(&Language::Rust)));
        assert!(saturated.is_some_and(|languages| languages.contains(&Language::Rust)));
        assert_eq!(saturated_owner.accounted_bytes(), 0);
        assert_eq!(
            io,
            Default::default(),
            "C1 must use pinned facts without project I/O"
        );

        // Suppressing project *recording* must not hide actual disk activity
        // from this control. Read via the live filesystem owner because an
        // analyzer project may itself serve a pinned, in-memory snapshot.
        let live_project = fixture.certified_project_dyn();
        let ((live, closed), live_io) =
            brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
                brokk_bifrost_analysis::analyzer::i_analyzer::with_quiet_read_verification(
                    workspace.analyzer(),
                    || {
                        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                            live_project.read_file_snapshot(&first)
                        })
                    },
                )
            });
        assert!(
            closed && live.is_ok(),
            "live project control must read the source"
        );
        assert!(
            live_io.source_reads > 0,
            "live control must record real source I/O: {live_io:?}"
        );
    }

    #[test]
    fn fresh_and_replayed_rows_have_distinct_evidence() {
        let anchor = BTreeSet::from([Language::JavaScript]);
        let host = BTreeSet::from([Language::JavaScript, Language::TypeScript]);
        let fresh = assess(Some(Language::JavaScript), Some(&anchor), Some(&host));
        assert!(fresh.checked);
        assert!(!fresh.unverifiable);
        assert!(!fresh.anchor_violation && !fresh.host_violation);

        let replay = assess(None, Some(&anchor), Some(&host));
        assert!(!replay.checked);
        assert!(replay.unverifiable);
        assert!(!replay.disjoint_violation);

        let wrong = assess(Some(Language::TypeScript), Some(&anchor), Some(&host));
        assert!(wrong.anchor_violation);
        assert!(!wrong.host_violation);

        let disjoint = BTreeSet::from([Language::Rust]);
        let replay = assess(None, Some(&anchor), Some(&disjoint));
        assert!(replay.unverifiable && replay.disjoint_violation);
    }
}
