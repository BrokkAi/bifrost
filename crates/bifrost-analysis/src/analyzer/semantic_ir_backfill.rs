//! Build-phase publication of persisted semantic IR on demand.
//!
//! Cold parsing writes canonical source facts and resolution bundles only once
//! the parse-time lowering is removed. Semantic consumers call
//! [`crate::analyzer::WorkspaceAnalyzer::ensure_semantic_ir_for_languages`]
//! before pinning a read snapshot; this module lowers the missing blobs on the
//! dedicated parse pool, publishes them in bounded writer batches, and then
//! refreshes the planner statistics for the IR readers.
//!
//! Lowering runs outside [`brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock`].
//! The lock is taken per publish batch and briefly for the statistics refresh,
//! so a concurrent build, diff-base build, or edit refresh never waits behind
//! minutes of lowering (#3170).
//!
//! Ensure is build-phase work. A flight carries its own cancellation token
//! derived from every caller's build token: one caller's revocation cancels
//! that caller's result, while another joined view with a live token keeps the
//! flight running and commits durably. `wait_cancellation` is only the
//! caller's request deadline; when it expires the caller gets
//! [`SemanticIrEnsureOutcome::StillPreparing`] and the flight continues.
//!
//! A warm store is answered by a read-only completeness query on the caller's
//! thread: no ensure thread is spawned, no producer-epoch write transaction is
//! opened, and the result is `Ready` even when the caller's wait deadline has
//! already expired. Flights are keyed by the exact selected view (store,
//! language, and the sorted blob keys with their generations), so two views
//! that select different revisions never accept each other's result.

use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
#[cfg(test)]
use std::time::Duration;

use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
use brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock;

use super::backfill_flight::{
    PipelineItem, ReservationTracker, estimate_prepared_bytes, run_bounded_pipeline,
};
use crate::CancellationToken;
use crate::analyzer::i_analyzer::ReadAttribution;
use crate::analyzer::semantic::{
    LengthDelimitedDigest, ProgramSemanticsProvider, SelectedBlobKey, SemanticBudget, StableDigest,
};
use crate::analyzer::store::{
    AnalyzerStore, CompleteAnalysisBlobRequest, GenerationId, PersistBatchTargets, StoreError,
};
use crate::analyzer::{Language, ProjectFile, WorkspaceAnalyzer};

/// What one ensure call did. Counts are per blob.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SemanticIrEnsureReport {
    pub published: usize,
    pub unchanged_complete: usize,
    pub unchanged_terminal_failure: usize,
    pub skipped_no_lowerer: usize,
    /// Blobs whose source syntax could not be prepared (refused, unreadable,
    /// or over budget) without cancellation.
    pub unavailable_source: usize,
    pub stale_source: usize,
    pub statistics_refreshed: bool,
}

impl SemanticIrEnsureReport {
    fn merge(&mut self, other: Self) {
        self.published = self.published.saturating_add(other.published);
        self.unchanged_complete = self
            .unchanged_complete
            .saturating_add(other.unchanged_complete);
        self.unchanged_terminal_failure = self
            .unchanged_terminal_failure
            .saturating_add(other.unchanged_terminal_failure);
        self.skipped_no_lowerer = self
            .skipped_no_lowerer
            .saturating_add(other.skipped_no_lowerer);
        self.unavailable_source = self
            .unavailable_source
            .saturating_add(other.unavailable_source);
        self.stale_source = self.stale_source.saturating_add(other.stale_source);
        self.statistics_refreshed |= other.statistics_refreshed;
    }
}

/// The build-phase result of ensuring semantic IR for a language set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticIrEnsureOutcome {
    Ready(SemanticIrEnsureReport),
    /// The background ensure is still lowering or publishing. The caller's
    /// request deadline expired first; the flight continues under the build
    /// cancellation tokens of its live callers and commits durably.
    StillPreparing {
        completed: usize,
        total: usize,
    },
    /// Blobs remain without an active-epoch IR head: a caller that cannot write
    /// (read-only store or hosted resident read) fails closed, and a writable
    /// ensure whose sources moved or became unavailable does the same rather
    /// than reporting a language it did not finish.
    NotPrepared {
        missing_count: usize,
    },
    Cancelled,
}

/// The per-view flight identity: the workspace cache, the store allocation,
/// one language, the deterministic digest of this view's selected blob keys
/// and generations for that language, and whether this caller carries a
/// candidate publication fence. A fence owner and an unowned caller must not
/// coalesce, because only the owner may publish IR while the candidate is
/// pending.
type EnsureKey = (Option<PathBuf>, usize, Language, StableDigest, bool);

/// The concrete selection one language resolves to on this view.
struct LanguagePlan {
    epoch: String,
    storage_languages: Vec<String>,
    requests: Vec<CompleteAnalysisBlobRequest>,
    generations: crate::hash::HashMap<String, GenerationId>,
    digest: StableDigest,
    unresolved_count: usize,
}

enum PlanOutcome {
    SkippedNoProvider(usize),
    SkippedNoLowerer(usize),
    Plan(LanguagePlan),
}

/// How many distinct warm readiness proofs the process retains. Each proof is
/// a few pointers and one epoch string; a bounded vector keeps lookup O(1) in a
/// fixed constant while never retaining a store or snapshot.
const WARM_READY_CACHE_LIMIT: usize = 256;

/// The O(1) view properties a semantic IR readiness proof depends on. The
/// store allocation is held separately by the entry.
struct WarmProbe {
    live_snapshot: Weak<dyn std::any::Any + Send + Sync>,
    selected_snapshots_digest: StableDigest,
    epoch: Option<String>,
    publication_stamp: (u64, i64),
}

impl WarmProbe {
    fn same_view(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.live_snapshot, &other.live_snapshot)
            && self.selected_snapshots_digest == other.selected_snapshots_digest
            && self.epoch == other.epoch
            && self.publication_stamp == other.publication_stamp
    }
}

/// A proven-complete selection for one store, language, view identity, epoch
/// and publication stamp. Every field is weak or immutable; nothing here keeps
/// an analyzer, snapshot, or store alive.
struct WarmReadyEntry {
    store_lifetime: Weak<()>,
    live_snapshot: Weak<dyn std::any::Any + Send + Sync>,
    language: Language,
    selected_snapshots_digest: StableDigest,
    epoch: Option<String>,
    publication_stamp: (u64, i64),
    ir_ready: bool,
    mutation_ready: Option<(&'static str, usize)>,
}

static WARM_READY_CACHE: Mutex<Vec<WarmReadyEntry>> = Mutex::new(Vec::new());

/// Counts completeness queries issued by the backfill. A warm readiness proof
/// must make repeated queries cost zero of these.
#[cfg(any(test, feature = "test-support"))]
static COMPLETENESS_CHECKS: AtomicUsize = AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn semantic_ir_completeness_check_count_for_test() -> usize {
    COMPLETENESS_CHECKS.load(Ordering::Relaxed)
}

fn note_completeness_check() {
    #[cfg(any(test, feature = "test-support"))]
    COMPLETENESS_CHECKS.fetch_add(1, Ordering::Relaxed);
}

fn capture_warm_probe(
    workspace: &WorkspaceAnalyzer,
    store: &Arc<AnalyzerStore>,
    language: Language,
) -> Option<WarmProbe> {
    #[cfg(any(test, feature = "test-support"))]
    if test_unresolved::current() > 0 {
        return None;
    }
    let provider = providers_for(workspace, language)?;
    let lowerer = provider.parse_time_semantic_lowerer();
    let (live_snapshot, selected_snapshots_digest) = provider.semantic_ir_warm_view_identity()?;
    Some(WarmProbe {
        live_snapshot,
        selected_snapshots_digest,
        epoch: lowerer
            .as_ref()
            .map(|lowerer| semantic_ir_epoch(language, lowerer)),
        publication_stamp: store.publication_stamp()?,
    })
}

fn prune_warm_ready_cache(entries: &mut Vec<WarmReadyEntry>) {
    entries.retain(|entry| {
        entry.store_lifetime.strong_count() > 0 && entry.live_snapshot.strong_count() > 0
    });
}

fn entry_matches(
    entry: &WarmReadyEntry,
    lifetime: &Weak<()>,
    language: Language,
    probe: &WarmProbe,
) -> bool {
    entry.language == language
        && Weak::ptr_eq(&entry.store_lifetime, lifetime)
        && Weak::ptr_eq(&entry.live_snapshot, &probe.live_snapshot)
        && entry.selected_snapshots_digest == probe.selected_snapshots_digest
        && entry.epoch == probe.epoch
        && entry.publication_stamp == probe.publication_stamp
}

/// Whether a previous check proved this exact view complete under the same
/// epoch and with no publication change since. O(1) in the fixed cache bound.
fn warm_ready_cache_contains(
    store: &Arc<AnalyzerStore>,
    language: Language,
    probe: &WarmProbe,
) -> bool {
    let lifetime = store.lifetime();
    let mut entries = WARM_READY_CACHE.lock().expect("warm-ready cache poisoned");
    prune_warm_ready_cache(&mut entries);
    entries
        .iter()
        .any(|entry| entry_matches(entry, &lifetime, language, probe) && entry.ir_ready)
}

fn insert_warm_ready(store: &Arc<AnalyzerStore>, language: Language, probe: &WarmProbe) {
    if probe.live_snapshot.strong_count() == 0 {
        return;
    }
    let lifetime = store.lifetime();
    let mut entries = WARM_READY_CACHE.lock().expect("warm-ready cache poisoned");
    prune_warm_ready_cache(&mut entries);
    if let Some(entry) = entries
        .iter_mut()
        .find(|entry| entry_matches(entry, &lifetime, language, probe))
    {
        entry.ir_ready = true;
        return;
    }
    if entries.len() >= WARM_READY_CACHE_LIMIT {
        entries.remove(0);
    }
    entries.push(WarmReadyEntry {
        store_lifetime: lifetime,
        live_snapshot: probe.live_snapshot.clone(),
        language,
        selected_snapshots_digest: probe.selected_snapshots_digest,
        epoch: probe.epoch.clone(),
        publication_stamp: probe.publication_stamp,
        ir_ready: true,
        mutation_ready: None,
    });
}

// Mutation readiness is an independent proof in the same view certificate.
fn mutation_ready_cache_file_count(
    store: &Arc<AnalyzerStore>,
    language: Language,
    probe: &WarmProbe,
) -> Option<usize> {
    let epoch = brokk_bifrost_resolution_api::backend::store_backend()
        .module_member_mutation_producer_epoch();
    let lifetime = store.lifetime();
    let mut entries = WARM_READY_CACHE.lock().expect("warm-ready cache poisoned");
    prune_warm_ready_cache(&mut entries);
    entries.iter().find_map(|entry| {
        if entry_matches(entry, &lifetime, language, probe) {
            entry
                .mutation_ready
                .filter(|(recorded, _)| *recorded == epoch)
                .map(|(_, count)| count)
        } else {
            None
        }
    })
}

fn insert_mutation_ready_if_stable(
    workspace: &WorkspaceAnalyzer,
    store: &Arc<AnalyzerStore>,
    language: Language,
    before: &WarmProbe,
    epoch: &'static str,
    file_count: usize,
) {
    let Some(after) = capture_warm_probe(workspace, store, language) else {
        return;
    };
    if !before.same_view(&after)
        || epoch
            != brokk_bifrost_resolution_api::backend::store_backend()
                .module_member_mutation_producer_epoch()
    {
        return;
    }
    if before.live_snapshot.strong_count() == 0 {
        return;
    }
    let lifetime = store.lifetime();
    let mut entries = WARM_READY_CACHE.lock().expect("warm-ready cache poisoned");
    prune_warm_ready_cache(&mut entries);
    if let Some(entry) = entries
        .iter_mut()
        .find(|entry| entry_matches(entry, &lifetime, language, before))
    {
        entry.mutation_ready = Some((epoch, file_count));
        return;
    }
    if entries.len() >= WARM_READY_CACHE_LIMIT {
        entries.remove(0);
    }
    entries.push(WarmReadyEntry {
        store_lifetime: lifetime,
        live_snapshot: before.live_snapshot.clone(),
        language,
        selected_snapshots_digest: before.selected_snapshots_digest,
        epoch: before.epoch.clone(),
        publication_stamp: before.publication_stamp,
        ir_ready: false,
        mutation_ready: Some((epoch, file_count)),
    });
}

/// Record a proof only when the probe captured before the completeness check
/// still describes the view afterwards. A publication, selection, or snapshot
/// change in between makes the proof stale, so it is not recorded.
fn insert_warm_ready_if_stable(
    workspace: &WorkspaceAnalyzer,
    store: &Arc<AnalyzerStore>,
    language: Language,
    plan: &LanguagePlan,
    probe_before: Option<&WarmProbe>,
) {
    #[cfg(any(test, feature = "test-support"))]
    if test_unresolved::current() > 0 {
        return;
    }
    if plan.unresolved_count != 0 {
        return;
    }
    let Some(before) = probe_before else {
        return;
    };
    let Some(after) = capture_warm_probe(workspace, store, language) else {
        return;
    };
    if before.same_view(&after) {
        insert_warm_ready(store, language, before);
    }
}

type Flight = super::backfill_flight::Flight<SemanticIrEnsureOutcome>;
use super::backfill_flight::{
    join as flight_try_join, new_flight, sync as sync_flight_cancellation,
};
impl super::backfill_flight::FlightOutcome for SemanticIrEnsureOutcome {
    fn cancelled() -> Self {
        Self::Cancelled
    }
    fn preparing(completed: usize, total: usize) -> Self {
        Self::StillPreparing { completed, total }
    }
    fn on_cancel() {
        #[cfg(any(test, feature = "test-support"))]
        FLIGHT_CANCELLATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    fn on_finish() {
        #[cfg(any(test, feature = "test-support"))]
        FLIGHT_FINISHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}
fn flight_cancellation(flight: &Flight) -> CancellationToken {
    flight
        .0
        .lock()
        .expect("semantic IR ensure flight poisoned")
        .flight_cancellation
        .clone()
}

fn flight_set_total(flight: &Flight, total: usize) {
    flight
        .0
        .lock()
        .expect("semantic IR ensure flight poisoned")
        .total = total;
}

use super::backfill_flight::{
    finish as flight_finish, run_to_finish as flight_run, wait as flight_wait,
};

/// Wait out an in-process candidate build that owns the store writer before
/// the flight retries its language ensure. This runs on the flight thread with
/// no writer connection, build lock or prepared-byte reservation held (the
/// failed pipeline released all three before returning), so the candidate can
/// commit. The store captures the writer identity once and waits on the
/// in-memory fence. Returns false when the flight's build cancellation fired
/// before or during the wait; a storeless workspace needs no wait.
fn wait_out_active_candidate_build(workspace: &WorkspaceAnalyzer, flight: &Flight) -> bool {
    let Some(store) = workspace.store() else {
        return true;
    };
    super::backfill_flight::wait_out_active_candidate_build(store, flight)
}

static FLIGHTS: Mutex<Vec<(EnsureKey, Weak<Flight>)>> = Mutex::new(Vec::new());

#[cfg(any(test, feature = "test-support"))]
static FLIGHT_CANCELLATIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(test, feature = "test-support"))]
static FLIGHT_FINISHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many flights this process cancelled through a build-token wake or a
/// batch-boundary sync. Tests use this to prove a detached revocation reaches
/// the flight without a waiter polling.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn flight_cancellations_for_test() -> usize {
    FLIGHT_CANCELLATIONS.load(std::sync::atomic::Ordering::Relaxed)
}

/// How many flights this process finished. Tests use this to wait for a
/// detached worker before checking what it committed.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn flight_finishes_for_test() -> usize {
    FLIGHT_FINISHES.load(std::sync::atomic::Ordering::Relaxed)
}

/// How many times an ensure flight entered the concurrent-candidate-build
/// wait. Tests use this to prove the flight waited instead of returning the
/// busy error to its caller.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn candidate_build_waits_for_test() -> usize {
    super::backfill_flight::candidate_build_waits_for_test()
}

/// Test-only pause points keyed by the store allocation the ensure is for.
/// Another test's ensure on a different store is never blocked.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_gate {
    use super::*;

    type Gate = Arc<dyn Fn() + Send + Sync>;

    static GATES: Mutex<Vec<(usize, Gate)>> = Mutex::new(Vec::new());

    /// A pause installed on one store. Dropping it removes the pause.
    pub struct Pause {
        store: usize,
    }

    impl Drop for Pause {
        fn drop(&mut self) {
            GATES
                .lock()
                .expect("semantic IR ensure gate registry poisoned")
                .retain(|(store, _)| *store != self.store);
        }
    }

    /// Pause the ensure for `store` before each lowering batch until the
    /// returned guard drops. `gate` runs on the background ensure thread.
    pub fn pause(store: &Arc<AnalyzerStore>, gate: impl Fn() + Send + Sync + 'static) -> Pause {
        let store = Arc::as_ptr(store) as *const () as usize;
        let mut gates = GATES
            .lock()
            .expect("semantic IR ensure gate registry poisoned");
        gates.retain(|(candidate, _)| *candidate != store);
        gates.push((store, Arc::new(gate)));
        Pause { store }
    }

    pub(super) fn run(store: usize) {
        let gate = GATES
            .lock()
            .expect("semantic IR ensure gate registry poisoned")
            .iter()
            .find(|(candidate, _)| *candidate == store)
            .map(|(_, gate)| Arc::clone(gate));
        if let Some(gate) = gate {
            gate();
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_mutation_gate {
    use super::*;

    type Gate = Arc<dyn Fn() + Send + Sync>;

    static GATES: Mutex<Vec<(usize, Gate)>> = Mutex::new(Vec::new());

    /// A pause installed on one store. Dropping it removes the pause.
    pub struct Pause {
        store: usize,
    }

    impl Drop for Pause {
        fn drop(&mut self) {
            GATES
                .lock()
                .expect("semantic IR ensure gate registry poisoned")
                .retain(|(store, _)| *store != self.store);
        }
    }

    /// Pause the ensure for `store` before mutation fact preparation until the
    /// returned guard drops. `gate` runs on the background ensure thread.
    pub fn pause(store: &Arc<AnalyzerStore>, gate: impl Fn() + Send + Sync + 'static) -> Pause {
        let store = Arc::as_ptr(store) as *const () as usize;
        let mut gates = GATES
            .lock()
            .expect("semantic IR ensure gate registry poisoned");
        gates.retain(|(candidate, _)| *candidate != store);
        gates.push((store, Arc::new(gate)));
        Pause { store }
    }

    pub(super) fn run(store: usize) {
        let gate = GATES
            .lock()
            .expect("semantic IR ensure gate registry poisoned")
            .iter()
            .find(|(candidate, _)| *candidate == store)
            .map(|(_, gate)| Arc::clone(gate));
        if let Some(gate) = gate {
            gate();
        }
    }
}

/// Test-only pause point immediately before a prepared batch is published.
/// Tests use it to hold the consumer while proving parse-pool tasks never
/// block behind it.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_publish_gate {
    use super::*;

    type Gate = Arc<dyn Fn() + Send + Sync>;

    static GATES: Mutex<Vec<(usize, Gate)>> = Mutex::new(Vec::new());

    pub struct Pause {
        store: usize,
    }

    impl Drop for Pause {
        fn drop(&mut self) {
            GATES
                .lock()
                .expect("semantic IR publish gate registry poisoned")
                .retain(|(store, _)| *store != self.store);
        }
    }

    pub fn pause(store: &Arc<AnalyzerStore>, gate: impl Fn() + Send + Sync + 'static) -> Pause {
        let store = Arc::as_ptr(store) as *const () as usize;
        let mut gates = GATES
            .lock()
            .expect("semantic IR publish gate registry poisoned");
        gates.retain(|(candidate, _)| *candidate != store);
        gates.push((store, Arc::new(gate)));
        Pause { store }
    }

    pub(super) fn run(store: usize) {
        let gate = GATES
            .lock()
            .expect("semantic IR publish gate registry poisoned")
            .iter()
            .find(|(candidate, _)| *candidate == store)
            .map(|(_, gate)| Arc::clone(gate));
        if let Some(gate) = gate {
            gate();
        }
    }
}

/// Languages this process verified or ensured on one store. A2's debug and
/// test-support assertions consult it; it holds no derived answer.
static ENSURED_LANGUAGES: Mutex<Vec<(Weak<()>, BTreeSet<Language>)>> = Mutex::new(Vec::new());

pub(crate) fn mark_language_ensured(store: &Arc<AnalyzerStore>, language: Language) {
    let lifetime = store.lifetime();
    let mut entries = ENSURED_LANGUAGES
        .lock()
        .expect("ensured language registry poisoned");
    entries.retain(|(weak, _)| weak.strong_count() > 0);
    if let Some((_, languages)) = entries
        .iter_mut()
        .find(|(weak, _)| Weak::ptr_eq(weak, &lifetime))
    {
        languages.insert(language);
    } else {
        entries.push((lifetime, BTreeSet::from([language])));
    }
}

/// Whether this process ensured or verified semantic IR for `language` on the
/// store behind `store`. The A2 choke-point assertions use this.
#[doc(hidden)]
pub fn semantic_ir_language_ensured(store: &Arc<AnalyzerStore>, language: Language) -> bool {
    let lifetime = store.lifetime();
    let entries = ENSURED_LANGUAGES
        .lock()
        .expect("ensured language registry poisoned");
    entries
        .iter()
        .find(|(weak, _)| Weak::ptr_eq(weak, &lifetime))
        .is_some_and(|(_, languages)| languages.contains(&language))
}

fn providers_for(
    workspace: &WorkspaceAnalyzer,
    language: Language,
) -> Option<&dyn ProgramSemanticsProvider> {
    let WorkspaceAnalyzer::Multi(multi) = workspace else {
        return None;
    };
    multi
        .delegates()
        .get(&language)
        .map(|delegate| delegate.program_semantics_provider())
}

fn generations_for<S>(
    workspace: &WorkspaceAnalyzer,
    language: Language,
    store: &Arc<AnalyzerStore>,
    storage_languages: impl IntoIterator<Item = S>,
) -> Result<crate::hash::HashMap<String, GenerationId>, StoreError>
where
    S: AsRef<str>,
{
    let selected = match workspace {
        WorkspaceAnalyzer::Multi(multi) => multi
            .delegates()
            .get(&language)
            .and_then(|delegate| delegate.analyzer().selected_workspace_snapshots_for_reads()),
        WorkspaceAnalyzer::Empty(_) => None,
    };
    let mut generations = crate::hash::HashMap::default();
    if let Some(selected) = selected {
        for (lang, snapshot) in selected.iter() {
            generations.insert(lang.clone(), snapshot.generation);
        }
    }
    for lang in storage_languages {
        let lang = lang.as_ref();
        if !generations.contains_key(lang) {
            generations.insert(lang.to_owned(), store.current_generation(lang)?);
        }
    }
    Ok(generations)
}

fn ensure_key(
    workspace: &WorkspaceAnalyzer,
    store: &Arc<AnalyzerStore>,
    language: Language,
    digest: StableDigest,
) -> EnsureKey {
    (
        workspace.persisted_store_path(),
        Arc::as_ptr(store) as *const () as usize,
        language,
        digest,
        brokk_bifrost_core::analyzer::carried_context::has_candidate_publication(),
    )
}

/// A deterministic digest of the exact blob keys and generations this view
/// selects for a language. Two views coalesce only when the digest matches.
fn selection_digest(
    requests: &[CompleteAnalysisBlobRequest],
    generations: &crate::hash::HashMap<String, GenerationId>,
) -> StableDigest {
    let mut pairs = requests
        .iter()
        .map(|request| {
            (
                request.storage_language().to_owned(),
                request.oid().as_bytes().to_vec(),
                request.key().variant.as_bytes().to_vec(),
                generations
                    .get(request.storage_language())
                    .map_or(-1, |generation| generation.0),
            )
        })
        .collect::<Vec<_>>();
    pairs.sort();
    let mut digest = LengthDelimitedDigest::new(b"bifrost-semantic-ir-ensure-selection:v1");
    for (language, oid, variant, generation) in pairs {
        digest.push(language.as_bytes());
        digest.push(&oid);
        digest.push(&variant);
        digest.push(&generation.to_le_bytes());
    }
    digest.finish()
}

/// Test-only control over a view's unresolved selected-file count. The count
/// belongs to the caller's view, so it is thread-local and only used to build
/// a plan for the current caller.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_unresolved {
    use std::cell::Cell;

    thread_local! {
        static EXTRA: Cell<usize> = const { Cell::new(0) };
    }

    #[must_use = "the override lasts until the guard drops"]
    pub struct Override;

    impl Drop for Override {
        fn drop(&mut self) {
            EXTRA.with(|slot| slot.set(0));
        }
    }

    /// Make plans built on this thread report `count` additional unresolved
    /// analyzed files until the returned guard drops.
    pub fn override_unresolved_count(count: usize) -> Override {
        EXTRA.with(|slot| slot.set(count));
        Override
    }

    pub(super) fn current() -> usize {
        EXTRA.with(Cell::get)
    }
}

/// Resolve this view's selected blobs for one language. This is read-only and
/// never resolves a path through a filesystem stat: an indexed blob stays the
/// selected key even after the working tree changes, so a caller fails closed
/// instead of certifying a file it never checked.
fn language_plan(
    workspace: &WorkspaceAnalyzer,
    store: &Arc<AnalyzerStore>,
    language: Language,
) -> Result<PlanOutcome, StoreError> {
    let Some(provider) = providers_for(workspace, language) else {
        return Ok(PlanOutcome::SkippedNoProvider(0));
    };
    // A build-phase listing must not record a membership read, fence the store,
    // or walk the working tree; the provider's in-memory generation snapshot is
    // the exact file set this analyzer indexed.
    let files = provider.indexed_files_for_semantic_ir();
    let Some(lowerer) = provider.parse_time_semantic_lowerer() else {
        return Ok(PlanOutcome::SkippedNoLowerer(files.len()));
    };
    let epoch = semantic_ir_epoch(language, &lowerer);
    let mut file_by_key = crate::hash::HashMap::default();
    let mut candidate_storage_languages = BTreeSet::new();
    let mut unresolved_count = 0usize;
    for file in &files {
        match provider.selected_blob_key(file) {
            SelectedBlobKey::Persisted { key, .. } => {
                candidate_storage_languages.insert(key.lang.clone());
                file_by_key.entry(key).or_insert_with(|| file.clone());
            }
            SelectedBlobKey::Overlay => {}
            SelectedBlobKey::Unresolved => {
                unresolved_count = unresolved_count.saturating_add(1);
            }
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    let unresolved_count = unresolved_count.saturating_add(test_unresolved::current());
    let generations = generations_for(
        workspace,
        language,
        store,
        candidate_storage_languages.iter().map(String::as_str),
    )?;
    // Keep every selected persisted blob in `requests` so `selection_digest`
    // covers the full selected view (including any blob whose canonical source
    // publication is currently withdrawn). Source admission and IR completeness
    // are evaluated together in one SQLite read transaction via
    // `missing_admitted_semantic_ir_publication_blob_keys_at_generation`.
    let storage_languages = file_by_key
        .keys()
        .map(|key| key.lang.clone())
        .collect::<BTreeSet<_>>();
    let requests = file_by_key
        .keys()
        .map(|key| CompleteAnalysisBlobRequest::new(key.clone(), std::iter::empty()))
        .collect::<Vec<_>>();
    let digest = selection_digest(&requests, &generations);
    Ok(PlanOutcome::Plan(LanguagePlan {
        epoch,
        storage_languages: storage_languages.into_iter().collect(),
        requests,
        generations,
        digest,
        unresolved_count,
    }))
}

/// Check missing semantic IR publications among admitted canonical source
/// publications in `plan.requests` inside one SQLite read transaction.
fn missing_admitted(
    store: &Arc<AnalyzerStore>,
    language: Language,
    plan: &LanguagePlan,
) -> Result<Vec<crate::analyzer::store::BlobKey>, StoreError> {
    if plan.requests.is_empty() {
        return Ok(Vec::new());
    }
    note_completeness_check();
    store.missing_admitted_semantic_ir_publication_blob_keys_at_generation(
        &plan.requests,
        &plan.generations,
        language,
        &plan.epoch,
    )
}

fn join_unfinished_flight(
    key: &EnsureKey,
    build_cancellation: &CancellationToken,
) -> Option<Arc<Flight>> {
    let mut registry = FLIGHTS
        .lock()
        .expect("semantic IR ensure registry poisoned");
    registry.retain(|(_, flight)| flight.strong_count() > 0);
    let flight = registry
        .iter()
        .find(|(candidate, _)| candidate == key)
        .and_then(|(_, flight)| flight.upgrade())?;
    flight_try_join(&flight, build_cancellation).then_some(flight)
}

/// The number of live unfinished flights for one store and language, and the
/// largest number of callers joined to one of them. Tests use this to prove
/// per-view coalescing and cancellation isolation without sleeps.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn flight_state_for_test(store: &Arc<AnalyzerStore>, language: Language) -> (usize, usize) {
    let store = Arc::as_ptr(store) as *const () as usize;
    let registry = FLIGHTS
        .lock()
        .expect("semantic IR ensure registry poisoned");
    let mut flights = 0usize;
    let mut callers = 0usize;
    for ((_, candidate, candidate_language, _, _), weak) in registry.iter() {
        if *candidate != store || *candidate_language != language {
            continue;
        }
        let Some(flight) = weak.upgrade() else {
            continue;
        };
        {
            let state = flight.0.lock().expect("semantic IR ensure flight poisoned");
            if state.finished.is_some() || state.flight_cancellation.is_cancelled() {
                continue;
            }
            callers = callers.max(state.caller_build_tokens.len());
        }
        flights = flights.saturating_add(1);
    }
    (flights, callers)
}

fn start_or_join_flight(
    workspace: &WorkspaceAnalyzer,
    language: Language,
    key: EnsureKey,
    missing_count: usize,
    build_cancellation: &CancellationToken,
) -> Arc<Flight> {
    let mut registry = FLIGHTS
        .lock()
        .expect("semantic IR ensure registry poisoned");
    registry.retain(|(_, flight)| flight.strong_count() > 0);
    let existing = registry
        .iter()
        .find(|(candidate, _)| candidate == &key)
        .and_then(|(_, flight)| flight.upgrade());
    if let Some(existing) = existing {
        if flight_try_join(&existing, build_cancellation) {
            return existing;
        }
        // Finished, revoked, or abandoned by every caller: never coalesce a
        // live caller onto it. Replace the stale entry with a fresh flight.
        registry.retain(|(candidate, _)| candidate != &key);
    }
    let flight = new_flight(missing_count);
    let joined = flight_try_join(&flight, build_cancellation);
    debug_assert!(joined, "a fresh semantic IR flight must accept its caller");
    registry.push((key, Arc::downgrade(&flight)));
    drop(registry);
    // Capture the caller's attribution and carried context before the spawn:
    // the worker must record into the request that started this view, never
    // into every active ledger.
    let caller_context = CarriedContext::current();
    // Build-phase lowering must never attribute its reads to the request that
    // happened to start the flight.
    let attribution = ReadAttribution::for_build_phase();
    spawn_language_flight(
        workspace.clone(),
        language,
        Arc::clone(&flight),
        caller_context,
        attribution,
    );
    flight
}

fn combine_unresolved(
    outcome: SemanticIrEnsureOutcome,
    unresolved_count: usize,
) -> SemanticIrEnsureOutcome {
    if unresolved_count == 0 {
        return outcome;
    }
    match outcome {
        SemanticIrEnsureOutcome::Ready(_) => SemanticIrEnsureOutcome::NotPrepared {
            missing_count: unresolved_count,
        },
        SemanticIrEnsureOutcome::NotPrepared { missing_count } => {
            SemanticIrEnsureOutcome::NotPrepared {
                missing_count: missing_count.saturating_add(unresolved_count),
            }
        }
        other => other,
    }
}

/// Ensure persisted semantic IR for every analyzed file in `languages`.
///
/// Reads only from a store this process cannot write to: the missing query is
/// the completeness proof, and any missing or unresolved blob fails closed with
/// [`SemanticIrEnsureOutcome::NotPrepared`].
pub(crate) fn verify_semantic_ir_for_languages(
    workspace: &WorkspaceAnalyzer,
    languages: &[Language],
) -> Result<SemanticIrEnsureOutcome, StoreError> {
    // Build-phase work never records into a caller's policy read ledger, even
    // when the caller holds one while waiting for this view to become ready.
    let _attribution = ReadAttribution::for_build_phase().install();
    let Some(store) = workspace.store() else {
        mark_storeless_language_delegates(workspace, languages);
        return Ok(SemanticIrEnsureOutcome::Ready(
            SemanticIrEnsureReport::default(),
        ));
    };
    let mut report = SemanticIrEnsureReport::default();
    let mut missing_count = 0usize;
    let mut sync_certified: Vec<(Language, Option<(u64, i64)>)> = Vec::new();
    for language in sorted_languages(languages) {
        // A proof recorded for this exact view allocation, selection, epoch,
        // and publication stamp skips the roster rebuild and completeness
        // query entirely.
        let probe_before = capture_warm_probe(workspace, store, language);
        if probe_before
            .as_ref()
            .is_some_and(|probe| warm_ready_cache_contains(store, language, probe))
        {
            mark_language_ensured(store, language);
            sync_certified.push((
                language,
                probe_before.as_ref().map(|probe| probe.publication_stamp),
            ));
            continue;
        }
        match language_plan(workspace, store, language)? {
            PlanOutcome::SkippedNoProvider(count) | PlanOutcome::SkippedNoLowerer(count) => {
                report.skipped_no_lowerer = report.skipped_no_lowerer.saturating_add(count);
                mark_language_ensured(store, language);
                continue;
            }
            PlanOutcome::Plan(plan) => {
                let missing = plan
                    .unresolved_count
                    .saturating_add(missing_admitted(store, language, &plan)?.len());
                if missing == 0 {
                    mark_language_ensured(store, language);
                    insert_warm_ready_if_stable(
                        workspace,
                        store,
                        language,
                        &plan,
                        probe_before.as_ref(),
                    );
                    sync_certified.push((
                        language,
                        probe_before.as_ref().map(|probe| probe.publication_stamp),
                    ));
                } else {
                    missing_count = missing_count.saturating_add(missing);
                }
            }
        }
    }
    if missing_count > 0 {
        return Ok(SemanticIrEnsureOutcome::NotPrepared { missing_count });
    }
    if sync_certified.len() > 1 {
        let current_pub_stamp = store.publication_stamp();
        let stale: Vec<Language> = sync_certified[..sync_certified.len() - 1]
            .iter()
            .filter_map(|(language, stamp)| {
                (stamp.is_none() || *stamp != current_pub_stamp).then_some(*language)
            })
            .collect();
        if !stale.is_empty() {
            return match verify_semantic_ir_for_languages(workspace, &stale)? {
                SemanticIrEnsureOutcome::Ready(extra) => {
                    report.merge(extra);
                    Ok(SemanticIrEnsureOutcome::Ready(report))
                }
                other => Ok(other),
            };
        }
    }
    Ok(SemanticIrEnsureOutcome::Ready(report))
}

/// Ensure persisted semantic IR for every analyzed file in `languages`.
///
/// The read-only completeness check runs on the caller's thread first. Only a
/// language with missing IR heads or mutation facts starts a background flight,
/// keyed by the exact selected view. Lowering happens outside the build lock on the
/// dedicated parse pool; each publish batch takes
/// [`AnalyzerCacheBuildLock`] and releases it before the next batch. When
/// `wait_cancellation` fires first, this returns
/// [`SemanticIrEnsureOutcome::StillPreparing`] and the background flight keeps
/// lowering and committing under its live callers' build tokens.
///
/// A concurrent in-process candidate build can own the store writer while the
/// flight has prepared rows for an already-published view. The flight then
/// captures the writer identity once and waits on the in-process fence,
/// holding no writer connection, build lock or prepared-byte reservation, and
/// re-runs the language ensure (re-lowering the rows the busy publish dropped)
/// once the fence clears. A caller that owns a candidate
/// fence does not wait, so two fence owners cannot block each other. The
/// caller's wait deadline still yields
/// [`SemanticIrEnsureOutcome::StillPreparing`] while the flight continues.
pub(crate) fn ensure_semantic_ir_for_languages(
    workspace: &WorkspaceAnalyzer,
    languages: &[Language],
    build_cancellation: &CancellationToken,
    wait_cancellation: &CancellationToken,
) -> Result<SemanticIrEnsureOutcome, StoreError> {
    // Build-phase work never records into a caller's policy read ledger, even
    // when the caller holds one while waiting for this view to become ready.
    let _attribution = ReadAttribution::for_build_phase().install();
    if build_cancellation.is_cancelled() {
        return Ok(SemanticIrEnsureOutcome::Cancelled);
    }
    let languages = sorted_languages(languages);
    if languages.is_empty() {
        return Ok(SemanticIrEnsureOutcome::Ready(
            SemanticIrEnsureReport::default(),
        ));
    }
    let Some(store) = workspace.store() else {
        mark_storeless_language_delegates(workspace, &languages);
        return Ok(SemanticIrEnsureOutcome::Ready(
            SemanticIrEnsureReport::default(),
        ));
    };
    let store = Arc::clone(store);
    let mut report = SemanticIrEnsureReport::default();
    // Per-language caller accounting: the flight result is shared, but each
    // joining view keeps its own unresolved count.
    let mut active_flights: Vec<(Language, Arc<Flight>, usize)> = Vec::new();
    let mut sync_certified: Vec<(Language, Option<(u64, i64)>)> = Vec::new();
    let mut unresolved_count = 0usize;

    for language in languages {
        let probe_before = capture_warm_probe(workspace, &store, language);
        let mutation_language = matches!(language, Language::JavaScript | Language::TypeScript);
        let mutation_warm = probe_before
            .as_ref()
            .and_then(|probe| mutation_ready_cache_file_count(&store, language, probe));
        if mutation_language
            && mutation_warm.is_none()
            && let Some(provider) = providers_for(workspace, language)
        {
            let mutation_epoch = brokk_bifrost_resolution_api::backend::store_backend()
                .module_member_mutation_producer_epoch();
            let files = provider.indexed_files_for_semantic_ir();
            let (needs_mutation, mutation_complete) = match crate::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_facts_missing(workspace, &files) {
                Ok(status) => status,
                Err(error) => { eprintln!("bifrost: mutation fact readiness probe failed: {error}"); (true, false) }
            };
            if mutation_complete && let Some(probe) = &probe_before {
                insert_mutation_ready_if_stable(
                    workspace,
                    &store,
                    language,
                    probe,
                    mutation_epoch,
                    files.len(),
                );
            }
            if needs_mutation {
                // Plan errors are re-evaluated inside the flight after the independent mutation work.
                let (digest, unresolved) = match language_plan(workspace, &store, language) {
                    Ok(PlanOutcome::Plan(plan)) => (plan.digest, plan.unresolved_count),
                    _ => (
                        provider
                            .semantic_ir_warm_view_identity()
                            .map(|(_, digest)| digest)
                            .unwrap_or_else(|| {
                                StableDigest::sha256(
                                    workspace.analyzer().request_memo_owner_id().to_le_bytes(),
                                )
                            }),
                        0,
                    ),
                };
                let key = ensure_key(workspace, &store, language, digest);
                let flight = start_or_join_flight(workspace, language, key, 1, build_cancellation);
                active_flights.push((language, flight, unresolved));
                continue;
            }
        }
        if let (Some(count), Some(probe)) = (mutation_warm, probe_before.as_ref())
            && probe.epoch.is_none()
        {
            report.skipped_no_lowerer = report.skipped_no_lowerer.saturating_add(count);
            mark_language_ensured(&store, language);
            sync_certified.push((language, Some(probe.publication_stamp)));
            continue;
        }
        if probe_before
            .as_ref()
            .is_some_and(|probe| warm_ready_cache_contains(&store, language, probe))
        {
            mark_language_ensured(&store, language);
            sync_certified.push((
                language,
                probe_before.as_ref().map(|probe| probe.publication_stamp),
            ));
            continue;
        }
        let plan = match language_plan(workspace, &store, language)? {
            PlanOutcome::SkippedNoProvider(count) | PlanOutcome::SkippedNoLowerer(count) => {
                report.skipped_no_lowerer = report.skipped_no_lowerer.saturating_add(count);
                mark_language_ensured(&store, language);
                continue;
            }
            PlanOutcome::Plan(plan) => plan,
        };
        let key = ensure_key(workspace, &store, language, plan.digest);
        if let Some(flight) = join_unfinished_flight(&key, build_cancellation) {
            active_flights.push((language, flight, plan.unresolved_count));
            continue;
        }
        let missing = missing_admitted(&store, language, &plan)?;
        if missing.is_empty() {
            if plan.unresolved_count == 0 {
                mark_language_ensured(&store, language);
                insert_warm_ready_if_stable(
                    workspace,
                    &store,
                    language,
                    &plan,
                    probe_before.as_ref(),
                );
                sync_certified.push((
                    language,
                    probe_before.as_ref().map(|probe| probe.publication_stamp),
                ));
            } else {
                unresolved_count = unresolved_count.saturating_add(plan.unresolved_count);
            }
            continue;
        }
        let missing_count = missing.len();
        let flight =
            start_or_join_flight(workspace, language, key, missing_count, build_cancellation);
        active_flights.push((language, flight, plan.unresolved_count));
    }

    let outcome = wait_for_flights(
        &active_flights,
        &store,
        build_cancellation,
        wait_cancellation,
        report,
    )?;
    let outcome = combine_unresolved(outcome, unresolved_count);
    // If another language ran a flight or checked SQLite after an earlier
    // language was certified synchronously, and the store's publication stamp
    // moved meanwhile, revalidate the earlier language(s) so a concurrent
    // repair or delete cannot leave them unverified. The rechecked subset is
    // strictly smaller than `languages`, so recursion terminates in at most
    // `languages.len()` steps.
    if let SemanticIrEnsureOutcome::Ready(mut first_report) = outcome {
        let to_check = if !active_flights.is_empty() {
            &sync_certified[..]
        } else if sync_certified.len() > 1 {
            &sync_certified[..sync_certified.len() - 1]
        } else {
            &[]
        };
        if !to_check.is_empty() {
            let current_pub_stamp = store.publication_stamp();
            let stale: Vec<Language> = to_check
                .iter()
                .filter_map(|(language, stamp)| {
                    (stamp.is_none() || *stamp != current_pub_stamp).then_some(*language)
                })
                .collect();
            if !stale.is_empty() {
                return match ensure_semantic_ir_for_languages(
                    workspace,
                    &stale,
                    build_cancellation,
                    wait_cancellation,
                )? {
                    SemanticIrEnsureOutcome::Ready(second_report) => {
                        first_report.merge(second_report);
                        Ok(SemanticIrEnsureOutcome::Ready(first_report))
                    }
                    other => Ok(other),
                };
            }
        }
        return Ok(SemanticIrEnsureOutcome::Ready(first_report));
    }
    Ok(outcome)
}

/// A workspace without a build context has no store to publish into. Its
/// delegates may still own their own stores and raise the debug/test-support
/// "read without ensure" assertion, so record the check as satisfied for each
/// requested language this workspace actually analyzes.
pub(crate) fn mark_storeless_language_delegates(
    workspace: &WorkspaceAnalyzer,
    languages: &[Language],
) {
    let WorkspaceAnalyzer::Multi(multi) = workspace else {
        return;
    };
    for language in sorted_languages(languages) {
        let Some(delegate) = multi.delegates().get(&language) else {
            continue;
        };
        delegate
            .program_semantics_provider()
            .mark_semantic_ir_ensured();
    }
}

fn sorted_languages(languages: &[Language]) -> Vec<Language> {
    let mut languages = languages.to_vec();
    languages.sort();
    languages.dedup();
    languages
}

fn wait_for_flights(
    flights: &[(Language, Arc<Flight>, usize)],
    store: &Arc<AnalyzerStore>,
    build_cancellation: &CancellationToken,
    wait_cancellation: &CancellationToken,
    mut report: SemanticIrEnsureReport,
) -> Result<SemanticIrEnsureOutcome, StoreError> {
    let mut completed = 0usize;
    let mut total = 0usize;
    let mut still_preparing = false;
    let mut missing_count = 0usize;
    let mut cancelled = false;
    for (language, flight, unresolved_count) in flights {
        match flight_wait(flight, build_cancellation, wait_cancellation)? {
            SemanticIrEnsureOutcome::Ready(flight_report) => {
                report.merge(flight_report);
                if *unresolved_count == 0 {
                    mark_language_ensured(store, *language);
                } else {
                    // The shared persisted selection is complete, but this
                    // view still has an analyzed file whose selected blob key
                    // it could not resolve, so this caller fails closed.
                    missing_count = missing_count.saturating_add(*unresolved_count);
                }
            }
            SemanticIrEnsureOutcome::StillPreparing {
                completed: flight_completed,
                total: flight_total,
            } => {
                still_preparing = true;
                completed = completed.saturating_add(flight_completed);
                total = total.saturating_add(flight_total);
            }
            SemanticIrEnsureOutcome::NotPrepared {
                missing_count: flight_missing,
            } => {
                missing_count = missing_count
                    .saturating_add(flight_missing)
                    .saturating_add(*unresolved_count);
            }
            SemanticIrEnsureOutcome::Cancelled => cancelled = true,
        }
    }
    if still_preparing {
        Ok(SemanticIrEnsureOutcome::StillPreparing { completed, total })
    } else if cancelled {
        Ok(SemanticIrEnsureOutcome::Cancelled)
    } else if missing_count > 0 {
        Ok(SemanticIrEnsureOutcome::NotPrepared { missing_count })
    } else {
        Ok(SemanticIrEnsureOutcome::Ready(report))
    }
}

fn spawn_language_flight(
    workspace: WorkspaceAnalyzer,
    language: Language,
    flight: Arc<Flight>,
    caller_context: CarriedContext,
    attribution: ReadAttribution,
) {
    let thread_flight = Arc::clone(&flight);
    let result = std::thread::Builder::new()
        .name("bifrost-semantic-ir-ensure".to_owned())
        .spawn(move || {
            // The worker continues the caller's request context and records
            // reads into that request's ledgers only. From an unattributed
            // caller it installs an empty ledger set, so no syntax read or
            // admission signal can leak into another policy's ledger.
            flight_run(&thread_flight, "semantic IR ensure", || {
                caller_context.run(|| {
                    let _attribution = attribution.install();
                    loop {
                        match run_ensure_language(&workspace, language, &thread_flight) {
                            Err(error)
                                if error.is_candidate_build_active()
                                    && !brokk_bifrost_core::analyzer::carried_context::has_candidate_publication() =>
                            {
                                // A concurrent in-process candidate build is
                                // transient: wait for it to commit or roll back
                                // and re-run the ensure (the store dropped the
                                // prepared rows with the busy outcome). A
                                // caller that owns a candidate fence must not
                                // wait, because two fence owners could block
                                // each other; for an owner the error stays as
                                // before.
                                if !wait_out_active_candidate_build(&workspace, &thread_flight) {
                                    break Ok(SemanticIrEnsureOutcome::Cancelled);
                                }
                                super::backfill_flight::restart_progress(&thread_flight);
                            }
                            other => break other,
                        }
                    }
                })
            });
        });
    if let Err(error) = result {
        flight_finish(
            &flight,
            Err(StoreError::new(format!(
                "could not start the semantic IR ensure thread: {error}"
            ))),
        );
    }
}

struct WorkItem {
    /// Every analyzed path selecting this blob, in analyzer order. A path that
    /// was edited or deleted after selection still leaves the shared bytes
    /// available through another path with the same BlobKey.
    files: Vec<ProjectFile>,
    /// The byte length captured with the selected identity, when known. It is
    /// used to reserve publication budget before the task is dispatched and
    /// comes from the frozen live-path snapshot, not the filesystem.
    estimated_bytes: usize,
    key: crate::analyzer::store::BlobKey,
    witness: crate::analyzer::store::SourcePublicationWitness,
}

enum Lowered {
    Prepared(
        Box<(
            crate::analyzer::store::SourcePublicationWitness,
            crate::analyzer::store::PreparedSemanticIrRows,
        )>,
    ),
    StaleSource,
    Skipped,
    Unavailable,
    Cancelled,
    Failed(StoreError),
}

fn run_ensure_language(
    workspace: &WorkspaceAnalyzer,
    language: Language,
    flight: &Flight,
) -> Result<SemanticIrEnsureOutcome, StoreError> {
    let mut mutation_completed = false;
    let result = run_ensure_language_inner(workspace, language, flight, &mut mutation_completed);
    if mutation_completed
        && matches!(result, Ok(SemanticIrEnsureOutcome::Ready(_)))
        && let (Some(store), Some(provider)) =
            (workspace.store(), providers_for(workspace, language))
        && let Some(probe) = capture_warm_probe(workspace, store, language)
    {
        let epoch = brokk_bifrost_resolution_api::backend::store_backend()
            .module_member_mutation_producer_epoch();
        let files = provider.indexed_files_for_semantic_ir();
        if matches!(
            crate::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_facts_missing(
                workspace, &files
            ),
            Ok((_, true))
        ) {
            insert_mutation_ready_if_stable(workspace, store, language, &probe, epoch, files.len());
        }
    }
    result
}

fn run_ensure_language_inner(
    workspace: &WorkspaceAnalyzer,
    language: Language,
    flight: &Flight,
    mutation_completed: &mut bool,
) -> Result<SemanticIrEnsureOutcome, StoreError> {
    let Some(store) = workspace.store() else {
        return Ok(SemanticIrEnsureOutcome::Ready(
            SemanticIrEnsureReport::default(),
        ));
    };
    let mut report = SemanticIrEnsureReport::default();
    if matches!(language, Language::JavaScript | Language::TypeScript) {
        sync_flight_cancellation(flight);
        let cancellation = flight_cancellation(flight);
        if cancellation.is_cancelled() {
            return Ok(SemanticIrEnsureOutcome::Cancelled);
        }
        #[cfg(any(test, feature = "test-support"))]
        test_mutation_gate::run(Arc::as_ptr(store) as *const () as usize);
        if let Some(provider) = providers_for(workspace, language) {
            let _scope = crate::profiling::scope("mutation_ensure.indexed_snapshot");
            let files = provider.indexed_files_for_semantic_ir();
            let mutation_result =
                crate::analyzer::semantic::workspace_oracle::dispatch::ensure_js_ts_mutation_facts(
                    workspace,
                    files,
                    &cancellation,
                );
            if let Err(error) = mutation_result {
                eprintln!(
                    "bifrost: mutation fact preparation failed; queries will extract in memory: {error}"
                );
            } else {
                *mutation_completed = true;
            }
        }
        sync_flight_cancellation(flight);
        if flight_cancellation(flight).is_cancelled() {
            return Ok(SemanticIrEnsureOutcome::Cancelled);
        }
    }
    let plan_view = providers_for(workspace, language)
        .and_then(|provider| provider.semantic_ir_warm_view_identity());
    let plan = match language_plan(workspace, store, language)? {
        PlanOutcome::SkippedNoProvider(count) | PlanOutcome::SkippedNoLowerer(count) => {
            report.skipped_no_lowerer = report.skipped_no_lowerer.saturating_add(count);
            return Ok(SemanticIrEnsureOutcome::Ready(report));
        }
        PlanOutcome::Plan(plan) => plan,
    };
    let Some(provider) = providers_for(workspace, language) else {
        return Ok(SemanticIrEnsureOutcome::Ready(report));
    };
    sync_flight_cancellation(flight);
    if flight_cancellation(flight).is_cancelled() {
        return Ok(SemanticIrEnsureOutcome::Cancelled);
    }
    // Install the active epoch before re-checking completeness: a missing or
    // stale epoch row alone must not force a re-lowering of existing heads.
    // The update is a shared-store write, so it is serialized with another
    // binary's analyzer build by the cache build lock. The lock is released
    // before the completeness query and all lowering.
    if let Some(early) =
        ensure_producer_epochs(store, &plan.storage_languages, &plan.epoch, flight)?
    {
        return Ok(early);
    }
    if plan.requests.is_empty() {
        return Ok(finish_language(store, report, flight, Vec::new()));
    }
    let probe_before = capture_warm_probe(workspace, store, language).filter(|probe| {
        plan_view.as_ref().is_some_and(|(live, digest)| {
            Weak::ptr_eq(live, &probe.live_snapshot) && *digest == probe.selected_snapshots_digest
        })
    });
    let missing = missing_admitted(store, language, &plan)?;
    if missing.is_empty() {
        // Only the epoch row was missing or stale; the heads already matched.
        if plan.unresolved_count == 0 {
            insert_warm_ready_if_stable(workspace, store, language, &plan, probe_before.as_ref());
        }
        return Ok(finish_language(store, report, flight, Vec::new()));
    }
    let witnesses = store
        .source_publications(&missing)?
        .into_iter()
        .collect::<crate::hash::HashMap<_, _>>();
    let mut files_by_key: crate::hash::HashMap<
        crate::analyzer::store::BlobKey,
        (Vec<ProjectFile>, Option<u64>),
    > = crate::hash::HashMap::default();
    for file in provider.indexed_files_for_semantic_ir() {
        if let SelectedBlobKey::Persisted { key, source_bytes } = provider.selected_blob_key(&file)
        {
            let entry = files_by_key.entry(key).or_default();
            entry.0.push(file.clone());
            entry.1 = match (entry.1, source_bytes) {
                (Some(first), Some(next)) => Some(first.max(next)),
                (first, next) => first.or(next),
            };
        }
    }
    let mut work = Vec::with_capacity(missing.len());
    for key in missing {
        let Some((files, source_bytes)) = files_by_key.get(&key) else {
            continue;
        };
        match witnesses.get(&key) {
            Some(witness) => work.push(WorkItem {
                files: files.clone(),
                estimated_bytes: estimate_prepared_bytes(
                    source_bytes.or_else(|| witness.source_bytes()),
                    PersistBatchTargets::PRODUCTION.max_payload_bytes,
                ),
                key,
                witness: witness.clone(),
            }),
            None => report.stale_source = report.stale_source.saturating_add(1),
        }
    }

    flight_set_total(flight, work.len());
    let max_source_bytes = SemanticBudget::producer().remaining().source_bytes;
    let limits = PersistBatchTargets::PRODUCTION;
    let work: VecDeque<WorkItem> = work.into();
    sync_flight_cancellation(flight);
    let cancellation = flight_cancellation(flight);
    if cancellation.is_cancelled() {
        return Ok(SemanticIrEnsureOutcome::Cancelled);
    }
    // Existing pause tests hold the flight here, before any lowering or
    // publication starts.
    #[cfg(any(test, feature = "test-support"))]
    test_gate::run(Arc::as_ptr(store) as *const () as usize);

    let worker_workspace = workspace.clone();
    let worker_store = Arc::clone(store);
    let skipped = std::cell::Cell::new(0usize);
    let unavailable = std::cell::Cell::new(0usize);
    let stale = std::cell::Cell::new(0usize);
    let work = work
        .into_iter()
        .map(|item| {
            let bytes = item.estimated_bytes;
            (item, bytes)
        })
        .collect();
    let pipeline = run_bounded_pipeline(
        flight,
        work,
        limits,
        "semantic IR lowering",
        ReservationTracker::default(),
        move |item, stop| {
            Ok(lower_item(
                &worker_workspace,
                language,
                &worker_store,
                item,
                max_source_bytes,
                stop,
            ))
        },
        |lowered| match lowered {
            Lowered::Prepared(pair) => pair.1.payload_bytes(),
            _ => 0,
        },
        |lowered| {
            Ok(match lowered {
                Lowered::Prepared(pair) => {
                    let rows = pair.1.logical_rows();
                    let bytes = pair.1.payload_bytes();
                    PipelineItem::Prepared(*pair, rows, bytes)
                }
                Lowered::StaleSource => {
                    stale.set(stale.get().saturating_add(1));
                    PipelineItem::Skipped
                }
                Lowered::Skipped => {
                    skipped.set(skipped.get().saturating_add(1));
                    PipelineItem::Skipped
                }
                Lowered::Unavailable => {
                    unavailable.set(unavailable.get().saturating_add(1));
                    PipelineItem::Skipped
                }
                Lowered::Cancelled => PipelineItem::Stop(SemanticIrEnsureOutcome::Cancelled),
                Lowered::Failed(error) => return Err(error),
            })
        },
        |publish, cancellation| {
            #[cfg(any(test, feature = "test-support"))]
            test_publish_gate::run(Arc::as_ptr(store) as *const () as usize);
            let outcomes = store.publish_prepared_semantic_irs(publish, cancellation, limits)?;
            for outcome in outcomes {
                use crate::analyzer::store::SemanticIrPublicationOutcome;
                match outcome {
                    SemanticIrPublicationOutcome::Published => {
                        report.published = report.published.saturating_add(1)
                    }
                    SemanticIrPublicationOutcome::UnchangedComplete => {
                        report.unchanged_complete = report.unchanged_complete.saturating_add(1)
                    }
                    SemanticIrPublicationOutcome::UnchangedTerminalFailure => {
                        report.unchanged_terminal_failure =
                            report.unchanged_terminal_failure.saturating_add(1)
                    }
                    SemanticIrPublicationOutcome::StaleSource => {
                        report.stale_source = report.stale_source.saturating_add(1)
                    }
                    SemanticIrPublicationOutcome::StaleEpoch => {
                        return Err(StoreError::incompatible_epoch());
                    }
                    SemanticIrPublicationOutcome::CandidateBuildActive => {
                        return Err(StoreError::candidate_build_active());
                    }
                    SemanticIrPublicationOutcome::Cancelled => {
                        return Ok(Some(SemanticIrEnsureOutcome::Cancelled));
                    }
                }
            }
            Ok(None)
        },
    )?;
    if let Some(outcome) = pipeline {
        return Ok(outcome);
    }
    report.skipped_no_lowerer = report.skipped_no_lowerer.saturating_add(skipped.get());
    report.unavailable_source = report.unavailable_source.saturating_add(unavailable.get());
    report.stale_source = report.stale_source.saturating_add(stale.get());

    // Refresh planner statistics before the final completeness proof when this
    // flight published rows. The refresh writes sqlite_stat rows, so doing it
    // after the proof would invalidate the publication stamp the proof records.
    sync_flight_cancellation(flight);
    if report.published > 0 {
        let cancellation = flight_cancellation(flight);
        match refresh_statistics(store, report, &cancellation) {
            SemanticIrEnsureOutcome::Ready(refreshed) => report = refreshed,
            other => return Ok(other),
        }
    }
    // A language is ensured only when the final missing query is empty and
    // every analyzed file resolved to a selected blob. A source that moved or
    // became unavailable stays unmarked and the caller fails closed.
    let probe_before = capture_warm_probe(workspace, store, language).filter(|probe| {
        plan_view.as_ref().is_some_and(|(live, digest)| {
            Weak::ptr_eq(live, &probe.live_snapshot) && *digest == probe.selected_snapshots_digest
        })
    });
    // Source admission and IR completeness are checked together in one SQLite
    // read transaction: a corrupt source withdrawn mid-flight (`is_complete =
    // 0`) is excluded so healthy siblings still finish, a restored source
    // without IR stays in `remaining` and fails closed, and a disk edit leaves
    // the old canonical blob admitted in SQLite so it also fails closed.
    let remaining = missing_admitted(store, language, &plan)?;
    if remaining.is_empty() {
        insert_warm_ready_if_stable(workspace, store, language, &plan, probe_before.as_ref());
        Ok(SemanticIrEnsureOutcome::Ready(report))
    } else {
        Ok(SemanticIrEnsureOutcome::NotPrepared {
            missing_count: remaining.len(),
        })
    }
}

fn ensure_producer_epochs(
    store: &Arc<AnalyzerStore>,
    storage_languages: &[String],
    epoch: &str,
    flight: &Flight,
) -> Result<Option<SemanticIrEnsureOutcome>, StoreError> {
    if storage_languages.is_empty() {
        return Ok(None);
    }
    sync_flight_cancellation(flight);
    let cancellation = flight_cancellation(flight);
    if cancellation.is_cancelled() {
        return Ok(Some(SemanticIrEnsureOutcome::Cancelled));
    }
    let _epoch_lock = match store.db_path() {
        Some(path) => match AnalyzerCacheBuildLock::acquire_cancellable(
            path,
            "updating semantic IR producer epoch",
            &cancellation,
        ) {
            Ok(lock) => Some(lock),
            Err(_) if cancellation.is_cancelled() => {
                return Ok(Some(SemanticIrEnsureOutcome::Cancelled));
            }
            Err(error) => {
                return Err(StoreError::new(format!(
                    "could not lock the analyzer cache to update the semantic IR producer epoch: {error}"
                )));
            }
        },
        None => None,
    };
    for storage_language in storage_languages {
        sync_flight_cancellation(flight);
        let cancellation = flight_cancellation(flight);
        if cancellation.is_cancelled() {
            return Ok(Some(SemanticIrEnsureOutcome::Cancelled));
        }
        store.ensure_semantic_ir_producer_epoch(storage_language, epoch)?;
    }
    Ok(None)
}

fn finish_language(
    store: &Arc<AnalyzerStore>,
    report: SemanticIrEnsureReport,
    flight: &Flight,
    remaining: Vec<crate::analyzer::store::BlobKey>,
) -> SemanticIrEnsureOutcome {
    sync_flight_cancellation(flight);
    let cancellation = flight_cancellation(flight);
    let outcome = refresh_statistics(store, report, &cancellation);
    // The flight result covers the shared persisted selection only. Each
    // caller adds its own unresolved count and decides whether to mark the
    // language ensured.
    if remaining.is_empty() {
        outcome
    } else {
        SemanticIrEnsureOutcome::NotPrepared {
            missing_count: remaining.len(),
        }
    }
}

fn lower_item(
    workspace: &WorkspaceAnalyzer,
    language: Language,
    store: &Arc<AnalyzerStore>,
    item: WorkItem,
    max_source_bytes: usize,
    cancellation: &CancellationToken,
) -> Lowered {
    if cancellation.is_cancelled() {
        return Lowered::Cancelled;
    }
    let Some(provider) = providers_for(workspace, language) else {
        return Lowered::Skipped;
    };
    let Some(lowerer) = provider.parse_time_semantic_lowerer() else {
        return Lowered::Skipped;
    };
    let mut saw_stale = false;
    for file in &item.files {
        if cancellation.is_cancelled() {
            return Lowered::Cancelled;
        }
        use brokk_bifrost_core::panic_report::{PanicSubject, attribute_panics};
        let syntax = attribute_panics(PanicSubject::File(file), || {
            provider.semantic_syntax(file, max_source_bytes, cancellation)
        });
        let Some((oid, syntax)) = syntax else {
            if cancellation.is_cancelled() {
                return Lowered::Cancelled;
            }
            continue;
        };
        if oid != item.key.oid || syntax.parse_variant() != item.key.variant {
            saw_stale = true;
            continue;
        }
        let prepared = attribute_panics(PanicSubject::File(file), || {
            panic_during_lowering_from_environment(file);
            store.prepare_semantic_ir_for_publication(
                lowerer.lowerer(),
                file,
                &syntax,
                &item.key,
                cancellation,
            )
        });
        return match prepared {
            Ok(Some(rows)) => Lowered::Prepared(Box::new((item.witness, rows))),
            Ok(None) => {
                if cancellation.is_cancelled() {
                    Lowered::Cancelled
                } else {
                    Lowered::Unavailable
                }
            }
            Err(error) if error.is_cancelled() => Lowered::Cancelled,
            Err(error) => Lowered::Failed(error),
        };
    }
    if saw_stale {
        Lowered::StaleSource
    } else {
        Lowered::Unavailable
    }
}

/// An injected lowering panic for a test that runs Bifrost as a process:
/// `BIFROST_PANIC_DURING_SEMANTIC_IR_PATH` names the workspace-relative file.
/// It exists only in a `test-support` build, like the parse-time hook
/// `BIFROST_PANIC_DURING_ANALYSIS_PATH`. It must fire on a flight worker,
/// because the propagation from there to the caller is what the test checks.
fn panic_during_lowering_from_environment(file: &ProjectFile) {
    #[cfg(feature = "test-support")]
    {
        static INJECTED_PATH: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
        let injected = INJECTED_PATH.get_or_init(|| {
            std::env::var_os("BIFROST_PANIC_DURING_SEMANTIC_IR_PATH").map(PathBuf::from)
        });
        if injected.as_deref() == Some(file.rel_path()) {
            panic!("injected lowering panic");
        }
    }
    #[cfg(not(feature = "test-support"))]
    let _ = file;
}

/// Refresh planner statistics whenever the ensure published rows. The refresh
/// entry point already recycles pooled readers when it refreshes or the
/// statistics epoch moves, so no unconditional recycle runs here.
fn refresh_statistics(
    store: &Arc<AnalyzerStore>,
    mut report: SemanticIrEnsureReport,
    cancellation: &CancellationToken,
) -> SemanticIrEnsureOutcome {
    if report.published > 0 {
        let _lock = match store.db_path() {
            Some(path) => match AnalyzerCacheBuildLock::acquire_cancellable(
                path,
                "refreshing planner statistics after semantic IR",
                cancellation,
            ) {
                Ok(lock) => Some(lock),
                Err(error) => {
                    eprintln!("bifrost: skipped semantic IR planner-statistics refresh: {error}");
                    return SemanticIrEnsureOutcome::Ready(report);
                }
            },
            None => None,
        };
        match store.refresh_planner_statistics_if_stale() {
            Ok(refresh) => report.statistics_refreshed = refresh.is_some(),
            Err(error) => {
                eprintln!("bifrost: semantic IR planner-statistics refresh failed: {error}");
            }
        }
    }
    SemanticIrEnsureOutcome::Ready(report)
}

fn semantic_ir_epoch(
    language: Language,
    lowerer: &crate::analyzer::semantic::service::ParseTimeSemanticLowerer,
) -> String {
    brokk_bifrost_resolution_api::backend::store_backend()
        .identities()
        .semantic_ir_producer_epoch(language, &lowerer.lowerer().identity())
}

#[cfg(test)]
mod tests {
    use super::super::backfill_flight::PendingBytesGate;
    use super::*;

    #[test]
    fn reports_are_comparable() {
        let report = SemanticIrEnsureReport::default();
        assert_eq!(
            SemanticIrEnsureOutcome::Ready(report.clone()),
            SemanticIrEnsureOutcome::Ready(report)
        );
    }

    #[test]
    fn sorted_languages_dedupes_and_orders() {
        let languages = sorted_languages(&[Language::Rust, Language::Java, Language::Rust]);
        assert_eq!(languages, vec![Language::Java, Language::Rust]);
    }

    #[test]
    fn pending_prepared_bytes_admits_oversized_and_wakes_or_cancels_waiters() {
        let max = PersistBatchTargets::PRODUCTION.max_payload_bytes;
        static GATE: PendingBytesGate =
            PendingBytesGate::new(PersistBatchTargets::PRODUCTION.max_payload_bytes);
        let stop = CancellationToken::new();
        let first = GATE
            .acquire(max + 1024, &stop)
            .expect("oversized first item");
        let waiter_stop = stop.clone();
        let waiter = std::thread::spawn(move || GATE.acquire(1, &waiter_stop));
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !waiter.is_finished(),
            "a second item waits while an oversized one is held"
        );
        drop(first);
        assert!(
            waiter.join().unwrap().is_some(),
            "the guard drop wakes the waiter"
        );

        let held = GATE.acquire(max, &stop).expect("the gate is free again");
        let cancelled_stop = CancellationToken::new();
        let cancelled = cancelled_stop.clone();
        let waiter = std::thread::spawn(move || GATE.acquire(max, &cancelled).is_none());
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiter.is_finished());
        cancelled_stop.cancel();
        assert!(waiter.join().unwrap(), "a cancelled wait returns None");
        drop(held);
    }

    #[test]
    fn pending_prepared_bytes_try_acquire_and_update_release_waiters() {
        let max = PersistBatchTargets::PRODUCTION.max_payload_bytes;
        static GATE: PendingBytesGate =
            PendingBytesGate::new(PersistBatchTargets::PRODUCTION.max_payload_bytes);
        let mut first = GATE.try_acquire(max).expect("the gate is free");
        assert!(
            GATE.try_acquire(1).is_none(),
            "a full gate refuses a second reservation without waiting"
        );
        let waiter_stop = CancellationToken::new();
        let waiter = std::thread::spawn(move || GATE.acquire(max / 2, &waiter_stop));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiter.is_finished());
        first.update(max / 2);
        assert!(
            waiter.join().unwrap().is_some(),
            "shrinking the reservation admits a waiting item"
        );
        first.update(max + 1024);
        assert!(
            GATE.try_acquire(1).is_none(),
            "growing the reservation past the limit keeps other items out"
        );
        drop(first);
    }

    #[test]
    fn combine_unresolved_applies_the_callers_own_count() {
        let report = SemanticIrEnsureReport::default();
        assert_eq!(
            combine_unresolved(SemanticIrEnsureOutcome::Ready(report.clone()), 0),
            SemanticIrEnsureOutcome::Ready(report.clone())
        );
        assert_eq!(
            combine_unresolved(SemanticIrEnsureOutcome::Ready(report), 1),
            SemanticIrEnsureOutcome::NotPrepared { missing_count: 1 }
        );
        assert_eq!(
            combine_unresolved(SemanticIrEnsureOutcome::NotPrepared { missing_count: 2 }, 1),
            SemanticIrEnsureOutcome::NotPrepared { missing_count: 3 }
        );
        assert_eq!(
            combine_unresolved(
                SemanticIrEnsureOutcome::StillPreparing {
                    completed: 1,
                    total: 2
                },
                1
            ),
            SemanticIrEnsureOutcome::StillPreparing {
                completed: 1,
                total: 2
            }
        );
        assert_eq!(
            combine_unresolved(SemanticIrEnsureOutcome::Cancelled, 1),
            SemanticIrEnsureOutcome::Cancelled
        );
    }

    #[test]
    fn a_revoked_or_finished_flight_never_accepts_a_live_caller() {
        let flight = new_flight(1);
        let first = CancellationToken::new();
        assert!(flight_try_join(&flight, &first));
        // The wake registration syncs the flight as soon as the only caller
        // revokes its build token.
        first.cancel();
        assert!(flight_cancellation(&flight).is_cancelled());
        assert!(!flight_try_join(&flight, &CancellationToken::new()));

        let finished = new_flight(1);
        let token = CancellationToken::new();
        assert!(flight_try_join(&finished, &token));
        flight_finish(&finished, Ok(SemanticIrEnsureOutcome::Cancelled));
        assert!(!flight_try_join(&finished, &CancellationToken::new()));
    }

    #[test]
    fn selection_digest_tracks_keys_and_generations_but_not_request_order() {
        let keys = ["digest a", "digest b"].map(|seed| {
            crate::analyzer::store::BlobKey::unvaried(
                git2::Oid::hash_object(git2::ObjectType::Blob, seed.as_bytes()).unwrap(),
                "rust",
            )
        });
        let forward = keys
            .iter()
            .cloned()
            .map(|key| CompleteAnalysisBlobRequest::new(key, std::iter::empty()))
            .collect::<Vec<_>>();
        let reverse = forward.iter().rev().cloned().collect::<Vec<_>>();
        let mut generations = crate::hash::HashMap::default();
        generations.insert("rust".to_owned(), GenerationId(3));
        assert_eq!(
            selection_digest(&forward, &generations),
            selection_digest(&reverse, &generations)
        );
        let mut newer = generations.clone();
        newer.insert("rust".to_owned(), GenerationId(4));
        assert_ne!(
            selection_digest(&forward, &generations),
            selection_digest(&forward, &newer)
        );
    }
}
