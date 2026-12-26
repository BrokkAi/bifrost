pub use brokk_bifrost_core::analyzer::common::{
    declaration_language_for_file, declaration_language_for_rel_path, is_unparseable_source,
    language_for_file, language_for_target, languages_may_analyze, workspace_language_for_file,
};
pub(crate) use brokk_bifrost_core::analyzer::common::{
    max_line_length_limit, try_node_source_text,
};
// Each language's identifier sigil moved with the language: Rust's to
// `brokk-bifrost-rust`, C#'s to `brokk-bifrost-csharp` (its one consumer,
// `graph::resolver::node_text`, moved with it). The segment-level `r#` strip
// went to core's `symbol_path`, where the client-selector normalizer that needs
// it lives.

use crate::analyzer::semantic_model::Visibility;
use crate::analyzer::store::LimitedQueryRows;
use crate::analyzer::{
    CodeUnit, FqName, IAnalyzer, Language, Project, ProjectFile, Range, SummaryFileProjection,
};
use brokk_bifrost_store_api::cache_budget::RetainedHeap;
use brokk_bifrost_store_api::cache_budget::retained_read_key;

use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::memo_attribution::{
    MemoAttribution, MemoCapability, MemoReadCapture, ReplayedMemoValue, ReplayingMemo,
    ReplayingMemoEntry,
};
use brokk_bifrost_core::analyzer::reuse_verdict::{
    CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
};
use brokk_bifrost_core::retention_budget::{
    Accounted, BudgetRegion, RetainedBytes, RetentionBudget, SelfCharged, SharedAllocation,
    SharedValue,
};
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use tree_sitter::Node;

use crate::hash::HashMap;

#[doc(hidden)]
pub fn read_bounded_source(
    project: &dyn Project,
    file: &ProjectFile,
    max_bytes: usize,
) -> Option<String> {
    project.read_source_limited(file, max_bytes).ok().flatten()
}

#[doc(hidden)]
pub fn limited_known_rows<T>(
    len: usize,
    values: impl IntoIterator<Item = T>,
    limit: usize,
) -> LimitedQueryRows<T> {
    if limit == 0 {
        return LimitedQueryRows::incomplete(Vec::new(), 0);
    }
    let inspected = len.min(limit);
    let rows = values.into_iter().take(limit).collect();
    if len > limit {
        LimitedQueryRows::incomplete(rows, inspected)
    } else {
        // Callers provide an exact row count, so equality with the cap is complete.
        LimitedQueryRows::complete(rows, inspected)
    }
}

#[doc(hidden)]
pub fn take_little_endian_array<const N: usize>(
    bytes: &[u8],
    offset: &mut usize,
) -> Option<[u8; N]> {
    let end = (*offset).checked_add(N)?;
    let value = bytes.get(*offset..end)?.try_into().ok()?;
    *offset = end;
    Some(value)
}

#[doc(hidden)]
pub struct CandidateState<T> {
    #[doc(hidden)]
    pub rows: Vec<T>,
    #[doc(hidden)]
    pub complete: bool,
    #[doc(hidden)]
    pub reason: Option<&'static str>,
}

/// Allocated bytes of one [`ReadKey`] for `ReplayingMemoEntry::charge_allocated`.
#[doc(hidden)]
pub fn allocated_read_key_bytes(key: &crate::analyzer::ReadKey) -> usize {
    let mut heap = RetainedHeap::allocated();
    retained_read_key(&mut heap, key);
    heap.total()
}

fn budgeted_accounted_bytes<T>(payload_bytes: usize) -> usize {
    allocation_size(std::mem::size_of::<Accounted<T>>() + 2 * std::mem::size_of::<usize>())
        .saturating_add(payload_bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BudgetedCellKey;

impl RetainedBytes for BudgetedCellKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// Key wrapper that carries an explicit byte estimate for any key type,
/// including unit keys and foreign types without a `RetainedBytes` impl.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct BudgetedKey<K> {
    key: K,
    bytes: usize,
}

impl<K> BudgetedKey<K> {
    pub fn new(key: K, bytes: usize) -> Self {
        Self {
            key,
            bytes: bytes.max(std::mem::size_of::<Self>()),
        }
    }

    pub fn lookup(key: K) -> Self {
        Self { key, bytes: 0 }
    }

    pub fn key(&self) -> &K {
        &self.key
    }

    pub fn into_inner(self) -> K {
        self.key
    }
}

impl<K: PartialEq> PartialEq for BudgetedKey<K> {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl<K: Eq> Eq for BudgetedKey<K> {}

impl<K: Hash> Hash for BudgetedKey<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key.hash(state);
    }
}

impl<K> RetainedBytes for BudgetedKey<K> {
    fn retained_bytes(&self) -> usize {
        self.bytes
    }
}

/// Transient in-flight build coordinator backed by a weak `PoolSafeMemo`.
/// Callers in the same cold wave deduplicate with full `PoolSafeMemo` deadlock
/// safety, and once the wave finishes no strong reference remains outside the
/// owning `BudgetRegion`.
struct TransientWave<W>(Mutex<Option<Weak<crate::analyzer::pool_memo::PoolSafeMemo<W>>>>);

impl<W> TransientWave<W> {
    fn new() -> Self {
        Self(Mutex::new(None))
    }

    fn join(&self) -> Arc<crate::analyzer::pool_memo::PoolSafeMemo<W>> {
        let mut slot = self.0.lock().expect("transient wave poisoned");
        if let Some(wave) = slot.as_ref().and_then(Weak::upgrade) {
            return wave;
        }
        let wave = Arc::new(crate::analyzer::pool_memo::PoolSafeMemo::new());
        *slot = Some(Arc::downgrade(&wave));
        wave
    }

    fn finish(&self, wave: &Arc<crate::analyzer::pool_memo::PoolSafeMemo<W>>) {
        let mut slot = self.0.lock().expect("transient wave poisoned");
        if slot
            .as_ref()
            .is_some_and(|current| Weak::ptr_eq(current, &Arc::downgrade(wave)))
        {
            *slot = None;
        }
    }
}

struct BudgetedCellBacking<T> {
    budget: RetentionBudget,
    region: BudgetRegion<BudgetedCellKey, SharedAllocation<Accounted<T>>>,
    weigh: Arc<dyn Fn(&T) -> usize + Send + Sync>,
    wave: TransientWave<T>,
}

/// A completed cell with a transient coordinator for concurrent cold fills.
/// Failed attempts live only as long as their wave's callers; unbudgeted
/// request-local cells keep completed values in their `OnceLock`, while
/// budgeted whole-workspace cells keep them in a single-key `BudgetRegion` so
/// they are charged and evictable under memory pressure.
#[doc(hidden)]
pub struct QueryCacheCell<T> {
    value: std::sync::OnceLock<T>,
    budgeted: Option<BudgetedCellBacking<T>>,
    attempts: crate::analyzer::pool_memo::PoolSafeMemo<T>,
}

impl<T: std::fmt::Debug> std::fmt::Debug for QueryCacheCell<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryCacheCell")
            .field("value", &self.value)
            .field("budgeted", &self.budgeted.is_some())
            .finish()
    }
}

impl<T> QueryCacheCell<T> {
    pub fn new() -> Self {
        Self {
            value: std::sync::OnceLock::new(),
            budgeted: None,
            attempts: crate::analyzer::pool_memo::PoolSafeMemo::new(),
        }
    }

    pub fn new_budgeted(
        budget: &RetentionBudget,
        name: &'static str,
        weigh: impl Fn(&T) -> usize + Send + Sync + 'static,
    ) -> Self
    where
        T: Send + Sync + 'static,
    {
        Self {
            value: std::sync::OnceLock::new(),
            budgeted: Some(BudgetedCellBacking {
                budget: budget.clone(),
                region: budget.region(name, None),
                weigh: Arc::new(weigh),
                wave: TransientWave::new(),
            }),
            attempts: crate::analyzer::pool_memo::PoolSafeMemo::new(),
        }
    }

    pub fn new_budgeted_with_byte_cap(
        budget: &RetentionBudget,
        name: &'static str,
        byte_cap: u64,
        weigh: impl Fn(&T) -> usize + Send + Sync + 'static,
    ) -> Self
    where
        T: Send + Sync + 'static,
    {
        Self {
            value: std::sync::OnceLock::new(),
            budgeted: Some(BudgetedCellBacking {
                budget: budget.clone(),
                region: budget.region_with_byte_cap(name, byte_cap),
                weigh: Arc::new(weigh),
                wave: TransientWave::new(),
            }),
            attempts: crate::analyzer::pool_memo::PoolSafeMemo::new(),
        }
    }

    pub fn is_resident(&self) -> bool
    where
        T: Send + Sync + 'static,
    {
        match &self.budgeted {
            Some(backing) => backing.region.get(&BudgetedCellKey).is_some(),
            None => self.value.get().is_some(),
        }
    }

    pub fn get_cloned(&self) -> Option<T>
    where
        T: Clone + Send + Sync + 'static,
    {
        match &self.budgeted {
            Some(backing) => backing
                .region
                .get(&BudgetedCellKey)
                .or_else(|| backing.region.revive(&BudgetedCellKey))
                .map(|hit| (***hit).clone()),
            None => self.value.get().cloned(),
        }
    }

    pub fn invalidate(&self)
    where
        T: Send + Sync + 'static,
    {
        if let Some(backing) = &self.budgeted {
            backing.region.invalidate_all();
        }
    }
}

impl<V: Send + Sync + 'static> QueryCacheCell<ReplayableQueryCacheValue<V>> {
    pub fn new_budgeted_replayable(
        budget: &RetentionBudget,
        name: &'static str,
        weigh_value: impl Fn(&V) -> usize + Send + Sync + 'static,
    ) -> Self {
        Self::new_budgeted(budget, name, move |entry: &ReplayableQueryCacheValue<V>| {
            entry
                .allocated_receipt_bytes()
                .saturating_add(2 * std::mem::size_of::<usize>())
                .saturating_add(weigh_value(&entry.value))
        })
    }
}

impl<T> Default for QueryCacheCell<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> std::ops::Deref for QueryCacheCell<T> {
    type Target = std::sync::OnceLock<T>;
    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

fn retain_in_budgeted_cell<T: Clone + Send + Sync + 'static>(
    backing: &BudgetedCellBacking<T>,
    value: T,
) -> T {
    let bytes = budgeted_accounted_bytes::<T>((backing.weigh)(&value));
    let accounted = Arc::new(Accounted::charged_with_bytes(&backing.budget, value, bytes));
    if accounted.allocation_charge().is_charged() {
        drop(backing.region.insert_shared(
            BudgetedCellKey,
            SharedAllocation::new(Arc::clone(&accounted)),
        ));
    }
    (**accounted).clone()
}

/// Read a complete shared cell, or return this invocation's unretained answer.
/// Values are cheap owned handles (usually Arc), so a failed build need not be
/// stored on the analyzer merely to satisfy a borrowed result's lifetime.
#[doc(hidden)]
pub fn complete_query_cache_cell<T: Clone + Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &QueryCacheCell<T>,
    build: impl FnOnce() -> T,
) -> T {
    let built_here = std::sync::atomic::AtomicBool::new(false);
    if let Some(backing) = &cell.budgeted {
        if let Some(hit) = backing
            .region
            .get(&BudgetedCellKey)
            .or_else(|| backing.region.revive(&BudgetedCellKey))
        {
            return (***hit).clone();
        }
        let wave = backing.wave.join();
        let result = wave
            .get_or_try_build_wave_inline(|| shared_query_cache_fill(analyzer, &built_here, build));
        backing.wave.finish(&wave);
        return match result {
            Ok(value) => retain_in_budgeted_cell(backing, value.as_ref().clone()),
            Err(failure) => replay_failed_query_cache_build(
                failure,
                built_here.load(std::sync::atomic::Ordering::Relaxed),
            )
            .as_ref()
            .clone(),
        };
    }
    if let Some(value) = cell.get() {
        return value.clone();
    }
    match cell
        .attempts
        .get_or_try_build_wave_inline(|| shared_query_cache_fill(analyzer, &built_here, build))
    {
        Ok(value) => cell.value.get_or_init(|| value.as_ref().clone()).clone(),
        Err(failure) => replay_failed_query_cache_build(
            failure,
            built_here.load(std::sync::atomic::Ordering::Relaxed),
        )
        .as_ref()
        .clone(),
    }
}

/// The success type carries its admission witness. Failed attempts and their
/// evidence live only in the current wave; the cell never contains a failure.
pub(crate) fn admitted_query_cache_cell<T, E>(
    analyzer: &dyn IAnalyzer,
    cell: &QueryCacheCell<T>,
    build: impl FnOnce() -> Result<T, E>,
) -> Result<T, E>
where
    T: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    let built_here = std::sync::atomic::AtomicBool::new(false);
    if let Some(backing) = &cell.budgeted {
        if let Some(hit) = backing
            .region
            .get(&BudgetedCellKey)
            .or_else(|| backing.region.revive(&BudgetedCellKey))
        {
            return Ok((***hit).clone());
        }
        let wave = backing.wave.join();
        let attempt = wave.get_or_try_build_wave_inline(|| {
            built_here.store(true, std::sync::atomic::Ordering::Relaxed);
            let (result, receipt) = capture_query_cache_build(analyzer, build);
            match result {
                Ok(value) if retention_channels_admitted(receipt.channels) => Ok(value),
                result => Err(FailedQueryCacheBuild {
                    value: Arc::new(result),
                    receipt,
                }),
            }
        });
        backing.wave.finish(&wave);
        return match attempt {
            Ok(value) => Ok(retain_in_budgeted_cell(backing, value.as_ref().clone())),
            Err(failure) => replay_failed_query_cache_build(
                failure,
                built_here.load(std::sync::atomic::Ordering::Relaxed),
            )
            .as_ref()
            .clone(),
        };
    }
    if let Some(value) = cell.get() {
        return Ok(value.clone());
    }
    let attempt = cell.attempts.get_or_try_build_wave_inline(|| {
        built_here.store(true, std::sync::atomic::Ordering::Relaxed);
        let (result, receipt) = capture_query_cache_build(analyzer, build);
        match result {
            Ok(value) if retention_channels_admitted(receipt.channels) => Ok(value),
            result => Err(FailedQueryCacheBuild {
                value: Arc::new(result),
                receipt,
            }),
        }
    });
    match attempt {
        Ok(value) => Ok(cell.value.get_or_init(|| value.as_ref().clone()).clone()),
        Err(failure) => replay_failed_query_cache_build(
            failure,
            built_here.load(std::sync::atomic::Ordering::Relaxed),
        )
        .as_ref()
        .clone(),
    }
}

/// A retained answer with the typed evidence of its exact build. Stable
/// artifact gaps are values of the snapshot; transient attempts are not.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct ReplayableQueryCacheValue<T> {
    value: T,
    receipt: Arc<QueryCacheBuildReceipt>,
}

impl<T> CarriesReuseVerdict for ReplayableQueryCacheValue<T> {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.receipt.reuse_verdict()
    }
}

impl<T> ReplayableQueryCacheValue<T> {
    pub(crate) fn map<U>(self, map: impl FnOnce(T) -> U) -> ReplayableQueryCacheValue<U> {
        ReplayableQueryCacheValue {
            value: map(self.value),
            receipt: self.receipt,
        }
    }

    /// Stop evidence participates in the authority digest, including on a
    /// refused operational fill. The receipt owns and accounts for the data.
    pub fn incomplete_reasons(&self) -> &[crate::analyzer::QueryReadIncomplete] {
        &self.receipt.reasons
    }

    /// Whether a refused fill belongs only to the request that pinned an input.
    /// Unlike [`QueryCacheBuildReceipt::request_memo_admissible`], this also
    /// applies the replay-receipt admission cap that the shared cache enforces.
    pub fn request_pinned_memo_admissible(&self) -> bool {
        self.receipt.channels.request_pinned_dependences > 0
            && self.receipt.request_memo_admissible()
            && !self.receipt.channels.reuse_refused
            && replayable_receipt_size_admitted(&self.receipt, "unlabeled", || "-".to_owned())
    }

    pub fn retained_receipt_bytes(&self) -> usize {
        self.receipt.retained_bytes()
    }

    /// The receipt's bytes as allocated, for pure evictable caches.
    pub fn allocated_receipt_bytes(&self) -> usize {
        self.receipt.allocated_bytes()
    }

    /// The retained answer without replaying its receipt, for retention
    /// accounting only. Answers read by a query go through [`Self::replay`].
    pub fn value(&self) -> &T {
        &self.value
    }

    pub fn replay(&self) -> &T {
        self.receipt.replay();
        &self.value
    }
}

impl QueryCacheBuildReceipt {
    /// A graph key covers content reads, but not transient effects or gaps
    /// outside its selected declaration inventory.
    pub(crate) fn admits_workspace_graph(
        &self,
        completeness: &crate::analyzer::i_analyzer::DeclarationInventoryCompleteness,
    ) -> bool {
        let channels = self.channels;
        if channels.unattributed_reads != 0
            || channels.reuse_refused
            || channels.persistence_refusals != 0
            || channels.store_failed
            || channels.execution_dependences != 0
            || channels.budget_dependences != 0
            || channels.request_pinned_dependences != 0
            || channels.refused_dependences != 0
            || channels.has_noncontent_verdict()
        {
            return false;
        }
        if !self.workspace_graph_completion_fits() {
            return false;
        }
        if self.reasons.is_empty() {
            return true;
        }
        let allowed: crate::hash::HashMap<_, _> = completeness
            .partial_files
            .iter()
            .map(|file| {
                let crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(detail) =
                    crate::analyzer::i_analyzer::declaration_inventory_gap(file)
                else {
                    unreachable!("inventory gaps have one canonical variant")
                };
                (detail.detail.clone(), detail)
            })
            .collect();
        self.reasons.iter().all(|reason| matches!(reason,
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(detail) if allowed.get(detail.detail.as_ref()).is_some_and(|expected| expected == detail)
        ))
    }

    pub(crate) fn workspace_graph_completion_fits(&self) -> bool {
        let mut heap = RetainedHeap::allocated();
        self.retain_completion(&mut heap);
        heap.total() <= MAX_REPLAYABLE_RECEIPT_BYTES
    }

    #[doc(hidden)]
    pub fn contains_reason(&self, reason: &crate::analyzer::QueryReadIncomplete) -> bool {
        self.reasons.contains(reason)
    }

    pub fn replayable_within_cap_labeled(
        &self,
        producer: &str,
        subject: impl FnOnce() -> String,
    ) -> bool {
        replayable_receipt_admitted_labeled(self, producer, subject)
    }

    /// Raw: compared with `MAX_REPLAYABLE_RECEIPT_BYTES`, unchanged until the R follow-up.
    fn retained_bytes(&self) -> usize {
        self.bytes_with_heap(RetainedHeap::default())
    }

    /// Allocated: the region charge.
    pub fn allocated_bytes(&self) -> usize {
        self.bytes_with_heap(RetainedHeap::allocated())
    }

    fn bytes_with_heap(&self, mut heap: RetainedHeap) -> usize {
        self.retain_completion(&mut heap);
        heap.slice(&self.keys);
        for key in self.keys.iter() {
            retained_read_key(&mut heap, key);
        }
        self.retain_reasons(&mut heap);
        std::mem::size_of::<QueryCacheBuildReceipt>() + heap.total()
    }

    fn retain_completion(&self, heap: &mut RetainedHeap) {
        if let Some(completion) = &self.completion {
            heap.add_allocation(std::mem::size_of_val(completion.as_ref()));
            completion.retained_heap(heap);
        }
    }

    fn retain_reasons(&self, heap: &mut RetainedHeap) {
        heap.vec(&self.reasons);
        for reason in &self.reasons {
            super::query_content::retained_reason(reason, heap);
        }
    }
}

// These owners do not carry a recorded cap grant or prove request ownership.
fn retention_channels_admitted(
    channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
) -> bool {
    !channels.has_noncontent_verdict() && channels.execution_dependences == 0
}

fn walk_content_reason(reason: &crate::analyzer::QueryReadIncomplete) -> bool {
    matches!(
        reason.base_cause(),
        crate::analyzer::QueryReadIncomplete::StructureUnavailable(_)
            | crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete | brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::CppParseIncomplete(_)
            )
    )
}

// Preserve #19387: a typed Go or C++ gap is required, and every companion
// reason must itself be an admitted content gap (including structural gaps).
fn walk_incomplete_reasons(reasons: &[crate::analyzer::QueryReadIncomplete]) -> bool {
    reasons.iter().any(|reason| matches!(reason.base_cause(),
        crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
            brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete | brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::CppParseIncomplete(_)
        ))) && reasons.iter().all(walk_content_reason)
}

// A walk may hold an incomplete inventory only with its typed gap. Its
// receipt replays every co-joined verdict; counted unrelated refusals still
// disqualify the fill. Apply this to nested and outer receipts.
fn walk_content_channels_admitted(
    channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
) -> bool {
    !channels.reuse_refused
        && !channels.store_failed
        && channels.budget_dependences == 0
        && channels.request_pinned_dependences == 0
        && channels.refused_dependences == 0
        && channels.persistence_refusals == 0
        && !channels.has_unexplained_execution_dependence()
        && channels.verdict_causes
            & !ReuseVerdict::ExecutionDependent(ExecutionCause::Other).cause_bit()
            == 0
        && matches!(
            channels.explicit_verdict,
            ReuseVerdict::Content | ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
        )
}

const MAX_REPLAYABLE_RECEIPT_BYTES: usize = 1 << 20;

/// Request-local inventory, shared only within one import walk.
#[doc(hidden)]
pub enum ImportWalkSlot<T> {
    Empty,
    Held(T, Arc<crate::analyzer::i_analyzer::QueryReadReceipt>, u64),
    Bypass,
}

/// Capture a first-demand inventory and replay its receipt on each consumer.
#[doc(hidden)]
pub fn import_walk_value<T: Clone>(
    analyzer: &dyn IAnalyzer,
    slot: &std::sync::Mutex<ImportWalkSlot<T>>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    generation: impl Fn() -> u64,
    build: impl Fn() -> (T, bool),
    held_value: impl Fn(&T) -> T,
) -> Option<T> {
    let mut slot = slot.lock().expect("import walk context poisoned");
    if cancellation.is_cancelled() {
        *slot = ImportWalkSlot::Bypass;
        drop(slot);
        analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
        return None;
    }
    match &*slot {
        ImportWalkSlot::Held(_, _, old) if *old != generation() => {
            *slot = ImportWalkSlot::Bypass;
            drop(slot);
            let _scope =
                crate::analyzer::AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
            return Some(build().0);
        }
        ImportWalkSlot::Held(value, receipt, _) => {
            let value = value.clone();
            let receipt = Arc::clone(receipt);
            drop(slot);
            receipt.replay(analyzer);
            return Some(value);
        }
        ImportWalkSlot::Bypass => {
            drop(slot);
            let _scope =
                crate::analyzer::AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
            return Some(build().0);
        }
        ImportWalkSlot::Empty => {}
    }
    let before = generation();
    let ((value, admissible), receipt) =
        crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, || {
            let _scope =
                crate::analyzer::AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
            build()
        });
    let cancelled = cancellation.is_cancelled();
    if !cancelled
        && admissible
        && !receipt.incomplete_reasons().is_empty()
        && generation() == before
        && walk_receipt_size_admitted(&receipt)
    {
        *slot = ImportWalkSlot::Held(held_value(&value), Arc::new(receipt.clone()), before);
    } else {
        *slot = ImportWalkSlot::Bypass;
    }
    drop(slot);
    receipt.replay(analyzer);
    if cancelled {
        // A cancelled walk answers nothing; callers must not rebuild the
        // inventory after the deadline.
        analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
        None
    } else {
        Some(value)
    }
}

/// Retain a receipt only within the byte cap; refuse rather than truncate. An
/// unattributed crossing is kept and replayed on every hit: the enclosing
/// ledger, not this cell, refuses durable reuse of such an answer.
fn replayable_receipt_admitted(receipt: &QueryCacheBuildReceipt) -> bool {
    replayable_receipt_admitted_labeled(receipt, "unlabeled", || "-".to_owned())
}

fn replayable_receipt_admitted_labeled(
    receipt: &QueryCacheBuildReceipt,
    producer: &str,
    subject: impl FnOnce() -> String,
) -> bool {
    if receipt.channels.reuse_refused || !retention_channels_admitted(receipt.channels) {
        return false;
    }
    replayable_receipt_size_admitted(receipt, producer, subject)
}

/// Apply the replayable-receipt cap to the receipt actually retained by a walk.
#[doc(hidden)]
pub fn walk_receipt_size_admitted(receipt: &crate::analyzer::i_analyzer::QueryReadReceipt) -> bool {
    receipt.retained_bytes() <= MAX_REPLAYABLE_RECEIPT_BYTES
}

fn replayable_receipt_size_admitted(
    receipt: &QueryCacheBuildReceipt,
    producer: &str,
    subject: impl FnOnce() -> String,
) -> bool {
    let receipt_bytes = receipt.retained_bytes();
    if receipt_bytes > MAX_REPLAYABLE_RECEIPT_BYTES {
        crate::profiling::note_with(|| {
            oversized_receipt_note(receipt, receipt_bytes, producer, &subject())
        });
        return false;
    }
    true
}

fn oversized_receipt_note(
    receipt: &QueryCacheBuildReceipt,
    receipt_bytes: usize,
    producer: &str,
    subject: &str,
) -> String {
    use crate::analyzer::read_ledger::{LookupKind, ReadKey};
    use std::fmt::Write as _;

    let mut heap = RetainedHeap::default();
    receipt.retain_completion(&mut heap);
    let completion_bytes = heap.bytes();
    let mut buckets = HashMap::<_, (usize, usize)>::default();
    for key in receipt.keys.iter() {
        let kind = match key {
            ReadKey::File { .. } => ("file", ""),
            ReadKey::Index { .. } => ("index", ""),
            ReadKey::PathAbsent { .. } => ("path_absent", ""),
            ReadKey::Lookup {
                kind: LookupKind::Derivation(id),
                ..
            } => ("derivation.", id.0),
            ReadKey::Lookup { kind, .. } => ("lookup.", kind.stable_label()),
            ReadKey::Artifact { .. } => ("artifact", ""),
            ReadKey::Scope { .. } => ("scope", ""),
            ReadKey::Models(_) => ("models", ""),
            ReadKey::Policy { .. } => ("policy", ""),
            ReadKey::Configuration(_) => ("configuration", ""),
            ReadKey::Epoch(_) => ("epoch", ""),
        };
        let before = heap.bytes();
        retained_read_key(&mut heap, key);
        let (count, bytes) = buckets.entry(kind).or_default();
        *count += 1;
        *bytes += std::mem::size_of::<ReadKey>() + heap.bytes() - before;
    }
    let before_reasons = heap.bytes();
    receipt.retain_reasons(&mut heap);
    let reasons_bytes = heap.bytes() - before_reasons;
    let mut buckets = buckets.into_iter().collect::<Vec<_>>();
    buckets.sort_unstable_by_key(|(kind, (_, bytes))| (std::cmp::Reverse(*bytes), *kind));

    let total_keys = receipt.keys.len();
    let mut note = format!(
        "policy.units unbounded origin={}:{} cause=cache_fill receipt_bytes={receipt_bytes} cap={MAX_REPLAYABLE_RECEIPT_BYTES} producer={producer} subject={subject:?} total_keys={total_keys} reasons_bytes={reasons_bytes} completion_bytes={completion_bytes} key_kinds=[",
        file!(),
        line!()
    );
    for (index, ((kind, detail), (count, bytes))) in buckets.into_iter().take(8).enumerate() {
        if index > 0 {
            note.push(',');
        }
        write!(note, "{kind}{detail}:{count}:{bytes}").expect("write to String");
    }
    note.push(']');
    note
}

impl<T> std::ops::Deref for ReplayableQueryCacheValue<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.replay()
    }
}

/// Retain snapshot-deterministic incompleteness with its typed receipt. The
/// failed-wave path shares deterministic attempts; transient failures stay local.
/// Named input keys remain in the caller's bounded authority memo; this cell
/// retains completion evidence rather than a second workspace-sized read set.
#[doc(hidden)]
pub fn replayable_query_cache_cell<T: Clone + Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &QueryCacheCell<ReplayableQueryCacheValue<T>>,
    build: impl FnOnce() -> T,
) -> T {
    if let Some(backing) = &cell.budgeted {
        if let Some(hit) = backing
            .region
            .get(&BudgetedCellKey)
            .or_else(|| backing.region.revive(&BudgetedCellKey))
        {
            return hit.replay().clone();
        }
        let built_here = std::cell::Cell::new(false);
        let wave = backing.wave.join();
        let result = wave.get_or_try_build_wave_inline(|| {
            built_here.set(true);
            let _fill = crate::analyzer::AnalyzerQueryScope::for_retained_fill(analyzer);
            let (attempt, mut receipt) = capture_query_cache_build(analyzer, || {
                replayable_query_cache_fill(analyzer, build)
            });
            let attempt = attempt.and_then(|value| {
                let keys = std::mem::take(&mut receipt.keys);
                if replayable_receipt_admitted(&receipt) {
                    Ok(value)
                } else {
                    receipt.keys = keys;
                    Err(value)
                }
            });
            let receipt = Arc::new(receipt);
            let entry = |value| ReplayableQueryCacheValue {
                value,
                receipt: Arc::clone(&receipt),
            };
            attempt.map(entry).map_err(entry)
        });
        backing.wave.finish(&wave);
        let value = match result {
            Ok(value) => retain_in_budgeted_cell(backing, value.as_ref().clone()),
            Err(failure) => failure.as_ref().clone(),
        };
        if !built_here.get() {
            value.receipt.replay();
        }
        return value.value;
    }
    if let Some(value) = cell.get() {
        return value.replay().clone();
    }
    let built_here = std::cell::Cell::new(false);
    let result = cell.attempts.get_or_try_build_wave_inline(|| {
        built_here.set(true);
        let _fill = crate::analyzer::AnalyzerQueryScope::for_retained_fill(analyzer);
        let (attempt, mut receipt) =
            capture_query_cache_build(analyzer, || replayable_query_cache_fill(analyzer, build));
        let attempt = attempt.and_then(|value| {
            // A retained cell hit uses the enclosing authority memo. An
            // unretained wave waiter still needs the original read keys.
            let keys = std::mem::take(&mut receipt.keys);
            if replayable_receipt_admitted(&receipt) {
                Ok(value)
            } else {
                receipt.keys = keys;
                Err(value)
            }
        });
        let receipt = Arc::new(receipt);
        let entry = |value| ReplayableQueryCacheValue {
            value,
            receipt: Arc::clone(&receipt),
        };
        attempt.map(entry).map_err(entry)
    });
    let value = match result {
        Ok(value) => {
            cell.value.get_or_init(|| value.as_ref().clone());
            value.as_ref().clone()
        }
        Err(failure) => failure.as_ref().clone(),
    };
    // A cold builder already forwarded its reads and reasons. Only another
    // consumer replays counts, or the cold query would count each read twice.
    if !built_here.get() {
        value.receipt.replay();
    }
    value.value
}

/// Typed completion and read evidence of one cache build. Transient failures
/// live only with their wave; replayable entries retain stable completion gaps.
#[doc(hidden)]
#[derive(Debug)]
pub struct QueryCacheBuildReceipt {
    keys: Arc<[crate::analyzer::ReadKey]>,
    reasons: Vec<crate::analyzer::QueryReadIncomplete>,
    completion: Option<Box<super::query_content::CapturedCompletion>>,
    channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
    runtime_cache_touched: bool,
}

/// Completion evidence retained alongside a separate full read receipt.
pub struct QueryCacheCompletionReceipt {
    completion: Option<Box<super::query_content::CapturedCompletion>>,
    reusable: bool,
}

impl QueryCacheCompletionReceipt {
    pub fn replay(&self) {
        if let Some(completion) = &self.completion {
            completion.replay();
        }
    }

    pub(crate) fn replay_stable(&self) {
        if let Some(completion) = &self.completion {
            completion.replay_stable();
        }
    }

    pub fn reusable(&self) -> bool {
        self.reusable
    }

    pub fn retained_bytes(&self) -> usize {
        let mut heap = RetainedHeap::allocated();
        if let Some(completion) = &self.completion {
            heap.add_allocation(std::mem::size_of_val(completion.as_ref()));
            completion.retained_heap(&mut heap);
        }
        std::mem::size_of::<Self>() + heap.total()
    }
}

impl CarriesReuseVerdict for QueryCacheBuildReceipt {
    fn reuse_verdict(&self) -> ReuseVerdict {
        let verdict = self
            .channels
            .explicit_verdict
            .join(ReuseVerdict::from_counts(
                self.channels.execution_dependences,
                self.channels.budget_dependences,
                self.channels.request_pinned_dependences,
                self.channels.refused_dependences,
            ));
        if verdict.is_content() && self.has_execution_dependences() {
            ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
        } else if verdict.is_content() && self.channels.reuse_refused {
            ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused)
        } else {
            verdict
        }
    }
}

impl QueryCacheBuildReceipt {
    fn from_capture(
        reads: &crate::analyzer::ReadLedger,
        completion: super::query_content::CapturedCompletion,
    ) -> Self {
        Self {
            keys: Arc::from(reads.keys()),
            reasons: completion.reasons(),
            completion: (!completion.is_empty()).then(|| Box::new(completion)),
            channels: reads.channels(),
            runtime_cache_touched: reads.runtime_cache_touched(),
        }
    }

    /// Discard reads and channels after computing request-memo admission.
    pub fn into_completion_receipt(self) -> QueryCacheCompletionReceipt {
        let reusable = self.request_memo_admissible();
        QueryCacheCompletionReceipt {
            completion: self.completion,
            reusable,
        }
    }

    pub fn stable_reasons(&self) -> &[crate::analyzer::QueryReadIncomplete] {
        debug_assert!(!self.has_unpinned_execution_dependences());
        &self.reasons
    }

    /// Whether the build recorded a store failure. Such a build's product is
    /// handed to no other consumer, concurrent waiters included (#11534).
    pub fn store_failed(&self) -> bool {
        self.reasons.iter().any(|reason| {
            matches!(
                reason.base_cause(),
                crate::analyzer::QueryReadIncomplete::StoreFailure(_)
            )
        })
    }

    pub fn has_execution_dependences(&self) -> bool {
        self.channels.has_noncontent_verdict()
            || self.channels.execution_dependences > 0
            || self
                .reasons
                .iter()
                .any(|reason| reason.is_execution_dependent())
    }
    /// Whether the build depended on execution beyond inputs its request
    /// pinned. A request-pinned input holds for the request that pinned it
    /// (#14322), so a request-owned product may keep a build that has only
    /// those; a product any later request may reuse checks
    /// [`Self::has_execution_dependences`] instead.
    pub fn has_unpinned_execution_dependences(&self) -> bool {
        self.channels.bound_to_execution()
            || self.reasons.iter().any(|reason| {
                reason.is_execution_dependent()
                    && !crate::analyzer::i_analyzer::current_request_pins_read_incompleteness(
                        reason,
                    )
            })
    }

    /// Request memos may retain deterministic refusals and request-pinned
    /// inputs, but never transient work failures.
    pub fn request_memo_admissible(&self) -> bool {
        !self.has_unpinned_execution_dependences()
            && self.channels.budget_dependences == 0
            && !self.reasons.iter().any(|reason| {
                matches!(
                    reason,
                    crate::analyzer::QueryReadIncomplete::StoreFailure(_)
                )
            })
    }

    /// A closed component may be retained by a caller with its own input
    /// currency and memory admission checks.
    pub fn reusable_closed_component(&self) -> bool {
        self.reasons.is_empty()
            && crate::analyzer::i_analyzer::read_channels_allow_strict_replay(self.channels)
    }

    pub fn is_complete(&self) -> bool {
        self.reasons.is_empty()
            && !self.channels.has_noncontent_verdict()
            && self.channels.execution_dependences == 0
            && !self.channels.reuse_refused
    }

    /// A complete, content-only fill whose receipt alone exceeds
    /// `MAX_REPLAYABLE_RECEIPT_BYTES`: every other refusal reason, an
    /// execution, budget or request-pinned dependence, refused reuse or an
    /// unattributed crossing, disqualifies it.
    fn refused_only_by_receipt_size(&self) -> bool {
        self.is_complete()
            && self.completion.is_none()
            && self.reuse_verdict().is_content()
            && !self.channels.reuse_refused
            && self.channels.unattributed_reads == 0
            && self.retained_bytes() > MAX_REPLAYABLE_RECEIPT_BYTES
    }

    /// The receipt of a fill retained under one covering read: a fact whose
    /// answer digest certifies the whole value.
    fn covering(&self, read: crate::analyzer::ReadKey) -> Self {
        debug_assert!(self.completion.is_none());
        Self {
            keys: Arc::from([read]),
            reasons: Vec::new(),
            completion: None,
            // A cold caller whose ledger refused to persist the answer must
            // not become a warm caller that persists it.
            channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels {
                persistence_refusals: self.channels.persistence_refusals,
                explicit_verdict: self.channels.explicit_verdict,
                verdict_causes: self.channels.verdict_causes,
                ..Default::default()
            },
            runtime_cache_touched: self.runtime_cache_touched,
        }
    }

    pub fn unattributed_reads(&self) -> usize {
        self.channels.unattributed_reads
    }

    /// A JS/TS scan may only replay when its selected inventory was captured.
    pub fn has_js_ts_selected_inventories(&self) -> bool {
        [
            crate::analyzer::Language::JavaScript,
            crate::analyzer::Language::TypeScript,
        ]
        .iter()
        .all(|language| {
            self.keys.iter().any(|key| {
                matches!(key,
                crate::analyzer::ReadKey::Lookup {
                    question: crate::analyzer::LookupQuestion::WorkspaceFact {
                        family: crate::analyzer::WorkspaceFactFamily::SelectedLanguageFileInventory,
                        language: found,
                        ..
                    }, ..
                } if found == language)
            })
        })
    }

    pub fn replay(&self) {
        if self.runtime_cache_touched {
            crate::analyzer::i_analyzer::record_runtime_cache_touch_on_current_contexts();
        }
        if let Some(completion) = &self.completion {
            completion.replay();
        }
        crate::analyzer::i_analyzer::replay_query_read_receipt_on_current_contexts(
            &self.keys,
            self.channels,
        );
    }
}

/// Record each reason on the current thread's query contexts, with the store
/// error routing and verdict joins of a live recording. Replays every variant.
pub fn replay_query_read_incompleteness(reasons: &[crate::analyzer::QueryReadIncomplete]) {
    for reason in reasons {
        match reason {
            crate::analyzer::QueryReadIncomplete::StoreFailure(error) => {
                crate::analyzer::i_analyzer::record_store_error_on_current_contexts(error.clone());
            }
            reason => crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                reason.clone(),
            ),
        }
    }
}

/// Completion replay for a receipt that also restores its captured channels.
/// Reason-only receipts keep using replay_query_read_incompleteness.
#[doc(hidden)]
pub fn replay_captured_query_read_incompleteness(reasons: &[crate::analyzer::QueryReadIncomplete]) {
    for reason in reasons {
        match reason {
            crate::analyzer::QueryReadIncomplete::StoreFailure(error) => {
                crate::analyzer::i_analyzer::replay_captured_store_error(error.clone())
            }
            reason => crate::analyzer::i_analyzer::replay_captured_query_incomplete(reason.clone()),
        }
    }
}

/// Replay interned causes: identical effects to
/// `replay_captured_query_read_incompleteness` over their reasons, without
/// recomputing any cause key.
#[doc(hidden)]
pub fn replay_captured_causes(
    causes: &[std::sync::Arc<crate::analyzer::i_analyzer::CapturedCause>],
) {
    for cause in causes {
        match cause.reason() {
            crate::analyzer::QueryReadIncomplete::StoreFailure(error) => {
                crate::analyzer::i_analyzer::replay_captured_store_cause(cause, error.clone())
            }
            _ => crate::analyzer::i_analyzer::replay_captured_cause(cause),
        }
    }
}

#[doc(hidden)]
pub fn capture_query_cache_build<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> T,
) -> (T, QueryCacheBuildReceipt) {
    let (value, reads, completion) =
        crate::analyzer::i_analyzer::capture_memo_query_completion(analyzer, build);
    (
        value,
        QueryCacheBuildReceipt::from_capture(&reads, completion),
    )
}

#[doc(hidden)]
pub fn capture_current_query_cache_build<T>(
    build: impl FnOnce() -> T,
) -> (T, QueryCacheBuildReceipt) {
    let (value, reads, completion) =
        crate::analyzer::i_analyzer::capture_current_query_reads(build);
    let receipt = QueryCacheBuildReceipt::from_capture(&reads, completion);
    receipt.replay();
    (value, receipt)
}

impl crate::retention_budget::RetainedBytes for QueryCacheBuildReceipt {
    fn retained_bytes(&self) -> usize {
        QueryCacheBuildReceipt::retained_bytes(self)
            + 2 * std::mem::size_of::<usize>() // Arc slice allocation header.
            + (self.reasons.capacity() - self.reasons.len())
                * std::mem::size_of::<crate::analyzer::QueryReadIncomplete>()
    }
}

impl crate::analyzer::store::semantic_composition::SearchInputReceipt for QueryCacheBuildReceipt {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct FailedQueryCacheBuild<T> {
    value: Arc<T>,
    receipt: QueryCacheBuildReceipt,
}

impl<T> CarriesReuseVerdict for FailedQueryCacheBuild<T> {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.receipt.reuse_verdict()
    }
}

fn shared_query_cache_fill<T>(
    analyzer: &dyn IAnalyzer,
    built_here: &std::sync::atomic::AtomicBool,
    build: impl FnOnce() -> T,
) -> Result<T, FailedQueryCacheBuild<T>> {
    built_here.store(true, std::sync::atomic::Ordering::Relaxed);
    let (attempt, receipt) =
        capture_query_cache_build(analyzer, || complete_query_cache_fill(analyzer, build));
    match attempt {
        Ok(value) if retention_channels_admitted(receipt.channels) => Ok(value),
        Ok(value) | Err(value) => Err(FailedQueryCacheBuild {
            value: Arc::new(value),
            receipt,
        }),
    }
}

fn replay_failed_query_cache_build<T>(
    failure: Arc<FailedQueryCacheBuild<T>>,
    built_here: bool,
) -> Arc<T> {
    if !built_here {
        failure.receipt.replay();
    }
    Arc::clone(&failure.value)
}

/// Budgeted single-key whole-workspace cell backed directly by
/// `BudgetRegion<(), SharedAllocation<Accounted<T>>>` plus a transient wave
/// coordinator. Values stay charged until the last external `Arc<Accounted<T>>`
/// drops, evict cleanly under pressure, and return uncharged request-local
/// fallbacks when the budget refuses admission.
static NEXT_BUDGETED_CELL_EPOCH: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);
fn next_budgeted_cell_epoch() -> u64 {
    let epoch = NEXT_BUDGETED_CELL_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    assert_ne!(epoch, u64::MAX, "budgeted cell epoch overflow");
    epoch
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct GenerationCellKey(u64);
impl RetainedBytes for GenerationCellKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
struct CellEpochState<T> {
    generation: u64,
    wave: Arc<TransientWave<Arc<Accounted<T>>>>,
}
#[doc(hidden)]
pub struct BudgetedArcCell<T> {
    budget: RetentionBudget,
    region: BudgetRegion<GenerationCellKey, SharedAllocation<Accounted<T>>>,
    weigh: Arc<dyn Fn(&T) -> usize + Send + Sync>,
    current_generation: std::sync::atomic::AtomicU64,
    epoch_state: Mutex<CellEpochState<T>>,
}

#[cfg(test)]
thread_local! {
    static CELL_INVALIDATE_AFTER_SWAP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

impl<T> std::fmt::Debug for BudgetedArcCell<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BudgetedArcCell")
            .field("budget_owner_id", &self.budget.owner_id())
            .finish()
    }
}

impl<T: Send + Sync + 'static> BudgetedArcCell<T> {
    pub fn new(
        budget: &RetentionBudget,
        name: &'static str,
        weigh: impl Fn(&T) -> usize + Send + Sync + 'static,
    ) -> Self {
        let generation = next_budgeted_cell_epoch();
        Self {
            budget: budget.clone(),
            region: budget.region(name, None),
            weigh: Arc::new(weigh),
            current_generation: std::sync::atomic::AtomicU64::new(generation),
            epoch_state: Mutex::new(CellEpochState {
                generation,
                wave: Arc::new(TransientWave::new()),
            }),
        }
    }

    pub fn with_byte_cap(
        budget: &RetentionBudget,
        name: &'static str,
        byte_cap: u64,
        weigh: impl Fn(&T) -> usize + Send + Sync + 'static,
    ) -> Self {
        let generation = next_budgeted_cell_epoch();
        Self {
            budget: budget.clone(),
            region: budget.region_with_byte_cap(name, byte_cap),
            weigh: Arc::new(weigh),
            current_generation: std::sync::atomic::AtomicU64::new(generation),
            epoch_state: Mutex::new(CellEpochState {
                generation,
                wave: Arc::new(TransientWave::new()),
            }),
        }
    }

    pub fn budget(&self) -> &RetentionBudget {
        &self.budget
    }

    /// Number of completed fills submitted for retention by this cell.
    pub fn full_build_count(&self) -> u64 {
        self.region.full_builds()
    }

    /// Current observational statistics for this cell's retention region.
    pub fn region_stats(&self) -> brokk_bifrost_core::retention_budget::RegionStats {
        self.region.stats()
    }

    fn current_generation(&self) -> u64 {
        self.current_generation
            .load(std::sync::atomic::Ordering::SeqCst)
    }
    fn join_epoch(
        &self,
    ) -> (
        u64,
        Arc<crate::analyzer::pool_memo::PoolSafeMemo<Arc<Accounted<T>>>>,
    ) {
        let (generation, transient) = {
            let state = self.epoch_state.lock().expect("cell epoch poisoned");
            (state.generation, Arc::clone(&state.wave))
        };
        (generation, transient.join())
    }
    pub fn get(&self) -> Option<Arc<Accounted<T>>> {
        self.get_for_generation(
            self.current_generation
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }
    fn get_for_generation(&self, generation: u64) -> Option<Arc<Accounted<T>>> {
        let key = GenerationCellKey(generation);
        self.region
            .get(&key)
            .or_else(|| self.region.revive(&key))
            .map(|hit| Arc::clone(hit.arc()))
    }
    pub fn is_ready(&self) -> bool {
        self.get().is_some()
    }
    pub fn invalidate_all(&self) {
        let (previous, old_wave) = {
            let mut state = self.epoch_state.lock().expect("cell epoch poisoned");
            let previous = state.generation;
            state.generation = next_budgeted_cell_epoch();
            self.current_generation
                .store(state.generation, std::sync::atomic::Ordering::SeqCst);
            (
                previous,
                std::mem::replace(&mut state.wave, Arc::new(TransientWave::new())),
            )
        };
        drop(old_wave);
        #[cfg(test)]
        CELL_INVALIDATE_AFTER_SWAP.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        self.region.invalidate(&GenerationCellKey(previous));
    }
    fn charge_and_retain_for_generation(
        &self,
        generation: u64,
        value: T,
        owner_accounted_on_refusal: bool,
    ) -> Arc<Accounted<T>> {
        self.region.record_full_build();
        if self.current_generation() != generation {
            return Arc::new(Accounted::uncharged(value));
        }
        let bytes = budgeted_accounted_bytes::<T>((self.weigh)(&value));
        let accounted = Arc::new(if owner_accounted_on_refusal {
            Accounted::owner_accounted_with_bytes(&self.budget, value, bytes)
        } else {
            Accounted::charged_with_bytes(&self.budget, value, bytes)
        });
        let charge = accounted.allocation_charge();
        if charge.resident_refused() {
            self.region.record_backing_refusal(bytes as u64);
        }
        if self.current_generation() != generation {
            return accounted;
        }
        if charge.is_charged() && !charge.resident_refused() {
            drop(self.region.insert_shared(
                GenerationCellKey(generation),
                SharedAllocation::new(Arc::clone(&accounted)),
            ));
            if self.current_generation() != generation {
                self.region.invalidate(&GenerationCellKey(generation));
            }
        }
        accounted
    }

    pub fn get_or_build(
        &self,
        build_parallel: impl FnOnce() -> T,
        build_serial: impl FnOnce() -> T,
    ) -> Arc<Accounted<T>> {
        if let Some(hit) = self.get() {
            return hit;
        }
        let (generation, wave) = self.join_epoch();
        let built = wave.get_or_build(
            || self.charge_and_retain_for_generation(generation, build_parallel(), false),
            || self.charge_and_retain_for_generation(generation, build_serial(), false),
        );
        Arc::clone(built.as_ref())
    }

    pub fn get_or_build_on_dedicated_pool(
        &self,
        build: impl FnOnce() -> T + Send,
    ) -> Arc<Accounted<T>> {
        if let Some(hit) = self.get() {
            return hit;
        }
        let (generation, wave) = self.join_epoch();
        let built = wave.get_or_build_on_dedicated_pool(|| {
            self.charge_and_retain_for_generation(generation, build(), false)
        });
        Arc::clone(built.as_ref())
    }

    pub fn get_or_build_pool_independent(&self, build: impl FnOnce() -> T) -> Arc<Accounted<T>> {
        if let Some(hit) = self.get() {
            return hit;
        }
        let (generation, wave) = self.join_epoch();
        let built = wave
            .get_or_try_build_pool_independent(|| {
                Ok::<_, std::convert::Infallible>(self.charge_and_retain_for_generation(
                    generation,
                    build(),
                    false,
                ))
            })
            .expect("infallible pool-independent build");
        Arc::clone(built.as_ref())
    }
}

impl<V: Send + Sync + 'static> BudgetedArcCell<ReplayableQueryCacheValue<V>> {
    pub fn new_replayable(
        budget: &RetentionBudget,
        name: &'static str,
        weigh_value: impl Fn(&V) -> usize + Send + Sync + 'static,
    ) -> Self {
        Self::new(budget, name, move |entry: &ReplayableQueryCacheValue<V>| {
            entry
                .allocated_receipt_bytes()
                .saturating_add(2 * std::mem::size_of::<usize>())
                .saturating_add(weigh_value(&entry.value))
        })
    }
}

struct FailedBudgetedBuild<T> {
    value: Arc<Accounted<T>>,
    receipt: QueryCacheBuildReceipt,
}

impl<T> CarriesReuseVerdict for FailedBudgetedBuild<T> {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.receipt.reuse_verdict()
    }
}

fn shared_budgeted_fill<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    built_here: &std::sync::atomic::AtomicBool,
    generation: u64,
    build: impl FnOnce() -> T,
) -> Result<Arc<Accounted<T>>, FailedBudgetedBuild<T>> {
    shared_budgeted_fill_with_mode(analyzer, cell, built_here, generation, false, build)
}

fn shared_budgeted_fill_with_mode<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    built_here: &std::sync::atomic::AtomicBool,
    generation: u64,
    owner_accounted: bool,
    build: impl FnOnce() -> T,
) -> Result<Arc<Accounted<T>>, FailedBudgetedBuild<T>> {
    if let Some(hit) = cell.get_for_generation(generation) {
        return Ok(hit);
    }
    built_here.store(true, std::sync::atomic::Ordering::Relaxed);
    let (attempt, receipt) =
        capture_query_cache_build(analyzer, || complete_query_cache_fill(analyzer, build));
    match attempt {
        Ok(value) => Ok(cell.charge_and_retain_for_generation(generation, value, owner_accounted)),
        Err(value) => Err(FailedBudgetedBuild {
            value: Arc::new(Accounted::uncharged(value)),
            receipt,
        }),
    }
}

fn replay_failed_budgeted_build<T>(
    failure: Arc<FailedBudgetedBuild<T>>,
    built_here: bool,
) -> Arc<Accounted<T>> {
    if !built_here {
        failure.receipt.replay();
    }
    Arc::clone(&failure.value)
}

/// One owner-accounted input within an active scan.
type ActiveScanEntry<T> = (u64, Option<u64>, Arc<Accounted<T>>);
pub struct ActiveScanSlot<T> {
    cached: Mutex<Option<ActiveScanEntry<T>>>,
}
impl<T> Default for ActiveScanSlot<T> {
    fn default() -> Self {
        Self {
            cached: Mutex::new(None),
        }
    }
}
impl<T> ActiveScanSlot<T> {
    fn get(&self, generation: u64, domain: Option<u64>) -> Option<Arc<Accounted<T>>> {
        self.cached
            .lock()
            .expect("scan slot poisoned")
            .as_ref()
            .filter(|(g, d, _)| *g == generation && *d == domain)
            .map(|(_, _, value)| Arc::clone(value))
    }
    fn publish_if_current(
        &self,
        cell: &BudgetedArcCell<T>,
        generation: u64,
        domain: Option<u64>,
        value: Arc<Accounted<T>>,
    ) where
        T: Send + Sync + 'static,
    {
        let old = {
            let mut cached = self.cached.lock().expect("scan slot poisoned");
            if cell.current_generation() != generation {
                return;
            }
            cached.replace((generation, domain, value))
        };
        drop(old);
    }
}
fn record_scan_refusal<T>(value: &Accounted<T>) {
    if value.allocation_charge().resident_refused()
        && let Some(scope) =
            brokk_bifrost_core::analyzer::carried_context::ResidentRefusalScope::current()
    {
        scope.record();
    }
}

#[cfg(test)]
thread_local! {
    static ACTIVE_SCAN_AFTER_JOIN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    static ACTIVE_SCAN_BEFORE_PUBLISH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

pub fn complete_budgeted_arc_cell_in_active_scan<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    slot: Option<&ActiveScanSlot<T>>,
    build: impl FnOnce() -> T,
) -> Arc<Accounted<T>> {
    let Some(slot) = slot else {
        return complete_budgeted_arc_cell(analyzer, cell, build);
    };
    if let Some(hit) = cell.get() {
        return hit;
    }
    let domain = crate::analyzer::i_analyzer::current_request_cache_domain();
    let initial_generation = cell.current_generation();
    if let Some(hit) = slot.get(initial_generation, domain)
        && cell.current_generation() == initial_generation
    {
        record_scan_refusal(&hit);
        return hit;
    }
    let (generation, wave) = cell.join_epoch();
    #[cfg(test)]
    ACTIVE_SCAN_AFTER_JOIN.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    if let Some(hit) = slot.get(generation, domain)
        && cell.current_generation() == generation
    {
        drop(wave);
        record_scan_refusal(&hit);
        return hit;
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let result = wave.get_or_try_build_wave_inline(|| {
        shared_budgeted_fill_with_mode(analyzer, cell, &built_here, generation, true, build)
    });
    let built = built_here.load(std::sync::atomic::Ordering::Relaxed);
    match result {
        Ok(value) => {
            #[cfg(test)]
            ACTIVE_SCAN_BEFORE_PUBLISH.with(|hook| {
                if let Some(hook) = hook.borrow_mut().take() {
                    hook();
                }
            });
            if value.allocation_charge().is_charged() {
                slot.publish_if_current(cell, generation, domain, Arc::clone(value.as_ref()));
            }
            record_scan_refusal(value.as_ref());
            let answer = Arc::clone(value.as_ref());
            drop(wave);
            answer
        }
        Err(failure) => {
            drop(wave);
            replay_failed_budgeted_build(failure, built)
        }
    }
}

#[doc(hidden)]
pub fn complete_budgeted_arc_cell<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    build: impl FnOnce() -> T,
) -> Arc<Accounted<T>> {
    if let Some(hit) = cell.get() {
        return hit;
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let (generation, wave) = cell.join_epoch();
    let result = wave.get_or_try_build_wave_inline(|| {
        shared_budgeted_fill(analyzer, cell, &built_here, generation, build)
    });
    match result {
        Ok(value) => Arc::clone(value.as_ref()),
        Err(failure) => replay_failed_budgeted_build(
            failure,
            built_here.load(std::sync::atomic::Ordering::Relaxed),
        ),
    }
}

#[doc(hidden)]
pub fn complete_budgeted_arc_cell_pool<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    build_parallel: impl FnOnce() -> T,
    build_serial: impl FnOnce() -> T,
) -> Arc<Accounted<T>> {
    if let Some(hit) = cell.get() {
        return hit;
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let (generation, wave) = cell.join_epoch();
    let result = wave.get_or_try_build_wave(
        || shared_budgeted_fill(analyzer, cell, &built_here, generation, build_parallel),
        || shared_budgeted_fill(analyzer, cell, &built_here, generation, build_serial),
    );
    match result {
        Ok(value) => Arc::clone(value.as_ref()),
        Err(failure) => replay_failed_budgeted_build(
            failure,
            built_here.load(std::sync::atomic::Ordering::Relaxed),
        ),
    }
}

struct FailedOptionalBudgetedBuild<T> {
    value: Option<Arc<Accounted<T>>>,
    receipt: QueryCacheBuildReceipt,
}

impl<T> CarriesReuseVerdict for FailedOptionalBudgetedBuild<T> {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.receipt.reuse_verdict()
    }
}

fn shared_optional_budgeted_fill<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    built_here: &std::sync::atomic::AtomicBool,
    generation: u64,
    build: impl FnOnce() -> Option<T>,
) -> Result<Arc<Accounted<T>>, FailedOptionalBudgetedBuild<T>> {
    built_here.store(true, std::sync::atomic::Ordering::Relaxed);
    let (attempt, receipt) =
        capture_query_cache_build(analyzer, || complete_query_cache_fill(analyzer, build));
    match attempt {
        Ok(Some(value)) => Ok(cell.charge_and_retain_for_generation(generation, value, false)),
        Ok(None) => Err(FailedOptionalBudgetedBuild {
            value: None,
            receipt,
        }),
        Err(value) => Err(FailedOptionalBudgetedBuild {
            value: value.map(|inner| Arc::new(Accounted::uncharged(inner))),
            receipt,
        }),
    }
}

#[doc(hidden)]
pub fn complete_budgeted_arc_cell_pool_while<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    keep_going: &impl Fn() -> bool,
    parallel: impl FnOnce() -> Option<T>,
    serial: impl FnOnce() -> Option<T>,
) -> Option<Arc<Accounted<T>>> {
    complete_budgeted_arc_cell_pool_while_result(analyzer, cell, keep_going, parallel, serial)
        .unwrap_or_else(|value| value)
}

/// Return only complete, gap-free fills for pinning beyond the build's read scope.
/// A complete fill is returned even if the retention budget cannot retain it.
#[doc(hidden)]
pub fn complete_budgeted_arc_cell_pool_while_for_pin<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    keep_going: &impl Fn() -> bool,
    parallel: impl FnOnce() -> Option<T>,
    serial: impl FnOnce() -> Option<T>,
) -> Option<Arc<Accounted<T>>> {
    complete_budgeted_arc_cell_pool_while_result(analyzer, cell, keep_going, parallel, serial)
        .ok()
        .flatten()
}

type OptionalBudgetedValue<T> = Option<Arc<Accounted<T>>>;

fn complete_budgeted_arc_cell_pool_while_result<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    keep_going: &impl Fn() -> bool,
    parallel: impl FnOnce() -> Option<T>,
    serial: impl FnOnce() -> Option<T>,
) -> Result<OptionalBudgetedValue<T>, OptionalBudgetedValue<T>> {
    if let Some(hit) = cell.get() {
        return Ok(Some(hit));
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let (generation, wave) = cell.join_epoch();
    let result = wave.get_or_try_build_wave_while(
        keep_going,
        || shared_optional_budgeted_fill(analyzer, cell, &built_here, generation, parallel),
        || shared_optional_budgeted_fill(analyzer, cell, &built_here, generation, serial),
    );
    match result {
        Ok(value) => Ok(value.map(|inner| Arc::clone(inner.as_ref()))),
        Err(failure) => {
            if !built_here.load(std::sync::atomic::Ordering::Relaxed) {
                failure.receipt.replay();
            }
            Err(failure.value.as_ref().map(Arc::clone))
        }
    }
}

#[doc(hidden)]
pub fn complete_budgeted_arc_cell_on_dedicated_pool<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<T>,
    build: impl FnOnce() -> T + Send,
) -> Arc<Accounted<T>> {
    if let Some(hit) = cell.get() {
        return hit;
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let (generation, wave) = cell.join_epoch();
    let result = wave.get_or_try_build_on_dedicated_pool_wave(|| {
        shared_budgeted_fill(analyzer, cell, &built_here, generation, build)
    });
    match result {
        Ok(value) => Arc::clone(value.as_ref()),
        Err(failure) => replay_failed_budgeted_build(
            failure,
            built_here.load(std::sync::atomic::Ordering::Relaxed),
        ),
    }
}

struct ReplayableBudgetedFailure<T> {
    value: Arc<Accounted<ReplayableQueryCacheValue<T>>>,
    walk_admissible: bool,
}

impl<T> CarriesReuseVerdict for ReplayableBudgetedFailure<T> {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.value.reuse_verdict()
    }
}

/// Replayable budgeted whole-workspace cell returning an accounted handle
/// whose `value()` borrows `&T` without re-replaying the receipt.
#[doc(hidden)]
pub fn replayable_budgeted_arc_cell<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<ReplayableQueryCacheValue<T>>,
    build: impl FnOnce() -> T,
) -> Arc<Accounted<ReplayableQueryCacheValue<T>>> {
    replayable_budgeted_arc_cell_with_walk_admission(analyzer, cell, build).0
}

/// Return the shared fill's admission decision for a walk-scoped consumer.
/// Only a stable, content-incomplete failed fill may outlive its wave.
#[doc(hidden)]
pub fn replayable_budgeted_arc_cell_with_walk_admission<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<ReplayableQueryCacheValue<T>>,
    build: impl FnOnce() -> T,
) -> (Arc<Accounted<ReplayableQueryCacheValue<T>>>, bool) {
    budgeted_arc_cell_with_walk_admission(analyzer, cell, build, |_| true)
}

/// Publish only complete results, while still admitting stable incomplete fills
/// to a walk-scoped consumer with their receipts.
#[doc(hidden)]
pub fn complete_budgeted_arc_cell_with_walk_admission<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<ReplayableQueryCacheValue<T>>,
    build: impl FnOnce() -> T,
) -> (Arc<Accounted<ReplayableQueryCacheValue<T>>>, bool) {
    budgeted_arc_cell_with_walk_admission(
        analyzer,
        cell,
        build,
        QueryCacheBuildReceipt::is_complete,
    )
}

fn budgeted_arc_cell_with_walk_admission<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<ReplayableQueryCacheValue<T>>,
    build: impl FnOnce() -> T,
    publish: impl Fn(&QueryCacheBuildReceipt) -> bool,
) -> (Arc<Accounted<ReplayableQueryCacheValue<T>>>, bool) {
    if let Some(hit) = cell.get() {
        hit.receipt.replay();
        let complete = hit.receipt.is_complete();
        return (hit, complete);
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let (generation, wave) = cell.join_epoch();
    let result = wave.get_or_try_build_wave_inline(|| {
        built_here.store(true, std::sync::atomic::Ordering::Relaxed);
        let _fill = crate::analyzer::AnalyzerQueryScope::for_retained_fill(analyzer);
        let ((attempt, mut walk_admissible), mut receipt) =
            capture_query_cache_build(analyzer, || {
                replayable_query_cache_fill_classified(analyzer, build)
            });
        let attempt = attempt.and_then(|value| {
            if !publish(&receipt) {
                return Err(value);
            }
            let keys = std::mem::take(&mut receipt.keys);
            if replayable_receipt_admitted(&receipt) {
                Ok(value)
            } else {
                receipt.keys = keys;
                walk_admissible = false;
                Err(value)
            }
        });
        // The consumer caps its own retained receipt, after its authority
        // boundary has removed reads that it does not retain.
        walk_admissible &= walk_incomplete_reasons(&receipt.reasons)
            && walk_content_channels_admitted(receipt.channels);
        let receipt = Arc::new(receipt);
        match attempt {
            Ok(value) => Ok(cell.charge_and_retain_for_generation(
                generation,
                ReplayableQueryCacheValue { value, receipt },
                false,
            )),
            Err(value) => Err(ReplayableBudgetedFailure {
                value: Arc::new(Accounted::uncharged(ReplayableQueryCacheValue {
                    value,
                    receipt,
                })),
                walk_admissible,
            }),
        }
    });
    let (entry, walk_admissible) = match result {
        Ok(value) => (Arc::clone(value.as_ref()), value.receipt.is_complete()),
        Err(failure) => (Arc::clone(&failure.value), failure.walk_admissible),
    };
    if !built_here.load(std::sync::atomic::Ordering::Relaxed) {
        entry.receipt.replay();
    }
    (entry, walk_admissible)
}

/// Like `replayable_budgeted_arc_cell`, but builds on the dedicated pool.
#[doc(hidden)]
pub fn replayable_budgeted_arc_cell_on_dedicated_pool<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<ReplayableQueryCacheValue<T>>,
    build: impl FnOnce() -> T + Send,
) -> Arc<Accounted<ReplayableQueryCacheValue<T>>> {
    if let Some(hit) = cell.get() {
        hit.receipt.replay();
        return hit;
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let (generation, wave) = cell.join_epoch();
    let result = wave.get_or_try_build_on_dedicated_pool_wave(|| {
        shared_replayable_budgeted_fill(analyzer, cell, &built_here, generation, build)
    });
    replay_budgeted_wave_result(result, &built_here)
}

fn shared_replayable_budgeted_fill<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedArcCell<ReplayableQueryCacheValue<T>>,
    built_here: &std::sync::atomic::AtomicBool,
    generation: u64,
    build: impl FnOnce() -> T,
) -> Result<Arc<Accounted<ReplayableQueryCacheValue<T>>>, ReplayableBudgetedFailure<T>> {
    built_here.store(true, std::sync::atomic::Ordering::Relaxed);
    let _fill = crate::analyzer::AnalyzerQueryScope::for_retained_fill(analyzer);
    let (attempt, mut receipt) =
        capture_query_cache_build(analyzer, || replayable_query_cache_fill(analyzer, build));
    let attempt = attempt.and_then(|value| {
        let keys = std::mem::take(&mut receipt.keys);
        if replayable_receipt_admitted(&receipt) {
            Ok(value)
        } else {
            receipt.keys = keys;
            Err(value)
        }
    });
    let receipt = Arc::new(receipt);
    match attempt {
        Ok(value) => Ok(cell.charge_and_retain_for_generation(
            generation,
            ReplayableQueryCacheValue { value, receipt },
            false,
        )),
        Err(value) => Err(ReplayableBudgetedFailure {
            value: Arc::new(Accounted::uncharged(ReplayableQueryCacheValue {
                value,
                receipt,
            })),
            walk_admissible: false,
        }),
    }
}

type ReplayableBudgetedWaveResult<T> =
    Result<Arc<Arc<Accounted<ReplayableQueryCacheValue<T>>>>, Arc<ReplayableBudgetedFailure<T>>>;

fn replay_budgeted_wave_result<T>(
    result: ReplayableBudgetedWaveResult<T>,
    built_here: &std::sync::atomic::AtomicBool,
) -> Arc<Accounted<ReplayableQueryCacheValue<T>>> {
    let entry = match result {
        Ok(value) => Arc::clone(value.as_ref()),
        Err(failure) => Arc::clone(&failure.value),
    };
    if !built_here.load(std::sync::atomic::Ordering::Relaxed) {
        entry.receipt.replay();
    }
    entry
}

/// Byte-capped keyed cache backed by `BudgetRegion<BudgetedKey<K>, SharedAllocation<Accounted<V>>>`.
#[doc(hidden)]
pub struct BudgetedKeyedCache<K, V> {
    budget: RetentionBudget,
    region: BudgetRegion<BudgetedKey<K>, SharedAllocation<Accounted<V>>>,
    weigh_key: Arc<dyn Fn(&K) -> usize + Send + Sync>,
    weigh_value: Arc<dyn Fn(&V) -> usize + Send + Sync>,
}

impl<K, V> Clone for BudgetedKeyedCache<K, V> {
    fn clone(&self) -> Self {
        Self {
            budget: self.budget.clone(),
            region: self.region.clone(),
            weigh_key: Arc::clone(&self.weigh_key),
            weigh_value: Arc::clone(&self.weigh_value),
        }
    }
}

impl<K, V> std::fmt::Debug for BudgetedKeyedCache<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BudgetedKeyedCache")
            .field("budget_owner_id", &self.budget.owner_id())
            .finish()
    }
}

impl<K, V> BudgetedKeyedCache<K, V>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    pub fn with_byte_cap(
        budget: &RetentionBudget,
        name: &'static str,
        byte_cap: u64,
        weigh_key: impl Fn(&K) -> usize + Send + Sync + 'static,
        weigh_value: impl Fn(&V) -> usize + Send + Sync + 'static,
    ) -> Self {
        Self {
            budget: budget.clone(),
            region: budget.region_with_byte_cap(name, byte_cap),
            weigh_key: Arc::new(weigh_key),
            weigh_value: Arc::new(weigh_value),
        }
    }

    pub fn with_entry_cap(
        budget: &RetentionBudget,
        name: &'static str,
        entry_cap: Option<usize>,
        weigh_key: impl Fn(&K) -> usize + Send + Sync + 'static,
        weigh_value: impl Fn(&V) -> usize + Send + Sync + 'static,
    ) -> Self {
        Self {
            budget: budget.clone(),
            region: budget.region(name, entry_cap),
            weigh_key: Arc::new(weigh_key),
            weigh_value: Arc::new(weigh_value),
        }
    }

    pub fn budget(&self) -> &RetentionBudget {
        &self.budget
    }

    pub fn region(&self) -> &BudgetRegion<BudgetedKey<K>, SharedAllocation<Accounted<V>>> {
        &self.region
    }

    pub fn get(&self, key: &K) -> Option<Arc<Accounted<V>>> {
        let lookup = BudgetedKey::lookup(key.clone());
        self.region
            .get(&lookup)
            .or_else(|| self.region.revive(&lookup))
            .map(|hit| Arc::clone(hit.arc()))
    }

    pub fn insert(&self, key: K, value: V) -> Arc<Accounted<V>> {
        let bytes = budgeted_accounted_bytes::<V>((self.weigh_value)(&value));
        let accounted = Arc::new(Accounted::charged_with_bytes(&self.budget, value, bytes));
        self.insert_accounted(key, Arc::clone(&accounted));
        accounted
    }

    pub fn insert_accounted(&self, key: K, accounted: Arc<Accounted<V>>) {
        if accounted.allocation_charge().is_charged() {
            let key_bytes = (self.weigh_key)(&key);
            drop(self.region.insert_shared(
                BudgetedKey::new(key, key_bytes),
                SharedAllocation::new(accounted),
            ));
        }
    }

    pub fn get_or_insert_with(&self, key: K, build: impl FnOnce() -> V) -> Arc<Accounted<V>> {
        if let Some(hit) = self.get(&key) {
            return hit;
        }
        self.insert(key, build())
    }

    pub fn invalidate(&self, key: &K) {
        self.region.invalidate(&BudgetedKey::lookup(key.clone()));
    }

    pub fn invalidate_all(&self) {
        self.region.invalidate_all();
    }
}

/// Region value for a `ReplayingMemoEntry<Arc<Accounted<V>>, K>` whose inner
/// `Accounted<V>` owns the payload charge while the entry owns only its own
/// wrapper + receipt charge. `retained_bytes` avoids double-charging, while
/// `eviction_bytes` includes the inner `Accounted<V>` payload so region byte
/// caps and global LRU eviction weigh the full allocation.
#[doc(hidden)]
pub struct ReplayingAccountedSlot<V, K> {
    shared: SharedAllocation<ReplayingMemoEntry<Arc<Accounted<V>>, K>>,
    payload_bytes: usize,
}

impl<V, K> ReplayingAccountedSlot<V, K> {
    pub fn new(entry: Arc<ReplayingMemoEntry<Arc<Accounted<V>>, K>>) -> Self {
        let payload_bytes =
            usize::try_from(entry.value().allocation_charge().bytes()).unwrap_or(usize::MAX);
        Self {
            shared: SharedAllocation::new(entry),
            payload_bytes,
        }
    }

    pub fn arc(&self) -> &Arc<ReplayingMemoEntry<Arc<Accounted<V>>, K>> {
        self.shared.arc()
    }
}

impl<V, K> RetainedBytes for ReplayingAccountedSlot<V, K> {
    fn retained_bytes(&self) -> usize {
        if self.shared.arc().value().allocation_charge().is_charged() {
            self.shared.retained_bytes()
        } else {
            usize::MAX
        }
    }

    fn eviction_bytes(&self) -> usize {
        self.shared
            .eviction_bytes()
            .saturating_add(self.payload_bytes)
    }

    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<std::sync::atomic::AtomicU64>,
    ) -> Option<(u64, bool)> {
        self.shared.reclaimable_bytes_as_resident(
            entry_charge,
            backing,
            already_selected_shared,
            owner_accounted,
        )
    }

    fn residency_charge(&self) -> Option<&brokk_bifrost_core::retention_budget::AllocationCharge> {
        self.shared.residency_charge()
    }
}

impl<V: Send + Sync + 'static, K: Send + Sync + 'static> SharedValue
    for ReplayingAccountedSlot<V, K>
{
    type Shared = ReplayingMemoEntry<Arc<Accounted<V>>, K>;

    fn shared(&self) -> &Arc<Self::Shared> {
        self.shared.arc()
    }

    fn rewrap(shared: Arc<Self::Shared>) -> Self {
        Self::new(shared)
    }
}

/// Region value for a `ReplayingMemoEntry<Arc<V>, K>` where `V: SelfCharged`
/// owns its own payload charge (e.g. `StatementFactRows` with
/// `LazyRetentionCharge`), while the entry owns its own wrapper + receipt
/// charge. Mirrors [`ReplayingAccountedSlot`] without changing `Arc<V>` return
/// types.
#[doc(hidden)]
pub struct ReplayingSelfChargedSlot<V: SelfCharged, K> {
    shared: SharedAllocation<ReplayingMemoEntry<Arc<V>, K>>,
    payload_bytes: usize,
}

impl<V: SelfCharged, K> ReplayingSelfChargedSlot<V, K> {
    pub fn new(entry: Arc<ReplayingMemoEntry<Arc<V>, K>>) -> Self {
        let payload_bytes =
            usize::try_from(entry.value().allocation_charge().bytes()).unwrap_or(usize::MAX);
        Self {
            shared: SharedAllocation::new(entry),
            payload_bytes,
        }
    }

    pub fn arc(&self) -> &Arc<ReplayingMemoEntry<Arc<V>, K>> {
        self.shared.arc()
    }
}

impl<V: SelfCharged, K> RetainedBytes for ReplayingSelfChargedSlot<V, K> {
    fn retained_bytes(&self) -> usize {
        if self.shared.arc().value().allocation_charge().is_charged() {
            self.shared.retained_bytes()
        } else {
            usize::MAX
        }
    }

    fn eviction_bytes(&self) -> usize {
        self.shared
            .eviction_bytes()
            .saturating_add(self.payload_bytes)
    }

    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<std::sync::atomic::AtomicU64>,
    ) -> Option<(u64, bool)> {
        self.shared.reclaimable_bytes_as_resident(
            entry_charge,
            backing,
            already_selected_shared,
            owner_accounted,
        )
    }

    fn residency_charge(&self) -> Option<&brokk_bifrost_core::retention_budget::AllocationCharge> {
        self.shared.residency_charge()
    }
}

impl<V: SelfCharged + Send + Sync + 'static, K: Send + Sync + 'static> SharedValue
    for ReplayingSelfChargedSlot<V, K>
{
    type Shared = ReplayingMemoEntry<Arc<V>, K>;

    fn shared(&self) -> &Arc<Self::Shared> {
        self.shared.arc()
    }

    fn rewrap(shared: Arc<Self::Shared>) -> Self {
        Self::new(shared)
    }
}

// These regions belong to warm analyzer caches and may be read by later requests.
fn retainable_process_entry<V, K>(entry: &ReplayingMemoEntry<V, K>) -> bool {
    let retainable = entry
        .retainable_in(brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Process);
    if !retainable {
        brokk_bifrost_core::profile_count!("memo.not_retained.process", 1);
    }
    retainable
}

#[doc(hidden)]
pub fn charge_and_insert_replaying_self_charged_entry<K, V>(
    budget: &RetentionBudget,
    region: &BudgetRegion<K, ReplayingSelfChargedSlot<V, crate::analyzer::ReadKey>>,
    key: K,
    mut entry: ReplayingMemoEntry<Arc<V>, crate::analyzer::ReadKey>,
) -> Arc<ReplayingMemoEntry<Arc<V>, crate::analyzer::ReadKey>>
where
    K: Clone + Eq + Hash + Send + Sync + RetainedBytes + 'static,
    V: SelfCharged + Send + Sync + 'static,
{
    if !retainable_process_entry(&entry) {
        return Arc::new(entry);
    }
    if entry.value().allocation_charge().is_charged() {
        entry.charge_allocated(budget, allocated_read_key_bytes);
    }
    let entry = Arc::new(entry);
    if entry.allocation_charge().is_charged() && entry.value().allocation_charge().is_charged() {
        drop(region.insert_shared(key, ReplayingSelfChargedSlot::new(Arc::clone(&entry))));
    }
    entry
}

/// Charge a `ReplayingMemoEntry` using allocated storage and insert it into a
/// `BudgetRegion` as a revivable `SharedAllocation`, leaving uncharged
/// (refused) entries request-local.
#[doc(hidden)]
pub fn charge_and_insert_replaying_entry<K, V>(
    budget: &RetentionBudget,
    region: &BudgetRegion<K, SharedAllocation<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>>,
    key: K,
    mut entry: ReplayingMemoEntry<V, crate::analyzer::ReadKey>,
) -> Arc<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>
where
    K: Clone + Eq + Hash + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + 'static,
{
    if !retainable_process_entry(&entry) {
        return Arc::new(entry);
    }
    entry.charge_allocated(budget, allocated_read_key_bytes);
    let entry = Arc::new(entry);
    if entry.allocation_charge().is_charged() {
        drop(region.insert_shared(key, SharedAllocation::new(Arc::clone(&entry))));
    }
    entry
}

/// Charge a `ReplayingMemoEntry<Arc<Accounted<V>>, ReadKey>`'s own wrapper and
/// receipt bytes (the `Accounted<V>` already owns the payload charge) and
/// insert it into a `BudgetRegion` using [`ReplayingAccountedSlot`].
#[doc(hidden)]
pub fn charge_and_insert_replaying_accounted_entry<K, V>(
    budget: &RetentionBudget,
    region: &BudgetRegion<K, ReplayingAccountedSlot<V, crate::analyzer::ReadKey>>,
    key: K,
    mut entry: ReplayingMemoEntry<Arc<Accounted<V>>, crate::analyzer::ReadKey>,
) -> Arc<ReplayingMemoEntry<Arc<Accounted<V>>, crate::analyzer::ReadKey>>
where
    K: Clone + Eq + Hash + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + 'static,
{
    if !retainable_process_entry(&entry) {
        return Arc::new(entry);
    }
    if entry.value().allocation_charge().is_charged() {
        entry.charge_allocated(budget, allocated_read_key_bytes);
    }
    let entry = Arc::new(entry);
    if entry.allocation_charge().is_charged() && entry.value().allocation_charge().is_charged() {
        drop(region.insert_shared(key, ReplayingAccountedSlot::new(Arc::clone(&entry))));
    }
    entry
}

type ReplayingEntryRegion<K, V> =
    BudgetRegion<BudgetedKey<K>, SharedAllocation<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>>;

/// Replaying memo backed by a budgeted `BudgetRegion` storing
/// `SharedAllocation<ReplayingMemoEntry<V, ReadKey>>`.
#[doc(hidden)]
pub struct BudgetedReplayingCache<K, V> {
    budget: RetentionBudget,
    region: ReplayingEntryRegion<K, V>,
    memo: ReplayingMemo<ReplayingEntryRegion<K, V>>,
    weigh_key: Arc<dyn Fn(&K) -> usize + Send + Sync>,
}

impl<K, V> Clone for BudgetedReplayingCache<K, V> {
    fn clone(&self) -> Self {
        Self {
            budget: self.budget.clone(),
            region: self.region.clone(),
            memo: self.memo.clone(),
            weigh_key: Arc::clone(&self.weigh_key),
        }
    }
}

impl<K, V> BudgetedReplayingCache<K, V>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    pub fn with_byte_cap(
        budget: &RetentionBudget,
        name: &'static str,
        byte_cap: u64,
        weigh_key: impl Fn(&K) -> usize + Send + Sync + 'static,
    ) -> Self {
        let region = budget.region_with_byte_cap(name, byte_cap);
        Self {
            budget: budget.clone(),
            region: region.clone(),
            memo: ReplayingMemo::new(region),
            weigh_key: Arc::new(weigh_key),
        }
    }

    pub fn with_entry_cap(
        budget: &RetentionBudget,
        name: &'static str,
        entry_cap: Option<usize>,
        weigh_key: impl Fn(&K) -> usize + Send + Sync + 'static,
    ) -> Self {
        let region = budget.region(name, entry_cap);
        Self {
            budget: budget.clone(),
            region: region.clone(),
            memo: ReplayingMemo::new(region),
            weigh_key: Arc::new(weigh_key),
        }
    }

    pub fn budget(&self) -> &RetentionBudget {
        &self.budget
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn region(
        &self,
    ) -> &BudgetRegion<
        BudgetedKey<K>,
        SharedAllocation<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>,
    > {
        &self.region
    }

    pub fn invalidate_all(&self) {
        self.memo.invalidate_all();
    }

    pub fn read<A: MemoAttribution<Key = crate::analyzer::ReadKey>, E>(
        &self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(
            &BudgetRegion<
                BudgetedKey<K>,
                SharedAllocation<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>,
            >,
            &MemoReadCapture<'_, A>,
        ) -> Result<Arc<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>, E>,
    ) -> Result<ReplayedMemoValue<V, crate::analyzer::ReadKey>, E> {
        self.memo.read(attribution, read)
    }

    pub fn get_entry(
        region: &BudgetRegion<
            BudgetedKey<K>,
            SharedAllocation<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>,
        >,
        key: &K,
    ) -> Option<Arc<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>> {
        let lookup = BudgetedKey::lookup(key.clone());
        region
            .get(&lookup)
            .or_else(|| region.revive(&lookup))
            .map(|hit| Arc::clone(hit.arc()))
    }

    pub fn retain_entry(
        &self,
        region: &BudgetRegion<
            BudgetedKey<K>,
            SharedAllocation<ReplayingMemoEntry<V, crate::analyzer::ReadKey>>,
        >,
        key: K,
        entry: ReplayingMemoEntry<V, crate::analyzer::ReadKey>,
    ) -> Arc<ReplayingMemoEntry<V, crate::analyzer::ReadKey>> {
        let key_bytes = (self.weigh_key)(&key);
        charge_and_insert_replaying_entry(
            &self.budget,
            region,
            BudgetedKey::new(key, key_bytes),
            entry,
        )
    }
}

/// Replaying memo for values whose payload is charged on `Accounted`.
#[doc(hidden)]
pub type BudgetedReplayingAccountedCache<K, V> = BudgetedReplayingSelfChargedCache<K, Accounted<V>>;

/// Replaying cache for a value that owns its payload charge.
#[doc(hidden)]
pub struct BudgetedReplayingSelfChargedCache<K, V: SelfCharged> {
    budget: RetentionBudget,
    region: BudgetRegion<BudgetedKey<K>, ReplayingSelfChargedSlot<V, crate::analyzer::ReadKey>>,
    memo: ReplayingMemo<
        BudgetRegion<BudgetedKey<K>, ReplayingSelfChargedSlot<V, crate::analyzer::ReadKey>>,
    >,
    weigh_key: Arc<dyn Fn(&K) -> usize + Send + Sync>,
}

impl<K, V: SelfCharged> Clone for BudgetedReplayingSelfChargedCache<K, V> {
    fn clone(&self) -> Self {
        Self {
            budget: self.budget.clone(),
            region: self.region.clone(),
            memo: self.memo.clone(),
            weigh_key: Arc::clone(&self.weigh_key),
        }
    }
}

impl<K, V> BudgetedReplayingSelfChargedCache<K, V>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    V: SelfCharged + Send + Sync + 'static,
{
    pub fn with_byte_cap(
        budget: &RetentionBudget,
        name: &'static str,
        byte_cap: u64,
        weigh_key: impl Fn(&K) -> usize + Send + Sync + 'static,
    ) -> Self {
        let region = budget.region_with_byte_cap(name, byte_cap);
        Self {
            budget: budget.clone(),
            region: region.clone(),
            memo: ReplayingMemo::new(region),
            weigh_key: Arc::new(weigh_key),
        }
    }

    pub fn with_entry_cap(
        budget: &RetentionBudget,
        name: &'static str,
        entry_cap: Option<usize>,
        weigh_key: impl Fn(&K) -> usize + Send + Sync + 'static,
    ) -> Self {
        let region = budget.region(name, entry_cap);
        Self {
            budget: budget.clone(),
            region: region.clone(),
            memo: ReplayingMemo::new(region),
            weigh_key: Arc::new(weigh_key),
        }
    }

    pub fn budget(&self) -> &RetentionBudget {
        &self.budget
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn region(
        &self,
    ) -> &BudgetRegion<BudgetedKey<K>, ReplayingSelfChargedSlot<V, crate::analyzer::ReadKey>> {
        &self.region
    }

    pub fn invalidate_all(&self) {
        self.memo.invalidate_all();
    }

    pub fn read<A: MemoAttribution<Key = crate::analyzer::ReadKey>, E>(
        &self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(
            &BudgetRegion<BudgetedKey<K>, ReplayingSelfChargedSlot<V, crate::analyzer::ReadKey>>,
            &MemoReadCapture<'_, A>,
        )
            -> Result<Arc<ReplayingMemoEntry<Arc<V>, crate::analyzer::ReadKey>>, E>,
    ) -> Result<ReplayedMemoValue<Arc<V>, crate::analyzer::ReadKey>, E> {
        self.memo.read(attribution, read)
    }

    /// Check for a live entry without recording reads or filling the cache.
    pub fn contains_live(&self, key: &K) -> bool {
        self.region.get(&BudgetedKey::lookup(key.clone())).is_some()
    }

    /// Replay a retained hit without entering an attribution boundary on a miss.
    pub fn get<A: MemoAttribution<Key = crate::analyzer::ReadKey>>(
        &self,
        key: &K,
        attribution: impl FnOnce() -> MemoCapability<A>,
    ) -> Option<ReplayedMemoValue<Arc<V>, crate::analyzer::ReadKey>> {
        let entry = Self::get_entry(&self.region, key)?;
        Some(
            self.memo
                .read(&attribution(), |_, _| {
                    Ok::<_, std::convert::Infallible>(entry)
                })
                .expect("replaying an existing entry is infallible"),
        )
    }

    pub fn get_entry(
        region: &BudgetRegion<
            BudgetedKey<K>,
            ReplayingSelfChargedSlot<V, crate::analyzer::ReadKey>,
        >,
        key: &K,
    ) -> Option<Arc<ReplayingMemoEntry<Arc<V>, crate::analyzer::ReadKey>>> {
        let lookup = BudgetedKey::lookup(key.clone());
        region
            .get(&lookup)
            .or_else(|| region.revive(&lookup))
            .map(|hit| Arc::clone(hit.arc()))
    }

    pub fn retain_entry(
        &self,
        region: &BudgetRegion<
            BudgetedKey<K>,
            ReplayingSelfChargedSlot<V, crate::analyzer::ReadKey>,
        >,
        key: K,
        entry: ReplayingMemoEntry<Arc<V>, crate::analyzer::ReadKey>,
    ) -> Arc<ReplayingMemoEntry<Arc<V>, crate::analyzer::ReadKey>> {
        let key_bytes = (self.weigh_key)(&key);
        charge_and_insert_replaying_self_charged_entry(
            &self.budget,
            region,
            BudgetedKey::new(key, key_bytes),
            entry,
        )
    }
}

type SelfChargedAdmitter<T> = Arc<dyn Fn(&T, &RetentionBudget) -> bool + Send + Sync>;

/// Single-key budgeted cell for a `SelfCharged` value (such as one holding a
/// `LazyRetentionCharge`) that returns `Arc<T>` directly without changing
/// external trait signatures.
#[doc(hidden)]
pub struct BudgetedSelfChargedCell<T: SelfCharged> {
    budget: RetentionBudget,
    region: BudgetRegion<BudgetedCellKey, SharedAllocation<T>>,
    charge: SelfChargedAdmitter<T>,
    wave: TransientWave<Arc<T>>,
}

impl<T: SelfCharged> std::fmt::Debug for BudgetedSelfChargedCell<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BudgetedSelfChargedCell")
            .field("budget_owner_id", &self.budget.owner_id())
            .finish()
    }
}

impl<T: SelfCharged + Send + Sync + 'static> BudgetedSelfChargedCell<T> {
    pub fn new(
        budget: &RetentionBudget,
        name: &'static str,
        charge: impl Fn(&T, &RetentionBudget) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            budget: budget.clone(),
            region: budget.region(name, None),
            charge: Arc::new(charge),
            wave: TransientWave::new(),
        }
    }

    pub fn get(&self) -> Option<Arc<T>> {
        self.region
            .get(&BudgetedCellKey)
            .or_else(|| self.region.revive(&BudgetedCellKey))
            .map(|hit| Arc::clone(hit.arc()))
    }

    pub fn is_ready(&self) -> bool {
        self.get().is_some()
    }

    pub fn invalidate_all(&self) {
        self.region.invalidate_all();
    }

    fn charge_and_retain(&self, value: T) -> Arc<T> {
        let value = Arc::new(value);
        if (self.charge)(&value, &self.budget) && value.allocation_charge().is_charged() {
            drop(
                self.region
                    .insert_shared(BudgetedCellKey, SharedAllocation::new(Arc::clone(&value))),
            );
        }
        value
    }
}

#[doc(hidden)]
pub fn complete_budgeted_self_charged_cell_pool<T: SelfCharged + Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedSelfChargedCell<T>,
    build_parallel: impl FnOnce() -> T,
    build_serial: impl FnOnce() -> T,
) -> Arc<T> {
    if let Some(hit) = cell.get() {
        return hit;
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let wave = cell.wave.join();
    let result = wave.get_or_try_build_wave(
        || {
            built_here.store(true, std::sync::atomic::Ordering::Relaxed);
            let (attempt, receipt) = capture_query_cache_build(analyzer, || {
                complete_query_cache_fill(analyzer, build_parallel)
            });
            match attempt {
                Ok(value) => Ok(cell.charge_and_retain(value)),
                Err(value) => Err(FailedQueryCacheBuild {
                    value: Arc::new(value),
                    receipt,
                }),
            }
        },
        || {
            built_here.store(true, std::sync::atomic::Ordering::Relaxed);
            let (attempt, receipt) = capture_query_cache_build(analyzer, || {
                complete_query_cache_fill(analyzer, build_serial)
            });
            match attempt {
                Ok(value) => Ok(cell.charge_and_retain(value)),
                Err(value) => Err(FailedQueryCacheBuild {
                    value: Arc::new(value),
                    receipt,
                }),
            }
        },
    );
    cell.wave.finish(&wave);
    match result {
        Ok(value) => Arc::clone(value.as_ref()),
        Err(failure) => replay_failed_query_cache_build(
            failure,
            built_here.load(std::sync::atomic::Ordering::Relaxed),
        ),
    }
}

struct FailedOptionalSelfChargedBuild<T> {
    value: Option<Arc<T>>,
    receipt: QueryCacheBuildReceipt,
}

impl<T> CarriesReuseVerdict for FailedOptionalSelfChargedBuild<T> {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.receipt.reuse_verdict()
    }
}

#[doc(hidden)]
pub fn complete_budgeted_self_charged_cell_pool_while<T: SelfCharged + Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &BudgetedSelfChargedCell<T>,
    keep_going: &impl Fn() -> bool,
    parallel: impl FnOnce() -> Option<T>,
    serial: impl FnOnce() -> Option<T>,
) -> Option<Arc<T>> {
    if let Some(hit) = cell.get() {
        return Some(hit);
    }
    let built_here = std::sync::atomic::AtomicBool::new(false);
    let wave = cell.wave.join();
    let result = wave.get_or_try_build_wave_while(
        keep_going,
        || {
            built_here.store(true, std::sync::atomic::Ordering::Relaxed);
            let (attempt, receipt) = capture_query_cache_build(analyzer, || {
                complete_query_cache_fill(analyzer, parallel)
            });
            match attempt {
                Ok(Some(value)) => Ok(cell.charge_and_retain(value)),
                Ok(None) => Err(FailedOptionalSelfChargedBuild {
                    value: None,
                    receipt,
                }),
                Err(value) => Err(FailedOptionalSelfChargedBuild {
                    value: value.map(Arc::new),
                    receipt,
                }),
            }
        },
        || {
            built_here.store(true, std::sync::atomic::Ordering::Relaxed);
            let (attempt, receipt) =
                capture_query_cache_build(analyzer, || complete_query_cache_fill(analyzer, serial));
            match attempt {
                Ok(Some(value)) => Ok(cell.charge_and_retain(value)),
                Ok(None) => Err(FailedOptionalSelfChargedBuild {
                    value: None,
                    receipt,
                }),
                Err(value) => Err(FailedOptionalSelfChargedBuild {
                    value: value.map(Arc::new),
                    receipt,
                }),
            }
        },
    );
    cell.wave.finish(&wave);
    match result {
        Ok(value) => value.map(|inner| Arc::clone(inner.as_ref())),
        Err(failure) => {
            if !built_here.load(std::sync::atomic::Ordering::Relaxed) {
                failure.receipt.replay();
            }
            failure.value.as_ref().map(Arc::clone)
        }
    }
}

/// Completed values stay cached; only deterministic failed waves are shared.
#[doc(hidden)]
pub fn complete_query_cache_pool<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    memo: &crate::analyzer::pool_memo::PoolSafeMemo<T>,
    build_parallel: impl FnOnce() -> T,
    build_serial: impl FnOnce() -> T,
) -> Arc<T> {
    let built_here = std::sync::atomic::AtomicBool::new(false);
    memo.get_or_try_build_wave(
        || shared_query_cache_fill(analyzer, &built_here, build_parallel),
        || shared_query_cache_fill(analyzer, &built_here, build_serial),
    )
    .unwrap_or_else(|failure| {
        replay_failed_query_cache_build(
            failure,
            built_here.load(std::sync::atomic::Ordering::Relaxed),
        )
    })
}

fn shared_optional_query_cache_fill<T>(
    analyzer: &dyn IAnalyzer,
    built_here: &std::sync::atomic::AtomicBool,
    build: impl FnOnce() -> Option<T>,
) -> Result<T, QueryCacheBuildReceipt> {
    built_here.store(true, std::sync::atomic::Ordering::Relaxed);
    let (attempt, receipt) =
        capture_query_cache_build(analyzer, || complete_query_cache_fill(analyzer, build));
    match attempt {
        Ok(Some(value)) => Ok(value),
        Ok(None) | Err(_) => Err(receipt),
    }
}

/// Share deterministic failures without keeping a cancelled waiter parked.
#[doc(hidden)]
pub fn complete_query_cache_pool_while<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    memo: &crate::analyzer::pool_memo::PoolSafeMemo<T>,
    keep_going: &impl Fn() -> bool,
    parallel: impl FnOnce() -> Option<T>,
    serial: impl FnOnce() -> Option<T>,
) -> Option<Arc<T>> {
    let built_here = std::sync::atomic::AtomicBool::new(false);
    memo.get_or_try_build_wave_while(
        keep_going,
        || shared_optional_query_cache_fill(analyzer, &built_here, parallel),
        || shared_optional_query_cache_fill(analyzer, &built_here, serial),
    )
    .unwrap_or_else(|failure| {
        if !built_here.load(std::sync::atomic::Ordering::Relaxed) {
            failure.replay();
        }
        None
    })
}

/// Values without retained failure evidence cannot replay an incomplete read
/// on a warm hit. Refuse those fills, including deterministic content gaps,
/// without mistaking a content gap for execution dependence.
#[doc(hidden)]
pub fn complete_query_cache_fill<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> T,
) -> Result<T, T> {
    let fill = QueryCacheFill::new(analyzer);
    let value = build();
    if fill.is_complete() {
        Ok(value)
    } else {
        Err(value)
    }
}

/// For cache values that retain every deterministic incomplete-read reason
/// and replay it into each reader's scope. Execution failures are never stored;
/// Err carries only this invocation's best-effort value.
#[doc(hidden)]
pub fn replayable_query_cache_fill<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> T,
) -> Result<T, T> {
    replayable_query_cache_fill_classified(analyzer, build).0
}

fn replayable_query_cache_fill_classified<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> T,
) -> (Result<T, T>, bool) {
    let _fill = crate::analyzer::AnalyzerQueryScope::for_retained_fill(analyzer);
    let generation_before = analyzer.project().analysis_generation();
    let ((value, incompleteness), reads) =
        crate::analyzer::i_analyzer::capture_query_reads(analyzer, || {
            let scope =
                crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let value = build();
            (value, scope.captured_read_incompleteness())
        });
    let content_incomplete = walk_incomplete_reasons(&incompleteness);
    let mut incomplete = false;
    for reason in incompleteness {
        // A reason of an input the request pinned is forwarded as a
        // request-pinned dependence, not as a failed fill (#14711).
        incomplete |= reason.is_execution_dependent()
            && !crate::analyzer::i_analyzer::current_request_pins_read_incompleteness(&reason);
        analyzer.record_query_incomplete(reason);
    }
    let snapshot_changed = analyzer.project().analysis_generation() != generation_before;
    let cancelled = analyzer
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled());
    let channels = reads.channels();
    let content_channels = walk_content_channels_admitted(channels);
    let walk_admissible = content_incomplete && !snapshot_changed && !cancelled && content_channels;
    if incomplete
        || snapshot_changed
        || !retention_channels_admitted(reads.channels())
        || reads.reuse_refused()
        || cancelled
    {
        crate::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=cache_fill snapshot={snapshot_changed}",
                file!(),
                line!()
            )
        });
        // A fill refused only for request-pinned inputs already forwarded that
        // cause to its consumers. Marking it as another cause too would make
        // the request that read those inputs rebuild the fill (#14322).
        let request_pinned_only = !incomplete
            && !snapshot_changed
            && !cancelled
            && !reads.reuse_refused()
            && reads.execution_dependences() == reads.request_pinned_dependences();
        if !request_pinned_only
            && (snapshot_changed
                || cancelled
                || reads.channels().has_unexplained_execution_dependence())
        {
            crate::analyzer::i_analyzer::join_execution_dependence(analyzer);
        } else if reads.reuse_refused() {
            let verdict = ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused);
            analyzer.record_attributed_dependences(
                crate::analyzer::ReadLedger::mark_refused_dependences,
                1,
            );
            analyzer.join_reuse_verdict(verdict);
        }
        (Err(value), walk_admissible)
    } else {
        (Ok(value), true)
    }
}

/// Capture the value and all stable failure evidence as one retained entry.
#[doc(hidden)]
pub fn replayable_query_cache_value<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> T,
) -> Result<ReplayableQueryCacheValue<T>, ReplayableQueryCacheValue<T>> {
    let _fill = crate::analyzer::AnalyzerQueryScope::for_retained_fill(analyzer);
    capture_replayable_query_cache_value(analyzer, || replayable_query_cache_fill(analyzer, build))
}

/// Capture a complete-only cache value in the caller's request domain.
/// The receipt preserves the fill's reads without changing request-local memo
/// ownership while computing the answer.
#[doc(hidden)]
pub fn complete_replayable_query_cache_value<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> T,
) -> Result<ReplayableQueryCacheValue<T>, ReplayableQueryCacheValue<T>> {
    complete_replayable_query_cache_value_labeled(analyzer, "unlabeled", || "-".to_owned(), build)
}

/// Complete-only cache value with a profiling label for oversized receipts.
#[doc(hidden)]
pub fn complete_replayable_query_cache_value_labeled<T>(
    analyzer: &dyn IAnalyzer,
    producer: &str,
    subject: impl FnOnce() -> String,
    build: impl FnOnce() -> T,
) -> Result<ReplayableQueryCacheValue<T>, ReplayableQueryCacheValue<T>> {
    capture_replayable_query_cache_value_labeled(analyzer, producer, subject, || {
        complete_query_cache_fill(analyzer, build)
    })
}

pub(crate) fn capture_replayable_query_cache_value<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> Result<T, T>,
) -> Result<ReplayableQueryCacheValue<T>, ReplayableQueryCacheValue<T>> {
    capture_replayable_query_cache_value_labeled(analyzer, "unlabeled", || "-".to_owned(), build)
}

fn capture_replayable_query_cache_value_labeled<T>(
    analyzer: &dyn IAnalyzer,
    producer: &str,
    subject: impl FnOnce() -> String,
    build: impl FnOnce() -> Result<T, T>,
) -> Result<ReplayableQueryCacheValue<T>, ReplayableQueryCacheValue<T>> {
    let (attempt, receipt) = capture_query_cache_build(analyzer, build);
    let admitted = attempt.is_ok()
        && !receipt.has_execution_dependences()
        && replayable_receipt_admitted_labeled(&receipt, producer, subject);
    let value = attempt.unwrap_or_else(std::convert::identity);
    let receipt = Arc::new(receipt);
    let entry = |value| ReplayableQueryCacheValue {
        value,
        receipt: Arc::clone(&receipt),
    };
    if admitted {
        Ok(entry(value))
    } else {
        Err(entry(value))
    }
}

/// Preserve the complete-only answer while retaining a stable failed outcome.
#[doc(hidden)]
pub fn replayable_optional_query_cache_value<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> Option<T>,
) -> Result<ReplayableQueryCacheValue<Option<T>>, ReplayableQueryCacheValue<Option<T>>> {
    let complete_outcome = |mut entry: ReplayableQueryCacheValue<Option<T>>| {
        if !entry.receipt.is_complete() {
            entry.value = None;
        }
        entry
    };
    match replayable_query_cache_value(analyzer, build) {
        // A refusal must record why. A None with a clean receipt is a producer
        // that refused without a reason; never retain it, so a release build
        // fails closed where the debug build reports the producer.
        Ok(entry) if entry.value.is_none() && entry.receipt.is_complete() => {
            debug_assert!(
                false,
                "optional memo fill returned None without incomplete evidence"
            );
            Err(entry)
        }
        Ok(entry) => Ok(complete_outcome(entry)),
        Err(entry) => Err(complete_outcome(entry)),
    }
}

/// Whole-workspace projections use a 64 MiB per-region byte ceiling within the
/// owner's `RetentionBudget`: bound both the answer and its complete
/// invalidation evidence.
pub const REPLAYABLE_QUERY_CACHE_BYTES: u64 = 64 * 1024 * 1024;

#[doc(hidden)]
pub struct ReplayableQueryCache<K, T> {
    budget: RetentionBudget,
    region: BudgetRegion<BudgetedKey<K>, SharedAllocation<Accounted<ReplayableQueryCacheValue<T>>>>,
    weigh_key: Arc<dyn Fn(&K) -> usize + Send + Sync>,
    weigh_value: Arc<dyn Fn(&T) -> usize + Send + Sync>,
}

impl<K, T> Clone for ReplayableQueryCache<K, T> {
    fn clone(&self) -> Self {
        Self {
            budget: self.budget.clone(),
            region: self.region.clone(),
            weigh_key: Arc::clone(&self.weigh_key),
            weigh_value: Arc::clone(&self.weigh_value),
        }
    }
}

impl<K, T> std::fmt::Debug for ReplayableQueryCache<K, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayableQueryCache")
            .field("budget_owner_id", &self.budget.owner_id())
            .finish()
    }
}

impl<K, T> ReplayableQueryCache<K, T>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    pub fn get(&self, key: &K) -> Option<Arc<Accounted<ReplayableQueryCacheValue<T>>>> {
        let lookup = BudgetedKey::lookup(key.clone());
        self.region
            .get(&lookup)
            .or_else(|| self.region.revive(&lookup))
            .map(|hit| Arc::clone(hit.arc()))
    }

    pub fn run_pending_tasks(&self) {
        self.budget.run_pending_tasks();
    }

    pub fn insert(
        &self,
        key: K,
        entry: ReplayableQueryCacheValue<T>,
    ) -> Arc<Accounted<ReplayableQueryCacheValue<T>>> {
        let payload_bytes = budgeted_accounted_bytes::<ReplayableQueryCacheValue<T>>(
            entry
                .allocated_receipt_bytes()
                .saturating_add(2 * std::mem::size_of::<usize>())
                .saturating_add((self.weigh_value)(&entry.value)),
        );
        let accounted = Arc::new(Accounted::charged_with_bytes(
            &self.budget,
            entry,
            payload_bytes,
        ));
        if accounted.allocation_charge().is_charged() {
            let key_bytes = (self.weigh_key)(&key);
            drop(self.region.insert_shared(
                BudgetedKey::new(key, key_bytes),
                SharedAllocation::new(Arc::clone(&accounted)),
            ));
        }
        accounted
    }

    pub fn invalidate_all(&self) {
        self.region.invalidate_all();
    }

    pub fn region(
        &self,
    ) -> &BudgetRegion<BudgetedKey<K>, SharedAllocation<Accounted<ReplayableQueryCacheValue<T>>>>
    {
        &self.region
    }
}

#[doc(hidden)]
pub fn build_replayable_query_cache<K, T>(
    budget: &RetentionBudget,
    name: &'static str,
    weigh: impl Fn(&T) -> usize + Send + Sync + 'static,
) -> ReplayableQueryCache<K, T>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    build_replayable_query_cache_with_cap(
        budget,
        name,
        REPLAYABLE_QUERY_CACHE_BYTES,
        |_| std::mem::size_of::<K>(),
        weigh,
    )
}

#[doc(hidden)]
pub fn build_replayable_query_cache_with_cap<K, T>(
    budget: &RetentionBudget,
    name: &'static str,
    byte_cap: u64,
    weigh_key: impl Fn(&K) -> usize + Send + Sync + 'static,
    weigh_value: impl Fn(&T) -> usize + Send + Sync + 'static,
) -> ReplayableQueryCache<K, T>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    ReplayableQueryCache {
        budget: budget.clone(),
        region: budget.region_with_byte_cap(name, byte_cap),
        weigh_key: Arc::new(weigh_key),
        weigh_value: Arc::new(weigh_value),
    }
}

/// Deadline-sensitive readers never wait behind another request's build.
/// A duplicate cold build is preferable to inheriting another reader's stop.
#[doc(hidden)]
pub fn read_replayable_query_cache<K, T>(
    cache: &ReplayableQueryCache<K, T>,
    key: &K,
    build: impl FnOnce() -> Result<ReplayableQueryCacheValue<T>, ReplayableQueryCacheValue<T>>,
) -> Arc<Accounted<ReplayableQueryCacheValue<T>>>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    if let Some(entry) = cache.get(key) {
        return entry;
    }
    match build() {
        Ok(entry) => cache.insert(key.clone(), entry),
        Err(entry) => Arc::new(Accounted::uncharged(entry)),
    }
}

#[doc(hidden)]
pub type ReplayableDescendantMemo = ReplayableQueryCache<
    brokk_bifrost_core::analyzer::capabilities::DescendantIndexVariant,
    Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>,
>;

/// A descendant memo keyed by `K`: the index variant, or a language's richer
/// key such as the variant and the model view.
#[doc(hidden)]
pub fn new_replayable_descendant_memo<K>(
    budget: &RetentionBudget,
    name: &'static str,
) -> ReplayableQueryCache<
    K,
    Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>,
>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
{
    build_replayable_query_cache(
        budget,
        name,
        |value: &Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>| {
            value
                .as_ref()
                .map_or(0, |index| index.estimated_retained_bytes())
        },
    )
}

/// Fill an optional descendant index, recording a scope cancellation inside the
/// fill.
///
/// Descendant builders poll the scope's own token, which need not be the
/// analyzer's active cancellation, and return None when it fires without
/// recording a reason. Recording it here gives the receipt an
/// execution-dependent cause, so the refusal is never retained.
#[doc(hidden)]
pub fn replayable_descendant_fill<T>(
    analyzer: &dyn IAnalyzer,
    scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    build: impl FnOnce() -> Option<T>,
) -> Result<ReplayableQueryCacheValue<Option<T>>, ReplayableQueryCacheValue<Option<T>>> {
    let generation = analyzer.project().analysis_generation();
    let result = replayable_query_cache_value(analyzer, || {
        let value = build();
        if scope.cancellation().is_cancelled() {
            analyzer.record_query_incomplete(
                crate::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
            );
        }
        value
    });
    let (mut entry, admitted) = match result {
        Ok(entry) => (entry, true),
        Err(entry) => (entry, false),
    };
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    // Every consumer, including JS/TS's direct receipt replay, must reject
    // invalidated products. A per-class Provider/Budget stop can keep its
    // proven edges, but a failed store read or whole-snapshot change cannot.
    let invalid = analyzer.project().analysis_generation() != generation
        || scope.cancellation().is_cancelled()
        || entry.receipt.store_failed()
        || entry.receipt.reasons.iter().any(|reason| {
            matches!(
                reason.execution_cause(),
                Some(DerivationExecutionCause::Snapshot | DerivationExecutionCause::Cancelled)
            )
        });
    if invalid {
        entry.value = None;
    } else if entry.value.is_none() && entry.receipt.is_complete() {
        debug_assert!(
            false,
            "descendant memo fill returned None without incomplete evidence"
        );
        return Err(entry);
    }
    if admitted && !invalid {
        Ok(entry)
    } else {
        Err(entry)
    }
}

/// Read a descendant memo, replaying stable refused-fill causes and receipts.
#[doc(hidden)]
pub fn complete_descendant_query(
    analyzer: &dyn IAnalyzer,
    scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    code_unit: &brokk_bifrost_core::analyzer::CodeUnit,
    memo: &ReplayableDescendantMemo,
    build: impl Fn() -> Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>,
    record_complete: impl FnOnce(&crate::hash::HashSet<brokk_bifrost_core::analyzer::CodeUnit>),
) -> Result<
    brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer,
    brokk_bifrost_core::analyzer::capabilities::Cancelled,
> {
    complete_covered_descendant_query(
        analyzer,
        scope,
        code_unit,
        memo,
        scope.variant(),
        build,
        record_complete,
        None::<
            fn(
                &brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex,
            ) -> Option<crate::analyzer::ReadKey>,
        >,
    )
}

/// Read a descendant memo whose complete fill may be retained under one
/// covering read instead of its own receipt (#14951, #19593).
///
/// A hit replays the retained receipt; a cold fill records live and is never
/// replayed a second time by this function, so the filling request keeps
/// exactly one recording of its reads. A complete fill whose receipt is over
/// `MAX_REPLAYABLE_RECEIPT_BYTES` and refused for nothing else is retained
/// with `cover`'s read in place of that receipt, so later requests reuse it
/// instead of rebuilding the index. `cover` must name a fact whose answer
/// digest is taken over the whole value: a consumer that replays the read is
/// verified by recomputing that fact. `cover` returns `None` when it stops
/// early, for example on the scope's cancellation; the fill is then not
/// retained. A caller without a cover passes `None`. Every other refusal --
/// an incomplete, unattributed, budgeted, request-pinned or cancelled fill,
/// or a generation change while covering -- stays uncharged and unretained.
#[doc(hidden)]
pub fn read_covered_descendant_cache<K, T>(
    analyzer: &dyn IAnalyzer,
    scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    cache: &ReplayableQueryCache<K, Option<T>>,
    key: &K,
    build: impl FnOnce() -> Option<T>,
    cover: Option<impl FnOnce(&T) -> Option<crate::analyzer::ReadKey>>,
) -> Arc<Accounted<ReplayableQueryCacheValue<Option<T>>>>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    if let Some(entry) = cache.get(key) {
        entry.receipt.replay();
        return entry;
    }
    let generation = analyzer.project().analysis_generation();
    match replayable_descendant_fill(analyzer, scope, build) {
        Ok(entry) => cache.insert(key.clone(), entry),
        Err(mut entry) => {
            // This request already recorded the full receipt while it built;
            // later hits replay only the covering read. The covering receipt
            // is complete exactly when the full one is, so this request
            // answers from the retained entry. Callers without a cover skip
            // the receipt sizing.
            let cover = cover.filter(|_| {
                !scope.cancellation().is_cancelled() && entry.receipt.refused_only_by_receipt_size()
            });
            let covered = cover.is_some();
            let read = cover.and_then(|cover| entry.value.as_ref().and_then(cover));
            // Revalidate as the fill did: a generation change or a
            // cancellation of the scope or of the enclosing request during
            // the cover invalidates the index, which is then neither retained
            // nor served.
            let request_cancelled = analyzer
                .active_query_cancellation()
                .is_some_and(|cancellation| cancellation.is_cancelled());
            let valid = analyzer.project().analysis_generation() == generation
                && !scope.cancellation().is_cancelled()
                && !request_cancelled;
            if covered && !valid {
                // The scope's own cancellation is reported by the caller. The
                // enclosing request's keeps its typed cause even when the
                // scope (a whole-workspace query) cannot be cancelled.
                if request_cancelled {
                    analyzer.record_query_incomplete(
                        crate::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                    );
                }
                entry.value = None;
            }
            match read.filter(|_| valid) {
                Some(read) => cache.insert(
                    key.clone(),
                    ReplayableQueryCacheValue {
                        receipt: Arc::new(entry.receipt.covering(read)),
                        value: entry.value,
                    },
                ),
                None => Arc::new(Accounted::uncharged(entry)),
            }
        }
    }
}

/// [`complete_descendant_query`] for a language whose whole-workspace index is
/// certified by one workspace fact. A complete whole-workspace fill whose
/// receipt is over the replay cap is retained with `cover`'s read in place of
/// its receipt, so later requests reuse it instead of rebuilding the index for
/// each class (#14951). `cover` must name a fact whose answer digest is taken
/// over the whole index: a consumer that replays the read is verified by
/// recomputing that fact. A provider without a cover passes `None`. `cover`
/// returns `None` when it stops early, for
/// example on the scope's cancellation; the fill is then not retained. Only
/// the whole-workspace variant is covered here; a
/// filtered answer also depends on the caller's file predicate, which no
/// such digest covers. A language whose filtered variant has its own named
/// whole-workspace fact calls [`read_covered_descendant_cache`] directly
/// (#19593).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn complete_covered_descendant_query<K>(
    analyzer: &dyn IAnalyzer,
    scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    code_unit: &brokk_bifrost_core::analyzer::CodeUnit,
    memo: &ReplayableQueryCache<
        K,
        Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>,
    >,
    key: K,
    build: impl Fn() -> Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>,
    record_complete: impl FnOnce(&crate::hash::HashSet<brokk_bifrost_core::analyzer::CodeUnit>),
    cover: Option<
        impl FnOnce(
            &brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex,
        ) -> Option<crate::analyzer::ReadKey>,
    >,
) -> Result<
    brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer,
    brokk_bifrost_core::analyzer::capabilities::Cancelled,
>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
{
    use brokk_bifrost_core::analyzer::capabilities::{
        Cancelled, HierarchyAnswer, HierarchyOpenReason,
    };
    let answer = if scope.cancellation().is_cancelled() {
        None
    } else {
        // The whole-workspace guard stays with this entry point: a provider
        // that reaches the helper directly certifies its own filtered variant
        // with that variant's own fact.
        let cover = cover.filter(|_| {
            scope.variant()
                == brokk_bifrost_core::analyzer::capabilities::DescendantIndexVariant::WholeWorkspace
        });
        let entry = read_covered_descendant_cache(analyzer, scope, memo, &key, build, cover);
        // The receipt decides retention, not availability. A stopped class
        // contributes positive edges and an unbounded open candidate (#12288).
        // Operational fills serve this request and are never inserted above.
        entry.value.as_ref().and_then(|index| {
            let answer = index.answer(code_unit);
            (entry.receipt.is_complete()
                || !index.open_candidates().is_empty()
                || (index.has_open_candidates() && !answer.is_complete()))
            .then_some(answer)
        })
    };
    if scope.cancellation().is_cancelled() {
        analyzer
            .record_query_incomplete(crate::analyzer::i_analyzer::QueryReadIncomplete::Cancelled);
        analyzer.record_unattributed_read();
        return Err(Cancelled);
    }
    match answer {
        Some(answer) if answer.is_complete() => {
            record_complete(&answer.edges.iter().cloned().collect());
            Ok(answer)
        }
        // Definite edges stand and the answer carries its open candidates, so
        // the query is not marked incomplete here: the next lookup of a
        // transitive walk must still read its definite row. Consumers that
        // cannot use an open answer record the failure themselves. The
        // unattributed read keeps the unit from being retained as bounded.
        Some(answer) => {
            analyzer.record_unattributed_read();
            Ok(answer)
        }
        None => {
            crate::analyzer::record_descendant_query_failure(analyzer);
            Ok(HierarchyAnswer {
                open: vec![HierarchyOpenReason::DescendantIndexUnavailable],
                ..HierarchyAnswer::complete(Vec::new())
            })
        }
    }
}

/// A scoped complete-only fill for accessors that compute before publishing.
/// Its private ledger observes worker marks without losing enclosing reads.
#[doc(hidden)]
pub struct QueryCacheFill<'a> {
    analyzer: &'a dyn IAnalyzer,
    generation_before: u64,
    scope: Option<crate::analyzer::AnalyzerQueryScope<'a>>,
    enclosing: Option<Arc<crate::analyzer::ReadLedger>>,
    reads: Arc<crate::analyzer::ReadLedger>,
}

impl<'a> QueryCacheFill<'a> {
    pub fn new(analyzer: &'a dyn IAnalyzer) -> Self {
        let reads = Arc::new(crate::analyzer::ReadLedger::new());
        let enclosing = analyzer.current_thread_read_ledger();
        let scope = match &enclosing {
            Some(enclosing) => crate::analyzer::AnalyzerQueryScope::with_nested_read_ledger(
                analyzer,
                Arc::clone(&reads),
                Arc::clone(enclosing),
            ),
            None => {
                crate::analyzer::AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&reads))
            }
        };
        Self {
            analyzer,
            generation_before: analyzer.project().analysis_generation(),
            scope: Some(scope),
            enclosing,
            reads,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.is_operationally_complete() && !self.reads.reuse_refused()
    }

    // Shared side-effect-free basis for both call-local predicates.
    fn read_status(&self) -> (bool, bool, Result<(), crate::analyzer::QueryReadIncomplete>) {
        let snapshot_changed =
            self.analyzer.project().analysis_generation() != self.generation_before;
        let cancelled = self
            .analyzer
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled());
        let completion = self
            .scope
            .as_ref()
            .expect("fill scope stays open until drop")
            .read_completion();
        (snapshot_changed, cancelled, completion)
    }

    /// Whether a replayable receipt can be attributed to this call.
    /// Deterministic content gaps may still produce replayable answers.
    pub fn is_replay_deterministic(&self) -> bool {
        let (changed, cancelled, completion) = self.read_status();
        !changed
            && !cancelled
            && self.reads.execution_dependences() == 0
            && !completion
                .as_ref()
                .is_err_and(|reason| reason.is_execution_dependent())
    }

    /// Whether this call observed no operational or content gap.
    pub fn is_read_complete(&self) -> bool {
        let (changed, cancelled, completion) = self.read_status();
        !changed && !cancelled && completion.is_ok() && self.reads.execution_dependences() == 0
    }

    /// Complete apart from a reuse refusal: no cancellation, generation
    /// change, execution dependence or content gap stopped the fill. A pure
    /// refusal denies shared reuse but leaves the answer exact (#12820).
    pub fn is_operationally_complete(&self) -> bool {
        let (snapshot_changed, cancelled, completion) = self.read_status();
        if snapshot_changed || cancelled {
            crate::analyzer::i_analyzer::join_execution_dependence(self.analyzer);
        }
        if completion
            .as_ref()
            .is_err_and(|reason| !reason.is_execution_dependent())
        {
            // No completed cache fact licenses this best-effort answer for a
            // policy unit. Refuse the consumer without classifying a stable
            // content gap as transient execution state.
            self.analyzer.record_unattributed_read();
        }
        completion.is_ok()
            && !snapshot_changed
            && !cancelled
            && retention_channels_admitted(self.reads.channels())
    }
}

impl Drop for QueryCacheFill<'_> {
    fn drop(&mut self) {
        drop(self.scope.take());
        if let Some(enclosing) = &self.enclosing {
            crate::analyzer::i_analyzer::forward_captured_query_reads(enclosing, &self.reads);
        }
    }
}

/// Moka's fallible single flight, answering each caller only for its own
/// execution. Moka hands the initializer's `Arc<E>` to every joined waiter and
/// retains no error. A `Content` failure is a function of the inputs and is
/// shared. After an execution-dependent failure, a caller that still owns its
/// unused initializer was a waiter: it runs that initializer once for itself
/// and publishes a success through the same cache. There is no retry around
/// Moka. Every fallible direct Moka build goes through this one gate
/// (#11997, #12058).
#[doc(hidden)]
pub fn caller_isolated_moka<K, V, E>(
    cache: &moka::sync::Cache<K, V>,
    key: &K,
    build: impl FnOnce() -> Result<V, E>,
) -> Result<V, Arc<E>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
    E: CarriesReuseVerdict + Send + Sync + 'static,
{
    // Owning the still-unused FnOnce proves this caller was a waiter.
    let mut build = Some(build);
    let result = cache.try_get_with_by_ref(key, || {
        build
            .take()
            .expect("Moka runs this initializer at most once")()
    });
    match result {
        Ok(value) => Ok(value),
        Err(failure) => {
            let Some(build) = build.take() else {
                return Err(failure);
            };
            if crate::analyzer::pool_memo::shareable_wave_result::<(), _>(Err(Arc::clone(&failure)))
                .is_ok()
            {
                return Err(failure);
            }
            // The same cache admission that guards Moka's ordinary success
            // path also guards this caller's own value.
            build()
                .inspect(|value| cache.insert(key.clone(), value.clone()))
                .map_err(Arc::new)
        }
    }
}

/// Share a fallible Moka build together with its typed read receipt through
/// [`caller_isolated_moka`]. A failure's receipt is replayed with it. The
/// builder decides admission (normally through complete_query_cache_fill), so
/// success and failure may have different payload types, including weighted
/// replay entries.
#[doc(hidden)]
pub fn query_cache_moka<K, V, E>(
    analyzer: &dyn IAnalyzer,
    cache: &moka::sync::Cache<K, V>,
    key: &K,
    build: impl FnOnce() -> Result<V, E>,
) -> Result<V, Arc<E>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
    E: Send + Sync + 'static,
{
    let built_here = std::cell::Cell::new(false);
    caller_isolated_moka(cache, key, || {
        built_here.set(true);
        let (attempt, receipt) = capture_query_cache_build(analyzer, build);
        match attempt {
            Ok(value) if retention_channels_admitted(receipt.channels) => Ok(value),
            result => Err(FailedQueryCacheBuild {
                value: Arc::new(result.map_err(Arc::new)),
                receipt,
            }),
        }
    })
    .or_else(|failure| {
        if !built_here.get() {
            failure.receipt.replay();
        }
        match failure.value.as_ref() {
            Ok(value) => Ok(value.clone()),
            Err(error) => Err(Arc::clone(error)),
        }
    })
}

impl<T> CandidateState<T> {
    #[doc(hidden)]
    pub fn unavailable(reason: &'static str) -> Self {
        Self {
            rows: Vec::new(),
            complete: false,
            reason: Some(reason),
        }
    }
}

#[doc(hidden)]
pub fn visibility_from_modifier_text(text: &str) -> Visibility {
    match text.trim() {
        "private" => Visibility::Private,
        "protected" => Visibility::Protected,
        _ => Visibility::Public,
    }
}

/// Find the value whose canonical label matches `label`.
pub fn find_by_label<T: Copy>(
    values: impl IntoIterator<Item = T>,
    label: &str,
    label_for: impl Fn(T) -> &'static str,
) -> Option<T> {
    values.into_iter().find(|value| label_for(*value) == label)
}

#[doc(hidden)]
pub fn reuse_cached_expression_value<K, Q, V, N>(
    values: &HashMap<K, V>,
    expression_values: &mut HashMap<N, V>,
    key: &Q,
    expression: N,
) -> Option<V>
where
    K: std::borrow::Borrow<Q> + Eq + std::hash::Hash,
    Q: Eq + std::hash::Hash + ?Sized,
    V: Copy,
    N: Eq + std::hash::Hash,
{
    let value = values.get(key).copied()?;
    expression_values.insert(expression, value);
    Some(value)
}

/// Count serialized JSON bytes without allocating the encoded document.
pub fn serialized_json_len(value: &impl serde::Serialize) -> usize {
    struct ByteCounter(usize);

    impl std::io::Write for ByteCounter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("serialized byte count overflow"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter as &mut dyn std::io::Write, value)
        .map_or(usize::MAX, |()| counter.0)
}

#[doc(hidden)]
pub fn declaration_container_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let name = node.child_by_field_name("name")?;
    let text = try_node_source_text(name, source)?;
    (!text.is_empty()).then(|| Box::from(text))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn project_file_for_test(root: &Path, rel_path: &str) -> ProjectFile {
    ProjectFile::new(root.to_path_buf(), rel_path)
}

#[doc(hidden)]
pub fn workspace_files_matching_language(
    project: &dyn Project,
    includes_language: impl Fn(Language) -> bool,
) -> Vec<ProjectFile> {
    let Ok(files) = project.all_files_shared() else {
        return Vec::new();
    };
    files
        .iter()
        .filter(|file| includes_language(language_for_file(file)))
        .cloned()
        .collect()
}

#[doc(hidden)]
pub fn integer_literal_value(source: &str, node: Node<'_>) -> Option<i64> {
    integer_literal_value_with_kind(source, node, "integer_literal")
}

#[doc(hidden)]
pub fn integer_literal_value_with_kind(source: &str, node: Node<'_>, kind: &str) -> Option<i64> {
    (node.kind() == kind)
        .then(|| try_node_source_text(node, source))
        .flatten()
        .and_then(|text| text.parse().ok())
}

#[doc(hidden)]
pub fn local_value_for_declaration(
    mut bindings: impl Iterator<Item = (usize, crate::analyzer::semantic::ValueId)>,
    declaration_start: usize,
) -> Option<crate::analyzer::semantic::ValueId> {
    bindings.find_map(|(start, value)| (start == declaration_start).then_some(value))
}

#[doc(hidden)]
pub fn visible_local_binding<T, Key: Ord>(
    bindings: &[T],
    byte: usize,
    bounds: impl Fn(&T) -> (usize, usize, usize),
    key: impl Fn(&T, (usize, usize, usize)) -> Key,
) -> Option<&T> {
    bindings
        .iter()
        .filter(|binding| {
            let (visible_from, scope_start, scope_end) = bounds(binding);
            visible_from <= byte && scope_start <= byte && byte < scope_end
        })
        .min_by_key(|binding| {
            let binding: &T = binding;
            key(binding, bounds(binding))
        })
}

#[doc(hidden)]
pub fn non_synthetic_children(children: Vec<CodeUnit>) -> Vec<CodeUnit> {
    children
        .into_iter()
        .filter(|child| !child.is_synthetic())
        .collect()
}

#[doc(hidden)]
pub fn non_synthetic_summary_projection(
    projection: Arc<SummaryFileProjection>,
) -> Arc<SummaryFileProjection> {
    let mut projection = (*projection).clone();
    for children in projection.children.values_mut() {
        children.retain(|child| !child.is_synthetic());
    }
    Arc::new(projection)
}

#[doc(hidden)]
pub fn should_persist_code_unit(code_unit: &CodeUnit) -> bool {
    !code_unit.is_file_scope() && !code_unit.is_module()
}

#[doc(hidden)]
pub fn dependency_pack_warning(
    code: &str,
    relative_location: &Path,
    message: String,
) -> crate::analyzer::semantic_model::DependencyPackDiagnostic {
    crate::analyzer::semantic_model::DependencyPackDiagnostic::new(
        crate::analyzer::semantic_model::DependencyPackDiagnosticFields {
            severity: crate::analyzer::semantic_model::DependencyPackDiagnosticSeverity::Warning,
            code: code.to_owned(),
            dependency_id: None,
            // The diagnostic names the workspace file that refused, not the
            // host checkout that happens to hold it. Render the caller's
            // workspace-relative path with slash separators so the same
            // workspace produces the same prose on every host.
            location: Some(
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(relative_location),
            ),
            message,
        },
    )
}

#[doc(hidden)]
pub fn exact_span(span: crate::analyzer::semantic::SourceSpan, node: Node<'_>) -> bool {
    node.start_byte() == span.start_byte() as usize && node.end_byte() == span.end_byte() as usize
}

pub(crate) const fn same_byte_range(left: Range, right: Range) -> bool {
    left.start_byte == right.start_byte && left.end_byte == right.end_byte
}

#[doc(hidden)]
pub fn is_comment_kind(kind: &str) -> bool {
    brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(kind)
}

#[doc(hidden)]
pub fn display_symbol_name(language: Language, symbol: &str) -> String {
    crate::analyzer::languages::language_knowledge(language).map_or_else(
        || symbol.to_string(),
        |support| support.display_symbol_name(symbol),
    )
}

/// The undecorated spelling of a structured name: [`display_symbol_name`] for
/// a caller that holds the declaration rather than a typed string.
///
/// A language that answers [`LanguageKnowledge::undecorated_fq_name`] answers
/// here from segment kinds, so a `$` or `.` inside a segment's own text
/// survives; the rest fall back to the string reading, which is unchanged.
///
/// [`LanguageKnowledge::undecorated_fq_name`]: brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge::undecorated_fq_name
fn undecorated_fq_name(language: Language, fq: &FqName) -> Option<FqName> {
    crate::analyzer::languages::language_knowledge(language)
        .and_then(|support| support.undecorated_fq_name(fq))
}

fn display_fq_name(language: Language, fq: &FqName, rendered: &str) -> String {
    match undecorated_fq_name(language, fq) {
        Some(undecorated) => {
            undecorated.display_native(language, crate::analyzer::fq_name::segment_interner())
        }
        None => display_symbol_name(language, rendered),
    }
}

/// The qualified spelling a result prints for `target`: its display name when
/// that name still addresses `target` alone, otherwise its indexed name.
///
/// Display normalization exists to hide index decoration nobody writes in
/// source (Scala's companion `$`, C#'s generic arity and nested-owner `$`,
/// TypeScript's `$static` marker). A printed selector is a promise
/// (#1056/#1057), so the undecorated spelling may only be printed when it
/// addresses this declaration and no other. Three shapes break that promise,
/// and each was a fuzz finding:
///
/// * Another declaration owns the undecorated spelling as its own indexed
///   name. Monocle's `object GenLens` declares `apply`, stored `GenLens$.apply`
///   and undecorating to `GenLens.apply`, which is `class GenLens`'s own
///   `apply`; exact-fq resolution answers there, so the object's half of the
///   pair was unreachable (#3302).
/// * Another declaration *with different segment text* would be printed under
///   the same undecorated spelling. A C# nested type and its generic sibling
///   are indexed ``Owner$Name`` and ``Owner$Name`1``: different names, sharing
///   one arity-free display, so the one printed selector resolved ambiguously
///   and addressed neither (#3505). A Scala companion pair is the opposite
///   case -- `CharsetRange$.Atom` and `CharsetRange$.Atom$` carry the *same*
///   segment texts and differ only in the terminal segment's kind, which is
///   one source-written name under two decorations. `distinct_definitions`
///   groups exactly that pair under one selector that answers with both
///   halves (#2451), so a same-text sibling does not contest.
/// * The undecorated spelling addresses nothing at all, because it was derived
///   by re-reading the rendering instead of the structure. That is what
///   [`display_fq_name`] now prevents (#3505).
///
/// Asking those questions of `definitions(display)` keeps the other property
/// too: a decorated declaration whose undecorated spelling is uncontested
/// still prints the idiomatic name.
pub fn display_symbol_for_target(analyzer: &dyn IAnalyzer, target: &CodeUnit) -> String {
    let target = analyzer.canonical_code_unit(target, None);
    addressable_symbol_name(
        analyzer,
        language_for_target(&target),
        target.fq(),
        target.fq_name_str(),
    )
}

/// The one question [`display_symbol_for_target`] asks: does the undecorated
/// spelling of `fq` address `fq` alone?
fn addressable_symbol_name(
    analyzer: &dyn IAnalyzer,
    language: Language,
    fq: &FqName,
    fq_name: &str,
) -> String {
    let display = display_fq_name(language, fq, fq_name);
    if display == fq_name {
        return display;
    }
    // The same lookup `resolve_codeunit_exact` runs, asked of the undecorated
    // spelling. A candidate contests it when it is a different declaration
    // (overloads share one indexed name and are meant to share one selector)
    // and either owns that spelling outright or is a different *name* that
    // would be printed under it too.
    let contested = analyzer.definitions(&display).any(|other| {
        other.fq_name_str() != fq_name
            && (other.fq_name_str() == display
                || (!fq.same_segment_texts(other.fq())
                    && display_fq_name(
                        language_for_target(&other),
                        other.fq(),
                        other.fq_name_str(),
                    ) == display))
    });
    if contested {
        fq_name.to_string()
    } else {
        display
    }
}

/// One batched store read for the questions [`display_symbol_for_target`] is
/// about to ask of each of `targets`.
///
/// The question is per declaration and the analyzer answers one name per
/// call, so rendering a whole file's summary asked for a store round trip
/// apiece: 110 ms on a 64-file http4s `get_summaries`.
/// `IAnalyzer::prefetch_definitions` is the batch form of exactly that read,
/// and the per-name calls then land in the query-scoped memo it fills.
#[doc(hidden)]
pub fn prefetch_display_symbols<'a>(
    analyzer: &dyn IAnalyzer,
    targets: impl IntoIterator<Item = &'a CodeUnit>,
) {
    let names: Vec<String> = targets
        .into_iter()
        .filter_map(|target| {
            let fq_name = target.fq_name_str();
            let display = display_fq_name(language_for_target(target), target.fq(), fq_name);
            (display != fq_name).then_some(display)
        })
        .collect();
    IAnalyzer::prefetch_definitions(analyzer, &names);
}

/// The indexed qualified name of the code unit's enclosing scope (the
/// receiver/declaring type for a method, the outer type for a nested type), or
/// `None` for a top-level declaration.
///
/// Methods are not always lexically nested in their type (Go receivers, Rust `impl`,
/// C++ out-of-line definitions), so consumers can't reliably reconstruct the parent from
/// line spans. The enclosing scope is the declaration's [`FqName`] with its terminal
/// segment dropped, so that is what this renders: the parent is a *structured* prefix of
/// the name, never a cut of the rendered spelling.
///
/// Deriving the parent by scanning the rendered `short_name` right-to-left for a `.` or
/// `$` cannot be made correct, because those characters are also ordinary segment text:
///
/// * `$` inside a terminal identifier is a name, not a join -- a Java method `render$` or
///   `a$b`, a JS `angular.mock.$LogProvider` or `$http` (the same misreading
///   `split_segments_on_dollar` guards against on the query side, #1057). The scan cut at
///   the last `$` and named `com.example.Gadget.render`, or `angular.mock.` with the
///   trailing separator still attached, as the parent.
/// * A trailing `$` can be a segment's own decoration: a Scala companion object renders
///   `Probe$` / `CharsetRange$.Atom$` ([`SegmentKind::Companion`]), and a TypeScript
///   static member is indexed as `create$static` (one `Member` segment, per
///   `visit_ts_method`). Read as a separator, an object named itself as its own parent.
/// * A `.` can be inside one segment: a JS/TS object-literal key such as
///   `"data/web-interface.csv"` is a single recorded segment (#2111).
///
/// Dropping a whole segment answers all of these the same way, with no per-language
/// pre-stripping: a `$` or `.` that belongs to a segment's text travels with that
/// segment. Rendering the remaining prefix natively also makes `parent_symbol` a genuine
/// prefix of the unit's own indexed spelling by construction,
/// because [`FqName::render_native`] joins each pair of segments from their kinds alone.
///
/// A declaration whose parent prefix is exactly its package prefix is top level and has
/// no enclosing scope: a package is not a parent symbol.
///
/// [`FqName`]: brokk_bifrost_core::analyzer::fq_name::FqName
/// [`FqName::render_native`]: brokk_bifrost_core::analyzer::fq_name::FqName::render_native
/// [`SegmentKind::Companion`]: brokk_bifrost_core::analyzer::fq_name::SegmentKind::Companion
pub(crate) fn parent_fq_for_target(target: &CodeUnit) -> Option<FqName> {
    let fq = target.fq();
    // `CodeUnit::from_fq` asserts a non-empty name whose package prefix leaves a
    // non-empty declaration tail, so the parent prefix always exists and is never
    // shorter than the package prefix.
    let parent_len = fq.len() - 1;
    if parent_len == target.package_segment_count() {
        return None;
    }
    Some(fq.prefix(parent_len))
}

/// [`parent_fq_for_target`] rendered in the target's own language.
#[doc(hidden)]
pub fn parent_fq_name_for_target(target: &CodeUnit) -> Option<String> {
    parent_fq_for_target(target).map(|parent| {
        parent.display_native(
            language_for_target(target),
            crate::analyzer::fq_name::segment_interner(),
        )
    })
}

/// The enclosing scope of [`parent_fq_for_target`], spelled the way
/// [`display_symbol_for_target`] spells the unit itself, so that a printed
/// `parent_symbol` addresses the owner it names.
#[doc(hidden)]
pub fn display_parent_symbol_for_target(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
) -> Option<String> {
    let target = analyzer.canonical_code_unit(target, None);
    let language = language_for_target(&target);
    let parent = parent_fq_for_target(&target)?;
    let parent_fq_name =
        parent.display_native(language, crate::analyzer::fq_name::segment_interner());
    Some(addressable_symbol_name(
        analyzer,
        language,
        &parent,
        &parent_fq_name,
    ))
}

/// The user-facing terminal name of `target`: its recorded terminal segment,
/// respelled the way its language displays a name.
///
/// The terminal boundary is read from the `CodeUnit`'s [`FqName`], never
/// re-derived by splitting the rendered short name on `.`. A terminal segment
/// may legitimately contain a dot or a slash -- a JS/TS object-literal key such
/// as `"data/web-interface.csv"` is one recorded `Member` segment -- and the
/// re-split named such a declaration `csv`, a name that addresses nothing:
/// outlines, document symbols, completion labels and the selector an agent
/// copies from them all pointed at a segment fragment (#2111).
///
/// The undecorated spelling comes from the same structured normalization
/// [`display_symbol_for_target`] uses, read back as the terminal segment's own
/// span. Stripping decoration off the rendered `identifier()` instead cannot
/// tell a Scala object's own trailing `$` from the renderer's (#3505).
///
/// [`FqName`]: brokk_bifrost_core::analyzer::fq_name::FqName
pub fn display_identifier_for_target(target: &CodeUnit) -> String {
    let language = language_for_target(target);
    match undecorated_fq_name(language, target.fq()) {
        Some(undecorated) => {
            let rendered =
                undecorated.render_native(language, crate::analyzer::fq_name::segment_interner());
            rendered.text()[rendered.segment_start(undecorated.len() - 1)..].to_string()
        }
        None => display_symbol_name(language, target.identifier()),
    }
}

pub fn source_identifier_for_target(target: &CodeUnit) -> &str {
    let identifier = target.identifier();
    crate::analyzer::languages::language_knowledge(language_for_target(target))
        .map_or(identifier, |support| support.source_identifier(identifier))
}

/// Whether `identifier` is a spelling a caller can address `target` by: the
/// persisted `identifier`, or the source spelling
/// ([`source_identifier_for_target`]) when the two differ. This is exactly the
/// membership [`decorated_identifier_seeks`] widens the index seek to, so a
/// caller that re-filters seeked rows must use this and not `==` on the raw
/// identifier, or it narrows the seek back to the bug.
pub(crate) fn identifier_addresses_target(target: &CodeUnit, identifier: &str) -> bool {
    target.identifier() == identifier || source_identifier_for_target(target) == identifier
}

/// One key range in the persisted `(lang, identifier)` index.
///
/// `Prefix` is a half-open byte range over the same index, not a scan: see
/// [`decorated_identifier_seeks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdentifierSeek {
    Exact(String),
    /// Every identifier that starts with this string.
    Prefix(String),
}

/// The persisted `identifier` spellings, beyond `source_identifier` itself,
/// whose [`source_identifier_for_target`] is `source_identifier`. The exact
/// inverse of that function, per language.
///
/// Symbol lookup seeks the identifier index by the terminal segment of a query
/// path, and compares the rows it gets back against a declaration's lookup
/// aliases. Those aliases are derived from the *source* spelling: `#1063` made
/// the arity-free `Widget` an alias of the C# generic type indexed as
/// ``Widget`1``, and the `$`-splitting variant makes `create` an alias of the
/// TypeScript static member indexed as `create$static`. So an alias tail is
/// *not* always a spelling of the persisted identifier, and a seek for the
/// source spelling alone cannot see those declarations.
///
/// That matters beyond a missed candidate, because two gates in
/// `symbol_lookup` treat an indexed miss as conclusive rather than fall back to
/// a whole-workspace scan (`#1688`, `#1758`; the scan cost 194.3 s and 443.1 s
/// respectively on the measured workspaces). Both gates rest on exactly the
/// claim this function repairs: that seeking the query's terminal finds every
/// candidate an alias comparison could match.
///
/// The returned keys are a candidate filter, never the answer. A prefix range
/// admits spellings that are not decorations at all (``Widget`x`` is not a
/// generic arity), so the caller must still compare
/// `source_identifier_for_target` on each row -- the same seek-then-verify
/// discipline `sql_search_definitions_by_suffix_pattern` uses.
pub(crate) fn decorated_identifier_seeks(
    language: Language,
    source_identifier: &str,
) -> Vec<IdentifierSeek> {
    if source_identifier.is_empty() {
        return Vec::new();
    }
    match language {
        // A generic type or method carries CLR arity: `Widget`1`, and
        // `Widget``2` for a generic method's own parameters. Arity is a digit
        // run of no fixed length, so the decorated spellings are a prefix
        // range rather than an enumerable set.
        Language::CSharp => vec![IdentifierSeek::Prefix(format!("{source_identifier}`"))],
        Language::TypeScript => vec![IdentifierSeek::Exact(format!("{source_identifier}$static"))],
        // A Scala object is indexed with a trailing `$` that its display form
        // drops (`LabelEquivalenceRelation$`); nobody types the marker, so the
        // source spelling's seek must name the decorated row (#2419).
        Language::Scala => vec![IdentifierSeek::Exact(format!("{source_identifier}$"))],
        _ => Vec::new(),
    }
}

#[doc(hidden)]
pub fn is_valid_rename_identifier(language: Language, name: &str) -> bool {
    brokk_bifrost_core::text_utils::is_bare_identifier(name, language)
        && !is_reserved_identifier(language, name)
}

fn is_reserved_identifier(language: Language, name: &str) -> bool {
    if crate::analyzer::languages::language_knowledge(language)
        .is_some_and(|knowledge| knowledge.reserved_rename_identifier(name))
    {
        return true;
    }
    let Some(parser_language) = super::parser_language_for(language) else {
        return false;
    };
    (0..parser_language.node_kind_count()).any(|id| {
        let Ok(id) = u16::try_from(id) else {
            return false;
        };
        !parser_language.node_kind_is_named(id)
            && parser_language.node_kind_for_id(id) == Some(name)
    })
}

/// One unit of pending skeleton-rendering work.
enum SkeletonWork {
    /// Emit `unit`'s signatures, then enqueue its children.
    Render { unit: CodeUnit, indent: String },
    /// Emit the trailing `[...]` elision marker and/or closing brace that
    /// follow a unit's children.
    Close {
        indent: String,
        child_indent: String,
        elide: bool,
        close_brace: bool,
    },
}

/// Render `code_unit`'s skeleton — its signature, then its children indented
/// beneath it, closing class-like units with `}`.
///
/// `header_only` keeps just the field children and marks the elided remainder
/// with `[...]`.
///
/// Shared by the language analyzers that override `direct_children` (to hide
/// synthetic units) and therefore cannot use the engine's own renderer, which
/// reads `TreeSitterAnalyzer::direct_children` directly. Dispatching through
/// `&dyn IAnalyzer` here means each analyzer's overrides still apply.
///
/// Iterative rather than recursive: declaration nesting is attacker-controlled
/// (a generated or hostile source file can nest types thousands deep), so a
/// recursive walk risks exhausting the native stack.
#[doc(hidden)]
pub fn render_skeleton(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    code_unit: &CodeUnit,
    header_only: bool,
) -> String {
    let mut out = String::new();
    let mut stack = vec![SkeletonWork::Render {
        unit: code_unit.clone(),
        indent: String::new(),
    }];

    while let Some(work) = stack.pop() {
        match work {
            SkeletonWork::Render { unit, indent } => {
                for signature in analyzer.signatures(&unit) {
                    if signature.is_empty() {
                        continue;
                    }
                    for line in signature.lines() {
                        out.push_str(&indent);
                        out.push_str(line);
                        out.push('\n');
                    }
                }

                // Kotlin class skeletons omit separate constructor children;
                // the primary constructor is already in the type header. Use
                // the declared role, not synthetic identity, for presentation.
                let all_children = analyzer
                    .direct_children(&unit)
                    .into_iter()
                    .filter(|child| {
                        language_for_target(child) != Language::Kotlin
                            || !analyzer
                                .signature_metadata(child)
                                .iter()
                                .any(|entry| entry.callable_is_constructor())
                    })
                    .collect::<Vec<_>>();
                let all_child_count = all_children.len();
                let is_class = unit.is_class();
                let children: Vec<CodeUnit> = if header_only {
                    all_children
                        .into_iter()
                        .filter(CodeUnit::is_field)
                        .collect()
                } else {
                    all_children
                };

                if children.is_empty() && !is_class {
                    continue;
                }
                let child_indent = format!("{indent}  ");
                // Pushed before the children so it pops after them. The
                // elision marker compares against the pre-filter child count,
                // so it fires exactly when `header_only` dropped something.
                stack.push(SkeletonWork::Close {
                    indent,
                    child_indent: child_indent.clone(),
                    elide: header_only && all_child_count > children.len(),
                    close_brace: is_class,
                });
                for child in children.into_iter().rev() {
                    stack.push(SkeletonWork::Render {
                        unit: child,
                        indent: child_indent.clone(),
                    });
                }
            }
            SkeletonWork::Close {
                indent,
                child_indent,
                elide,
                close_brace,
            } => {
                if elide {
                    out.push_str(&child_indent);
                    out.push_str("[...]\n");
                }
                if close_brace {
                    out.push_str(&indent);
                    out.push_str("}\n");
                }
            }
        }
    }

    out
}

/// Trim trailing whitespace from rendered skeleton output and omit empty results.
#[doc(hidden)]
pub fn normalize_skeleton(rendered: String) -> Option<String> {
    let trimmed = rendered.trim_end();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[doc(hidden)]
pub fn is_scala_object_like(target: &CodeUnit) -> bool {
    language_for_target(target) == Language::Scala && (target.is_class() || target.is_module()) && {
        // A `.`-joined short_name segment "ending in `$`" is exactly a
        // Scala companion-object segment: Scala's only `$`-spelling is
        // the `Companion` kind's trailing suffix on its own segment text
        // (never a join, and Scala never emits `Nested`), so walking the
        // unit's structured `fq()` for a `Companion` segment reproduces
        // the string check exactly without re-splitting the rendered name.
        let interner = crate::analyzer::fq_name::segment_interner();
        target
            .fq()
            .segments()
            .iter()
            .any(|&id| interner.resolve(id).1 == crate::analyzer::fq_name::SegmentKind::Companion)
    }
}

#[doc(hidden)]
pub fn declaration_header(source: &str) -> &str {
    source.split('{').next().unwrap_or(source)
}

pub use crate::analyzer::resolution::file_paths::{
    is_java_module_descriptor_file, rebase_project_file_to_root,
};

pub use crate::analyzer::store::xml_name::local_xml_name;

/// An index pinned for a request, or borrowed from an already retained value.
#[doc(hidden)]
pub enum IndexOwner<'a, T> {
    Borrowed(&'a T),
    Shared(Arc<T>),
}
impl<'a, T> From<&'a T> for IndexOwner<'a, T> {
    fn from(value: &'a T) -> Self {
        Self::Borrowed(value)
    }
}
impl<T> From<Arc<T>> for IndexOwner<'_, T> {
    fn from(value: Arc<T>) -> Self {
        Self::Shared(value)
    }
}
impl<T> std::ops::Deref for IndexOwner<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        match self {
            Self::Borrowed(value) => value,
            Self::Shared(value) => value,
        }
    }
}

/// Producer codes identify the source of a diagnostic. Only enumerated
/// content/configuration failures are stable; unknown codes, I/O and limits
/// remain transient until their producer supplies a stronger contract.
#[doc(hidden)]
pub fn external_index_incompleteness(
    diagnostic: &crate::analyzer::semantic_model::ProducerDiagnostic,
) -> crate::analyzer::QueryReadIncomplete {
    use crate::analyzer::QueryReadIncomplete;
    // Only this closed vocabulary belongs in the compact summary. Unknown
    // producer codes can contain arbitrary input and remain in the detail.
    let code = match diagnostic.code.as_str() {
        code @ ("artifact.kind"
        | "artifact.role"
        | "artifact.count"
        | "artifact.cancelled"
        | "csharp.metadata.invalid"
        | "csharp.assembly_identity"
        | "csharp.metadata.export_omitted") => code,
        _ => "unrecognized",
    };
    let detail = brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
        format_args!("{}: {}", diagnostic.code, diagnostic.message),
        format_args!(
            "external index input is incomplete; producer_code={code}; detail_kind=ProducerDiagnostic"
        ),
        std::iter::once((&diagnostic.code, &diagnostic.message)),
    )
    .into_string()
    .into_boxed_str();
    match diagnostic.code.as_str() {
        "artifact.kind"
        | "artifact.role"
        | "artifact.count"
        | "csharp.metadata.invalid"
        | "csharp.assembly_identity"
        | "csharp.metadata.export_omitted" => QueryReadIncomplete::ArtifactUnavailable(detail),
        "artifact.cancelled" => QueryReadIncomplete::Cancelled,
        _ => QueryReadIncomplete::SemanticEvidenceUnavailable(detail.into()),
    }
}

#[cfg(test)]
mod tests {
    /// #19593: only a complete fill refused for its receipt size alone may be
    /// retained under a covering read. A cancelled, incomplete or unattributed
    /// fill of the same size stays uncharged and is rebuilt.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19593: an oversized descendant receipt was refused and the index rebuilt per lookup"
    )]
    fn covered_descendant_cache_retains_only_complete_size_refused_fills() {
        use crate::analyzer::semantic::StableDigest;
        use crate::analyzer::{
            AnalyzerQueryScope, FactSubject, IAnalyzer, IndexFamily, Language, LookupKind,
            LookupQuestion, QueryReadIncomplete, ReadKey, TestProject, WorkspaceFactFamily,
            capture_query_reads, workspace::EmptyAnalyzer,
        };
        use brokk_bifrost_core::analyzer::capabilities::{
            DescendantIndexScope, DirectDescendantIndex,
        };
        use std::cell::Cell;
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Rust)));
        let _request = AnalyzerQueryScope::new(&analyzer);
        let padding = ReadKey::Index {
            family: IndexFamily::DefinitionExact,
            key: vec![0; 2 << 20].into(),
        };
        let covering = ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::JsTsDescendants,
                language: Language::Rust,
                subject: FactSubject::Whole,
            },
            StableDigest::sha256(b"the whole index"),
        );
        let empty_index = || {
            DirectDescendantIndex::from_indexed_nodes(Vec::new(), Default::default(), Vec::new())
        };
        // The filling request records its reads live; a retained entry answers
        // from the covering read alone.
        for (name, stop, retained) in [
            ("complete", None, true),
            (
                "incomplete",
                Some(QueryReadIncomplete::BudgetRefusal),
                false,
            ),
            ("unattributed", None, false),
            ("cancelled", None, false),
        ] {
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
            let scope = DescendantIndexScope::whole_workspace(&cancellation);
            let budget = super::RetentionBudget::for_test_capacity(64 * 1024 * 1024);
            let memo = super::new_replayable_descendant_memo(&budget, "test.descendants.covered");
            let builds = Cell::new(0_usize);
            let read = || {
                let (entry, reads) = capture_query_reads(&analyzer, || {
                    super::read_covered_descendant_cache(
                        &analyzer,
                        &scope,
                        &memo,
                        &scope.variant(),
                        || {
                            builds.set(builds.get() + 1);
                            analyzer.record_read(padding.clone());
                            match name {
                                "incomplete" => analyzer.record_query_incomplete(
                                    stop.clone().expect("the incomplete case names a reason"),
                                ),
                                "unattributed" => analyzer.record_unattributed_read(),
                                "cancelled" => cancellation.cancel(),
                                _ => {}
                            }
                            Some(empty_index())
                        },
                        Some(|_: &DirectDescendantIndex| Some(covering.clone())),
                    )
                });
                (entry.value().is_some(), reads)
            };
            let (first_value, first_reads) = read();
            // A scope cancelled during its own fill answers nothing.
            let answered = name != "cancelled";
            assert_eq!(first_value, answered, "{name}: the filling request");
            assert!(
                first_reads.keys().contains(&padding),
                "{name}: the filling request records its reads"
            );
            let (second_value, second_reads) = read();
            assert_eq!(second_value, answered, "{name}: the second request");
            if retained {
                assert_eq!(builds.get(), 1, "{name}: the covered fill was rebuilt");
                assert_eq!(
                    second_reads.keys(),
                    vec![covering.clone()],
                    "{name}: a hit records only the covering read"
                );
            } else {
                assert_eq!(builds.get(), 2, "{name}: the fill must be rebuilt");
                assert!(
                    second_reads.keys().contains(&padding),
                    "{name}: the rebuilt fill records its reads again"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8560: generation changes and cancellation retire walk inventories"
    )]
    fn walk_slot_retires_on_generation_and_cancellation() {
        use crate::analyzer::{
            IAnalyzer, Language, QueryReadIncomplete, SemanticEvidenceUnavailableCause,
            TestProject, workspace::EmptyAnalyzer,
        };
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::cell::Cell;
        use std::sync::{Arc, Mutex};
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Cpp)));
        let slot = Mutex::new(super::ImportWalkSlot::Empty);
        let token = CancellationToken::default();
        let generation = Cell::new(1);
        let calls = Cell::new(0);
        let run = || {
            super::import_walk_value(
                &analyzer,
                &slot,
                &token,
                || generation.get(),
                || {
                    calls.set(calls.get() + 1);
                    analyzer.record_query_incomplete(
                        QueryReadIncomplete::SemanticEvidenceUnavailable(
                            SemanticEvidenceUnavailableCause::CppParseIncomplete("parse".into()),
                        ),
                    );
                    (calls.get(), true)
                },
                |value| *value,
            )
        };
        assert_eq!(run(), Some(1));
        assert_eq!(run(), Some(1));
        generation.set(2);
        assert_eq!(run(), Some(2));
        token.cancel();
        assert_eq!(run(), None);
        assert!(matches!(
            *slot.lock().unwrap(),
            super::ImportWalkSlot::Bypass
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8560: mixed operational stops cannot enter the import walk slot"
    )]
    fn walk_admission_rejects_mixed_reasons() {
        use crate::analyzer::{
            QueryReadIncomplete as Reason, SemanticEvidenceUnavailableCause as Cause,
        };
        let cpp = Reason::SemanticEvidenceUnavailable(Cause::CppParseIncomplete("parse".into()));
        assert!(super::walk_incomplete_reasons(std::slice::from_ref(&cpp)));
        for other in [
            Reason::SemanticEvidenceUnavailable("unexplained".into()),
            Reason::Cancelled,
            Reason::StoreFailure(crate::analyzer::store::StoreError::new("failed")),
        ] {
            assert!(!super::walk_incomplete_reasons(&[cpp.clone(), other]));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18181: execution-dependent warm memo fills must rebuild"
    )]
    fn warm_replaying_insert_helpers_rebuild_dependent_entries() {
        use crate::analyzer::workspace_authority::{ReplayingMemoEntry, memo_attribution};
        use crate::analyzer::{
            AnalyzerQueryScope, IAnalyzer, Language, QueryReadIncomplete, TestProject,
            workspace::EmptyAnalyzer,
        };
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::CSharp)));
        let _request = AnalyzerQueryScope::new(&analyzer);
        let budget = super::RetentionBudget::for_test_capacity(65536);
        let plain = budget.region("test.plain", None);
        let accounted = budget.region("test.accounted", None);
        let self_charged = budget.region("test.self_charged", None);
        for pass in 0..2 {
            assert!(plain.get(&1_u32).is_none());
            let entry = ReplayingMemoEntry::capture(&memo_attribution(&analyzer), || {
                analyzer.record_query_incomplete(QueryReadIncomplete::BudgetRefusal);
                pass
            });
            assert_eq!(
                *super::charge_and_insert_replaying_entry(&budget, &plain, 1, entry).value(),
                pass
            );
            assert!(accounted.get(&1_u32).is_none());
            let entry = ReplayingMemoEntry::capture(&memo_attribution(&analyzer), || {
                analyzer.record_query_incomplete(QueryReadIncomplete::BudgetRefusal);
                Arc::new(super::Accounted::charged_with_bytes(&budget, pass, 4))
            });
            assert_eq!(
                ***super::charge_and_insert_replaying_accounted_entry(
                    &budget, &accounted, 1, entry
                )
                .value(),
                pass
            );
            assert!(self_charged.get(&1_u32).is_none());
            let entry = ReplayingMemoEntry::capture(&memo_attribution(&analyzer), || {
                analyzer.record_query_incomplete(QueryReadIncomplete::BudgetRefusal);
                Arc::new(super::Accounted::charged_with_bytes(&budget, pass, 4))
            });
            assert_eq!(
                ***super::charge_and_insert_replaying_self_charged_entry(
                    &budget,
                    &self_charged,
                    1,
                    entry
                )
                .value(),
                pass
            );
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16931: a stopped cache fill must not become content on a later request"
    )]
    fn stopped_replayable_fill_reexecutes_without_widening_budget() {
        use crate::analyzer::{
            AnalyzerQueryScope, IAnalyzer, Language, QueryReadIncomplete, TestProject,
            workspace::EmptyAnalyzer,
        };
        use brokk_bifrost_core::analyzer::carried_context::{self, EvaluationExecution};
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::CSharp)));
        let cell = super::QueryCacheCell::new();
        let budget = ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
        for _ in 0..2 {
            let _request = AnalyzerQueryScope::new(&analyzer);
            let evaluation = Arc::new(EvaluationExecution::default());
            let _evaluation = evaluation.install();
            let built = std::cell::Cell::new(false);
            let (value, receipt) = super::capture_query_cache_build(&analyzer, || {
                super::replayable_query_cache_cell(&analyzer, &cell, || {
                    built.set(true);
                    carried_context::join_evaluation_verdict(budget);
                    42
                })
            });
            assert_eq!(value, 42);
            assert!(built.get(), "the current request must execute its fill");
            assert_eq!(evaluation.verdict(), budget);
            assert!(receipt.channels.observed_verdicts().any(|v| v == budget));
            assert!(
                !receipt
                    .channels
                    .observed_verdicts()
                    .any(|v| v == ReuseVerdict::ExecutionDependent(ExecutionCause::Other))
            );
        }

        let complete_cell = super::QueryCacheCell::new();
        for _ in 0..2 {
            let _request = AnalyzerQueryScope::new(&analyzer);
            let evaluation = Arc::new(EvaluationExecution::default());
            let _evaluation = evaluation.install();
            let built = std::cell::Cell::new(false);
            let (value, receipt) = super::capture_query_cache_build(&analyzer, || {
                super::complete_query_cache_cell(&analyzer, &complete_cell, || {
                    built.set(true);
                    analyzer.record_query_incomplete(QueryReadIncomplete::BudgetRefusal);
                    43
                })
            });
            assert_eq!(value, 43);
            assert!(built.get(), "the stopped complete fill must re-execute");
            assert_eq!(evaluation.verdict(), budget);
            assert!(receipt.channels.budget_dependences > 0);
            assert_eq!(
                receipt.channels.execution_dependences,
                receipt.channels.budget_dependences
            );
            assert!(receipt.channels.observed_verdicts().any(|v| v == budget));
            assert!(
                !receipt
                    .channels
                    .observed_verdicts()
                    .any(|v| v == ReuseVerdict::ExecutionDependent(ExecutionCause::Other))
            );
        }
        for budgeted in [false, true] {
            for admitted in [false, true] {
                let _request = AnalyzerQueryScope::new(&analyzer);
                let evaluation = Arc::new(EvaluationExecution::default());
                let _evaluation = evaluation.install();
                let retention = super::RetentionBudget::for_test_capacity(8192);
                let cell = if budgeted {
                    super::QueryCacheCell::new_budgeted(&retention, "r2-regression", |_: &u32| 4)
                } else {
                    super::QueryCacheCell::new()
                };
                let (value, receipt) = super::capture_query_cache_build(&analyzer, || {
                    if admitted {
                        super::admitted_query_cache_cell(&analyzer, &cell, || {
                            carried_context::mark_budget_refusal();
                            Ok::<_, ()>(44)
                        })
                        .unwrap()
                    } else {
                        super::complete_query_cache_cell(&analyzer, &cell, || {
                            carried_context::mark_budget_refusal();
                            44
                        })
                    }
                });
                assert_eq!(value, 44);
                assert_eq!(
                    receipt.channels.execution_dependences, 1,
                    "budgeted={budgeted} admitted={admitted}"
                );
                assert_eq!(receipt.channels.budget_dependences, 1);
                assert_eq!(evaluation.verdict(), budget);
            }
        }
        {
            let _request = AnalyzerQueryScope::new(&analyzer);
            let evaluation = Arc::new(EvaluationExecution::default());
            let _evaluation = evaluation.install();
            let memo = crate::analyzer::pool_memo::PoolSafeMemo::new();
            let (value, receipt) = super::capture_query_cache_build(&analyzer, || {
                super::complete_query_cache_pool(
                    &analyzer,
                    &memo,
                    || {
                        carried_context::mark_budget_refusal();
                        45
                    },
                    || panic!("serial duplicate should not run"),
                )
            });
            assert_eq!(*value, 45);
            assert_eq!(receipt.channels.execution_dependences, 1);
            assert_eq!(receipt.channels.budget_dependences, 1);
            assert_eq!(evaluation.verdict(), budget);
        }
    }

    #[test]
    fn replayable_cell_does_not_retain_generation_movement() {
        use crate::analyzer::{
            AnalyzerQueryScope, Language, Project, ProjectFile, TestProject,
            workspace::EmptyAnalyzer,
        };
        use std::{
            collections::BTreeSet,
            io,
            path::Path,
            sync::{
                Arc,
                atomic::{AtomicU64, Ordering},
            },
        };

        struct MovingProject(TestProject, AtomicU64);
        impl Project for MovingProject {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn analysis_generation(&self) -> u64 {
                self.1.load(Ordering::Relaxed)
            }
        }
        let root = tempfile::tempdir().unwrap();
        let project = Arc::new(MovingProject(
            TestProject::new(root.path(), Language::CSharp),
            AtomicU64::new(0),
        ));
        let analyzer = EmptyAnalyzer::new(project.clone());
        let cell = super::QueryCacheCell::new();
        let _request = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            super::replayable_query_cache_cell(&analyzer, &cell, || {
                project.1.fetch_add(1, Ordering::Relaxed);
                1
            }),
            1
        );
        assert!(cell.get().is_none());
        assert_eq!(
            super::replayable_query_cache_cell(&analyzer, &cell, || 2),
            2
        );
        assert_eq!(
            super::replayable_query_cache_cell(&analyzer, &cell, || panic!(
                "stable result retained"
            )),
            2
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16931: cache admission must use the fill verdict, not the parent verdict"
    )]
    fn cache_fill_admission_respects_verdict_and_request_scope() {
        use crate::analyzer::{
            AnalyzerQueryScope, Language, TestProject, workspace::EmptyAnalyzer,
        };
        use brokk_bifrost_core::analyzer::carried_context::{self, EvaluationExecution};
        use brokk_bifrost_core::analyzer::reuse_verdict::{
            CapBinding, ExecutionCause, ReuseVerdict, SelectionEvidence, admit,
        };
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::CSharp)));
        for (verdict, shared, request) in [
            (ReuseVerdict::Content, true, true),
            (
                ReuseVerdict::ExecutionDependent(ExecutionCause::RequestPinned),
                false,
                true,
            ),
            (
                ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap),
                false,
                false,
            ),
            (
                ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
                false,
                false,
            ),
            (
                ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
                false,
                false,
            ),
        ] {
            let _request = AnalyzerQueryScope::new(&analyzer);
            let evaluation = Arc::new(EvaluationExecution::default());
            let _evaluation = evaluation.install();
            let (_, receipt) = super::capture_query_cache_build(&analyzer, || {
                carried_context::join_evaluation_verdict(verdict)
            });
            assert_eq!(
                super::retention_channels_admitted(receipt.channels),
                shared,
                "{verdict:?}"
            );
            assert_eq!(receipt.request_memo_admissible(), request, "{verdict:?}");
        }
        for cause in [ExecutionCause::ConfiguredCap, ExecutionCause::BudgetRefusal] {
            let _request = AnalyzerQueryScope::new(&analyzer);
            let evaluation = Arc::new(EvaluationExecution::default());
            let _evaluation = evaluation.install();
            let verdict = ReuseVerdict::ExecutionDependent(cause);
            let (result, receipt) = super::capture_query_cache_build(&analyzer, || {
                super::replayable_query_cache_fill(&analyzer, || {
                    carried_context::join_evaluation_verdict(verdict);
                    42
                })
            });
            assert_eq!(result, Err(42), "carried-only {cause:?} cannot be retained");
            assert_eq!(evaluation.verdict(), verdict);
            assert!(
                !receipt
                    .channels
                    .observed_verdicts()
                    .any(|v| v == ReuseVerdict::ExecutionDependent(ExecutionCause::Other))
            );
        }
        let cap = ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap);
        assert!(
            admit(
                CapBinding::Unbound,
                (),
                cap,
                ReuseVerdict::Content,
                SelectionEvidence::NotApplicable
            )
            .is_none()
        );
        assert!(
            admit(
                CapBinding::RecordedGrant,
                (),
                cap,
                ReuseVerdict::Content,
                SelectionEvidence::NotApplicable
            )
            .is_some()
        );
        let _request = AnalyzerQueryScope::new(&analyzer);
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        carried_context::join_evaluation_verdict(ReuseVerdict::ExecutionDependent(
            ExecutionCause::Other,
        ));
        let cell = super::QueryCacheCell::new();
        let mut builds = 0;
        for _ in 0..2 {
            assert_eq!(
                super::replayable_query_cache_cell(&analyzer, &cell, || {
                    builds += 1;
                    42
                }),
                42
            );
        }
        assert_eq!(
            builds, 1,
            "a content fill must survive an unrelated parent verdict"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16912: current-query cache builds must capture and replay carried verdicts"
    )]
    fn current_query_cache_build_captures_carried_verdict() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::carried_context;
        use brokk_bifrost_core::analyzer::reuse_verdict::{
            CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
        };
        let analyzer = MultiAnalyzer::default();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let budget = ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
        let (_, outer) = QueryReadReceipt::capture_deferred(&analyzer, || {
            let (_, receipt) = super::capture_current_query_cache_build(|| {
                carried_context::join_evaluation_verdict(budget)
            });
            assert_eq!(receipt.reuse_verdict(), budget);
            assert!(receipt.has_execution_dependences());
            assert!(!receipt.request_memo_admissible());
        });
        assert_eq!(outer.reuse_verdict(), budget);
        assert!(
            outer
                .incomplete_reasons()
                .contains(&QueryReadIncomplete::BudgetRefusal)
        );
        assert_eq!(scope.read_completion(), Ok(()));
        outer.replay(&analyzer);
        assert_eq!(
            scope.read_completion(),
            Err(QueryReadIncomplete::BudgetRefusal)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16912: cache receipt replay must surface a carried budget stop in ordinary completion"
    )]
    fn carried_cache_budget_replay_completes_query() {
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::carried_context;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let analyzer = MultiAnalyzer::default();
        let (_, receipt) = super::capture_query_cache_build(&analyzer, || {
            carried_context::join_evaluation_verdict(ReuseVerdict::ExecutionDependent(
                ExecutionCause::BudgetRefusal,
            ));
        });
        let scope = AnalyzerQueryScope::new(&analyzer);
        receipt.replay();
        assert_eq!(
            scope.read_completion(),
            Err(QueryReadIncomplete::BudgetRefusal)
        );
    }

    /// A budget proof stop reports `Budget` but joins reuse as `Other`: its
    /// producers include wall-clock deadlines, which a rerun need not repeat.
    /// Beside a typed budget refusal it must not lower the verdict to
    /// `BudgetRefusal` or add a second budget dependence, and both reasons stay
    /// incomplete.
    #[test]
    fn budget_proof_stop_joins_other_beside_budget_refusal() {
        use crate::analyzer::{
            AnalyzerQueryScope, IAnalyzer, Language, QueryReadIncomplete, TestProject,
            workspace::EmptyAnalyzer,
        };
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
        use brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop;
        use brokk_bifrost_core::analyzer::reuse_verdict::{
            CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
        };
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::CSharp)));
        let deadline = QueryReadIncomplete::ProofStopped {
            stop: ProofStop::Budget("syntax_preparation_deadline"),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        assert_eq!(
            deadline.execution_cause(),
            Some(DerivationExecutionCause::Budget)
        );
        let _request = AnalyzerQueryScope::new(&analyzer);
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let ((), receipt) = super::capture_query_cache_build(&analyzer, || {
            analyzer.record_query_incomplete(deadline.clone());
            analyzer.record_query_incomplete(QueryReadIncomplete::BudgetRefusal);
        });
        let other = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
        assert_eq!(evaluation.verdict(), other);
        assert_eq!(receipt.reuse_verdict(), other);
        assert_eq!(receipt.channels.execution_dependences, 2);
        assert_eq!(receipt.channels.budget_dependences, 1);
        assert!(receipt.reasons.contains(&deadline), "{:?}", receipt.reasons);
        assert!(
            receipt
                .reasons
                .contains(&QueryReadIncomplete::BudgetRefusal),
            "{:?}",
            receipt.reasons
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16912: carried request-pinned verdict must block cross-request retention without inventing incompleteness"
    )]
    fn carried_request_pinned_cache_receipt_admission() {
        use crate::analyzer::MultiAnalyzer;
        use brokk_bifrost_core::analyzer::carried_context;
        use brokk_bifrost_core::analyzer::reuse_verdict::{
            CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
        };
        let analyzer = MultiAnalyzer::default();
        let pinned = ReuseVerdict::ExecutionDependent(ExecutionCause::RequestPinned);
        let (_, receipt) = super::capture_query_cache_build(&analyzer, || {
            carried_context::join_evaluation_verdict(pinned)
        });
        assert_eq!(receipt.reuse_verdict(), pinned);
        assert!(receipt.has_execution_dependences());
        assert!(!receipt.has_unpinned_execution_dependences());
        assert!(receipt.request_memo_admissible());
        assert!(receipt.reasons.is_empty());
        assert!(!receipt.channels.is_bounded());
    }

    use super::{dependency_pack_warning, is_valid_rename_identifier, parent_fq_name_for_target};
    use crate::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
    use crate::analyzer::{CodeUnit, CodeUnitType, Language, ProjectFile};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn dependency_pack_warning_renders_a_workspace_relative_slash_location() {
        let diagnostic = dependency_pack_warning(
            "python.toolchain.requires_python",
            &std::path::Path::new("configs").join("pyproject.toml"),
            "requires-python \"<3.12\" declares no provable inclusive lower bound".to_owned(),
        );
        assert_eq!(
            diagnostic.location.as_deref(),
            Some("configs/pyproject.toml"),
        );
    }

    /// Announces, once, that a caller matched the live Moka initializer wave.
    struct Joined {
        signal: std::sync::mpsc::Sender<()>,
        announced: std::sync::atomic::AtomicBool,
    }

    /// A Moka key whose equality probe proves a caller joined the live wave.
    #[derive(Clone)]
    struct Key {
        value: u8,
        joined: Option<std::sync::Arc<Joined>>,
    }
    impl std::hash::Hash for Key {
        fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
            self.value.hash(state);
        }
    }
    impl PartialEq for Key {
        fn eq(&self, other: &Self) -> bool {
            if self.value != other.value {
                return false;
            }
            // While the leader is blocked the value cache is empty. Moka
            // 0.12's only equal stored key is in its initializer waiter map
            // (try_init_or_read -> try_insert_waiter). This proves each
            // caller found the live wave, without sleeps or scheduler luck.
            for probe in [&self.joined, &other.joined].into_iter().flatten() {
                if !probe
                    .announced
                    .swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    probe.signal.send(()).expect("announce an actual waiter");
                }
            }
            true
        }
    }
    impl Eq for Key {}

    #[test]
    #[hardwon("#16931: waiters must not receive an execution-dependent successful fill")]
    fn moka_waiter_rebuilds_after_refused_success() {
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};
        use brokk_bifrost_core::analyzer::carried_context::{self, EvaluationExecution};
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, mpsc};
        let analyzer = Arc::new(MultiAnalyzer::default());
        let cache = Arc::new(moka::sync::Cache::new(16));
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let (joined_tx, joined_rx) = mpsc::channel();
        let leader_analyzer = analyzer.clone();
        let leader_cache = cache.clone();
        let leader = std::thread::spawn(move || {
            let _scope = AnalyzerQueryScope::new(leader_analyzer.as_ref());
            let evaluation = Arc::new(EvaluationExecution::default());
            let _evaluation = evaluation.install();
            let (result, receipt) =
                super::capture_query_cache_build(leader_analyzer.as_ref(), || {
                    super::query_cache_moka(
                        leader_analyzer.as_ref(),
                        &leader_cache,
                        &Key {
                            value: 2,
                            joined: None,
                        },
                        || {
                            carried_context::mark_budget_refusal();
                            started_tx.send(()).unwrap();
                            release_rx.recv().unwrap();
                            Ok::<_, ()>(41)
                        },
                    )
                });
            (result, receipt, evaluation.verdict())
        });
        started_rx.recv().unwrap();
        let follower_analyzer = analyzer.clone();
        let follower_cache = cache.clone();
        let follower = std::thread::spawn(move || {
            let _scope = AnalyzerQueryScope::new(follower_analyzer.as_ref());
            let evaluation = Arc::new(EvaluationExecution::default());
            let _evaluation = evaluation.install();
            let (result, receipt) =
                super::capture_query_cache_build(follower_analyzer.as_ref(), || {
                    super::query_cache_moka(
                        follower_analyzer.as_ref(),
                        &follower_cache,
                        &Key {
                            value: 2,
                            joined: Some(Arc::new(Joined {
                                signal: joined_tx,
                                announced: AtomicBool::new(false),
                            })),
                        },
                        || {
                            carried_context::mark_budget_refusal();
                            Ok::<_, ()>(42)
                        },
                    )
                });
            (result, receipt, evaluation.verdict())
        });
        joined_rx.recv().unwrap();
        release_tx.send(()).unwrap();
        for (expected, thread) in [(41, leader), (42, follower)] {
            let (result, receipt, verdict) = thread.join().unwrap();
            assert_eq!(result.unwrap(), expected);
            assert_eq!(receipt.channels.execution_dependences, 1);
            assert_eq!(receipt.channels.budget_dependences, 1);
            assert_eq!(
                verdict,
                ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
            );
            assert!(
                !receipt
                    .channels
                    .observed_verdicts()
                    .any(|v| v == ReuseVerdict::ExecutionDependent(ExecutionCause::Other))
            );
        }
    }

    #[test]
    #[hardwon("#11997: Moka shared an initializer's execution failure with healthy waiters")]
    fn moka_waiters_share_content_errors_but_compute_after_foreign_execution_errors() {
        use crate::analyzer::{AnalyzerQueryScope, IAnalyzer, MultiAnalyzer, QueryReadIncomplete};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, mpsc};

        const FOLLOWERS: usize = 4;
        for verdict in [
            super::ReuseVerdict::Content,
            super::ReuseVerdict::ExecutionDependent(super::ExecutionCause::Other),
        ] {
            let analyzer = Arc::new(MultiAnalyzer::default());
            let cache = Arc::new(moka::sync::Cache::new(16));
            let rebuilds = Arc::new(AtomicUsize::new(0));
            let (started_tx, started_rx) = mpsc::sync_channel(0);
            let (release_tx, release_rx) = mpsc::sync_channel(0);
            let (joined_tx, joined_rx) = mpsc::channel();
            let leader_analyzer = analyzer.clone();
            let leader_cache = cache.clone();
            let leader = std::thread::spawn(move || {
                let scope = AnalyzerQueryScope::new(leader_analyzer.as_ref());
                let result = super::query_cache_moka(
                    leader_analyzer.as_ref(),
                    &leader_cache,
                    &Key {
                        value: 1,
                        joined: None,
                    },
                    || {
                        match verdict {
                            super::ReuseVerdict::Content => {
                                leader_analyzer.record_query_incomplete(
                                    QueryReadIncomplete::ArtifactUnavailable(
                                        "missing input".into(),
                                    ),
                                );
                            }
                            super::ReuseVerdict::ExecutionDependent(_) => {
                                crate::analyzer::i_analyzer::record_store_error_on_current_contexts(
                                    brokk_bifrost_store_api::error::StoreError::new(
                                        "initializer's own failure",
                                    ),
                                );
                                assert!(scope.store_error().is_some());
                                assert!(brokk_bifrost_core::analyzer::carried_context::request_store_failed());
                            }
                        }
                        started_tx.send(()).expect("leader is initializing");
                        release_rx.recv().expect("all followers found the wave");
                        Err::<usize, usize>(41)
                    },
                );
                assert_eq!(result, Err(Arc::new(41)));
            });
            started_rx.recv().expect("wait for the real initializer");
            let followers = (0..FOLLOWERS)
                .map(|_| {
                    let analyzer = analyzer.clone();
                    let cache = cache.clone();
                    let rebuilds = rebuilds.clone();
                    let joined = Arc::new(Joined {
                        signal: joined_tx.clone(),
                        announced: AtomicBool::new(false),
                    });
                    std::thread::spawn(move || {
                        let scope = AnalyzerQueryScope::new(analyzer.as_ref());
                        let result = super::query_cache_moka(
                            analyzer.as_ref(),
                            &cache,
                            &Key {
                                value: 1,
                                joined: Some(joined),
                            },
                            || {
                                rebuilds.fetch_add(1, Ordering::SeqCst);
                                Ok::<usize, usize>(42)
                            },
                        );
                        (result, scope.store_error(), scope.read_completion())
                    })
                })
                .collect::<Vec<_>>();
            for _ in 0..FOLLOWERS {
                joined_rx
                    .recv()
                    .expect("each follower matched the live waiter key");
            }
            release_tx.send(()).expect("release the failed wave");
            leader.join().expect("leader completed");
            let results = followers
                .into_iter()
                .map(|thread| thread.join().expect("follower completed"))
                .collect::<Vec<_>>();
            match verdict {
                super::ReuseVerdict::Content => {
                    assert_eq!(rebuilds.load(Ordering::SeqCst), 0);
                    for (result, store_error, completion) in results {
                        assert_eq!(result, Err(Arc::new(41)));
                        assert!(store_error.is_none());
                        assert!(matches!(
                            completion,
                            Err(QueryReadIncomplete::ArtifactUnavailable(_))
                        ));
                    }
                }
                super::ReuseVerdict::ExecutionDependent(_) => {
                    assert_eq!(rebuilds.load(Ordering::SeqCst), FOLLOWERS);
                    for (result, store_error, completion) in results {
                        assert_eq!(result, Ok(42));
                        assert!(store_error.is_none(), "{store_error:?}");
                        assert!(completion.is_ok(), "{completion:?}");
                    }
                }
            }
        }
    }

    #[test]
    #[hardwon("#12058: C# validate_decisions handed a leader's StoreError to joined waiters")]
    fn moka_waiters_answer_for_themselves_after_a_foreign_store_failure() {
        use crate::analyzer::store::StoreError;
        use brokk_bifrost_core::analyzer::store_error::StoreErrorKind;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, mpsc};

        const FOLLOWERS: usize = 4;
        for kind in [
            StoreErrorKind::Busy,
            StoreErrorKind::SqliteInterrupted,
            StoreErrorKind::Cancelled,
            StoreErrorKind::Corrupt,
        ] {
            let cache = Arc::new(moka::sync::Cache::<Key, u64>::new(16));
            let rebuilds = Arc::new(AtomicUsize::new(0));
            let (started_tx, started_rx) = mpsc::sync_channel(0);
            let (release_tx, release_rx) = mpsc::sync_channel(0);
            let (joined_tx, joined_rx) = mpsc::channel();
            let leader_cache = cache.clone();
            let leader = std::thread::spawn(move || {
                super::caller_isolated_moka(
                    &leader_cache,
                    &Key {
                        value: 1,
                        joined: None,
                    },
                    || {
                        started_tx.send(()).expect("leader is initializing");
                        release_rx.recv().expect("all followers found the wave");
                        let mut error = StoreError::new("the leader's own connection failed");
                        error.kind = kind;
                        Err::<u64, _>(error)
                    },
                )
            });
            started_rx.recv().expect("wait for the real initializer");
            let followers = (0..FOLLOWERS)
                .map(|_| {
                    let cache = cache.clone();
                    let rebuilds = rebuilds.clone();
                    let joined = Arc::new(Joined {
                        signal: joined_tx.clone(),
                        announced: AtomicBool::new(false),
                    });
                    std::thread::spawn(move || {
                        super::caller_isolated_moka(
                            &cache,
                            &Key {
                                value: 1,
                                joined: Some(joined),
                            },
                            || {
                                rebuilds.fetch_add(1, Ordering::SeqCst);
                                Ok::<u64, StoreError>(0)
                            },
                        )
                    })
                })
                .collect::<Vec<_>>();
            for _ in 0..FOLLOWERS {
                joined_rx
                    .recv()
                    .expect("each follower matched the live waiter key");
            }
            release_tx.send(()).expect("release the failed wave");
            let leader = leader.join().expect("leader completed");
            assert_eq!(leader.map_err(|error| error.kind), Err(kind));
            for follower in followers {
                assert_eq!(
                    follower.join().expect("follower completed"),
                    Ok(0),
                    "{kind:?}"
                );
            }
            assert_eq!(rebuilds.load(Ordering::SeqCst), FOLLOWERS, "{kind:?}");
            assert_eq!(
                cache.get(&Key {
                    value: 1,
                    joined: None,
                }),
                Some(0),
                "a follower's own success is admitted"
            );
        }
    }

    #[test]
    #[hardwon("#11997: a leader's failed own read crossed into a healthy cache-wave follower")]
    fn retained_fill_failure_does_not_cross_to_a_healthy_wave_follower() {
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{AnalyzerQueryScope, TestProject};
        use std::sync::{Arc, mpsc};

        let root = tempfile::tempdir().unwrap();
        let analyzer = Arc::new(EmptyAnalyzer::new(Arc::new(TestProject::new(
            root.path(),
            Language::CSharp,
        ))));
        let memo = Arc::new(crate::analyzer::pool_memo::PoolSafeMemo::new());
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let (joined_tx, joined_rx) = mpsc::sync_channel(0);
        let leader_analyzer = analyzer.clone();
        let leader_memo = memo.clone();
        let leader = std::thread::spawn(move || {
            let scope = AnalyzerQueryScope::new(leader_analyzer.as_ref());
            assert!(scope.store_error().is_none());
            let _fill = AnalyzerQueryScope::for_retained_fill(leader_analyzer.as_ref());
            let value = super::complete_query_cache_pool_while(
                leader_analyzer.as_ref(),
                &leader_memo,
                &|| true,
                || {
                    // The fault belongs to the initializer's own reads. A clean
                    // independent fill under a failed parent is valid (#11701).
                    crate::analyzer::i_analyzer::record_store_error_on_current_contexts(
                        brokk_bifrost_store_api::error::StoreError::new("leader's own failed read"),
                    );
                    assert!(scope.store_error().is_some());
                    assert!(brokk_bifrost_core::analyzer::carried_context::request_store_failed());
                    started_tx.send(()).expect("signal active leader");
                    release_rx.recv().expect("release after follower joins");
                    Some(41)
                },
                || panic!("off-pool leader does not duplicate the build"),
            );
            (value, scope.store_error())
        });
        started_rx.recv().expect("leader is inside its shared fill");
        let follower_analyzer = analyzer.clone();
        let follower_memo = memo.clone();
        let follower = std::thread::spawn(move || {
            let scope = AnalyzerQueryScope::new(follower_analyzer.as_ref());
            assert!(scope.store_error().is_none());
            let joined = std::cell::Cell::new(false);
            // get_or_try_build_wave_while holds the shared wave before the
            // first predicate call. This signal proves a real wave follower;
            // it cannot pass by arriving only after the failed leader exits.
            let keep_going = || {
                if !joined.replace(true) {
                    joined_tx.send(()).expect("signal joined follower");
                }
                true
            };
            let value = super::complete_query_cache_pool_while(
                follower_analyzer.as_ref(),
                &follower_memo,
                &keep_going,
                || Some(42),
                || Some(42),
            );
            (value, scope.store_error(), scope.read_completion())
        });
        joined_rx
            .recv()
            .expect("healthy caller joined the existing failure wave");
        release_tx.send(()).expect("release failed leader");
        let (leader_value, leader_error) = leader.join().expect("leader did not panic");
        let (follower_value, follower_error, follower_completion) =
            follower.join().expect("follower did not panic");
        assert!(leader_value.is_none());
        assert!(leader_error.is_some());
        assert!(
            follower_error.is_none(),
            "healthy follower inherited a foreign failure: {follower_error:?}"
        );
        assert!(follower_completion.is_ok(), "{follower_completion:?}");
        assert_eq!(follower_value.as_deref(), Some(&42));
        assert_eq!(memo.get().as_deref(), Some(&42));
    }

    #[test]
    // The former parent-prefailed refusal assertion was withdrawn: independent
    // fills retain clean own answers. Keep the failure injection and the later
    // healthy hit as a witness of that boundary (#11701, #11997).
    fn clean_retained_fill_under_a_failed_parent_is_reused_by_a_fresh_request() {
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{AnalyzerQueryScope, TestProject};
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::CSharp)));
        let cell = super::QueryCacheCell::new();
        {
            let outer = AnalyzerQueryScope::new(&analyzer);
            assert!(outer.store_error().is_none());
            crate::analyzer::i_analyzer::record_store_error_on_current_contexts(
                brokk_bifrost_store_api::error::StoreError::new("failed parent"),
            );
            assert!(
                outer.store_error().is_some(),
                "the injection must record a failure"
            );
            assert!(brokk_bifrost_core::analyzer::carried_context::request_store_failed());
            let fill = AnalyzerQueryScope::for_retained_fill(&analyzer);
            assert!(fill.store_error().is_none());
            assert_eq!(super::complete_query_cache_fill(&analyzer, || 41), Ok(41));
            let (result, receipt) = super::capture_query_cache_build(&analyzer, || {
                super::replayable_query_cache_fill(&analyzer, || 42)
            });
            assert_eq!(result, Ok(42));
            assert!(!receipt.store_failed());
            assert!(receipt.is_complete());
            assert_eq!(
                super::replayable_query_cache_cell(&analyzer, &cell, || 42),
                42
            );
            assert!(cell.get().is_some(), "the fill's own reads are clean");
            drop(fill);
            assert!(outer.store_error().is_some());
        }
        let fresh = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            super::replayable_query_cache_cell(&analyzer, &cell, || panic!("clean fill retained")),
            42
        );
        assert_eq!(
            super::replayable_query_cache_cell(&analyzer, &cell, || panic!("ready hit")),
            42
        );
        assert!(fresh.read_completion().is_ok());
        assert!(fresh.store_error().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12527: overflowing external diagnostics lost distinct recognized producer codes"
    )]
    fn external_index_overflow_preserves_recognized_producer_codes() {
        use crate::analyzer::QueryReadIncomplete;
        use crate::analyzer::semantic_model::{ProducerDiagnostic, ProducerDiagnosticSeverity};
        let mut overflow = std::collections::BTreeSet::new();
        for code in [
            "artifact.kind",
            "artifact.role",
            "artifact.count",
            "csharp.metadata.invalid",
            "csharp.assembly_identity",
            "csharp.metadata.export_omitted",
        ] {
            let fitting = ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Warning,
                code: code.into(),
                location: None,
                source_entry: None,
                declaration: None,
                message: "fits".into(),
            };
            assert_eq!(
                super::external_index_incompleteness(&fitting),
                QueryReadIncomplete::ArtifactUnavailable(format!("{code}: fits").into_boxed_str())
            );
            let huge = ProducerDiagnostic {
                message: "x".repeat(10_000),
                ..fitting
            };
            let QueryReadIncomplete::ArtifactUnavailable(text) =
                super::external_index_incompleteness(&huge)
            else {
                panic!("preserve artifact classification")
            };
            assert!(text.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
            assert!(text.contains(&format!("producer_code={code};")));
            assert!(text.ends_with("omitted_items=1"));
            assert!(overflow.insert(text), "distinct codes must not deduplicate");
        }
        let arbitrary = ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Warning,
            code: "input".repeat(10_000),
            location: None,
            source_entry: None,
            declaration: None,
            message: "x".repeat(10_000),
        };
        let QueryReadIncomplete::SemanticEvidenceUnavailable(text) =
            super::external_index_incompleteness(&arbitrary)
        else {
            panic!("preserve unknown-code classification")
        };
        assert!(text.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(text.contains("producer_code=unrecognized;"));
        assert!(text.ends_with("omitted_items=1"));
    }

    #[test]
    fn query_cell_hit_replays_another_units_runtime_cache_touch() {
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{IAnalyzer, TestProject, capture_query_reads};
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::CSharp)));
        let cell = super::QueryCacheCell::new();
        let (_, first) = capture_query_reads(&analyzer, || {
            super::replayable_query_cache_cell(&analyzer, &cell, || {
                analyzer.mark_runtime_cache_touched();
                Arc::new(42)
            })
        });
        let (value, second) = capture_query_reads(&analyzer, || {
            super::replayable_query_cache_cell(&analyzer, &cell, || panic!("must hit"))
        });
        let (_, independent) = capture_query_reads(&analyzer, || ());
        assert_eq!(*value, 42);
        assert!(first.runtime_cache_touched());
        assert!(second.runtime_cache_touched());
        assert!(!independent.runtime_cache_touched());
        assert_eq!(second.channels(), independent.channels());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18518: reuse refusal must not become an operational failure"
    )]
    fn replayable_fill_distinguishes_reuse_refusal_from_stops() {
        use crate::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::carried_context;
        use brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop;
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::analyzer::TestProject::new(
                root.path(),
                crate::analyzer::Language::Java,
            )),
            language: crate::analyzer::Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let analyzer = crate::analyzer::MultiAnalyzer::new(std::collections::BTreeMap::from([(
            crate::analyzer::Language::Java,
            crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
        )]));
        for (inject_refusal, reason, expected) in [
            (true, None, ExecutionCause::ReuseRefused),
            (
                true,
                Some(QueryReadIncomplete::Cancelled),
                ExecutionCause::Other,
            ),
            (
                false,
                Some(QueryReadIncomplete::Cancelled),
                ExecutionCause::Other,
            ),
            (
                true,
                Some(QueryReadIncomplete::StoreFailure(
                    brokk_bifrost_store_api::error::StoreError::new("store failed"),
                )),
                ExecutionCause::Other,
            ),
            (
                false,
                Some(QueryReadIncomplete::StoreFailure(
                    brokk_bifrost_store_api::error::StoreError::new("store failed"),
                )),
                ExecutionCause::Other,
            ),
            (
                true,
                Some(QueryReadIncomplete::BudgetRefusal),
                ExecutionCause::ReuseRefused,
            ),
            (
                false,
                Some(QueryReadIncomplete::BudgetRefusal),
                ExecutionCause::BudgetRefusal,
            ),
            (
                true,
                Some(QueryReadIncomplete::ProofStopped {
                    stop: ProofStop::Budget("test budget"),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                }),
                ExecutionCause::Other,
            ),
        ] {
            let expected_reason = reason.clone();
            let ((value, reasons), reads) = crate::analyzer::i_analyzer::capture_query_reads(
                &analyzer,
                || {
                    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                    let value = super::replayable_query_cache_fill(&analyzer, || {
                        if inject_refusal {
                            assert!(carried_context::refuse_read_reuse());
                        }
                        if let Some(reason) = reason {
                            crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(reason);
                        }
                        42
                    });
                    (value, scope.captured_read_incompleteness())
                },
            );
            assert_eq!(value, Err(42));
            if inject_refusal {
                assert!(reads.reuse_refused());
            }
            assert_eq!(
                reads.ambient_verdict(),
                ReuseVerdict::ExecutionDependent(expected),
                "{reasons:?} channels={:?}",
                reads.channels()
            );
            if let Some(reason) = expected_reason {
                assert!(
                    reasons
                        .iter()
                        .any(|actual| actual.base_cause() == reason.base_cause()),
                    "{reasons:?}"
                );
                if matches!(reason, QueryReadIncomplete::BudgetRefusal) {
                    assert!(
                        reads
                            .channels()
                            .has_verdict_cause(ExecutionCause::BudgetRefusal)
                    );
                }
            } else {
                assert!(reasons.is_empty(), "{reasons:?}");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11145: replayable fills must reject operational proof stops under advisory capture"
    )]
    fn replayable_fill_rejects_operational_proof_stops() {
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        let root = tempfile::tempdir().unwrap();
        let analyzer = crate::analyzer::workspace::EmptyAnalyzer::new(std::sync::Arc::new(
            crate::analyzer::TestProject::new(root.path(), crate::analyzer::Language::Rust),
        ));
        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        for cause in [
            DerivationExecutionCause::Cancelled,
            DerivationExecutionCause::Budget,
            DerivationExecutionCause::Snapshot,
            DerivationExecutionCause::Provider,
        ] {
            assert_eq!(
                super::replayable_query_cache_fill(&analyzer, || {
                    crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                        QueryReadIncomplete::ProofStopped {
                            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable, cause),
                            scope: QueryReadIncomplete::GLOBAL_STOP,
                        },
                    );
                    17
                }),
                Err(17)
            );
        }
    }

    #[test]
    #[hardwon(
        "#12288: JS/TS replayed invalid descendant values after store failure or snapshot change"
    )]
    fn descendant_fill_rejects_invalid_values_before_any_consumer_replays() {
        use crate::analyzer::QueryReadIncomplete;
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use crate::analyzer::store_support::test_support::operation_fixture_support::MutableGenerationProject;
        use brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope;
        use brokk_bifrost_store_api::error::StoreError;
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("model.ts"), "class Base {}\n").unwrap();
        let project = Arc::new(MutableGenerationProject::new(
            root.path(),
            Language::TypeScript,
        ));
        let analyzer = crate::analyzer::workspace::EmptyAnalyzer::new(project.clone());
        let cancellation = crate::CancellationToken::new();
        let scope = DescendantIndexScope::whole_workspace(&cancellation);

        let failure =
            QueryReadIncomplete::StoreFailure(StoreError::new("descendant store read failed"));
        let attributed =
            failure
                .clone()
                .attributed(crate::analyzer::i_analyzer::QueryLookupProvenance {
                    file: ProjectFile::new(root.path(), "model.ts"),
                    byte_span: 0..4,
                    name: "Base".into(),
                    tier: "test",
                });
        for reason in [failure, attributed] {
            let failed = super::replayable_descendant_fill(&analyzer, &scope, || {
                crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(reason);
                Some(1)
            })
            .unwrap_err();
            assert!(
                failed.replay().is_none(),
                "direct JS/TS consumers must see no failed-store value"
            );
            assert!(failed.receipt.store_failed());
        }

        let changed = super::replayable_descendant_fill(&analyzer, &scope, || {
            project.advance();
            Some(2)
        })
        .unwrap_err();
        assert!(
            changed.replay().is_none(),
            "a changed generation invalidates the whole value"
        );

        for cause in [
            DerivationExecutionCause::Cancelled,
            DerivationExecutionCause::Snapshot,
        ] {
            let stopped = super::replayable_descendant_fill(&analyzer, &scope, || {
                crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                    QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable, cause),
                        scope: QueryReadIncomplete::GLOBAL_STOP,
                    },
                );
                Some(3)
            })
            .unwrap_err();
            assert!(
                stopped.replay().is_none(),
                "whole-operation cause {cause:?}"
            );
        }
        for cause in [
            Some(DerivationExecutionCause::Provider),
            Some(DerivationExecutionCause::Budget),
            None,
        ] {
            let partial = super::replayable_descendant_fill(&analyzer, &scope, || {
                crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                    QueryReadIncomplete::ProofStopped {
                        stop: match cause { Some(cause) => brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable, cause), None => brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable.as_str()) },
                        scope: QueryReadIncomplete::GLOBAL_STOP,
                    },
                );
                Some(4)
            })
            .unwrap_err();
            assert_eq!(*partial.replay(), Some(4), "class-local cause {cause:?}");
        }
        let clean = super::replayable_descendant_fill(&analyzer, &scope, || Some(5)).unwrap();
        assert_eq!(*clean.replay(), Some(5));
        // The scalar stands in for the opaque value JS/TS replay directly;
        // this test pins the shared receipt boundary, not hierarchy inference.
    }

    #[test]
    fn oversized_receipt_note_reports_largest_key_kinds() {
        use super::super::query_content::CapturedCompletion;
        use super::{MAX_REPLAYABLE_RECEIPT_BYTES, QueryCacheBuildReceipt, oversized_receipt_note};
        use crate::analyzer::QueryReadIncomplete;
        use crate::analyzer::read_ledger::{IndexFamily, LookupKind, LookupQuestion, ReadKey};
        use brokk_bifrost_semantic::analyzer::semantic::{
            StableDigest, derivation::DerivationKindId, invalidation::DerivedArtifactId,
        };

        let digest = StableDigest::sha256("fixture");
        let lookup = |kind, path: &str| {
            ReadKey::lookup(
                kind,
                LookupQuestion::RustPlacedDeclaration {
                    blob: [0; 20],
                    declaration: 0,
                    rel_path: path.into(),
                },
                digest,
            )
        };
        let chunk = "x".repeat(MAX_REPLAYABLE_RECEIPT_BYTES);
        let reasons = vec![QueryReadIncomplete::SemanticEvidenceGap("reason".into())];
        let mut receipt = QueryCacheBuildReceipt {
            keys: vec![
                ReadKey::Epoch(digest),
                ReadKey::Models(digest),
                ReadKey::Configuration(digest),
                ReadKey::Policy {
                    semantic_hash: digest,
                    source: digest,
                },
                ReadKey::artifact(DerivedArtifactId::semantic_artifact(digest), Some("a.rs")),
                ReadKey::index(IndexFamily::DefinitionIdentifier, b"name".as_slice()),
                ReadKey::path_absent(Language::Rust, "missing.rs"),
                lookup(
                    LookupKind::Derivation(DerivationKindId("test_derivation")),
                    "some.rs",
                ),
                lookup(LookupKind::DeclarationFacts, &chunk),
                lookup(LookupKind::DeclarationFacts, "src/lib.rs"),
            ]
            .into(),
            completion: Some(Box::new(CapturedCompletion::unowned(&reasons))),
            reasons,
            channels: Default::default(),
            runtime_cache_touched: false,
        };
        let receipt_bytes = receipt.retained_bytes();
        assert!(receipt_bytes > MAX_REPLAYABLE_RECEIPT_BYTES);
        let note =
            oversized_receipt_note(&receipt, receipt_bytes, "producer_name", "src/test file.rs");
        assert!(note.starts_with("policy.units unbounded origin="), "{note}");
        assert!(note.contains(&format!(
            " cause=cache_fill receipt_bytes={receipt_bytes} cap={MAX_REPLAYABLE_RECEIPT_BYTES} producer=producer_name subject=\"src/test file.rs\" total_keys=10 reasons_bytes="
        )), "{note}");
        assert!(note.contains(" completion_bytes="), "{note}");
        let histogram = note
            .split_once(" key_kinds=[")
            .unwrap()
            .1
            .strip_suffix(']')
            .unwrap();
        let buckets: Vec<_> = histogram.split(',').collect();
        assert_eq!(buckets.len(), 8);
        assert_eq!(
            buckets[0],
            format!(
                "lookup.declaration_facts:2:{}",
                2 * std::mem::size_of::<ReadKey>() + chunk.len() + "src/lib.rs".len()
            )
        );
        assert!(
            buckets
                .iter()
                .any(|bucket| bucket.starts_with("derivation.test_derivation:1:"))
        );
        receipt.keys = receipt
            .keys
            .iter()
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .into();
        assert_eq!(
            note,
            oversized_receipt_note(&receipt, receipt_bytes, "producer_name", "src/test file.rs")
        );
    }

    #[test]
    #[hardwon("#10984: attributed receipt admission omitted the Arc allocation counters")]
    fn replayable_receipt_admission_caps_bytes_and_keeps_unattributed_reads() {
        use super::super::query_content::CapturedCompletion;
        use super::{QueryCacheBuildReceipt, RetainedHeap, replayable_receipt_admitted};
        use crate::analyzer::QueryReadIncomplete;
        use std::sync::Arc;

        let mut receipt = QueryCacheBuildReceipt {
            keys: Arc::default(),
            completion: Default::default(),
            reasons: vec![QueryReadIncomplete::SemanticEvidenceGap("x".into())],
            channels: Default::default(),
            runtime_cache_touched: false,
        };
        assert!(replayable_receipt_admitted(&receipt));
        receipt.channels.unattributed_reads = 1;
        assert!(replayable_receipt_admitted(&receipt));
        receipt.channels.unattributed_reads = 0;
        receipt.channels.reuse_refused = true;
        assert!(!replayable_receipt_admitted(&receipt));
        receipt.channels.reuse_refused = false;
        receipt.reasons = vec![QueryReadIncomplete::SemanticEvidenceGap(
            "x".repeat(super::MAX_REPLAYABLE_RECEIPT_BYTES).into(),
        )];
        assert!(receipt.retained_bytes() > super::MAX_REPLAYABLE_RECEIPT_BYTES);
        assert!(!replayable_receipt_admitted(&receipt));
        assert!(
            !receipt
                .replayable_within_cap_labeled("python.selected_summary", || "oversized".into())
        );
        assert_eq!(
            receipt.reasons.len(),
            1,
            "refusal must not truncate evidence"
        );

        use crate::analyzer::i_analyzer::QueryLookupProvenance;
        use std::mem::{size_of, size_of_val};

        let lookup = QueryLookupProvenance {
            file: ProjectFile::new(std::env::current_dir().unwrap(), "Lookup.java"),
            byte_span: 12..19,
            name: "Missing".into(),
            tier: "same-package",
        };
        let empty = QueryReadIncomplete::SemanticEvidenceGap("".into()).attributed(lookup.clone());
        let QueryReadIncomplete::Attributed(payload) = &empty else {
            unreachable!("test constructed an attributed reason")
        };
        let owned_lookup = empty.lookup_provenance().unwrap();
        // This is the raw replay-admission boundary, independent of the
        // allocated cache charge. Arc's two raw counters remain unchanged.
        let arc_header = 2 * size_of::<usize>();
        assert!(arc_header > 0);
        assert!(receipt.keys.is_empty());
        let completion = CapturedCompletion::unowned(&[QueryReadIncomplete::SemanticEvidenceGap(
            "captured".into(),
        )]);
        let mut completion_heap = RetainedHeap::default();
        completion.retained_heap(&mut completion_heap);
        let completion_bytes = size_of_val(&completion) + completion_heap.total();
        receipt.completion = Some(Box::new(completion));
        let payload_only_fixed = size_of::<QueryCacheBuildReceipt>()
            + size_of::<QueryReadIncomplete>()
            + size_of_val(payload.as_ref())
            + owned_lookup.file.retained_heap_bytes()
            + owned_lookup.name.len()
            + completion_bytes;
        let padding = super::MAX_REPLAYABLE_RECEIPT_BYTES - payload_only_fixed;
        // The complete requested layout fits exactly at the cap in this control.
        receipt.reasons = vec![
            QueryReadIncomplete::SemanticEvidenceGap("x".repeat(padding - arc_header).into())
                .attributed(lookup.clone()),
        ];
        assert_eq!(
            receipt.retained_bytes(),
            super::MAX_REPLAYABLE_RECEIPT_BYTES
        );
        assert!(replayable_receipt_admitted(&receipt));

        // Payload-only accounting would fit exactly, but both Arc counters
        // put this complete reason over the cap. Refusal must keep it intact.
        let oversized =
            QueryReadIncomplete::SemanticEvidenceGap("x".repeat(padding).into()).attributed(lookup);
        receipt.reasons = vec![oversized.clone()];
        assert_eq!(
            receipt.retained_bytes(),
            super::MAX_REPLAYABLE_RECEIPT_BYTES + arc_header,
        );
        assert!(!replayable_receipt_admitted(&receipt));
        assert_eq!(receipt.reasons.as_slice(), std::slice::from_ref(&oversized));

        let request_value = |channels, reasons| super::ReplayableQueryCacheValue {
            value: (),
            receipt: Arc::new(QueryCacheBuildReceipt {
                keys: Arc::default(),
                reasons,
                completion: None,
                channels,
                runtime_cache_touched: false,
            }),
        };
        assert!(!request_value(Default::default(), Vec::new()).request_pinned_memo_admissible());
        let pinned = brokk_bifrost_core::analyzer::memo_attribution::ReadChannels {
            execution_dependences: 1,
            request_pinned_dependences: 1,
            ..Default::default()
        };
        assert!(request_value(pinned, Vec::new()).request_pinned_memo_admissible());
        let oversized = vec![QueryReadIncomplete::SemanticEvidenceGap(
            "x".repeat(super::MAX_REPLAYABLE_RECEIPT_BYTES + 1).into(),
        )];
        assert!(!request_value(pinned, oversized).request_pinned_memo_admissible());
    }

    #[test]
    fn full_builder_returns_its_own_value_and_receipt_after_a_competing_publish() {
        use super::{QueryCacheBuildReceipt, QueryCacheCell, ReplayableQueryCacheValue};
        use crate::analyzer::i_analyzer::AnalyzerQueryScope;
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{QueryReadIncomplete, TestProject};
        use std::sync::{Arc, mpsc};

        let root = tempfile::tempdir().unwrap();
        let analyzer = Arc::new(EmptyAnalyzer::new(Arc::new(TestProject::new(
            root.path(),
            Language::CSharp,
        ))));
        let cell = Arc::new(QueryCacheCell::new());
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (resume_tx, resume_rx) = mpsc::sync_channel(0);
        let full_analyzer = Arc::clone(&analyzer);
        let full_cell = Arc::clone(&cell);

        let full = std::thread::spawn(move || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&*full_analyzer);
            let value = super::replayable_query_cache_cell(&*full_analyzer, &full_cell, || {
                crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                    QueryReadIncomplete::SemanticEvidenceGap("full".into()),
                );
                started_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
                Arc::new(vec![2])
            });
            (value, scope.captured_read_incompleteness())
        });
        started_rx.recv().unwrap();
        cell.get_or_init(|| ReplayableQueryCacheValue {
            value: Arc::new(vec![1]),
            receipt: Arc::new(QueryCacheBuildReceipt {
                keys: Arc::default(),
                completion: Some(Box::new(
                    super::super::query_content::CapturedCompletion::unowned(&[
                        QueryReadIncomplete::SemanticEvidenceGap("publisher".into()),
                    ]),
                )),
                reasons: vec![QueryReadIncomplete::SemanticEvidenceGap("publisher".into())],
                channels: Default::default(),
                runtime_cache_touched: false,
            }),
        });
        resume_tx.send(()).unwrap();
        let (value, reasons) = full.join().unwrap();
        assert_eq!(*value, vec![2]);
        assert_eq!(
            reasons,
            vec![QueryReadIncomplete::SemanticEvidenceGap("full".into())]
        );
        let hit_scope = AnalyzerQueryScope::capturing_read_incompleteness(&*analyzer);
        let hit = super::replayable_query_cache_cell(&*analyzer, &cell, || {
            panic!("published entry must be used")
        });
        assert_eq!(*hit, vec![1]);
        assert_eq!(
            hit_scope.captured_read_incompleteness(),
            vec![QueryReadIncomplete::SemanticEvidenceGap("publisher".into())]
        );
    }

    #[test]
    fn scala_companion_segments_match_object_declarations() {
        use crate::analyzer::usages::get_definition::parse_tree_for_language;
        let dir = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(dir.path(), "Companion.scala");
        let source = "class A {}\nobject A { class B {}\n object B {} }\n";
        let tree = parse_tree_for_language(&file, Language::Scala, source).unwrap();
        assert!(!tree.root_node().has_error());
        let parsed = brokk_bifrost_jvm::scala::declarations::parse_scala_file(&file, source, &tree);
        let units = parsed.declarations();
        let mut stack = vec![tree.root_node()];
        let mut objects = 0;
        while let Some(node) = stack.pop() {
            if matches!(node.kind(), "class_definition" | "object_definition") {
                let name = node.child_by_field_name("name").unwrap();
                let name_text = &source[name.byte_range()];
                let is_object = node.kind() == "object_definition";
                let unit = units
                    .iter()
                    .find(|unit| {
                        unit.is_class()
                            && unit.identifier().trim_end_matches('$') == name_text
                            && unit.short_name().ends_with('$') == is_object
                    })
                    .unwrap();
                assert_eq!(
                    super::is_scala_object_like(unit),
                    is_object || name_text == "B"
                );
                objects += usize::from(is_object);
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert_eq!(objects, 2);
    }

    #[test]
    fn bounded_sources_obey_the_filesystem_byte_cap() {
        let dir = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(dir.path(), Language::Java);
        for source in ["", "abcd", "\u{e9}\u{65e5}"] {
            let file = ProjectFile::new(dir.path(), "Input.java");
            std::fs::write(file.abs_path(), source).unwrap();
            for cap in [
                0,
                source.len().saturating_sub(1),
                source.len(),
                source.len() + 1,
                usize::MAX,
            ] {
                assert_eq!(
                    super::read_bounded_source(&project, &file, cap),
                    (source.len() <= cap).then(|| source.to_string()),
                    "source={source:?}, cap={cap}"
                );
            }
        }
    }

    #[test]
    fn bounded_batches_account_for_actual_iterator_visits() {
        use std::cell::Cell;
        for len in 0..6 {
            for cap in 0..8 {
                let visits = Cell::new(0);
                let source = (0..len).inspect(|_| visits.set(visits.get() + 1));
                let batch = super::limited_known_rows(len, source, cap);
                assert_eq!(batch.inspected, visits.get());
                assert_eq!(batch.rows, (0..len).take(cap).collect::<Vec<_>>());
                assert_eq!(batch.complete, cap != 0 && len <= cap);
            }
        }
    }

    #[test]
    fn access_modifier_nodes_exclude_comment_words() {
        use crate::analyzer::semantic_model::Visibility;
        use tree_sitter::Parser;
        let source = "class C { public /* private */ a() {} protected /* public */ b() {} private /* protected */ c() {} }";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut stack = vec![tree.root_node()];
        let mut modifiers = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "accessibility_modifier" {
                modifiers.push((
                    node.start_byte(),
                    super::visibility_from_modifier_text(&source[node.byte_range()]),
                ));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        modifiers.sort_by_key(|(start, _)| *start);
        assert_eq!(
            modifiers
                .into_iter()
                .map(|(_, visibility)| visibility)
                .collect::<Vec<_>>(),
            vec![
                Visibility::Public,
                Visibility::Protected,
                Visibility::Private
            ]
        );
    }

    #[test]
    fn lexical_binding_selection_matches_half_open_grammar_scopes() {
        use crate::analyzer::usages::get_definition::parse_tree_for_language;
        let dir = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(dir.path(), "Scope.java");
        let source = "class C { void f() { int x = 0; { int x = 1; }x++; } }";
        let tree = parse_tree_for_language(&file, Language::Java, source).unwrap();
        let mut stack = vec![tree.root_node()];
        let mut blocks = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "block" {
                blocks.push((node.start_byte(), node.end_byte()));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert_eq!(blocks.len(), 2);
        for byte in 0..=source.len() {
            // Enumerate the grammar's byte ranges, independently of the lookup's predicates.
            let expected = blocks
                .iter()
                .filter(|(start, end)| (*start..*end).contains(&byte))
                .min_by_key(|(start, end)| end - start);
            let actual = super::visible_local_binding(
                &blocks,
                byte,
                |&(start, end)| (start, start, end),
                |_, (_, start, end)| end - start,
            );
            assert_eq!(actual, expected, "byte={byte}");
        }
    }

    /// `$` inside segment text is ordinary identifier text. Parent boundaries
    /// come from the structured FqName segments, including Scala companion
    /// suffixes and Java nested-class joins.
    #[test]
    #[hardwon(
        "6bffdc94176f+8e5bc37d1cb3: dollar text in Scala, JavaScript, and Java names must not determine parent boundaries"
    )]
    fn dollar_in_segment_text_does_not_define_parent_boundaries() {
        let root = std::env::temp_dir().join("bifrost-common-parent-dollar-test");
        let interner = segment_interner();

        // Top-level `object Probe` -> short_name "Probe$": the trailing `$` must
        // not be read as a separator, so there is no parent.
        let mut scala_top_level_fq = FqName::new();
        scala_top_level_fq.push(interner.intern("com.example", SegmentKind::Package));
        scala_top_level_fq.push(interner.intern("Probe", SegmentKind::Companion));
        let scala_top_level = CodeUnit::from_fq(
            ProjectFile::new(&root, "Probe.scala"),
            CodeUnitType::Class,
            scala_top_level_fq,
            1,
            None,
            false,
        );
        assert_eq!(None, parent_fq_name_for_target(&scala_top_level));

        // Nested Scala companions retain the `$` on the parent segment.
        let mut scala_nested_fq = FqName::new();
        scala_nested_fq.push(interner.intern("org.http4s", SegmentKind::Package));
        scala_nested_fq.push(interner.intern("CharsetRange", SegmentKind::Companion));
        scala_nested_fq.push(interner.intern("Atom", SegmentKind::Companion));
        let scala_nested = CodeUnit::from_fq(
            ProjectFile::new(&root, "CharsetRange.scala"),
            CodeUnitType::Class,
            scala_nested_fq,
            1,
            None,
            false,
        );
        assert_eq!(
            Some("org.http4s.CharsetRange$".to_string()),
            parent_fq_name_for_target(&scala_nested)
        );

        // A leading `$` in a JavaScript identifier does not change its owner.
        let mut javascript_fq = FqName::new();
        javascript_fq.push(interner.intern("angular.mock", SegmentKind::Member));
        javascript_fq.push(interner.intern("$LogProvider", SegmentKind::Member));
        let javascript_member = CodeUnit::from_fq(
            ProjectFile::new(&root, "angular-mocks.js"),
            CodeUnitType::Function,
            javascript_fq,
            0,
            None,
            false,
        );
        assert_eq!(
            Some("angular.mock".to_string()),
            parent_fq_name_for_target(&javascript_member)
        );

        // A bare `$`-prefixed top-level function has no parent.
        let mut javascript_top_level_fq = FqName::new();
        javascript_top_level_fq.push(interner.intern("$LogProvider", SegmentKind::Member));
        let javascript_top_level = CodeUnit::from_fq(
            ProjectFile::new(&root, "log.js"),
            CodeUnitType::Function,
            javascript_top_level_fq,
            0,
            None,
            false,
        );
        assert_eq!(None, parent_fq_name_for_target(&javascript_top_level));

        // `$` at the end or within a Java member remains part of that member.
        let expected_java_parent = Some("com.example.tool.Gadget".to_string());
        for method in ["render$", "a$b", "compute"] {
            let mut fq = FqName::new();
            fq.push(interner.intern("com.example.tool", SegmentKind::Package));
            fq.push(interner.intern("Gadget", SegmentKind::Type));
            fq.push(interner.intern(method, SegmentKind::Member));
            let unit = CodeUnit::from_fq(
                ProjectFile::new(&root, "Gadget.java"),
                CodeUnitType::Function,
                fq,
                1,
                None,
                false,
            );
            assert_eq!(
                expected_java_parent,
                parent_fq_name_for_target(&unit),
                "method `{method}` must report its declaring class"
            );
        }

        // A Java nested-class join IS a boundary because the FqName says so.
        for nested_name in ["Helper", "anon$3:5"] {
            let mut nested_fq = FqName::new();
            nested_fq.push(interner.intern("com.example.tool", SegmentKind::Package));
            nested_fq.push(interner.intern("Gadget", SegmentKind::Type));
            nested_fq.push(interner.intern(nested_name, SegmentKind::Nested));
            let nested = CodeUnit::from_fq(
                ProjectFile::new(&root, "Gadget.java"),
                CodeUnitType::Class,
                nested_fq,
                1,
                None,
                false,
            );
            assert_eq!(
                expected_java_parent,
                parent_fq_name_for_target(&nested),
                "nested class `{nested_name}` must report its outer class"
            );
        }

        // A top-level Java class has no enclosing scope; package is not parent.
        let mut java_top_level_fq = FqName::new();
        java_top_level_fq.push(interner.intern("com.example.tool", SegmentKind::Package));
        java_top_level_fq.push(interner.intern("Gadget", SegmentKind::Type));
        let java_top_level = CodeUnit::from_fq(
            ProjectFile::new(&root, "Gadget.java"),
            CodeUnitType::Class,
            java_top_level_fq,
            1,
            None,
            false,
        );
        assert_eq!(None, parent_fq_name_for_target(&java_top_level));
    }

    /// A TypeScript static member's `$static` marker is part of its own
    /// `Member` segment's text (`visit_ts_method`), so dropping the terminal
    /// segment takes the marker with it. The parent is the class.
    #[test]
    #[hardwon("8e5bc37d1cb3: TypeScript static marker belongs to the terminal member segment")]
    fn typescript_static_marker_is_not_a_parent_separator() {
        let root = std::env::temp_dir().join("bifrost-common-ts-parent-test");
        let interner = segment_interner();

        let mut fq = FqName::new();
        fq.push(interner.intern("Widget", SegmentKind::Type));
        fq.push(interner.intern("create$static", SegmentKind::Member));
        let member = CodeUnit::from_fq(
            ProjectFile::new(&root, "widget.ts"),
            CodeUnitType::Function,
            fq,
            0,
            None,
            false,
        );
        assert_eq!(
            Some("Widget".to_string()),
            parent_fq_name_for_target(&member)
        );
    }

    #[test]
    fn rename_identifier_validation_uses_language_grammar_keywords() {
        assert!(is_valid_rename_identifier(Language::Java, "renamed_1"));
        assert!(is_valid_rename_identifier(Language::Java, "café"));
        assert!(!is_valid_rename_identifier(Language::Java, ""));
        assert!(!is_valid_rename_identifier(Language::Java, "1renamed"));
        assert!(!is_valid_rename_identifier(Language::Java, "renamed-name"));
        assert!(!is_valid_rename_identifier(Language::Java, "class"));
        assert!(!is_valid_rename_identifier(Language::Cpp, "namespace"));
        assert!(!is_valid_rename_identifier(Language::Python, "def"));
        assert!(!is_valid_rename_identifier(Language::Rust, "fn"));
    }

    #[test]
    #[hardwon(
        "#19002: rename validation rejected valid Unicode and accepted invalid identifier characters"
    )]
    fn rename_identifier_validation_uses_bare_language_spellings() {
        for (language, accepted, rejected) in [
            (Language::Go, "变量", "cafe\u{301}"),
            (Language::Java, "café", "\u{2118}"),
            (Language::CSharp, "café", "x\u{b7}"),
            (Language::Kotlin, "café", "cafe\u{301}"),
            (Language::Scala, "café", "cafe\u{301}"),
            (Language::JavaScript, "café", "x\u{2e2f}"),
            (Language::TypeScript, "café", "x\u{2e2f}"),
            (Language::Python, "café", "cafe\u{301}"),
            (Language::Rust, "café", "cafe\u{301}"),
            (Language::Cpp, "café", "cafe\u{301}"),
            (Language::Php, "变量", "$x"),
            (Language::Ruby, "变量", "@x"),
        ] {
            assert!(
                is_valid_rename_identifier(language, accepted),
                "{language:?} {accepted:?}"
            );
            assert!(
                !is_valid_rename_identifier(language, rejected),
                "{language:?} {rejected:?}"
            );
        }
        assert!(is_valid_rename_identifier(Language::Go, "café"));
        // Uniform equivalence safety: no format or control characters (join
        // controls, identifier ignorables) and NFC (NFKC for Python) in every
        // language, so a new spelling cannot equal an existing name after a
        // compiler drops or normalizes characters.
        for language in [
            Language::Rust,
            Language::Java,
            Language::CSharp,
            Language::JavaScript,
            Language::TypeScript,
        ] {
            for name in ["a\u{200c}b", "a\u{200d}b", "a\u{ad}b"] {
                assert!(
                    !is_valid_rename_identifier(language, name),
                    "{language:?} {name:?}"
                );
            }
        }
        for language in [
            Language::CSharp,
            Language::Java,
            Language::Go,
            Language::Rust,
            Language::Python,
            Language::JavaScript,
            Language::Kotlin,
        ] {
            assert!(
                !is_valid_rename_identifier(language, "cafe\u{301}"),
                "{language:?}"
            );
        }
        for language in [
            Language::Go,
            Language::Java,
            Language::CSharp,
            Language::Rust,
            Language::Python,
        ] {
            assert!(is_valid_rename_identifier(language, "变量"), "{language:?}");
        }
        // tree-sitter-java's identifier token uses XID, unlike Java itself.
        assert!(!is_valid_rename_identifier(Language::Java, "\u{37a}"));
        assert!(!is_valid_rename_identifier(Language::Go, "\u{37a}"));
        assert!(!is_valid_rename_identifier(Language::CSharp, "a\u{ad}"));
        assert!(!is_valid_rename_identifier(Language::Kotlin, "\u{2160}"));
        assert!(!is_valid_rename_identifier(Language::Scala, "a\u{660}"));
        assert!(!is_valid_rename_identifier(Language::Php, "a\u{a0}"));
        assert!(!is_valid_rename_identifier(Language::Ruby, "a\u{a0}"));
        assert!(!is_valid_rename_identifier(Language::Python, "x\u{37a}"));
        assert!(!is_valid_rename_identifier(Language::Rust, "x\u{37a}"));
        for language in [Language::JavaScript, Language::TypeScript] {
            for name in ["$x", "x$"] {
                assert!(
                    is_valid_rename_identifier(language, name),
                    "{language:?} {name:?}"
                );
            }
            // ID_Start but not selected by the shared identifier scanner.
            assert!(!is_valid_rename_identifier(language, "\u{37a}"));
        }
        // Java permits `$`, but the shared identifier scanner does not select
        // it, so a renamed `$x` could not be selected again.
        assert!(!is_valid_rename_identifier(Language::Java, "$x"));
        for (language, name) in [
            (Language::Php, "$x"),
            (Language::Ruby, "@x"),
            (Language::Ruby, "@@x"),
            (Language::Ruby, "$x"),
            (Language::Ruby, "x?"),
            (Language::Ruby, "x!"),
            (Language::JavaScript, "#x"),
            (Language::TypeScript, "#x"),
            (Language::Rust, "r#fn"),
            (Language::CSharp, "@class"),
            (Language::Kotlin, "`when`"),
            (Language::Scala, "`type`"),
        ] {
            assert!(
                !is_valid_rename_identifier(language, name),
                "{language:?} {name}"
            );
        }
    }

    #[test]
    fn budgeted_query_cache_cell_evicts_and_falls_back_on_refusal() {
        use super::{QueryCacheCell, complete_query_cache_cell};
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{Language, TestProject};
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(std::sync::Arc::new(TestProject::new(
            root.path(),
            Language::Rust,
        )));

        let budget = RetentionBudget::for_test_capacity(8_192);
        let cell =
            QueryCacheCell::<Vec<u8>>::new_budgeted(&budget, "test.cell.bytes", |v| v.capacity());
        let builds = AtomicUsize::new(0);
        let first = complete_query_cache_cell(&analyzer, &cell, || {
            builds.fetch_add(1, Ordering::SeqCst);
            vec![7u8; 2_048]
        });
        assert_eq!(first.len(), 2_048);
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(budget.accounted_bytes() >= 2_048);

        let second = complete_query_cache_cell(&analyzer, &cell, || {
            builds.fetch_add(1, Ordering::SeqCst);
            vec![9u8; 2_048]
        });
        assert_eq!(second, first);
        assert_eq!(builds.load(Ordering::SeqCst), 1);

        cell.invalidate();
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);

        // Zero-capacity budget refuses retention and returns a request-local fallback.
        let zero_budget = RetentionBudget::retain_nothing();
        let refused_cell =
            QueryCacheCell::<Vec<u8>>::new_budgeted(&zero_budget, "test.cell.refused", |v| {
                v.capacity()
            });
        let a = complete_query_cache_cell(&analyzer, &refused_cell, || {
            builds.fetch_add(1, Ordering::SeqCst);
            vec![1u8; 128]
        });
        let b = complete_query_cache_cell(&analyzer, &refused_cell, || {
            builds.fetch_add(1, Ordering::SeqCst);
            vec![2u8; 128]
        });
        assert_eq!(a[0], 1);
        assert_eq!(b[0], 2);
        assert_eq!(builds.load(Ordering::SeqCst), 3);
        assert_eq!(zero_budget.accounted_bytes(), 0);
    }

    #[test]
    fn dedicated_replayable_cell_recomputes_after_eviction() {
        use super::{BudgetedArcCell, replayable_budgeted_arc_cell_on_dedicated_pool};
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{
            AnalyzerQueryScope, IAnalyzer, Language, QueryReadIncomplete, TestProject,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(std::sync::Arc::new(TestProject::new(
            root.path(),
            Language::CSharp,
        )));
        let budget = RetentionBudget::for_test_capacity(16_384);
        let cell = BudgetedArcCell::new_replayable(&budget, "19398.eviction", |_| 0);
        let builds = AtomicUsize::new(0);
        let observe = || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let answer = replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || {
                builds.fetch_add(1, Ordering::Relaxed);
                analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "stable gap".into(),
                ));
                42
            });
            (*answer.value(), scope.captured_read_incompleteness())
        };
        let first = observe();
        assert_eq!(observe(), first);
        assert_eq!(builds.load(Ordering::Relaxed), 1);
        cell.region.evict_all_for_test();
        budget.run_pending_tasks();
        assert_eq!(observe(), first);
        assert!(!first.1.is_empty());
        assert_eq!(builds.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn budgeted_arc_cell_keeps_charge_while_external_arc_survives_and_resets_on_drop() {
        use super::{BudgetedArcCell, complete_budgeted_arc_cell_pool};
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{Language, TestProject};
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(std::sync::Arc::new(TestProject::new(
            root.path(),
            Language::Rust,
        )));
        let budget = RetentionBudget::for_test_capacity(16_384);
        let cell = BudgetedArcCell::<Vec<u8>>::new(&budget, "test.arc_cell", |v| v.capacity());

        let held = complete_budgeted_arc_cell_pool(
            &analyzer,
            &cell,
            || vec![3u8; 4_096],
            || vec![3u8; 4_096],
        );
        let resident_bytes = budget.accounted_bytes();
        assert!(resident_bytes >= 4_096);

        // Eviction while external Arc survives keeps payload charged and revivable.
        cell.region.evict_all_for_test();
        assert!(budget.accounted_bytes() >= 4_096);
        let revived = cell.get().expect("held Arc revives");
        assert!(std::sync::Arc::ptr_eq(&held, &revived));
        drop(revived);

        cell.invalidate_all();
        budget.run_pending_tasks();
        assert!(budget.accounted_bytes() >= 4_096);
        drop(held);
        drop(cell);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn replayable_query_cache_charges_budget_and_enforces_byte_cap() {
        use super::{
            build_replayable_query_cache_with_cap, read_replayable_query_cache,
            replayable_query_cache_value,
        };
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{Language, TestProject};
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(std::sync::Arc::new(TestProject::new(
            root.path(),
            Language::Rust,
        )));
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let cache = build_replayable_query_cache_with_cap::<u64, Vec<u8>>(
            &budget,
            "test.replayable.capped",
            8 * 1024,
            |_| std::mem::size_of::<u64>(),
            |v| v.capacity(),
        );

        let first = read_replayable_query_cache(&cache, &1, || {
            replayable_query_cache_value(&analyzer, || vec![1u8; 4_096])
        });
        assert!(budget.accounted_bytes() >= 4_096);
        drop(first);

        // Second 4 KiB entry forces byte-cap eviction of the first.
        let second = read_replayable_query_cache(&cache, &2, || {
            replayable_query_cache_value(&analyzer, || vec![2u8; 4_096])
        });
        budget.run_pending_tasks();
        assert!(cache.get(&1).is_none());
        assert!(cache.get(&2).is_some());
        drop(second);

        cache.invalidate_all();
        drop(cache);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }
}

/// Shared workspace member-mutation memo machinery.
pub mod mutation_memo {
    use crate::analyzer::IAnalyzer;
    use crate::analyzer::common::{QueryCacheBuildReceipt, capture_query_cache_build};
    use crate::analyzer::i_analyzer::join_execution_dependence;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_core::domain_memo::{ReplayEntry, ReplayingRegion};
    use brokk_bifrost_core::retention_budget::{BudgetedValue, RetainedBytes};

    /// The selected source view and input epoch that own a mutation scan.
    #[derive(Clone, Debug, Eq, Hash, PartialEq)]
    pub struct MutationScopeKey {
        scope: crate::analyzer::ReadKey,
        epoch: u64,
        generation: u64,
        view: Option<brokk_bifrost_core::analyzer::project::ProjectViewStamp>,
        view_owner: u64,
    }

    impl MutationScopeKey {
        pub fn new(
            analyzer: &dyn IAnalyzer,
            scope: crate::analyzer::ReadKey,
            epoch: u64,
            generation: u64,
        ) -> Self {
            Self {
                scope,
                epoch,
                generation,
                view: analyzer.project().view_stamp(),
                view_owner: analyzer.request_memo_owner_id(),
            }
        }

        /// Remove request-owner identity from a key used across requests.
        pub fn for_epoch(&self) -> Self {
            let mut scope = self.clone();
            scope.view_owner = 0;
            scope
        }

        pub fn is_current(&self, analyzer: &dyn IAnalyzer, epoch: u64) -> bool {
            self.epoch == epoch
                && self.generation == analyzer.project().analysis_generation()
                && self.view == analyzer.project().view_stamp()
                && self.view_owner == analyzer.request_memo_owner_id()
        }
    }

    impl RetainedBytes for MutationScopeKey {
        fn retained_bytes(&self) -> usize {
            std::mem::size_of::<Self>()
                + self.scope.retained_bytes()
                + self.view.as_ref().map_or(0, RetainedBytes::retained_bytes)
        }
    }

    /// A JS/TS receipt charged once for all member projections that share it.
    pub struct SharedPublished<T> {
        pub value: T,
        receipt:
            std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<QueryCacheBuildReceipt>>,
    }

    impl<T> ReplayEntry for SharedPublished<T> {}

    impl<T: RetainedBytes> RetainedBytes for SharedPublished<T> {
        fn retained_bytes(&self) -> usize {
            std::mem::size_of::<Self>()
                + self
                    .value
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<T>())
        }
    }

    impl<T> SharedPublished<T> {
        fn new(
            value: T,
            receipt: QueryCacheBuildReceipt,
            budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        ) -> Self {
            use brokk_bifrost_core::{
                allocation_size::allocation_size, retention_budget::Accounted,
            };
            let bytes = receipt
                .allocated_bytes()
                .saturating_sub(std::mem::size_of::<QueryCacheBuildReceipt>())
                + allocation_size(
                    std::mem::size_of::<Accounted<QueryCacheBuildReceipt>>()
                        + 2 * std::mem::size_of::<usize>(),
                );
            Self {
                value,
                receipt: std::sync::Arc::new(Accounted::charged_with_bytes(budget, receipt, bytes)),
            }
        }

        fn uncached(value: T, receipt: QueryCacheBuildReceipt) -> Self {
            Self {
                value,
                receipt: std::sync::Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::uncharged(receipt),
                ),
            }
        }

        pub fn project<U>(&self, value: U) -> SharedPublished<U> {
            SharedPublished {
                value,
                receipt: self.receipt.clone(),
            }
        }

        pub fn replay(&self) {
            self.receipt.replay();
        }

        pub fn has_js_ts_selected_inventories(&self) -> bool {
            self.receipt.has_js_ts_selected_inventories()
        }

        fn is_receipt_charged(&self) -> bool {
            use brokk_bifrost_core::retention_budget::SelfCharged;
            self.receipt.allocation_charge().is_charged()
        }

        pub fn is_complete(&self) -> bool {
            self.is_receipt_charged()
                && self.receipt.is_complete()
                && self.receipt.unattributed_reads() == 0
        }
    }

    /// A fill's value, and whether later questions may reuse it. A value built on
    /// a transient failure answers the question that built it and is not kept, so
    /// the next question tries again.
    pub struct Fill<T> {
        pub value: T,
        pub reusable: bool,
    }

    /// Why a fill produced nothing the region keeps.
    enum Unpublished<T> {
        Abandoned,
        Unreusable(T),
    }

    fn publish_entry<K, T>(
        region: &ReplayingRegion<K, T>,
        key: K,
        cancellation: &CancellationToken,
        build: impl FnOnce() -> Result<T, Unpublished<T>>,
        replay: impl FnOnce(&T),
    ) -> Option<BudgetedValue<T>>
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
        T: ReplayEntry + Send + Sync + RetainedBytes + 'static,
    {
        match region.get_or_try_build(&key, cancellation, build, replay) {
            Ok(entry) => entry,
            Err(Unpublished::Abandoned) => None,
            Err(Unpublished::Unreusable(entry)) => Some(BudgetedValue::request_only(entry)),
        }
    }

    /// Publish a JS/TS scan only if its inventory was captured, charging its shared receipt once.
    pub fn published_js<K, T>(
        analyzer: &dyn IAnalyzer,
        region: &ReplayingRegion<K, SharedPublished<T>>,
        key: K,
        generation: u64,
        cancellation: &CancellationToken,
        stopped: &dyn Fn() -> bool,
        build: impl FnOnce() -> Option<Fill<T>>,
    ) -> Option<BudgetedValue<SharedPublished<T>>>
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
        T: Send + Sync + RetainedBytes + 'static,
    {
        let budget = analyzer.snapshot_caches()?.retention_budget();
        published(
            analyzer,
            region,
            key,
            generation,
            cancellation,
            stopped,
            budget,
            QueryCacheBuildReceipt::has_js_ts_selected_inventories,
            build,
        )
    }

    /// Publish a scan with a charged, shared receipt if its admission predicate holds.
    #[allow(clippy::too_many_arguments)]
    pub fn published<K, T>(
        analyzer: &dyn IAnalyzer,
        region: &ReplayingRegion<K, SharedPublished<T>>,
        key: K,
        generation: u64,
        cancellation: &CancellationToken,
        stopped: &dyn Fn() -> bool,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        admit: impl FnOnce(&QueryCacheBuildReceipt) -> bool,
        build: impl FnOnce() -> Option<Fill<T>>,
    ) -> Option<BudgetedValue<SharedPublished<T>>>
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
        T: Send + Sync + RetainedBytes + 'static,
    {
        publish_entry(
            region,
            key,
            cancellation,
            || {
                let (fill, receipt) = capture_query_cache_build(analyzer, build);
                let fill = fill.ok_or(Unpublished::Abandoned)?;
                if stopped() {
                    return Err(Unpublished::Abandoned);
                }
                if analyzer.project().analysis_generation() != generation {
                    join_execution_dependence(analyzer);
                    return Err(Unpublished::Abandoned);
                }
                let reusable = fill.reusable
                    && !receipt.has_execution_dependences()
                    && receipt.unattributed_reads() == 0
                    && admit(&receipt);
                if !reusable {
                    return Err(Unpublished::Unreusable(SharedPublished::uncached(
                        fill.value, receipt,
                    )));
                }
                let entry = SharedPublished::new(fill.value, receipt, budget);
                if entry.is_receipt_charged() {
                    Ok(entry)
                } else {
                    Err(Unpublished::Unreusable(entry))
                }
            },
            |hit| hit.receipt.replay(),
        )
    }

    /// A completed per-member answer retained within an input epoch.
    #[derive(Clone, Eq, Hash, PartialEq)]
    pub struct MemberKey {
        owner: String,
        member: String,
    }

    pub type MemberCache<V> = crate::analyzer::common::BudgetedKeyedCache<MemberKey, V>;

    pub fn member_cache<V: Send + Sync + 'static>(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        name: &'static str,
    ) -> MemberCache<V> {
        MemberCache::with_entry_cap(
            budget,
            name,
            Some(4096),
            |key| key.owner.capacity() + key.member.capacity(),
            |_| 0,
        )
    }

    /// A completed per-member answer, and whether its scan may be reused.
    ///
    /// Incomplete scans return None and are never retained across requests.
    /// A miss runs under one capture of the whole scan, and that capture alone
    /// decides reuse: only a clean closed component that answered is kept. An
    /// unclean but complete scan still answers this caller and replays its
    /// whole receipt into it, and is kept nowhere, so the next question scans
    /// again and carries the same evidence. A clean capture replays nothing:
    /// the caller's authority records the answer Fact, which covers the scan's
    /// own keys, so a clean closure never widens the caller's receipt.
    pub fn completed_member<V: Copy + Send + Sync + 'static>(
        analyzer: &dyn IAnalyzer,
        memo: &MemberCache<V>,
        owner: &str,
        member: &str,
        scan: impl FnOnce() -> Option<V>,
    ) -> (Option<V>, bool) {
        let key = MemberKey {
            owner: owner.to_owned(),
            member: member.to_owned(),
        };
        if let Some(answer) = memo.get(&key) {
            // A cancelled request gets no answer from a kept entry: the hit
            // polls before it serves, and records the cancellation once.
            if analyzer
                .active_query_cancellation()
                .is_some_and(|token| token.is_cancelled())
            {
                analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
                return (None, false);
            }
            return (Some(**answer), true);
        }
        let (answer, receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, scan);
        if !receipt.reusable_closed_component() {
            receipt.replay(analyzer);
            return (answer, false);
        }
        if let Some(answer) = answer {
            memo.insert(key, answer);
        }
        (answer, true)
    }

    /// Attribute a completed per-member answer on both a fill and a hit.
    ///
    /// An answer from an unclean scan is attributed as its source, never as a
    /// Fact: the caller learns what the scan read, not that the answer holds.
    pub fn read_completed_member<V: Copy + Send + Sync + 'static>(
        memo: &crate::analyzer::workspace_authority::WorkspaceAuthorityMemo<MemberCache<V>>,
        analyzer: &dyn IAnalyzer,
        owner: &str,
        member: &str,
        scan: impl FnOnce() -> Option<V>,
        inputs: impl FnOnce(Option<V>) -> crate::analyzer::workspace_authority::AuthorityInputs<'static>,
    ) -> Option<V> {
        let (answer, _) = memo.read(
            &crate::analyzer::workspace_authority::memo_attribution(analyzer),
            |cache| completed_member(analyzer, cache, owner, member, scan),
            |(answer, certified)| inputs(if *certified { *answer } else { None }),
        );
        answer
    }

    /// Walk the selected inventory until the caller stops or a file decides the index.
    /// The callback returns a value only when the walk has reached a terminal event.
    pub fn walk_files<'a, F: 'a, T>(
        files: impl IntoIterator<Item = &'a F>,
        stopped: &dyn Fn() -> bool,
        mut visit: impl FnMut(&'a F) -> std::ops::ControlFlow<T>,
    ) -> Option<Option<T>> {
        for file in files {
            if stopped() {
                return None;
            }
            if let std::ops::ControlFlow::Break(result) = visit(file) {
                return Some(Some(result));
            }
        }
        Some(None)
    }

    pub type EpochAnswerCache<K, T> =
        crate::analyzer::common::BudgetedKeyedCache<K, SharedPublished<T>>;

    pub fn epoch_answer_cache<K, T>(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        name: &'static str,
    ) -> crate::analyzer::common::BudgetedKeyedCache<K, SharedPublished<T>>
    where
        K: Clone + Eq + std::hash::Hash + Send + Sync + RetainedBytes + 'static,
        T: Send + Sync + RetainedBytes + 'static,
    {
        crate::analyzer::common::BudgetedKeyedCache::with_entry_cap(
            budget,
            name,
            Some(4096),
            RetainedBytes::retained_bytes,
            |value: &SharedPublished<T>| {
                value
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<SharedPublished<T>>())
            },
        )
    }

    /// A capped completed-answer bundle for one selected analyzer and input epoch.
    pub struct EpochAnswers<K, T> {
        #[cfg(any(test, feature = "test-support"))]
        hits: std::sync::atomic::AtomicUsize,
        #[cfg(any(test, feature = "test-support"))]
        bypasses: std::sync::atomic::AtomicUsize,
        budget: brokk_bifrost_core::retention_budget::RetentionBudget,
        state: std::sync::RwLock<(u64, std::sync::Arc<EpochAnswerCache<K, T>>)>,
    }

    impl<K, T> EpochAnswers<K, T>
    where
        K: Clone + Eq + std::hash::Hash + Send + Sync + RetainedBytes + 'static,
        T: Send + Sync + RetainedBytes + 'static,
    {
        pub fn new(budget: &brokk_bifrost_core::retention_budget::RetentionBudget) -> Self {
            let epoch = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
            Self {
                #[cfg(any(test, feature = "test-support"))]
                hits: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(any(test, feature = "test-support"))]
                bypasses: std::sync::atomic::AtomicUsize::new(0),
                budget: budget.clone(),
                state: std::sync::RwLock::new((
                    epoch,
                    std::sync::Arc::new(epoch_answer_cache(
                        budget,
                        "analysis.module_member_mutation",
                    )),
                )),
            }
        }

        #[cfg(any(test, feature = "test-support"))]
        pub fn record_hit_for_test(&self) {
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        #[cfg(any(test, feature = "test-support"))]
        pub fn record_bypass_for_test(&self) {
            self.bypasses
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        #[cfg(any(test, feature = "test-support"))]
        pub fn bypasses_for_test(&self) -> usize {
            self.bypasses.load(std::sync::atomic::Ordering::Relaxed)
        }

        #[cfg(any(test, feature = "test-support"))]
        pub fn hits_for_test(&self) -> usize {
            self.hits.load(std::sync::atomic::Ordering::Relaxed)
        }

        pub fn for_epoch(
            &self,
            epoch: u64,
        ) -> std::sync::Arc<crate::analyzer::common::BudgetedKeyedCache<K, SharedPublished<T>>>
        {
            let state = self.state.read().expect("mutation epoch memo poisoned");
            if state.0 == epoch {
                return state.1.clone();
            }
            drop(state);
            let mut state = self.state.write().expect("mutation epoch memo poisoned");
            let current = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
            if state.0 != current {
                *state = (
                    current,
                    std::sync::Arc::new(epoch_answer_cache(
                        &self.budget,
                        "analysis.module_member_mutation",
                    )),
                );
            }
            state.1.clone()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use brokk_bifrost_core::retention_budget::{RetentionBudget, SelfCharged};
        use std::sync::Arc;

        #[test]
        fn member_projections_charge_one_shared_scan_receipt() {
            let budget = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
            let keys = (0..512)
                .map(|index| crate::analyzer::ReadKey::PathAbsent {
                    language: crate::analyzer::Language::JavaScript,
                    rel_path: format!("workspace/source/{index:04}/{}", "member".repeat(12)).into(),
                })
                .collect::<Vec<_>>();
            let receipt = QueryCacheBuildReceipt {
                keys: Arc::from(keys),
                reasons: Vec::new(),
                completion: None,
                channels: Default::default(),
                runtime_cache_touched: false,
            };
            let index = SharedPublished::new(0u64, receipt, &budget);
            let receipt_bytes = index.receipt.allocation_charge().bytes();
            assert!(receipt_bytes > 16_384);
            let after_receipt = budget.accounted_bytes();
            assert_eq!(after_receipt, receipt_bytes);
            let projections = [
                index.project(1u64),
                index.project(2u64),
                index.project(3u64),
            ];
            assert!(
                projections
                    .iter()
                    .all(|member| Arc::ptr_eq(&index.receipt, &member.receipt))
            );
            assert_eq!(
                budget.accounted_bytes(),
                after_receipt,
                "projections share the charged receipt"
            );
            assert!(projections.iter().all(
                |member| member.retained_bytes() == std::mem::size_of::<SharedPublished<u64>>()
            ));
            let epoch = EpochAnswers::<String, u64>::new(&budget);
            let cache =
                epoch.for_epoch(brokk_bifrost_core::analyzer::project::analyzer_input_epoch());
            for (name, member) in ["one", "two", "three"].into_iter().zip(projections) {
                drop(cache.insert(name.to_owned(), member));
            }
            assert_eq!(cache.region().stats().entries, 3);
            assert!(
                budget.accounted_bytes() - after_receipt < receipt_bytes,
                "three member entries must not each pay for the receipt"
            );
            drop(index);
            assert!(
                budget.accounted_bytes() >= receipt_bytes,
                "the shared receipt remains charged while its member entries survive"
            );
            drop(cache);
            drop(epoch);
            assert_eq!(
                budget.accounted_bytes(),
                0,
                "the final owner releases the receipt charge"
            );
        }
    }
}

#[cfg(test)]
mod budgeted_arc_cell_refusal_tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: budgeted cell backing refusals did not report repeated full builds"
    )]
    fn budgeted_arc_cell_backing_refusal_metrics_follow_all_build_paths() {
        use super::{BudgetedArcCell, RetentionBudget, budgeted_accounted_bytes};
        use brokk_bifrost_core::analyzer::carried_context::{
            EvaluationExecution, ResidentRefusalScope,
        };
        use std::sync::Arc;
        for method in 0..3 {
            for tight in [false, true] {
                let budget = RetentionBudget::for_test_capacity(if tight { 1 } else { 65_536 });
                let cell = BudgetedArcCell::new(&budget, "22182.cell", |v: &Vec<u8>| v.capacity());
                let evaluation = Arc::new(EvaluationExecution::default());
                let _evaluation_guard = evaluation.install();
                let scope = Arc::new(ResidentRefusalScope::default());
                let _scope_guard = scope.install();
                for _ in 0..3 {
                    let result = match method {
                        0 => cell.get_or_build(|| vec![1u8; 128], || vec![1u8; 128]),
                        1 => cell.get_or_build_pool_independent(|| vec![1u8; 128]),
                        _ => cell.get_or_build_on_dedicated_pool(|| vec![1u8; 128]),
                    };
                    assert_eq!(result.len(), 128);
                }
                let n = if tight { 3 } else { 1 };
                assert_eq!(cell.full_build_count(), n);
                let stats = cell.region_stats();
                assert_eq!(stats.full_builds, n);
                let snapshot = budget.snapshot();
                let observed = snapshot
                    .regions
                    .iter()
                    .find(|r| r.name == "22182.cell")
                    .expect("cell region");
                assert_eq!(observed.stats.full_builds, n);
                assert_eq!(stats.refused_admissions, if tight { 3 } else { 0 });
                assert_eq!(stats.backing_refusals, if tight { 3 } else { 0 });
                assert_eq!(
                    stats.backing_refused_bytes,
                    if tight {
                        3 * budgeted_accounted_bytes::<Vec<u8>>(128) as u64
                    } else {
                        0
                    }
                );
                assert_eq!(scope.refused(), tight);
                assert_eq!(evaluation.resident_refusals(), if tight { 3 } else { 0 });
            }
        }
        let budget = RetentionBudget::for_test_capacity(65_536);
        let cell = BudgetedArcCell::with_byte_cap(&budget, "22182.entry-cap", 0, |_: &Vec<u8>| 128);
        drop(cell.get_or_build_pool_independent(|| vec![1u8; 128]));
        let stats = cell.region_stats();
        assert_eq!(stats.refused_admissions, 1);
        assert_eq!(
            (stats.backing_refusals, stats.backing_refused_bytes),
            (0, 0)
        );
    }
}

#[cfg(test)]
mod active_scan_budgeted_cell_tests {
    use super::*;
    use crate::analyzer::workspace::EmptyAnalyzer;
    use crate::analyzer::{Language, TestProject};
    use brokk_bifrost_core::analyzer::carried_context::{
        ActiveScanInputsGuard, EvaluationExecution, ResidentRefusalScope, active_scan_input_bundle,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn wait_for_release(rx: &std::sync::mpsc::Receiver<()>, phase: &str) {
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("timed out waiting for release: {phase}")
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: repeated scan fills under resident refusal rebuilt uncharged indexes"
    )]
    fn active_scan_reuses_charged_refusal_and_releases_it() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.active", |v: &Vec<u8>| v.capacity());
        let builds = AtomicUsize::new(0);
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        for expected in 1..=2 {
            let guard = ActiveScanInputsGuard::enter();
            let slot =
                active_scan_input_bundle::<ActiveScanSlot<Vec<u8>>>(budget.owner_id()).unwrap();
            for _ in 0..5 {
                let scope = Arc::new(ResidentRefusalScope::default());
                let _capture = scope.install();
                let value = complete_budgeted_arc_cell_in_active_scan(
                    &analyzer,
                    &cell,
                    Some(&slot),
                    || {
                        builds.fetch_add(1, Ordering::Relaxed);
                        vec![1; 128]
                    },
                );
                assert!(value.allocation_charge().is_charged());
                assert!(value.allocation_charge().resident_refused());
                assert!(scope.refused());
                assert!(budget.accounted_bytes() >= 128);
            }
            assert_eq!(builds.load(Ordering::Relaxed), expected);
            assert_eq!(evaluation.resident_refusals(), expected as u64);
            drop(slot);
            drop(guard);
            assert_eq!(budget.accounted_bytes(), 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: invalidation must fence old cell fills from new residents"
    )]
    fn invalidation_fences_in_flight_generation() {
        let budget = RetentionBudget::for_test_capacity(65536);
        let cell = Arc::new(BudgetedArcCell::new(
            &budget,
            "22182.generation",
            |v: &Vec<u8>| v.capacity(),
        ));
        std::thread::scope(|scope| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let old_cell = Arc::clone(&cell);
            let old = scope.spawn(move || {
                old_cell.get_or_build_pool_independent(|| {
                    started_tx.send(()).unwrap();
                    wait_for_release(&release_rx, "worker");
                    vec![1]
                })
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("worker start timed out or worker panicked");
            cell.invalidate_all();
            let new = cell.get_or_build_pool_independent(|| vec![2]);
            release_tx.send(()).unwrap();
            assert_eq!(&**old.join().unwrap(), &[1]);
            assert_eq!(&**new, &[2]);
            assert_eq!(&**cell.get().unwrap(), &[2]);
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: a stopped waiter must not detach an active cell wave"
    )]
    fn stopped_while_waiter_keeps_foreign_builder_wave() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.while", |v: &Vec<u8>| v.capacity());
        std::thread::scope(|scope| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let builder = scope.spawn(move || {
                let release_rx = Mutex::new(release_rx);
                let build = || {
                    started_tx.send(()).expect("builder start receiver dropped");
                    wait_for_release(&release_rx.lock().unwrap(), "builder");
                    Some(vec![1u8; 128])
                };
                complete_budgeted_arc_cell_pool_while(
                    analyzer_ref,
                    cell_ref,
                    &|| true,
                    build,
                    build,
                )
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("worker start timed out or worker panicked");
            let (_, original) = cell.join_epoch();
            assert!(
                complete_budgeted_arc_cell_pool_while(
                    &analyzer,
                    &cell,
                    &|| false,
                    || panic!("waiter built"),
                    || panic!("waiter built")
                )
                .is_none()
            );
            let (_, following) = cell.join_epoch();
            assert!(
                Arc::ptr_eq(&original, &following),
                "stopped waiter detached the active wave"
            );
            release_tx.send(()).unwrap();
            assert_eq!(builder.join().unwrap().unwrap().len(), 128);
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: detached old generation clearing must not evict the next generation"
    )]
    fn old_generation_clear_preserves_new_generation() {
        let budget = RetentionBudget::for_test_capacity(65536);
        let cell = BudgetedArcCell::new(&budget, "22182.old-clear", |v: &Vec<u8>| v.capacity());
        drop(cell.get_or_build_pool_independent(|| vec![1]));
        std::thread::scope(|threads| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let cell_ref = &cell;
            let invalidator = threads.spawn(move || {
                CELL_INVALIDATE_AFTER_SWAP.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        started_tx.send(()).unwrap();
                        wait_for_release(&release_rx, "worker");
                    }))
                });
                cell_ref.invalidate_all();
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("worker start timed out or worker panicked");
            let new = cell.get_or_build_pool_independent(|| vec![2]);
            release_tx.send(()).unwrap();
            invalidator.join().unwrap();
            assert_eq!(&**new, &[2]);
            assert_eq!(&**cell.get().unwrap(), &[2]);
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: exited and unwound scans must release charged inputs"
    )]
    fn exited_and_unwound_scans_release_input() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.abort", |v: &Vec<u8>| v.capacity());
        for unwind in [false, true] {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = ActiveScanInputsGuard::enter();
                let slot =
                    active_scan_input_bundle::<ActiveScanSlot<Vec<u8>>>(budget.owner_id()).unwrap();
                drop(complete_budgeted_arc_cell_in_active_scan(
                    &analyzer,
                    &cell,
                    Some(&slot),
                    || vec![1; 128],
                ));
                assert!(budget.accounted_bytes() >= 128);
                if unwind {
                    panic!("exercise unwind");
                }
            }));
            assert_eq!(outcome.is_err(), unwind);
            assert_eq!(budget.accounted_bytes(), 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: retained fills must not reuse the ordinary request scan slot"
    )]
    fn active_slot_respects_retained_fill_domain() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.domain", |v: &Vec<u8>| v.capacity());
        let _guard = ActiveScanInputsGuard::enter();
        let slot = active_scan_input_bundle::<ActiveScanSlot<Vec<u8>>>(budget.owner_id()).unwrap();
        let outer = crate::analyzer::AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            **complete_budgeted_arc_cell_in_active_scan(&analyzer, &cell, Some(&slot), || vec![1]),
            [1]
        );
        {
            let _fill = crate::analyzer::AnalyzerQueryScope::for_retained_fill(&analyzer);
            assert_eq!(
                **complete_budgeted_arc_cell_in_active_scan(
                    &analyzer,
                    &cell,
                    Some(&slot),
                    || vec![2]
                ),
                [2]
            );
        }
        assert_eq!(
            **complete_budgeted_arc_cell_in_active_scan(&analyzer, &cell, Some(&slot), || vec![3]),
            [3]
        );
        drop(outer);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: nested active scan fills must not deadlock a single-worker pool"
    )]
    fn nested_active_fills_work_on_one_worker() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let outer = BudgetedArcCell::new(&budget, "22182.outer", |v: &Vec<u8>| v.capacity());
        let inner = BudgetedArcCell::new(&budget, "22182.inner", |v: &Vec<u8>| v.capacity());
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        pool.install(|| {
            let _guard = ActiveScanInputsGuard::enter();
            let outer_slot = ActiveScanSlot::default();
            let inner_slot = ActiveScanSlot::default();
            let result = complete_budgeted_arc_cell_in_active_scan(
                &analyzer,
                &outer,
                Some(&outer_slot),
                || {
                    let nested = complete_budgeted_arc_cell_in_active_scan(
                        &analyzer,
                        &inner,
                        Some(&inner_slot),
                        || vec![1u8],
                    );
                    vec![nested[0] + 1]
                },
            );
            assert_eq!(&**result, &[2]);
        });
        assert_eq!(budget.accounted_bytes(), 0);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: post-join slot hits must not detach a foreign wave"
    )]
    fn post_join_slot_hit_keeps_foreign_wave() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.foreign-wave", |v: &Vec<u8>| v.capacity());
        let slot = Arc::new(ActiveScanSlot::default());
        let value = Arc::new(Accounted::owner_accounted_with_bytes(&budget, vec![7u8], 1));
        let (generation, foreign) = cell.join_epoch();
        std::thread::scope(|scope| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let worker_wave = foreign.clone();
            let worker = scope.spawn(move || {
                worker_wave.get_or_try_build_wave_inline(|| {
                    started_tx.send(()).unwrap();
                    wait_for_release(&release_rx, "worker");
                    Ok::<_, FailedBudgetedBuild<Vec<u8>>>(Arc::new(Accounted::uncharged(vec![8])))
                })
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("worker start timed out or worker panicked");
            let hook_slot = slot.clone();
            let hook_value = value.clone();
            ACTIVE_SCAN_AFTER_JOIN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    *hook_slot.cached.lock().unwrap() = Some((generation, None, hook_value))
                }))
            });
            let result =
                complete_budgeted_arc_cell_in_active_scan(&analyzer, &cell, Some(&slot), || {
                    panic!("slot hit must not build")
                });
            assert!(Arc::ptr_eq(&result, &value));
            assert!(Arc::ptr_eq(&foreign, &cell.join_epoch().1));
            release_tx.send(()).unwrap();
            assert!(worker.join().unwrap().is_ok());
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: incomplete active fills must never enter scan slots"
    )]
    fn incomplete_fill_is_not_cached_in_active_slot() {
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.incomplete", |v: &Vec<u8>| v.capacity());
        let slot = ActiveScanSlot::default();
        for value in 1..=2 {
            let _scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let result =
                complete_budgeted_arc_cell_in_active_scan(&analyzer, &cell, Some(&slot), || {
                    analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                        "test incomplete".into(),
                    ));
                    vec![value]
                });
            assert_eq!(&**result, &[value]);
            assert!(!result.allocation_charge().is_charged());
        }
        assert!(slot.cached.lock().unwrap().is_none());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: a scan follower must not retain a foreign uncharged refused fill"
    )]
    fn foreign_uncharged_wave_is_not_cached() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.foreign", |v: &Vec<u8>| v.capacity());
        let slot = ActiveScanSlot::default();
        let evaluation = Arc::new(EvaluationExecution::default());
        std::thread::scope(|threads| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let leader_evaluation = evaluation.clone();
            let leader = threads.spawn(move || {
                let _evaluation = leader_evaluation.install();
                complete_budgeted_arc_cell(analyzer_ref, cell_ref, || {
                    started_tx.send(()).unwrap();
                    wait_for_release(&release_rx, "worker");
                    vec![4u8; 128]
                })
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("worker start timed out or worker panicked");
            let (joined_tx, joined_rx) = std::sync::mpsc::channel();
            let follower_evaluation = evaluation.clone();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let slot_ref = &slot;
            let follower = threads.spawn(move || {
                ACTIVE_SCAN_AFTER_JOIN.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        joined_tx.send(()).expect("join receiver dropped");
                    }));
                });
                let _evaluation = follower_evaluation.install();
                let refusal = Arc::new(ResidentRefusalScope::default());
                let _scope = refusal.install();
                let value = complete_budgeted_arc_cell_in_active_scan(
                    analyzer_ref,
                    cell_ref,
                    Some(slot_ref),
                    || panic!("foreign wave should supply value"),
                );
                (value, refusal.refused())
            });
            joined_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("follower join timed out or worker panicked");
            release_tx.send(()).expect("release receiver dropped");
            let built = leader.join().unwrap();
            let (followed, refused) = follower.join().unwrap();
            assert!(Arc::ptr_eq(&built, &followed));
            assert!(refused);
            assert!(!followed.allocation_charge().is_charged());
            assert!(slot.cached.lock().unwrap().is_none());
            assert_eq!(evaluation.resident_refusals(), 1);
        });
        assert_eq!(budget.accounted_bytes(), 0);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: invalidated in-flight scan fills must not enter the replacement slot"
    )]
    fn stale_scan_fill_does_not_replace_new_slot() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.stale-slot", |v: &Vec<u8>| v.capacity());
        let slot = ActiveScanSlot::default();
        std::thread::scope(|threads| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let slot_ref = &slot;
            let old = threads.spawn(move || {
                complete_budgeted_arc_cell_in_active_scan(
                    analyzer_ref,
                    cell_ref,
                    Some(slot_ref),
                    || {
                        started_tx.send(()).unwrap();
                        wait_for_release(&release_rx, "worker");
                        vec![1u8; 128]
                    },
                )
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("worker start timed out or worker panicked");
            cell.invalidate_all();
            let new =
                complete_budgeted_arc_cell_in_active_scan(&analyzer, &cell, Some(&slot), || {
                    vec![2u8; 128]
                });
            release_tx.send(()).unwrap();
            assert_eq!(old.join().unwrap()[0], 1);
            assert_eq!(new[0], 2);
            assert_eq!(slot.get(cell.current_generation(), None).unwrap()[0], 2);
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: charged wave followers must preserve refusal evidence without recounting"
    )]
    fn charged_wave_follower_preserves_refusal_scope() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.charged-wave", |v: &Vec<u8>| v.capacity());
        let slot = ActiveScanSlot::default();
        let evaluation = Arc::new(EvaluationExecution::default());
        std::thread::scope(|threads| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let leader_evaluation = evaluation.clone();
            let leader = threads.spawn(move || {
                let _evaluation = leader_evaluation.install();
                let leader_slot = ActiveScanSlot::default();
                complete_budgeted_arc_cell_in_active_scan(
                    analyzer_ref,
                    cell_ref,
                    Some(&leader_slot),
                    || {
                        started_tx.send(()).unwrap();
                        wait_for_release(&release_rx, "worker");
                        vec![4u8; 128]
                    },
                )
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("worker start timed out or worker panicked");
            let (joined_tx, joined_rx) = std::sync::mpsc::channel();
            let follower_evaluation = evaluation.clone();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let slot_ref = &slot;
            let follower = threads.spawn(move || {
                ACTIVE_SCAN_AFTER_JOIN.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        joined_tx.send(()).expect("join receiver dropped");
                    }));
                });
                let _evaluation = follower_evaluation.install();
                let refusal = Arc::new(ResidentRefusalScope::default());
                let _scope = refusal.install();
                let value = complete_budgeted_arc_cell_in_active_scan(
                    analyzer_ref,
                    cell_ref,
                    Some(slot_ref),
                    || panic!("foreign wave should supply value"),
                );
                (value, refusal.refused())
            });
            joined_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("follower join timed out or worker panicked");
            release_tx.send(()).expect("release receiver dropped");
            let built = leader.join().unwrap();
            let (followed, refused) = follower.join().unwrap();
            assert!(Arc::ptr_eq(&built, &followed));
            assert!(refused);
            assert!(followed.allocation_charge().is_charged());
            assert!(slot.cached.lock().unwrap().is_some());
            assert_eq!(evaluation.resident_refusals(), 1);
        });
        assert!(budget.accounted_bytes() >= 128);
        drop(slot);
        assert_eq!(budget.accounted_bytes(), 0);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: publish a refused scan input before detaching its wave"
    )]
    fn active_scan_publishes_before_finishing_wave() {
        use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
        use std::time::Duration;
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.publish-before-finish", |v: &Vec<u8>| {
            v.capacity()
        });
        let _guard = ActiveScanInputsGuard::enter();
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let context = CarriedContext::current();
        let slot = active_scan_input_bundle::<ActiveScanSlot<Vec<u8>>>(budget.owner_id()).unwrap();
        let builds = AtomicUsize::new(0);
        std::thread::scope(|threads| {
            let (paused_tx, paused_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let (result_tx, result_rx) = std::sync::mpsc::channel();
            let context_a = context.clone();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let slot_ref = &slot;
            let builds_ref = &builds;
            let first = threads.spawn(move || {
                context_a.run(|| {
                    ACTIVE_SCAN_BEFORE_PUBLISH.with(|hook| {
                        *hook.borrow_mut() = Some(Box::new(move || {
                            paused_tx.send(()).expect("pause receiver dropped");
                            wait_for_release(&release_rx, "publication");
                        }))
                    });
                    complete_budgeted_arc_cell_in_active_scan(
                        analyzer_ref,
                        cell_ref,
                        Some(slot_ref),
                        || {
                            builds_ref.fetch_add(1, Ordering::SeqCst);
                            vec![1u8; 128]
                        },
                    )
                })
            });
            let paused = paused_rx.recv_timeout(Duration::from_secs(10));
            paused.expect("builder did not reach publication hook");
            assert!(cell.get().is_none(), "refused value must not be resident");
            let context_b = context.clone();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let slot_ref = &slot;
            let builds_ref = &builds;
            let second = threads.spawn(move || {
                context_b.run(|| {
                    let refusal = Arc::new(ResidentRefusalScope::default());
                    let _scope = refusal.install();
                    let value = complete_budgeted_arc_cell_in_active_scan(
                        analyzer_ref,
                        cell_ref,
                        Some(slot_ref),
                        || {
                            builds_ref.fetch_add(1, Ordering::SeqCst);
                            vec![2u8; 128]
                        },
                    );
                    result_tx
                        .send((value, refusal.refused()))
                        .expect("result receiver dropped");
                })
            });
            let received = result_rx.recv_timeout(Duration::from_secs(10));
            release_tx.send(()).expect("release receiver dropped");
            let first = first.join().unwrap();
            second.join().unwrap();
            let (second, refused) = received.expect("slot hit blocked before wave release");
            assert!(refused);
            assert!(Arc::ptr_eq(&first, &second));
            assert_eq!(cell.full_build_count(), 1);
            assert_eq!(builds.load(Ordering::SeqCst), 1);
            assert_eq!(cell.region_stats().backing_refusals, 1);
            let third =
                complete_budgeted_arc_cell_in_active_scan(&analyzer, &cell, Some(&slot), || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    vec![3u8; 128]
                });
            assert!(Arc::ptr_eq(&first, &third));
            assert_eq!(cell.full_build_count(), 1);
            assert_eq!(builds.load(Ordering::SeqCst), 1);
            assert_eq!(cell.region_stats().backing_refusals, 1);
            assert_eq!(evaluation.resident_refusals(), 1);
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: different cells on one owner must not share a slot epoch"
    )]
    fn distinct_cells_have_distinct_slot_epochs() {
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let a = BudgetedArcCell::new(&budget, "22182.epoch-a", |v: &Vec<u8>| v.capacity());
        let b = BudgetedArcCell::new(&budget, "22182.epoch-b", |v: &Vec<u8>| v.capacity());
        let slot = ActiveScanSlot::default();
        assert_eq!(
            &**complete_budgeted_arc_cell_in_active_scan(&analyzer, &a, Some(&slot), || vec![1]),
            &[1]
        );
        assert_eq!(
            &**complete_budgeted_arc_cell_in_active_scan(&analyzer, &b, Some(&slot), || vec![2]),
            &[2]
        );
        assert_eq!((a.full_build_count(), b.full_build_count()), (1, 1));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: a refused charge must be recorded when its epoch is invalidated while weighing"
    )]
    fn invalidation_during_weigh_records_refusal() {
        let budget = RetentionBudget::for_test_capacity(1);
        let holder = Arc::new(std::sync::OnceLock::<
            std::sync::Weak<BudgetedArcCell<Vec<u8>>>,
        >::new());
        let weigher_holder = holder.clone();
        let cell = Arc::new(BudgetedArcCell::new(
            &budget,
            "22182.refusal-epoch",
            move |v: &Vec<u8>| {
                weigher_holder
                    .get()
                    .unwrap()
                    .upgrade()
                    .unwrap()
                    .invalidate_all();
                v.capacity()
            },
        ));
        holder.set(Arc::downgrade(&cell)).unwrap();
        let evaluation = Arc::new(EvaluationExecution::default());
        let _guard = evaluation.install();
        let generation = cell.current_generation();
        let value = cell.charge_and_retain_for_generation(generation, vec![1; 128], true);
        assert!(value.allocation_charge().resident_refused());
        assert_eq!(cell.region_stats().backing_refusals, 1);
        assert_eq!(evaluation.resident_refusals(), 1);
        assert!(cell.get().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: an old scan fill cannot overwrite a newer generation slot"
    )]
    fn stale_scan_cannot_displace_published_generation() {
        use std::time::Duration;
        let root = tempfile::tempdir().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
        let budget = RetentionBudget::for_test_capacity(1);
        let cell = BudgetedArcCell::new(&budget, "22182.stale-publish", |v: &Vec<u8>| v.capacity());
        let slot = ActiveScanSlot::default();
        std::thread::scope(|threads| {
            let (paused_tx, paused_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let analyzer_ref = &analyzer;
            let cell_ref = &cell;
            let slot_ref = &slot;
            let old = threads.spawn(move || {
                ACTIVE_SCAN_BEFORE_PUBLISH.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        paused_tx.send(()).expect("pause receiver dropped");
                        wait_for_release(&release_rx, "publication");
                    }))
                });
                complete_budgeted_arc_cell_in_active_scan(
                    analyzer_ref,
                    cell_ref,
                    Some(slot_ref),
                    || vec![1u8; 128],
                )
            });
            let paused = paused_rx.recv_timeout(Duration::from_secs(10));
            paused.expect("old fill did not pause");
            cell.invalidate_all();
            let new =
                complete_budgeted_arc_cell_in_active_scan(&analyzer, &cell, Some(&slot), || {
                    vec![2u8; 128]
                });
            release_tx.send(()).expect("release receiver dropped");
            assert_eq!(old.join().unwrap()[0], 1);
            let hit =
                complete_budgeted_arc_cell_in_active_scan(&analyzer, &cell, Some(&slot), || {
                    panic!("new slot lost")
                });
            assert!(Arc::ptr_eq(&new, &hit));
            assert_eq!(cell.full_build_count(), 2);
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: a departing scan must not detach a wave held by another scan"
    )]
    fn cross_scan_wave_survives_original_scan_exit() {
        use std::time::Duration;
        let timeout = Duration::from_secs(10);
        for ordinary in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(root.path(), Language::Ruby)));
            let budget = RetentionBudget::for_test_capacity(1);
            let cell =
                BudgetedArcCell::new(&budget, "22182.cross-scan", |v: &Vec<u8>| v.capacity());
            let builds = AtomicUsize::new(0);
            std::thread::scope(|threads| {
                let (started_tx, started_rx) = std::sync::mpsc::channel();
                let (a_release_tx, a_release_rx) = std::sync::mpsc::channel();
                let (joined_tx, joined_rx) = std::sync::mpsc::channel();
                let (paused_tx, paused_rx) = std::sync::mpsc::channel();
                let (b_release_tx, b_release_rx) = std::sync::mpsc::channel();
                let (go_tx, go_rx) = std::sync::mpsc::channel();
                let budget_a = &budget;
                let analyzer_a = &analyzer;
                let cell_a = &cell;
                let builds_a = &builds;
                let a = threads.spawn(move || {
                    let guard = (!ordinary).then(ActiveScanInputsGuard::enter);
                    let slot = guard.as_ref().and_then(|_| {
                        active_scan_input_bundle::<ActiveScanSlot<Vec<u8>>>(budget_a.owner_id())
                    });
                    let build = || {
                        builds_a.fetch_add(1, Ordering::SeqCst);
                        started_tx.send(()).expect("start receiver dropped");
                        wait_for_release(&a_release_rx, "scan A");
                        vec![4u8; 128]
                    };
                    let value = if ordinary {
                        complete_budgeted_arc_cell(analyzer_a, cell_a, build)
                    } else {
                        complete_budgeted_arc_cell_in_active_scan(
                            analyzer_a,
                            cell_a,
                            slot.as_deref(),
                            build,
                        )
                    };
                    drop(slot);
                    drop(guard);
                    value
                });
                started_rx.recv_timeout(timeout).unwrap();
                let budget_b = &budget;
                let analyzer_b = &analyzer;
                let cell_b = &cell;
                let builds_b = &builds;
                let b = threads.spawn(move || {
                    let guard = ActiveScanInputsGuard::enter();
                    let slot =
                        active_scan_input_bundle::<ActiveScanSlot<Vec<u8>>>(budget_b.owner_id())
                            .unwrap();
                    let slot_b1 = slot.clone();
                    let b1 = threads.spawn(move || {
                        ACTIVE_SCAN_AFTER_JOIN.with(|hook| {
                            *hook.borrow_mut() = Some(Box::new(move || {
                                joined_tx.send(()).expect("join receiver dropped");
                            }))
                        });
                        ACTIVE_SCAN_BEFORE_PUBLISH.with(|hook| {
                            *hook.borrow_mut() = Some(Box::new(move || {
                                paused_tx.send(()).expect("pause receiver dropped");
                                wait_for_release(&b_release_rx, "scan B");
                            }))
                        });
                        let refusal = Arc::new(ResidentRefusalScope::default());
                        let _scope = refusal.install();
                        let value = complete_budgeted_arc_cell_in_active_scan(
                            analyzer_b,
                            cell_b,
                            Some(&slot_b1),
                            || {
                                builds_b.fetch_add(1, Ordering::SeqCst);
                                vec![5u8; 128]
                            },
                        );
                        (value, refusal.refused())
                    });
                    go_rx
                        .recv_timeout(timeout)
                        .expect("scan B go timed out or controller panicked");
                    let refusal = Arc::new(ResidentRefusalScope::default());
                    let _scope = refusal.install();
                    let second = complete_budgeted_arc_cell_in_active_scan(
                        analyzer_b,
                        cell_b,
                        Some(&slot),
                        || {
                            builds_b.fetch_add(1, Ordering::SeqCst);
                            vec![6u8; 128]
                        },
                    );
                    let refused = refusal.refused();
                    b_release_tx.send(()).expect("B release receiver dropped");
                    let (first, first_refused) = b1.join().unwrap();
                    assert!(Arc::ptr_eq(&first, &second));
                    assert!(first_refused && refused);
                    drop(slot);
                    drop(guard);
                    second
                });
                let joined = joined_rx.recv_timeout(timeout);
                a_release_tx.send(()).expect("A release receiver dropped");
                joined.expect("second scan did not join");
                let a_value = a.join().unwrap();
                let weak = Arc::downgrade(&a_value);
                drop(a_value);
                let paused = paused_rx.recv_timeout(timeout);
                if !ordinary {
                    assert!(
                        budget.accounted_bytes() >= 128,
                        "second scan wave must keep the charge alive"
                    );
                }
                go_tx.send(()).expect("go receiver dropped");
                paused.expect("second scan did not pause");
                let b_value = b.join().unwrap();
                assert!(Arc::ptr_eq(&weak.upgrade().unwrap(), &b_value));
                assert_eq!(builds.load(Ordering::SeqCst), 1);
                assert_eq!(cell.full_build_count(), 1);
                assert_eq!(cell.region_stats().backing_refusals, 1);
                drop(b_value);
            });
            assert_eq!(budget.accounted_bytes(), 0);
            let guard = ActiveScanInputsGuard::enter();
            let slot =
                active_scan_input_bundle::<ActiveScanSlot<Vec<u8>>>(budget.owner_id()).unwrap();
            drop(complete_budgeted_arc_cell_in_active_scan(
                &analyzer,
                &cell,
                Some(&slot),
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    vec![7u8; 128]
                },
            ));
            drop(slot);
            drop(guard);
            assert_eq!(builds.load(Ordering::SeqCst), 2);
            assert_eq!(budget.accounted_bytes(), 0);
        }
    }
}
