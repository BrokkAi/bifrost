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

use brokk_bifrost_core::analyzer::reuse_verdict::{
    CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
};
use std::path::Path;
use std::sync::Arc;
use tree_sitter::Node;

use crate::hash::{HashMap, HashSet};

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

/// A completed cell with a transient coordinator for concurrent cold fills.
/// Failed attempts live only as long as their wave's callers; the OnceLock
/// itself contains completed values exclusively.
#[doc(hidden)]
#[derive(Debug)]
pub struct QueryCacheCell<T> {
    value: std::sync::OnceLock<T>,
    attempts: crate::analyzer::pool_memo::PoolSafeMemo<T>,
}

impl<T> QueryCacheCell<T> {
    pub fn new() -> Self {
        Self {
            value: std::sync::OnceLock::new(),
            attempts: crate::analyzer::pool_memo::PoolSafeMemo::new(),
        }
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

/// Read a complete shared cell, or return this invocation's unretained answer.
/// Values are cheap owned handles (usually Arc), so a failed build need not be
/// stored on the analyzer merely to satisfy a borrowed result's lifetime.
#[doc(hidden)]
pub fn complete_query_cache_cell<T: Clone + Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &QueryCacheCell<T>,
    build: impl FnOnce() -> T,
) -> T {
    if let Some(value) = cell.get() {
        return value.clone();
    }
    match cell
        .attempts
        .get_or_try_build_wave_inline(|| shared_query_cache_fill(analyzer, build))
    {
        Ok(value) => cell.value.get_or_init(|| value.as_ref().clone()).clone(),
        Err(failure) => replay_failed_query_cache_build(failure).as_ref().clone(),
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
    if let Some(value) = cell.get() {
        return Ok(value.clone());
    }
    let attempt = cell.attempts.get_or_try_build_wave_inline(|| {
        let (result, receipt) = capture_query_cache_build(analyzer, build);
        result.map_err(|value| FailedQueryCacheBuild {
            value: Arc::new(value),
            receipt,
        })
    });
    match attempt {
        Ok(value) => Ok(cell.value.get_or_init(|| value.as_ref().clone()).clone()),
        Err(failure) => Err(replay_failed_query_cache_build(failure).as_ref().clone()),
    }
}

/// Complete-only publication for an immutable owned cache result.
#[doc(hidden)]
pub fn complete_query_cache_arc_cell<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cell: &QueryCacheCell<Arc<T>>,
    build: impl FnOnce() -> T,
) -> Arc<T> {
    complete_query_cache_cell(analyzer, cell, || Arc::new(build()))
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
            && replayable_receipt_admitted(&self.receipt)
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

const MAX_REPLAYABLE_RECEIPT_BYTES: usize = 1 << 20;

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
    if receipt.channels.reuse_refused {
        return false;
    }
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

impl CarriesReuseVerdict for QueryCacheBuildReceipt {
    fn reuse_verdict(&self) -> ReuseVerdict {
        let verdict = self
            .channels
            .explicit_verdict
            .join(ReuseVerdict::from_counts(
                self.channels.execution_dependences,
                self.channels.budget_dependences,
                self.channels.request_pinned_dependences,
            ));
        if verdict.is_content() && (self.has_execution_dependences() || self.channels.reuse_refused)
        {
            ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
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
        self.channels.execution_dependences > 0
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
        self.channels.unpinned_execution_dependences() > 0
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

    pub fn is_complete(&self) -> bool {
        self.reasons.is_empty()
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
                ..Default::default()
            },
            runtime_cache_touched: self.runtime_cache_touched,
        }
    }

    pub fn unattributed_reads(&self) -> usize {
        self.channels.unattributed_reads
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
        crate::analyzer::i_analyzer::capture_query_completion(analyzer, build);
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
    build: impl FnOnce() -> T,
) -> Result<T, FailedQueryCacheBuild<T>> {
    let (attempt, receipt) =
        capture_query_cache_build(analyzer, || complete_query_cache_fill(analyzer, build));
    attempt.map_err(|value| FailedQueryCacheBuild {
        value: Arc::new(value),
        receipt,
    })
}

fn replay_failed_query_cache_build<T>(failure: Arc<FailedQueryCacheBuild<T>>) -> Arc<T> {
    failure.receipt.replay();
    Arc::clone(&failure.value)
}

/// Completed values stay cached; only deterministic failed waves are shared.
#[doc(hidden)]
pub fn complete_query_cache_pool<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    memo: &crate::analyzer::pool_memo::PoolSafeMemo<T>,
    build_parallel: impl FnOnce() -> T,
    build_serial: impl FnOnce() -> T,
) -> Arc<T> {
    memo.get_or_try_build_wave(
        || shared_query_cache_fill(analyzer, build_parallel),
        || shared_query_cache_fill(analyzer, build_serial),
    )
    .unwrap_or_else(|failure| replay_failed_query_cache_build(failure))
}

fn shared_optional_query_cache_fill<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> Option<T>,
) -> Result<T, QueryCacheBuildReceipt> {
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
    memo.get_or_try_build_wave_while(
        keep_going,
        || shared_optional_query_cache_fill(analyzer, parallel),
        || shared_optional_query_cache_fill(analyzer, serial),
    )
    .unwrap_or_else(|failure| {
        failure.replay();
        None
    })
}

/// Preserve a store-only memo's pool-independent wait policy.
#[doc(hidden)]
pub fn complete_query_cache_pool_independent<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    memo: &crate::analyzer::pool_memo::PoolSafeMemo<T>,
    build: impl FnOnce() -> T,
) -> Arc<T> {
    memo.get_or_try_build_pool_independent_wave(|| shared_query_cache_fill(analyzer, build))
        .unwrap_or_else(|failure| replay_failed_query_cache_build(failure))
}

/// The dedicated-pool variant preserves the caller's existing execution seam.
#[doc(hidden)]
pub fn complete_query_cache_on_dedicated_pool<T: Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    memo: &crate::analyzer::pool_memo::PoolSafeMemo<T>,
    build: impl FnOnce() -> T + Send,
) -> Arc<T> {
    memo.get_or_try_build_on_dedicated_pool_wave(|| shared_query_cache_fill(analyzer, build))
        .unwrap_or_else(|failure| replay_failed_query_cache_build(failure))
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
    let _fill = crate::analyzer::AnalyzerQueryScope::for_retained_fill(analyzer);
    let generation_before = analyzer.project().analysis_generation();
    let ((value, incompleteness), reads) =
        crate::analyzer::i_analyzer::capture_query_reads(analyzer, || {
            let scope =
                crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let value = build();
            (value, scope.captured_read_incompleteness())
        });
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
    if incomplete
        || snapshot_changed
        || reads.execution_dependences() > 0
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
        if !request_pinned_only {
            crate::analyzer::i_analyzer::join_execution_dependence(analyzer);
        }
        Err(value)
    } else {
        Ok(value)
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

/// Whole-workspace projections use the same 64 MiB ceiling as the field-slot
/// cache: bound both the answer and its complete invalidation evidence.
const REPLAYABLE_QUERY_CACHE_BYTES: u64 = 64 * 1024 * 1024;

#[doc(hidden)]
pub type ReplayableQueryCache<K, T> = moka::sync::Cache<K, Arc<ReplayableQueryCacheValue<T>>>;

#[doc(hidden)]
pub fn build_replayable_query_cache<K, T>(
    weigh: impl Fn(&T) -> usize + Send + Sync + 'static,
) -> ReplayableQueryCache<K, T>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    brokk_bifrost_core::analyzer::weighted_cache::build_weighted_cache(
        REPLAYABLE_QUERY_CACHE_BYTES,
        move |_: &K, entry: &Arc<ReplayableQueryCacheValue<T>>| {
            let bytes = std::mem::size_of::<K>()
                + std::mem::size_of::<ReplayableQueryCacheValue<T>>()
                + entry.retained_receipt_bytes()
                + weigh(&entry.value);
            u32::try_from(bytes).unwrap_or(u32::MAX)
        },
    )
}

/// Deadline-sensitive readers never wait behind another request's build.
/// A duplicate cold build is preferable to inheriting another reader's stop.
#[doc(hidden)]
pub fn read_replayable_query_cache<K, T>(
    cache: &ReplayableQueryCache<K, T>,
    key: &K,
    build: impl FnOnce() -> Result<ReplayableQueryCacheValue<T>, ReplayableQueryCacheValue<T>>,
) -> Arc<ReplayableQueryCacheValue<T>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    if let Some(entry) = cache.get(key) {
        return entry;
    }
    match build() {
        Ok(entry) => {
            let entry = Arc::new(entry);
            cache.insert(key.clone(), Arc::clone(&entry));
            entry
        }
        Err(entry) => Arc::new(entry),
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
pub fn new_replayable_descendant_memo<K>() -> ReplayableQueryCache<
    K,
    Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>,
>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
{
    build_replayable_query_cache(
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

/// [`complete_descendant_query`] for a language whose whole-workspace index is
/// certified by one workspace fact. A complete whole-workspace fill whose
/// receipt is over the replay cap is retained with `cover`'s read in place of
/// its receipt, so later requests reuse it instead of rebuilding the index for
/// each class (#14951). `cover` must name a fact whose answer digest is taken
/// over the whole index: a consumer that replays the read is verified by
/// recomputing that fact. A provider without a cover passes `None`. `cover`
/// returns `None` when it stops early, for
/// example on the scope's cancellation; the fill is then not retained. Only
/// the whole-workspace variant is covered; a
/// filtered answer also depends on the caller's file predicate, which no
/// such digest covers.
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
        let entry = if let Some(entry) = memo.get(&key) {
            entry.receipt.replay();
            entry
        } else {
            let generation = analyzer.project().analysis_generation();
            match replayable_descendant_fill(analyzer, scope, &build) {
                Ok(entry) => {
                    let entry = Arc::new(entry);
                    memo.insert(key, Arc::clone(&entry));
                    entry
                }
                Err(mut entry) => {
                    // This request already recorded the full receipt while it
                    // built; later hits replay only the covering read. The
                    // covering receipt is complete exactly when the full one
                    // is, so this request answers from the retained entry.
                    // Providers without a cover skip the receipt sizing.
                    let cover = cover.filter(|_| {
                        scope.variant()
                            == brokk_bifrost_core::analyzer::capabilities::DescendantIndexVariant::WholeWorkspace
                            && !scope.cancellation().is_cancelled()
                            && entry.receipt.refused_only_by_receipt_size()
                    });
                    let covered = cover.is_some();
                    let read = cover.and_then(|cover| entry.value.as_ref().and_then(cover));
                    // Revalidate as the fill did: a generation change or a
                    // cancellation of the scope or of the enclosing request
                    // during the cover invalidates the index, which is then
                    // neither retained nor served.
                    let request_cancelled = analyzer
                        .active_query_cancellation()
                        .is_some_and(|cancellation| cancellation.is_cancelled());
                    let valid = analyzer.project().analysis_generation() == generation
                        && !scope.cancellation().is_cancelled()
                        && !request_cancelled;
                    if covered && !valid {
                        // The scope's own cancellation is reported below. The
                        // enclosing request's keeps its typed cause even when
                        // the scope (a whole-workspace query) cannot be
                        // cancelled.
                        if request_cancelled {
                            analyzer.record_query_incomplete(
                                crate::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                            );
                        }
                        entry.value = None;
                    }
                    match read.filter(|_| valid) {
                        Some(read) => {
                            let covered = Arc::new(ReplayableQueryCacheValue {
                                receipt: Arc::new(entry.receipt.covering(read)),
                                value: entry.value,
                            });
                            memo.insert(key, Arc::clone(&covered));
                            covered
                        }
                        None => Arc::new(entry),
                    }
                }
            }
        };
        // The receipt decides retention, not availability. A stopped class
        // contributes positive edges and an unbounded open candidate (#12288).
        // Operational fills serve this request and are never inserted above.
        entry.value.as_ref().and_then(|index| {
            (entry.receipt.is_complete() || !index.open_candidates().is_empty())
                .then(|| index.answer(code_unit))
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

    /// Complete apart from a reuse refusal: no cancellation, generation
    /// change, execution dependence or content gap stopped the fill. A pure
    /// refusal denies shared reuse but leaves the answer exact (#12820).
    pub fn is_operationally_complete(&self) -> bool {
        let snapshot_changed =
            self.analyzer.project().analysis_generation() != self.generation_before;
        let cancelled = self
            .analyzer
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled());
        if snapshot_changed || cancelled {
            crate::analyzer::i_analyzer::join_execution_dependence(self.analyzer);
        }
        let completion = self
            .scope
            .as_ref()
            .expect("fill scope stays open until drop")
            .read_completion();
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
            && self.reads.execution_dependences() == 0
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

/// Share a fallible Moka build together with its typed read receipt.
/// Content failures share their receipt. A caller whose initializer did not
/// run never replays another request's execution failure: it builds once for
/// itself. Moka does not retain errors. The builder decides admission
/// (normally through complete_query_cache_fill), so success and failure may
/// have different payload types, including weighted replay entries.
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
    // Owning the still-unused FnOnce proves this caller was a waiter. There
    // is no retry around Moka: a foreign execution error consumes it once.
    let mut build = Some(build);
    let result = cache.try_get_with_by_ref(key, || {
        let (attempt, receipt) = capture_query_cache_build(
            analyzer,
            build
                .take()
                .expect("Moka runs this initializer at most once"),
        );
        attempt.map_err(|value| FailedQueryCacheBuild {
            value: Arc::new(value),
            receipt,
        })
    });
    match result {
        Ok(value) => Ok(value),
        Err(failure) => {
            if build.is_some()
                && crate::analyzer::pool_memo::shareable_wave_result::<(), _>(Err(Arc::clone(
                    &failure,
                )))
                .is_err()
            {
                let (own, _) = capture_query_cache_build(
                    analyzer,
                    build.take().expect("a waiter still owns its initializer"),
                );
                return own
                    .inspect(|value| {
                        // The same builder admission that guards Moka's ordinary
                        // success path also guards this caller's own value.
                        cache.insert(key.clone(), value.clone());
                    })
                    .map_err(Arc::new);
            }
            failure.receipt.replay();
            Err(Arc::clone(&failure.value))
        }
    }
}

#[doc(hidden)]
pub fn import_target_files_from_cache(
    analyzer: &dyn IAnalyzer,
    cache: &moka::sync::Cache<ProjectFile, Arc<HashSet<ProjectFile>>>,
    file: &ProjectFile,
    resolve: impl FnOnce() -> HashSet<ProjectFile>,
) -> Arc<HashSet<ProjectFile>> {
    query_cache_moka(analyzer, cache, file, || {
        complete_query_cache_fill(analyzer, || Arc::new(resolve()))
    })
    .unwrap_or_else(|value| Arc::clone(value.as_ref()))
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
    serde_json::to_writer(&mut counter, value).map_or(usize::MAX, |()| counter.0)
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
    location: &Path,
    message: String,
) -> crate::analyzer::semantic_model::DependencyPackDiagnostic {
    crate::analyzer::semantic_model::DependencyPackDiagnostic::new(
        crate::analyzer::semantic_model::DependencyPackDiagnosticFields {
            severity: crate::analyzer::semantic_model::DependencyPackDiagnosticSeverity::Warning,
            code: code.to_owned(),
            dependency_id: None,
            location: Some(location.display().to_string()),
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
    is_identifier_text(name) && !is_reserved_identifier(language, name)
}

fn is_identifier_text(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_alphabetic()) && chars.all(|ch| ch == '_' || ch.is_alphanumeric())
}

fn is_reserved_identifier(language: Language, name: &str) -> bool {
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
    .into_boxed_str();
    match diagnostic.code.as_str() {
        "artifact.kind"
        | "artifact.role"
        | "artifact.count"
        | "csharp.metadata.invalid"
        | "csharp.assembly_identity"
        | "csharp.metadata.export_omitted" => QueryReadIncomplete::ArtifactUnavailable(detail),
        "artifact.cancelled" => QueryReadIncomplete::Cancelled,
        _ => QueryReadIncomplete::SemanticEvidenceUnavailable(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::{is_valid_rename_identifier, parent_fq_name_for_target};
    use crate::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
    use crate::analyzer::{CodeUnit, CodeUnitType, Language, ProjectFile};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#11997: Moka shared an initializer's execution failure with healthy waiters")]
    fn moka_waiters_share_content_errors_but_compute_after_foreign_execution_errors() {
        use crate::analyzer::{AnalyzerQueryScope, IAnalyzer, MultiAnalyzer, QueryReadIncomplete};
        use std::hash::{Hash, Hasher};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, mpsc};

        struct Joined {
            signal: mpsc::Sender<()>,
            announced: AtomicBool,
        }
        #[derive(Clone)]
        struct Key {
            value: u8,
            joined: Option<Arc<Joined>>,
        }
        impl Hash for Key {
            fn hash<H: Hasher>(&self, state: &mut H) {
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
                    if !probe.announced.swap(true, Ordering::SeqCst) {
                        probe.signal.send(()).expect("announce an actual waiter");
                    }
                }
                true
            }
        }
        impl Eq for Key {}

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
                            reason: "test_stop",
                            cause: Some(cause),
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
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use crate::analyzer::{OverlayProject, QueryReadIncomplete, TestProject};
        use brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope;
        use brokk_bifrost_store_api::error::StoreError;
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("model.ts"), "class Base {}\n").unwrap();
        let project = Arc::new(OverlayProject::new(Arc::new(TestProject::new(
            root.path(),
            Language::TypeScript,
        ))));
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
            assert!(project.set(root.path().join("model.ts"), "class Changed {}\n".into()));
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
                        reason: "test_stop",
                        cause: Some(cause),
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
                        reason: "test_stop",
                        cause,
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
}
