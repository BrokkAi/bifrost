// Node identity, node text, fqn prefix walking, and hit recording and
// reclassification need nothing but a node, a string, or the hit set, so they
// moved to `brokk-bifrost-core` and are re-exported here at the paths their
// callers already use. What stays needs an `IAnalyzer` or a `Language`.
pub(crate) use brokk_bifrost_core::analyzer::usages::common::{
    classify_recursive_hit, namespace_prefixes,
};

use crate::analyzer::declaration_range::DeclarationNameRangeContext;
use crate::analyzer::usages::model::UsageHit;
use crate::analyzer::{
    CodeUnit, CodeUnitIndex, IAnalyzer, Language, ProjectFile, Range, SignatureMetadata,
};
use std::collections::BTreeSet;

#[doc(hidden)]
pub fn build_reference_site(
    path: String,
    text: String,
    range: Range,
    focus_start_byte: usize,
    focus_end_byte: usize,
) -> crate::analyzer::usages::reference_site::ResolvedReferenceSite {
    crate::analyzer::usages::reference_site::ResolvedReferenceSite {
        path,
        text,
        range,
        focus_start_byte,
        focus_end_byte,
    }
}

// Graph strategy selection uses source language, not declaration naming.
// An unclaimed extension may be eligible for C++ include inference without
// supplying a C++ graph surface.
#[doc(hidden)]
pub fn language_for_target(target: &CodeUnit) -> Language {
    language_for_file(target.source())
}

pub(crate) fn is_constructor_metadata(metadata: &[SignatureMetadata]) -> bool {
    metadata
        .iter()
        .any(SignatureMetadata::callable_is_constructor)
}

/// Apply [`classify_recursive_hit`] to a proven hit set: a recursive call into
/// a callable target is kept and classified `SelfReceiver` (#1638), and every
/// other enclosing-equals-target hit stays dropped unless it reads a field
/// initializer value.
///
/// The target's own declared name is refused first. A scan records a
/// declaration's name token like any other occurrence -- Rust's `fn is_unpin<T>
/// () {}` yields an `is_unpin` identifier enclosed by, and equal in identity
/// to, the declaration it names. Dropping every enclosing-equals-target hit
/// used to hide that; the name is now excluded on its own structural terms,
/// through the analyzer's declaration name ranges rather than any source-text
/// comparison.
///
/// Both the declaration name ranges and the file read behind them are computed
/// only when some hit is a candidate, so the ordinary query pays nothing.
#[doc(hidden)]
pub fn classify_recursive_hits(
    analyzer: &dyn IAnalyzer,
    hits: BTreeSet<UsageHit>,
    target: &CodeUnit,
) -> BTreeSet<UsageHit> {
    if !hits.iter().any(|hit| &hit.enclosing == target) {
        return hits;
    }
    let context = analyzer
        .indexed_source(target.source())
        .map(|content| DeclarationNameRangeContext::new(target.source(), content));
    let name_ranges = context
        .as_ref()
        .map(|context| context.name_ranges(analyzer, target))
        .unwrap_or_default();
    let knowledge = crate::analyzer::languages::language_knowledge(language_for_target(target))
        .expect("a usage target has a supported language");
    hits.into_iter()
        .filter(|hit| {
            &hit.enclosing != target
                || hit.file != *target.source()
                || !name_ranges.iter().any(|range| {
                    hit.start_offset >= range.start_byte && hit.end_offset <= range.end_byte
                })
        })
        .filter_map(|hit| {
            let site = context
                .as_ref()
                .filter(|_| target.is_field() && hit.enclosing == *target)
                .and_then(|context| context.root_node())
                .and_then(|root| root.descendant_for_byte_range(hit.start_offset, hit.end_offset));
            classify_recursive_hit(hit, target, site, knowledge)
        })
        .collect()
}

pub(super) use crate::analyzer::common::language_for_file;

#[doc(hidden)]
pub fn analyzed_files_for_language(
    analyzer: &dyn CodeUnitIndex,
    language: Language,
) -> Vec<ProjectFile> {
    analyzer.analyzed_files_for_language(language)
}

#[doc(hidden)]
pub fn analyzable_usage_graph_files(
    analyzer: &dyn IAnalyzer,
    language: Language,
) -> Option<Vec<ProjectFile>> {
    Some(
        analyzer
            .project()
            .analyzable_files(language)
            .ok()?
            .into_iter()
            .collect(),
    )
}

#[doc(hidden)]
pub fn select_usage_graph_files(
    files: &[ProjectFile],
    keep_file: impl Fn(&ProjectFile) -> bool,
) -> Vec<ProjectFile> {
    files
        .iter()
        .filter(|file| keep_file(file))
        .cloned()
        .collect()
}

#[doc(hidden)]
pub fn with_relational_frontier<R>(
    analyzer: &dyn IAnalyzer,
    language: &str,
    mut visit: impl FnMut(&dyn brokk_bifrost_core::analyzer::RelationalDefinitionFrontier) -> R,
) -> R {
    let cancellation = crate::CancellationToken::new();
    match crate::analyzer::relational_frontier::resolve_relational_frontier(
        analyzer,
        &cancellation,
        |frontier| visit(frontier),
    ) {
        crate::analyzer::RelationalFrontierOutcome::Complete(result) => result,
        crate::analyzer::RelationalFrontierOutcome::Cancelled => {
            unreachable!("an uncancelled {language} helper frontier cannot cancel")
        }
        crate::analyzer::RelationalFrontierOutcome::Failed(error) => {
            panic!("{language} relational helper frontier failed: {error:?}")
        }
    }
}

pub(crate) use brokk_bifrost_core::analyzer::usages::common::enclosing_owner_chain;

// These maps belong to one usage operation, which can serve several nested
// read captures. Each immutable answer carries its own transitive inputs.
pub(crate) type QueryReadMemo<K, V> = crate::analyzer::workspace_authority::ReplayingMemo<
    std::sync::Mutex<
        crate::hash::HashMap<
            K,
            std::sync::Arc<
                crate::analyzer::workspace_authority::ReplayingMemoEntry<
                    CompletedMemoValue<V>,
                    crate::analyzer::ReadKey,
                >,
            >,
        >,
    >,
>;

/// Completion evidence is captured inside advisory scopes as well as real queries.
#[derive(Debug)]
pub(crate) struct CompletedMemoValue<V> {
    value: V,
    receipt: MemoCompletionReceipt,
}

#[derive(Debug, Default)]
pub(crate) struct MemoCompletionReceipt {
    completion: crate::analyzer::query_content::CapturedCompletion,
    reasons: Vec<crate::analyzer::QueryReadIncomplete>,
    operational: bool,
}

impl MemoCompletionReceipt {
    pub(crate) fn capture<V>(
        analyzer: &dyn crate::analyzer::IAnalyzer,
        build: impl FnOnce() -> V,
    ) -> (V, Self) {
        Self::capture_for_owner(None, analyzer, build)
    }

    fn capture_for_owner<V>(
        _owner: Option<QueryMemoOwner>,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        build: impl FnOnce() -> V,
    ) -> (V, Self) {
        let (value, _, completion) =
            crate::analyzer::i_analyzer::capture_memo_query_completion(analyzer, || {
                let value = build();
                #[cfg(any(test, feature = "test-support"))]
                if let Some(owner) = _owner {
                    inject_memo_fill_reason_for_test(owner, analyzer);
                }
                value
            });
        let mut receipt = Self {
            completion,
            ..Self::default()
        };
        for reason in receipt.completion.reasons() {
            if reason.is_execution_dependent() {
                receipt.operational = true;
            } else {
                receipt.reasons.push(reason);
            }
        }
        (value, receipt)
    }

    /// [`Self::retained_heap_bytes`] with every owned buffer rounded to its
    /// allocation, for pure evictable caches.
    fn allocated_heap_bytes(&self) -> usize {
        let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::allocated();
        self.completion.retained_heap(&mut heap);
        heap.vec(&self.reasons);
        for reason in &self.reasons {
            crate::analyzer::query_content::retained_reason(reason, &mut heap);
        }
        heap.total()
    }

    fn retained_heap_bytes(&self) -> usize {
        let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::default();
        self.completion.retained_heap(&mut heap);
        heap.vec(&self.reasons);
        for reason in &self.reasons {
            crate::analyzer::query_content::retained_reason(reason, &mut heap);
        }
        heap.total()
    }

    fn capture_partial_flows<'request, E, V>(
        _owner: QueryMemoOwner,
        analyzer: &dyn IAnalyzer,
        request: &mut crate::analyzer::semantic::SemanticRequest<'request>,
        build: impl FnOnce(&mut crate::analyzer::semantic::SemanticRequest<'request>) -> Result<V, E>,
        flow_of: impl Fn(&V) -> &crate::analyzer::semantic::partial_flow::ProcedurePartialFlows,
    ) -> (Result<V, E>, Self) {
        let (value, mut receipt) =
            Self::capture_for_owner(Some(_owner), analyzer, || build(request));
        use crate::analyzer::semantic::partial_flow::PartialFlowOutcome;
        receipt.operational |= request.stop_observed()
            || value.as_ref().is_ok_and(|flows| {
                matches!(
                    flow_of(flows).outcome,
                    PartialFlowOutcome::ExceededBudget
                        | PartialFlowOutcome::Truncated
                        | PartialFlowOutcome::Error
                )
            });
        (value, receipt)
    }

    pub(crate) fn reusable(&self) -> bool {
        !self.operational
    }

    fn is_complete(&self) -> bool {
        self.reusable() && self.reasons.is_empty()
    }

    pub(crate) fn replay(&self) {
        // Registration (`begin_query`/`end_query`) and memo-body operational
        // failures were already forwarded once during
        // `capture_memo_query_completion` and never produce retained entries;
        // replay only stable causes.
        self.completion.replay_stable();
    }
}

type CompletedValueEntry<V> = crate::analyzer::workspace_authority::ReplayingMemoEntry<
    CompletedMemoValue<V>,
    crate::analyzer::ReadKey,
>;

// Inspect the existing capture before sharing it; preserve its read-key Arc so
// ReplayingMemo still recognizes the fill it has already forwarded.
fn complete_memo_entry<V>(entry: CompletedValueEntry<V>) -> CompletedValueEntry<V> {
    // Core owns captured admission, including explicit reuse refusal with
    // no typed incompleteness or execution count (#11997).
    let execution_dependent = entry.execution_dependent();
    let (mut value, reads) = entry.into_parts();
    value.receipt.operational |= execution_dependent;
    crate::analyzer::workspace_authority::ReplayingMemoEntry::from_parts(value, reads)
}

fn complete_request_local_memo_entry<V>(entry: CompletedValueEntry<V>) -> CompletedValueEntry<V> {
    // A query-owned memo may reuse a value whose proof refused product reuse:
    // every hit replays that refusal, so no consumer can retain the value as a
    // product. An execution dependence or store failure still describes this
    // run and must not be memoized. This deliberately rejects configured-cap
    // dependence too, so the broader Run retention predicate is not equivalent.
    let execution_dependent = entry.bound_to_execution();
    let (mut value, reads) = entry.into_parts();
    value.receipt.operational |= execution_dependent;
    crate::analyzer::workspace_authority::ReplayingMemoEntry::from_parts(value, reads)
}

/// A retained payload can only be constructed by shared completion admission.
/// Access replays completion before exposing the value; core replays its reads.
#[doc(hidden)]
#[derive(Debug)]
pub struct AdmittedMemoValue<V>(CompletedMemoValue<V>);

impl<V> std::ops::Deref for AdmittedMemoValue<V> {
    type Target = V;
    fn deref(&self) -> &V {
        self.0.receipt.replay();
        &self.0.value
    }
}

#[doc(hidden)]
#[must_use = "an admitted entry may be retained; an unretained answer is current-only"]
pub enum MemoValueAdmission<V> {
    Admitted(
        std::sync::Arc<
            crate::analyzer::workspace_authority::ReplayingMemoEntry<
                AdmittedMemoValue<V>,
                crate::analyzer::ReadKey,
            >,
        >,
    ),
    Unretained(V),
}

fn reads_require_operational_rollback<K>(
    receipt: &MemoCompletionReceipt,
    reads: &brokk_bifrost_core::analyzer::memo_attribution::CapturedMemoReads<K>,
) -> bool {
    // A request-pinned input is not an operational failure: the request that
    // read it keeps what it filled (#14322).
    !receipt.reusable()
        || reads.channels.bound_to_execution()
        || !reads.channels.explicit_verdict.holds_for_request()
}

/// Bridge the core weighted capture to the same typed receipt used by query
/// memos. Preserve its read-key Arc so core recognizes the forwarded fill.
#[doc(hidden)]
pub fn try_capture_partial_flow_memo_entry<'request, A, E>(
    owner: QueryMemoOwner,
    analyzer: &dyn IAnalyzer,
    capture: &brokk_bifrost_core::analyzer::memo_attribution::MemoReadCapture<'_, A>,
    request: &mut crate::analyzer::semantic::SemanticRequest<'request>,
    build: impl FnOnce(
        &mut crate::analyzer::semantic::SemanticRequest<'request>,
    ) -> Result<
        std::sync::Arc<crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
        E,
    >,
    weight: impl FnOnce(
        &std::sync::Arc<crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
    ) -> usize,
    discard: impl FnOnce(),
) -> Result<
    MemoValueAdmission<
        std::sync::Arc<crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
    >,
    E,
>
where
    A: brokk_bifrost_core::analyzer::memo_attribution::MemoAttribution<
            Key = crate::analyzer::ReadKey,
        >,
{
    try_capture_partial_flow_product_memo_entry(
        owner,
        analyzer,
        capture,
        request,
        build,
        |flows| flows.as_ref(),
        weight,
        discard,
    )
}

/// The same partial-flow completion admission with query-only metadata
/// retained atomically alongside the flow product.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)] // The memo admission inputs plus the product's flow projection.
pub fn try_capture_partial_flow_product_memo_entry<'request, A, E, V>(
    owner: QueryMemoOwner,
    analyzer: &dyn IAnalyzer,
    capture: &brokk_bifrost_core::analyzer::memo_attribution::MemoReadCapture<'_, A>,
    request: &mut crate::analyzer::semantic::SemanticRequest<'request>,
    build: impl FnOnce(&mut crate::analyzer::semantic::SemanticRequest<'request>) -> Result<V, E>,
    flow_of: impl Fn(&V) -> &crate::analyzer::semantic::partial_flow::ProcedurePartialFlows,
    weight: impl FnOnce(&V) -> usize,
    discard: impl FnOnce(),
) -> Result<MemoValueAdmission<V>, E>
where
    A: brokk_bifrost_core::analyzer::memo_attribution::MemoAttribution<
            Key = crate::analyzer::ReadKey,
        >,
{
    // Register rollback before a producer can mutate its request-local inputs.
    struct DiscardRejectedFill<F: FnOnce()>(Option<F>);
    impl<F: FnOnce()> Drop for DiscardRejectedFill<F> {
        fn drop(&mut self) {
            if let Some(discard) = self.0.take() {
                discard();
            }
        }
    }
    let mut rollback = DiscardRejectedFill(Some(discard));
    let mut value_bytes = 0;
    let entry = capture.try_build_weighted(|| {
        let (value, receipt) =
            MemoCompletionReceipt::capture_partial_flows(owner, analyzer, request, build, flow_of);
        let value = value?;
        value_bytes = weight(&value)
            .saturating_add(std::mem::size_of::<MemoCompletionReceipt>())
            .saturating_add(receipt.retained_heap_bytes());
        Ok::<_, E>((CompletedMemoValue { value, receipt }, value_bytes))
    })?;
    // Core owns captured admission, including explicit reuse refusal with
    // no typed incompleteness or execution count (#11997).
    let execution_dependent = entry.execution_dependent();
    let (mut value, reads) = entry.into_parts();
    // #12820: refusal denies shared reuse, but successful request-local
    // artifacts remain necessary to this answer. Operational failures still
    // discard partially filled state.
    let rollback_required = reads_require_operational_rollback(&value.receipt, &reads);
    value.receipt.operational |= execution_dependent;
    if value.receipt.reusable() {
        let entry = std::sync::Arc::new(
            crate::analyzer::workspace_authority::ReplayingMemoEntry::from_parts_weighted(
                AdmittedMemoValue(value),
                reads,
                value_bytes,
            ),
        );
        rollback.0 = None;
        Ok(MemoValueAdmission::Admitted(entry))
    } else {
        if !rollback_required {
            rollback.0 = None;
        }
        Ok(MemoValueAdmission::Unretained(value.value))
    }
}

struct CompletedMemoGuard<G>(G);
impl<V, G: std::ops::Deref<Target = CompletedMemoValue<V>>> std::ops::Deref
    for CompletedMemoGuard<G>
{
    type Target = V;
    fn deref(&self) -> &V {
        &self.0.value
    }
}

pub(crate) fn query_read_memo<K, V>() -> QueryReadMemo<K, V> {
    crate::analyzer::workspace_authority::ReplayingMemo::new(std::sync::Mutex::new(
        crate::hash::HashMap::default(),
    ))
}

// The evidence belongs to this exact immutable projection allocation, rather
// than to a unit ledger. Never expose mutable access to the projection Arc.
#[derive(Clone)]
pub(crate) struct MemoizedPayloadProjection {
    projection: std::sync::Arc<crate::analyzer::semantic::SelectedPayloadProjection>,
    evidence: std::sync::Arc<std::sync::OnceLock<PayloadProjectionEvidence>>,
}

type PayloadProjectionEvidence = (
    crate::analyzer::semantic::StableDigest,
    std::sync::Arc<Vec<std::sync::Weak<crate::analyzer::semantic::SemanticArtifact>>>,
    std::sync::Arc<Vec<std::sync::Weak<crate::analyzer::semantic::OracleRelationArena>>>,
    std::sync::Arc<Vec<crate::analyzer::semantic::StableDigest>>,
);

impl MemoizedPayloadProjection {
    pub(crate) fn new(projection: crate::analyzer::semantic::SelectedPayloadProjection) -> Self {
        Self {
            projection: std::sync::Arc::new(projection),
            evidence: Default::default(),
        }
    }

    pub(crate) fn projection(
        &self,
    ) -> &std::sync::Arc<crate::analyzer::semantic::SelectedPayloadProjection> {
        &self.projection
    }

    pub(crate) fn evidence(
        &self,
        artifact: &std::sync::Arc<crate::analyzer::semantic::SemanticArtifact>,
    ) -> &PayloadProjectionEvidence {
        self.evidence.get_or_init(|| {
            let (artifacts, arenas, provenance) = self.projection.resident_owners(artifact);
            (
                self.projection.resident_fingerprint(),
                artifacts.into(),
                arenas.into(),
                provenance.into(),
            )
        })
    }
}

/// Find an already materialized projection without replaying its answer.
/// Admission subsequently requires this exact allocation to be resident in
/// the caller's budget, where its normal lookup already replayed its reads.
pub(crate) fn peek_resident_payload_projection(
    memo: &QueryReadMemo<
        crate::analyzer::semantic::ProcedureHandle,
        Result<
            crate::analyzer::semantic::SemanticOutcome<MemoizedPayloadProjection>,
            crate::analyzer::semantic::SemanticProviderError,
        >,
    >,
    procedure: &crate::analyzer::semantic::DurableProcedureKey,
    artifact: &std::sync::Weak<crate::analyzer::semantic::SemanticArtifact>,
) -> Option<std::sync::Weak<crate::analyzer::semantic::SelectedPayloadProjection>> {
    use crate::analyzer::semantic::ProcedureInterpretation;
    let artifact = artifact.upgrade()?;
    if artifact.key() != &procedure.0 {
        return None;
    }
    let key = match procedure.2 {
        ProcedureInterpretation::Base => artifact.procedure_handle(procedure.1),
        ProcedureInterpretation::CandidateAlternate => {
            artifact.candidate_alternate_handle(procedure.1)
        }
        ProcedureInterpretation::ExecutableAlternate => {
            artifact.executable_alternate_handle(procedure.1)
        }
    }?;
    memo.peek_resident(|entries| {
        let entries = entries.lock().expect("usage read memo poisoned");
        let Ok(crate::analyzer::semantic::SemanticOutcome::Complete { value, .. }) =
            &entries.get(&key)?.value().value
        else {
            return None;
        };
        Some(std::sync::Arc::downgrade(value.projection()))
    })
}

// Recursive expression proofs can ask this same memo about a child. Build
// outside its lock; concurrent immutable fills may race, and the retained
// entry always carries the complete receipt of the fill that won insertion.
pub(crate) fn query_reentrant_memo_value<K: Clone + Eq + std::hash::Hash, V>(
    memo: &QueryReadMemo<K, V>,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    key: &K,
    build: impl FnOnce() -> V,
    retain: impl FnOnce(&V) -> bool,
) -> impl std::ops::Deref<Target = V> {
    query_reentrant_memo_value_with_admission(
        memo,
        analyzer,
        key,
        build,
        retain,
        complete_memo_entry,
    )
}

/// [`query_reentrant_memo_value`] for a memo the caller owns for one query.
///
/// A fill that refused product reuse remains memoized here, while every hit
/// replays that refusal into its consumer. This keeps request-local work
/// cached without making an unrecorded-input answer reusable across requests.
pub(crate) fn query_reentrant_request_local_memo_value<K: Clone + Eq + std::hash::Hash, V>(
    memo: &QueryReadMemo<K, V>,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    key: &K,
    build: impl FnOnce() -> V,
    retain: impl FnOnce(&V) -> bool,
) -> impl std::ops::Deref<Target = V> {
    query_reentrant_memo_value_with_admission(
        memo,
        analyzer,
        key,
        build,
        retain,
        complete_request_local_memo_entry,
    )
}

fn query_reentrant_memo_value_with_admission<K: Clone + Eq + std::hash::Hash, V>(
    memo: &QueryReadMemo<K, V>,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    key: &K,
    build: impl FnOnce() -> V,
    retain: impl FnOnce(&V) -> bool,
    complete: impl FnOnce(CompletedValueEntry<V>) -> CompletedValueEntry<V>,
) -> impl std::ops::Deref<Target = V> {
    let guard = memo
        .read(
            &crate::analyzer::workspace_authority::memo_attribution(analyzer),
            |entries, capture| {
                if let Some(value) = entries
                    .lock()
                    .expect("usage read memo poisoned")
                    .get(key)
                    .cloned()
                {
                    return Ok::<_, std::convert::Infallible>(value);
                }
                let value = std::sync::Arc::new(complete(capture.build(|| {
                    let (value, receipt) = MemoCompletionReceipt::capture(analyzer, build);
                    CompletedMemoValue { value, receipt }
                })));
                if !value.value().receipt.reusable() || !retain(&value.value().value) {
                    return Ok(value);
                }
                let mut entries = entries.lock().expect("usage read memo poisoned");
                Ok(std::sync::Arc::clone(
                    entries.entry(key.clone()).or_insert(value),
                ))
            },
        )
        .expect("usage memo acquisition is infallible");
    guard.receipt.replay();
    CompletedMemoGuard(guard)
}

pub(crate) fn query_memo_value<K: Clone + Eq + std::hash::Hash, V>(
    memo: &QueryReadMemo<K, V>,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    key: &K,
    build: impl FnOnce() -> V,
) -> impl std::ops::Deref<Target = V> {
    query_reentrant_memo_value(memo, analyzer, key, build, |_| true)
}

/// Like [`query_memo_value`], but an `Err` answer (such as a cancellation) is
/// returned without being retained, so a later request recomputes it.
pub(crate) fn query_memo_result<K: Clone + Eq + std::hash::Hash, V, E>(
    memo: &QueryReadMemo<K, V>,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    key: &K,
    build: impl FnOnce() -> Result<V, E>,
) -> Result<impl std::ops::Deref<Target = V>, E> {
    let guard = memo.read(
        &crate::analyzer::workspace_authority::memo_attribution(analyzer),
        |entries, capture| {
            let mut entries = entries.lock().expect("usage read memo poisoned");
            if let Some(entry) = entries.get(key) {
                return Ok(std::sync::Arc::clone(entry));
            }
            let entry = std::sync::Arc::new(complete_memo_entry(capture.try_build(|| {
                let (value, receipt) = MemoCompletionReceipt::capture(analyzer, build);
                value.map(|value| CompletedMemoValue { value, receipt })
            })?));
            if entry.value().receipt.reusable() {
                entries.insert(key.clone(), std::sync::Arc::clone(&entry));
            }
            Ok(entry)
        },
    )?;
    guard.receipt.replay();
    Ok(CompletedMemoGuard(guard))
}

type CompletedReadMemoEntry = std::sync::Arc<
    crate::analyzer::workspace_authority::ReplayingMemoEntry<
        CompletedMemoValue<()>,
        crate::analyzer::ReadKey,
    >,
>;

/// A shared replay wrapper for the inputs of mutable request state. These
/// requests can be restored by successive captures, so capture scoping alone
/// cannot certify their hits.
#[derive(Debug)]
pub struct QueryMemoReads {
    memo: crate::analyzer::workspace_authority::ReplayingMemo<Option<CompletedReadMemoEntry>>,
}

impl QueryMemoReads {
    pub(crate) fn append_gap_sweep(
        &self,
        groups: &mut crate::analyzer::i_analyzer::gap_sweep_receipts::GapSweepReceipts,
    ) {
        self.memo.account(|slot| {
            let entry = slot.as_ref().expect("admitted memo inputs initialized");
            groups.push_content(entry.captured_reads(), &entry.value().receipt.completion);
            0
        });
    }

    pub(crate) fn is_complete(&self, analyzer: &dyn crate::analyzer::IAnalyzer) -> bool {
        let entry = self
            .memo
            .read(
                &crate::analyzer::workspace_authority::memo_attribution(analyzer),
                |slot, _| {
                    Ok::<_, std::convert::Infallible>(std::sync::Arc::clone(
                        slot.as_ref().expect("admitted memo inputs initialized"),
                    ))
                },
            )
            .expect("request input replay is infallible");
        entry.receipt.is_complete()
    }
}

// Every capture names an owner. Adding a variant also registers it in the
// shared completion/rollback conformance matrix below.
macro_rules! memo_owners {
    ($($owner:ident),+ $(,)?) => {
        #[doc(hidden)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum QueryMemoOwner { $($owner),+ }
        impl QueryMemoOwner {
            pub const ALL: &[Self] = &[$(Self::$owner),+];

            /// Profiling only (`memo.<owner>.hit`): a request was served from
            /// this owner's memo.
            pub fn count_hit(self) {
                match self {
                    $(Self::$owner => brokk_bifrost_core::profile_count!(
                        concat!("memo.", stringify!($owner), ".hit"),
                        1
                    )),+
                }
            }

            /// Profiling only (`memo.<owner>.miss`): this owner's memo was filled.
            pub fn count_miss(self) {
                match self {
                    $(Self::$owner => brokk_bifrost_core::profile_count!(
                        concat!("memo.", stringify!($owner), ".miss"),
                        1
                    )),+
                }
            }
        }
    };
}
memo_owners!(
    CallBinding,
    ScalarDefinition,
    ReceiverQuery,
    DispatchPrefetch,
    DispatchSession,
    CallTransfer,
    ExitProfile,
    ReceiverPassing,
    RustOperator,
    GoFileContext,
    GoDefinition,
    NonreturnDiscovery,
    PythonDefinition,
    PythonDefinitionAnswer,
    PythonType,
    RequestRead,
    CompositionPartialFlow,
    InertDropProof
);

#[cfg(any(test, feature = "test-support"))]
impl QueryMemoOwner {
    /// Exhaustive registration: adding an owner requires a real conformance site.
    pub fn conformance_site_for_test(self) -> &'static str {
        match self {
            Self::CallBinding => {
                "crates/bifrost-analysis/src/analyzer/usages/owner_memo_tests.rs::concrete_call_binding_memo_completion"
            }
            Self::ScalarDefinition => {
                "crates/bifrost-analysis/src/analyzer/usages/get_definition/owner_memo_tests.rs::concrete_scalar_definition_memo_completion"
            }
            Self::ReceiverQuery => {
                "crates/bifrost-analysis/src/analyzer/usages/receiver_query/owner_memo_tests.rs::concrete_receiver_memo_completion"
            }
            Self::DispatchPrefetch => {
                "crates/bifrost-analysis/src/analyzer/semantic/workspace_oracle/prefetch_memo_conformance.rs::concrete_prefetch_memo_completion"
            }
            Self::DispatchSession => {
                "crates/bifrost-analysis/src/analyzer/semantic/workspace_oracle/owner_memo_tests.rs::concrete_dispatch_memo_completion"
            }
            Self::CallTransfer | Self::ExitProfile | Self::ReceiverPassing => {
                "crates/bifrost-analysis/src/analyzer/semantic/icfg.rs::icfg_outcome_memo_completion_conformance"
            }
            Self::RustOperator => {
                "crates/bifrost-rust-analysis/src/analyzer/rust/call_conversion.rs::operator_candidates_memo_completion_conformance"
            }
            Self::GoFileContext => {
                "crates/bifrost-go-analysis/src/analyzer/go/native_points.rs::assert_file_context_conformance_for_test"
            }
            Self::GoDefinition => {
                "crates/bifrost-go-analysis/src/analyzer/usages/get_definition/go.rs::go_definition_memo_completion_conformance"
            }
            Self::NonreturnDiscovery => {
                "crates/bifrost-flow-lib/src/flow_state.rs::nonreturn_memo_completion_conformance"
            }
            Self::PythonDefinition => {
                "crates/bifrost-python-analysis/src/analyzer/usages/get_definition/python.rs::native_definition_batch_memo_completion_conformance"
            }
            Self::PythonDefinitionAnswer => {
                "crates/bifrost-python-analysis/src/analyzer/python/native_request/definition_lookup.rs::request_definition_answer_memo_completion_conformance"
            }
            Self::PythonType => {
                "crates/bifrost-python-analysis/src/analyzer/python/type_flow.rs::native_type_request_memo_completion_conformance"
            }
            Self::CompositionPartialFlow => {
                "crates/bifrost-flow-lib/src/composition/mod.rs::unit_partial_flow_memo_completion_conformance"
            }
            Self::InertDropProof => {
                "tests/suite_semantic/summary_reuse_contracts.rs::rust_drop_query_memo_admits_inventory_at_cold_boundary"
            }
            Self::RequestRead => {
                "crates/bifrost-analysis/src/analyzer/tree_sitter_analyzer.rs::request_read_memo_completion_conformance"
            }
        }
    }

    fn conformance_retains_incomplete(self) -> bool {
        match self {
            Self::RequestRead => false,
            Self::CallBinding
            | Self::ScalarDefinition
            | Self::ReceiverQuery
            | Self::DispatchPrefetch
            | Self::DispatchSession
            | Self::CallTransfer
            | Self::ExitProfile
            | Self::ReceiverPassing
            | Self::RustOperator
            | Self::GoFileContext
            | Self::GoDefinition
            | Self::NonreturnDiscovery
            | Self::PythonDefinition
            | Self::PythonDefinitionAnswer
            | Self::PythonType
            | Self::CompositionPartialFlow
            | Self::InertDropProof => true,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static MEMO_TEST_REASON: std::cell::RefCell<Option<(QueryMemoOwner, crate::analyzer::QueryReadIncomplete)>> = const { std::cell::RefCell::new(None) };
}

/// Inject a completion event after one real owner fill, before shared
/// admission. The hook is consumed once and never substitutes a product.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_memo_fill_reason_for_test<T>(
    owner: QueryMemoOwner,
    reason: crate::analyzer::QueryReadIncomplete,
    build: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            MEMO_TEST_REASON.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    MEMO_TEST_REASON.with(|slot| {
        assert!(
            slot.borrow_mut().replace((owner, reason)).is_none(),
            "memo test injections cannot nest"
        );
    });
    let _reset = Reset;
    let value = build();
    MEMO_TEST_REASON.with(|slot| {
        assert!(
            slot.borrow().is_none(),
            "{owner:?} did not fill on the injecting thread"
        )
    });
    value
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static MEMO_TEST_CHANNELS: std::cell::RefCell<Option<(
        QueryMemoOwner,
        brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
    )>> = const { std::cell::RefCell::new(None) };
}

/// Make the next fill of `owner` on this thread refuse reuse, as a production
/// refusal source (an unrecorded read) would, without any incompleteness. The
/// hook is consumed once and never substitutes a product.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_memo_fill_refusal_for_test<T>(owner: QueryMemoOwner, build: impl FnOnce() -> T) -> T {
    with_memo_fill_channels_for_test(
        owner,
        brokk_bifrost_core::analyzer::memo_attribution::ReadChannels {
            reuse_refused: true,
            ..Default::default()
        },
        build,
    )
}

/// Emit read channels from the next real fill of this owner.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_memo_fill_channels_for_test<T>(
    owner: QueryMemoOwner,
    channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
    build: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            MEMO_TEST_CHANNELS.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    MEMO_TEST_CHANNELS.with(|slot| {
        assert!(
            slot.borrow_mut().replace((owner, channels)).is_none(),
            "memo test refusals cannot nest"
        );
    });
    let _reset = Reset;
    let value = build();
    MEMO_TEST_CHANNELS.with(|slot| {
        assert!(
            slot.borrow().is_none(),
            "{owner:?} did not fill on the refusing thread"
        )
    });
    value
}

#[cfg(any(test, feature = "test-support"))]
fn inject_memo_fill_reason_for_test(
    owner: QueryMemoOwner,
    analyzer: &dyn crate::analyzer::IAnalyzer,
) {
    MEMO_TEST_CHANNELS.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|(expected, _)| *expected == owner)
        {
            let (_, channels) = slot.take().expect("matching channel injection exists");
            crate::analyzer::i_analyzer::replay_query_read_receipt(analyzer, [], channels);
        }
    });
    MEMO_TEST_REASON.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|(expected, _)| *expected == owner)
        {
            let (_, reason) = slot.take().expect("matching injection exists");
            crate::analyzer::i_analyzer::record_captured_read_incomplete_for_test(reason);
        }
    });
}

/// The same conformance matrix runs against each owner's real state and
/// acquisition API. A fixture supplies construction, one query, and retention
/// inspection; all completion and retry assertions live here.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_memo_owner_conformance_for_test<S, V: std::fmt::Debug + PartialEq>(
    owner: QueryMemoOwner,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    make: impl Fn() -> S,
    query: impl Fn(&mut S) -> V,
    retained: impl Fn(&S) -> bool,
) {
    use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
    for (reason, keep) in [
        (
            QueryReadIncomplete::SemanticEvidenceGap("memo conformance deterministic gap".into()),
            owner.conformance_retains_incomplete(),
        ),
        (QueryReadIncomplete::Cancelled, false),
        (
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "memo conformance budget",
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
            false,
        ),
        (
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "memo conformance deadline",
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
            false,
        ),
        (
            QueryReadIncomplete::StoreFailure(brokk_bifrost_store_api::error::StoreError::new(
                "memo conformance store failure",
            )),
            false,
        ),
    ] {
        let mut state = make();
        // Each attempt reports to its own receipt. Keep operational failure
        // from poisoning the test's enclosing request-memo namespace, whose
        // lifetime is needed to exercise real warm entries (inherit_query_incompleteness).
        let attempt = AnalyzerQueryScope::for_advisory_read(analyzer);
        let fill = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let first = with_memo_fill_reason_for_test(owner, reason.clone(), || query(&mut state));
        let fill_reasons = fill.captured_read_incompleteness();
        assert!(
            fill_reasons.contains(&reason),
            "{owner:?}: {fill_reasons:?}"
        );
        assert_eq!(retained(&state), keep, "{owner:?}: {reason:?}");
        drop(fill);
        drop(attempt);
        if keep {
            // The receipt belongs to this retained owner, not the last query
            // on the analyzer. Keep it alive while a separate owner fills and
            // hits without inheriting its completion.
            let intrinsic_reasons: Vec<_> = fill_reasons
                .iter()
                .filter(|captured| *captured != &reason)
                .cloned()
                .collect();
            let mut independent = make();
            for _ in 0..2 {
                let _attempt = AnalyzerQueryScope::for_advisory_read(analyzer);
                let completion = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
                assert_eq!(
                    first,
                    query(&mut independent),
                    "{owner:?}: independent answer"
                );
                assert!(
                    retained(&independent),
                    "{owner:?}: independent fill retained"
                );
                assert_eq!(
                    completion.captured_read_incompleteness(),
                    intrinsic_reasons,
                    "{owner:?}: independent owner inherited {:?}",
                    completion.captured_read_incompleteness()
                );
            }
            assert!(
                retained(&state),
                "{owner:?}: original owner remains retained"
            );
        }
        let attempt = AnalyzerQueryScope::for_advisory_read(analyzer);
        let hit = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let second = query(&mut state);
        let hit_reasons = hit.captured_read_incompleteness();
        assert_eq!(
            first, second,
            "{owner:?}: current answer and retry/hit disagree ({reason:?})"
        );
        if keep {
            assert_eq!(
                fill_reasons, hit_reasons,
                "{owner:?}: hit lost fill completion"
            );
        } else {
            assert!(
                !hit_reasons.contains(&reason),
                "{owner:?}: retry reused operational {reason:?} in {hit_reasons:?}"
            );
        }
        assert!(
            retained(&state),
            "{owner:?}: normal retry must retain a product"
        );
        drop(hit);
        drop(attempt);
        let _attempt = AnalyzerQueryScope::for_advisory_read(analyzer);
        let warm = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        assert_eq!(
            second,
            query(&mut state),
            "{owner:?}: complete fill must remain reusable"
        );
        assert_eq!(
            hit_reasons,
            warm.captured_read_incompleteness(),
            "{owner:?}: repeat hit changed completion"
        );
    }
}

/// Request-local state may remain usable when its computation refused reuse.
/// Its capture still replays every read and completion to later consumers, but
/// a refused state never supplies a receipt for admission into a shared memo.
#[doc(hidden)]
pub struct RequestReadState(RequestReadDisposition);

/// One request-local memo value and the complete receipt of the work that
/// produced it. Owners that keep entries across requests must verify currency
/// independently before replaying them.
#[doc(hidden)]
#[derive(Clone)]
pub struct RequestMemoEntry<T> {
    pub value: T,
    pub reads: std::sync::Arc<RequestReadState>,
}

impl<T: Clone> RequestMemoEntry<T> {
    pub fn replay(&self, analyzer: &dyn crate::analyzer::IAnalyzer) -> T {
        self.reads.replay(analyzer);
        self.value.clone()
    }
}

enum RequestReadDisposition {
    Admitted(QueryMemoReads),
    Refused(QueryMemoReads),
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RequestReadState {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match &self.0 {
                RequestReadDisposition::Admitted(reads)
                | RequestReadDisposition::Refused(reads) => memo_read_bytes(reads),
            }
    }
}

impl RequestReadState {
    pub fn replay(&self, analyzer: &dyn crate::analyzer::IAnalyzer) {
        match &self.0 {
            RequestReadDisposition::Admitted(reads) => replay_memo_reads(reads, analyzer),
            RequestReadDisposition::Refused(reads) => {
                analyzer.refuse_read_reuse();
                replay_memo_reads(reads, analyzer);
            }
        }
    }

    pub fn admitted(&self) -> Option<&QueryMemoReads> {
        match &self.0 {
            RequestReadDisposition::Admitted(reads) => Some(reads),
            RequestReadDisposition::Refused(_) => None,
        }
    }
}

/// Only shared completion admission can create a reusable receipt. Successful
/// current-only computations keep their request state but supply no such receipt.
#[doc(hidden)]
#[must_use = "a memo fill must be admitted or discarded"]
pub struct MemoAdmission {
    state: RequestReadState,
    rollback_required: bool,
}

impl MemoAdmission {
    #[must_use]
    pub fn admitted(self) -> Option<QueryMemoReads> {
        match self.state.0 {
            RequestReadDisposition::Admitted(reads) => Some(reads),
            RequestReadDisposition::Refused(_) => None,
        }
    }
}

pub fn capture_memo_reads<T>(
    _owner: QueryMemoOwner,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    build: impl FnOnce() -> T,
) -> (T, MemoAdmission) {
    let mut memo = crate::analyzer::workspace_authority::ReplayingMemo::default();
    let mut value = None;
    let mut reusable = false;
    let mut rollback_required = false;
    memo.read_mut(
        &crate::analyzer::workspace_authority::memo_attribution(analyzer),
        |slot, capture| {
            let entry = capture.build(|| {
                let (_, receipt) =
                    MemoCompletionReceipt::capture_for_owner(Some(_owner), analyzer, || {
                        value = Some(build());
                    });
                CompletedMemoValue { value: (), receipt }
            });
            let (completed, reads) = entry.into_parts();
            // #12820: refusal denies shared reuse, but successful request-local
            // contexts and bound publications remain necessary to this answer.
            // Operational failures still discard every partially filled state.
            rollback_required = reads_require_operational_rollback(&completed.receipt, &reads);
            let entry = std::sync::Arc::new(complete_memo_entry(
                crate::analyzer::workspace_authority::ReplayingMemoEntry::from_parts(
                    completed, reads,
                ),
            ));
            reusable = entry.value().receipt.reusable();
            *slot = Some(std::sync::Arc::clone(&entry));
            Ok::<_, std::convert::Infallible>(entry)
        },
    )
    .expect("request input capture is infallible");
    (
        value.expect("request builder ran"),
        MemoAdmission {
            state: RequestReadState(if reusable {
                RequestReadDisposition::Admitted(QueryMemoReads { memo })
            } else {
                RequestReadDisposition::Refused(QueryMemoReads { memo })
            }),
            rollback_required,
        },
    )
}

/// Roll back operationally failed fills, including writes made before an
/// early return. Successful current-only fills retain their request-local state
/// and replay refusal to every later consumer instead of admitting reuse.
#[doc(hidden)]
pub fn capture_mutable_memo_reads<S, T>(
    owner: QueryMemoOwner,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    state: &mut S,
    previous: Option<&RequestReadState>,
    discard: impl FnOnce(&mut S),
    build: impl FnOnce(&mut S) -> T,
) -> (T, Option<RequestReadState>) {
    let (value, admission) = capture_memo_reads(owner, analyzer, || {
        if let Some(previous) = previous {
            previous.replay(analyzer);
        }
        build(state)
    });
    let reads = if admission.rollback_required {
        discard(state);
        None
    } else {
        Some(admission.state)
    };
    (value, reads)
}

/// Store errors must join the completion capture even when a caller returns
/// them before recording its rendered diagnostic.
#[doc(hidden)]
pub fn memo_store_result<T>(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    result: brokk_bifrost_store_api::error::Result<T>,
) -> brokk_bifrost_store_api::error::Result<T> {
    if let Err(error) = &result {
        analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::StoreFailure(
            error.clone(),
        ));
    }
    result
}

/// Whether a native answer's diagnostic reports that the operation itself
/// failed: a stale selection, a store error or an unavailable native engine. A
/// retained native request is released after one. Any other completed answer,
/// including an incomplete or unprojectable one, leaves the request and its
/// completed candidate artifacts usable for the next site.
pub fn is_native_operation_failure(kind: &str) -> bool {
    matches!(
        kind,
        "native_stale" | "native_store_error" | "native_unavailable"
    )
}

pub fn replay_memo_reads(reads: &QueryMemoReads, analyzer: &dyn crate::analyzer::IAnalyzer) {
    let guard = reads
        .memo
        .read(
            &crate::analyzer::workspace_authority::memo_attribution(analyzer),
            |slot, _| {
                Ok::<_, std::convert::Infallible>(std::sync::Arc::clone(
                    slot.as_ref().expect("request inputs initialized"),
                ))
            },
        )
        .expect("request input replay is infallible");
    guard.receipt.replay();
}

pub(crate) fn memo_read_bytes(reads: &QueryMemoReads) -> usize {
    reads.memo.account(|slot| {
        slot.as_ref().map_or(0, |entry| {
            entry.value().receipt.retained_heap_bytes()
                + entry.retained_bytes(|key| {
                    let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::default();
                    brokk_bifrost_store_api::cache_budget::retained_read_key(&mut heap, key);
                    heap.total()
                })
        })
    })
}

/// [`memo_read_bytes`] with every owned buffer rounded to its allocation, for
/// pure evictable caches. The dispatch session keeps the requested-byte form.
#[doc(hidden)]
pub fn allocated_memo_read_bytes(reads: &QueryMemoReads) -> usize {
    reads.memo.account(|slot| {
        slot.as_ref().map_or(0, |entry| {
            brokk_bifrost_core::allocation_size::allocation_size(
                std::mem::size_of_val(entry.as_ref()) + 2 * std::mem::size_of::<usize>(),
            )
            .saturating_add(
                entry.allocated_read_bytes(crate::analyzer::common::allocated_read_key_bytes),
            )
            .saturating_add(entry.value().receipt.allocated_heap_bytes())
        })
    })
}

/// Allocated bytes of a shared request read wrapper and its owned receipt.
#[doc(hidden)]
pub fn allocated_shared_memo_read_bytes(reads: &std::sync::Arc<QueryMemoReads>) -> usize {
    brokk_bifrost_core::allocation_size::allocation_size(
        std::mem::size_of::<QueryMemoReads>() + 2 * std::mem::size_of::<usize>(),
    )
    .saturating_add(allocated_memo_read_bytes(reads))
}

#[cfg(test)]
pub(crate) fn memo_read_allocation_parts_for_test(
    reads: &QueryMemoReads,
) -> (usize, usize, usize, usize) {
    let mut parts = None;
    reads.memo.account(|slot| {
        let entry = slot.as_ref().expect("populated receipt");
        parts = Some((
            std::mem::size_of_val(entry.as_ref()),
            entry.allocated_read_bytes(crate::analyzer::common::allocated_read_key_bytes),
            entry.value().receipt.allocated_heap_bytes(),
            entry.captured_reads().named_read_count(),
        ));
        0
    });
    parts.expect("memo visited")
}

#[cfg(test)]
mod memo_read_tests {
    use super::*;
    use crate::analyzer::semantic::StableDigest;
    use crate::analyzer::{IAnalyzer, MultiAnalyzer, ReadKey, capture_query_reads};

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#16158: each output unit recomputed owner evidence for the same projection allocation"
    )]
    fn projection_evidence_is_lazy_and_shared_across_unit_ledgers() {
        use crate::analyzer::semantic::*;
        use std::sync::Arc;

        let key = crate::test_support::semantic_artifact_key_fixture(
            "projection-evidence",
            "fixture.ts",
            SemanticLanguage::Standard(crate::analyzer::Language::TypeScript),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"source"),
            },
            "fixture",
            "adapter",
            "ir",
            "config",
            "dependencies",
        );
        let artifact =
            Arc::new(SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap());
        let procedure = (key, ProcedureId::new(0), ProcedureInterpretation::Base);
        let projection = MemoizedPayloadProjection::new(SelectedPayloadProjection {
            limitations: vec!["fixture".into()].into_boxed_slice(),
            ..Default::default()
        });
        let next_unit = projection.clone();
        assert!(projection.evidence.get().is_none());
        assert!(next_unit.evidence.get().is_none());
        let first_evidence = projection.evidence(&artifact);
        let weak_count = Arc::weak_count(&artifact);
        let mut first = SemanticBudget::uniform(100).unwrap();
        let mut second = SemanticBudget::uniform(100).unwrap();
        for (unit, memoized) in [(&mut first, &projection), (&mut second, &next_unit)] {
            let work = memoized.projection().retained_census();
            unit.admit(work).unwrap();
            unit.track_replay_holder(memoized.projection(), work);
            let (digest, artifacts, arenas, provenance) = memoized.evidence(&artifact);
            assert!(std::ptr::eq(first_evidence, memoized.evidence(&artifact)));
            unit.record_payload_projection_reacquisition(
                memoized.projection(),
                procedure.clone(),
                *digest,
                artifacts.clone(),
                arenas.clone(),
                provenance.clone(),
            );
        }
        assert_eq!(Arc::weak_count(&artifact), weak_count);
        assert_eq!(first.resident(), projection.projection().retained_census());
        assert_eq!(second.resident(), first.resident());
        assert_eq!(Arc::strong_count(&first_evidence.1), 3);
        drop(first);
        assert_eq!(second.resident(), projection.projection().retained_census());
        assert_eq!(Arc::strong_count(&first_evidence.1), 2);

        let different = MemoizedPayloadProjection::new((**projection.projection()).clone());
        assert!(different.evidence.get().is_none());
        let different_evidence = different.evidence(&artifact);
        assert!(!Arc::ptr_eq(
            projection.projection(),
            different.projection()
        ));
        assert!(!Arc::ptr_eq(&first_evidence.1, &different_evidence.1));
        assert_eq!(first_evidence.0, different_evidence.0);
    }

    #[test]
    #[hardwon("#15461: a projection memo hit accepted different relation-arena provenance")]
    fn projection_reanchor_refuses_different_arena_with_same_artifacts() {
        use crate::analyzer::semantic::*;
        use std::sync::Arc;

        struct Reacquirer<'a>(
            &'a QueryReadMemo<
                ProcedureHandle,
                Result<SemanticOutcome<MemoizedPayloadProjection>, SemanticProviderError>,
            >,
        );
        impl MemoDependencyReacquirer for Reacquirer<'_> {
            fn resident_payload_projection(
                &self,
                procedure: &DurableProcedureKey,
                artifact: &std::sync::Weak<SemanticArtifact>,
            ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
                let projection = peek_resident_payload_projection(self.0, procedure, artifact)
                    .and_then(|projection| projection.upgrade())
                    .ok_or(MemoDependencyRefusal::MissingDependency)?;
                Ok(MemoDependencyGuard::new(
                    projection,
                    SemanticWork {
                        nested_entries: 1,
                        ..Default::default()
                    },
                    None,
                ))
            }
            fn hold_source(
                &self,
                _: &MemoSourceDependency,
                _: usize,
            ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
                Err(MemoDependencyRefusal::MissingDependency)
            }
        }

        let language = SemanticLanguage::Standard(crate::analyzer::Language::TypeScript);
        let key = crate::test_support::semantic_artifact_key_fixture(
            "projection-arena",
            "fixture.ts",
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"source"),
            },
            "fixture",
            "adapter",
            "ir",
            "config",
            "dependencies",
        );
        let locator = crate::test_support::named_file_function_locator(
            &key,
            "fixture.ts",
            "fixture",
            crate::test_support::source_anchor(0, 1, 0),
            SemanticRole::Procedure,
        );
        let parts = crate::test_support::minimal_semantic_procedure(
            ProcedureId::new(0),
            locator,
            ProcedureKind::Function,
        );
        let other_artifact = Arc::new(
            SemanticArtifact::try_new(
                key.clone(),
                crate::test_support::complete_semantic_capabilities(&[]),
                vec![parts.clone()],
            )
            .unwrap(),
        );
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::test_support::complete_semantic_capabilities(&[]),
                vec![parts],
            )
            .unwrap(),
        );
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let arena_owner = OracleRelationOwner::ProcedureValueFlow {
            procedure: procedure.clone(),
            context: OracleCallContext::empty(),
        };
        let old_arena =
            OracleRelationArena::new(arena_owner.clone(), vec![], OracleLimits::default()).unwrap();
        // Empty real arenas stand in for the retained call-result provenance;
        // the receipt comparison must refuse even when every other input agrees.
        let old_weak = Arc::downgrade(&old_arena);
        let work = SemanticWork {
            nested_entries: 1,
            ..Default::default()
        };
        let digest = StableDigest::sha256(b"same content identity");
        let old = Arc::new(SelectedPayloadProjection::default());
        let mut cold = SemanticBudget::uniform(100).unwrap();
        cold.admit(work).unwrap();
        cold.track_replay_holder(&old, work);
        cold.record_payload_projection_reacquisition(
            &old,
            procedure.durable_key(),
            digest,
            vec![Arc::downgrade(&artifact)],
            vec![old_weak.clone()],
            vec![],
        );
        let before = cold.replay_snapshot();
        assert!(cold.has_replay_holder(&old));
        let fill = cold.capture_memo_fill(&before);
        drop(old);
        drop(cold);
        drop(old_arena);
        assert!(old_weak.upgrade().is_none());
        let current_arena =
            OracleRelationArena::new(arena_owner, vec![], OracleLimits::default()).unwrap();
        assert!(!old_weak.ptr_eq(&Arc::downgrade(&current_arena)));

        let current = Arc::new(SelectedPayloadProjection::default());
        let memo = query_read_memo();
        let analyzer = MultiAnalyzer::default();
        let value = query_reentrant_memo_value(
            &memo,
            &analyzer,
            &procedure,
            || {
                Ok::<_, SemanticProviderError>(SemanticOutcome::Complete {
                    value: MemoizedPayloadProjection {
                        projection: current.clone(),
                        evidence: Default::default(),
                    },
                    work: Default::default(),
                })
            },
            |_| true,
        );
        drop(value);
        assert!(
            peek_resident_payload_projection(
                &memo,
                &procedure.durable_key(),
                &Arc::downgrade(&artifact),
            )
            .is_some()
        );
        assert!(
            peek_resident_payload_projection(
                &memo,
                &procedure.durable_key(),
                &Arc::downgrade(&other_artifact),
            )
            .is_none()
        );
        let mut hit = SemanticBudget::uniform(100).unwrap();
        hit.admit(work).unwrap();
        hit.track_replay_holder(&current, work);
        hit.record_payload_projection_reacquisition(
            &current,
            procedure.durable_key(),
            digest,
            vec![Arc::downgrade(&artifact)],
            vec![Arc::downgrade(&current_arena)],
            vec![],
        );
        assert!(matches!(
            hit.replay_memo_fill_with(&fill, Some(&Reacquirer(&memo))),
            Err(SemanticMemoAdmissionMiss::MissingDependency)
        ));
        assert_eq!(hit.resident(), work);
        assert_eq!(hit.refusal_count(), 0);
        assert_eq!(hit.refusal_origins(), SemanticRefusalOrigins::default());
    }

    macro_rules! memo_completion_case {
        ($name:ident, $call:ident $(, $extra:expr)*) => {
            #[test]
            #[hardwon("#11145: operation memo cached operational stops and lost advisory completion receipts")]
            fn $name() {
                use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
                use crate::analyzer::read_ledger::DerivationExecutionCause;
                let analyzer = MultiAnalyzer::default();
                let memo = query_read_memo::<u8, usize>();
                let fills = std::cell::Cell::new(0);
                for cause in [DerivationExecutionCause::Cancelled, DerivationExecutionCause::Budget, DerivationExecutionCause::Snapshot, DerivationExecutionCause::Provider] {
                    let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
                    let build = || {
                        fills.set(fills.get() + 1);
                        analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped { stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable, cause), scope: QueryReadIncomplete::GLOBAL_STOP });
                        fills.get()
                    };
                    assert_eq!(*$call(&memo, &analyzer, &0, build $(, $extra)*), fills.get());
                }
                assert_eq!(fills.get(), 4);
                for _ in 0..2 {
                    let before = fills.get();
                    let build = || {
                        // The budget count attributes an existing execution
                        // stop; annotate-only input is not a refusal (#13430).
                        analyzer.mark_execution_dependent();
                        analyzer.record_budget_dependences(1);
                        fills.set(fills.get() + 1);
                        fills.get()
                    };
                    assert_eq!(*$call(&memo, &analyzer, &0, build $(, $extra)*), fills.get());
                    assert_eq!(fills.get(), before + 1, "a budget-stopped fill must retry");
                }
                assert_eq!(fills.get(), 6);
                let stable = QueryReadIncomplete::ProofStopped { stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content("not_found"), scope: QueryReadIncomplete::GLOBAL_STOP };
                {
                    let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
                    let build = || { analyzer.record_query_incomplete(stable.clone()); 17 };
                    assert_eq!(*$call(&memo, &analyzer, &0, build $(, $extra)*), 17);
                }
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert_eq!(*$call(&memo, &analyzer, &0, || panic!("warm hit rebuilt") $(, $extra)*), 17);
                assert_eq!(scope.captured_read_incompleteness(), vec![stable]);
            }
        }
    }
    fn result_value(
        memo: &QueryReadMemo<u8, usize>,
        analyzer: &dyn IAnalyzer,
        key: &u8,
        build: impl FnOnce() -> usize,
    ) -> impl std::ops::Deref<Target = usize> {
        query_memo_result(memo, analyzer, key, || {
            Ok::<_, std::convert::Infallible>(build())
        })
        .unwrap()
    }
    memo_completion_case!(value_memo_completion, query_memo_value);
    memo_completion_case!(
        reentrant_memo_completion,
        query_reentrant_memo_value,
        |_| true
    );
    memo_completion_case!(result_memo_completion, result_value);

    #[test]
    #[hardwon("#12820: replaying a fresh usage memo fill recorded its store error twice")]
    fn fresh_reentrant_memo_fill_forwards_raw_store_error_once() {
        use crate::analyzer::AnalyzerQueryScope;
        use crate::analyzer::i_analyzer::{
            PolicyCompletionOwner, record_store_error_on_current_contexts,
        };
        let analyzer = MultiAnalyzer::default();
        let errors = std::sync::Arc::new(PolicyCompletionOwner::default());
        let _owner = errors.install();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let memo = query_read_memo::<u8, usize>();
        let value = query_reentrant_memo_value(
            &memo,
            &analyzer,
            &0,
            || {
                record_store_error_on_current_contexts(
                    brokk_bifrost_store_api::error::StoreError::new("raw memo fill store failure"),
                );
                7
            },
            |_| true,
        );
        assert_eq!(*value, 7);
        assert!(scope.read_completion().is_err());
        assert!(scope.store_error().is_some());
        assert_eq!(
            errors.errors().len(),
            1,
            "fresh fill must preserve one error identity"
        );
        drop(value);
        assert_eq!(
            *query_reentrant_memo_value(&memo, &analyzer, &0, || 8, |_| true),
            8,
            "operational fills must not be retained",
        );
    }

    #[test]
    #[hardwon(
        "#12820: opening a usage memo on a head with a stored update failure dropped begin_query failure when no policy owner was installed"
    )]
    fn usage_memo_forwards_stored_head_update_failure_without_policy_owner() {
        use crate::analyzer::i_analyzer::PolicyCompletionOwner;
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        assert!(PolicyCompletionOwner::current().is_none());

        let base = MultiAnalyzer::default();
        let failed = base.failed_update(
            std::io::Error::other("stored head update failure"),
            &std::collections::BTreeSet::new(),
        );
        let memo = query_read_memo::<u8, usize>();

        // Ordinary non-capturing caller scope without a PolicyCompletionOwner.
        {
            let scope = AnalyzerQueryScope::new(&base);
            let value = query_reentrant_memo_value(&memo, &failed, &0, || 7, |_| true);
            assert_eq!(*value, 7);
            assert!(
                matches!(
                    scope.read_completion(),
                    Err(QueryReadIncomplete::StoreFailure(ref err))
                        if err.to_string().contains("stored head update failure")
                ),
                "caller without a policy owner must observe stored update failure: {:?}",
                scope.read_completion()
            );
            assert_eq!(
                scope.recorded_store_errors().len(),
                1,
                "registration failure must reach caller context once"
            );
            drop(value);
        }

        // Capturing caller scope and capture_memo_reads route without a PolicyCompletionOwner.
        {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&base);
            let (value, admission) = capture_memo_reads(QueryMemoOwner::CallBinding, &failed, || 9);
            assert_eq!(value, 9);
            assert!(
                admission.admitted().is_none(),
                "stored update failure must refuse shared memo admission"
            );
            let reasons = scope.captured_read_incompleteness();
            assert!(
                matches!(
                    reasons.as_slice(),
                    [QueryReadIncomplete::StoreFailure(err)]
                        if err.to_string().contains("stored head update failure")
                ),
                "capturing caller must observe one StoreFailure cause: {reasons:?}"
            );
            assert_eq!(scope.recorded_store_errors().len(), 1);
        }

        // Healthy retry proves the failed fill was not retained.
        let clean = AnalyzerQueryScope::new(&base);
        assert_eq!(
            *query_reentrant_memo_value(&memo, &base, &0, || 11, |_| true),
            11
        );
        assert!(clean.read_completion().is_ok());

        // With a PolicyCompletionOwner present, direct capture shares one error identity.
        {
            let owner = std::sync::Arc::new(PolicyCompletionOwner::default());
            let _installed = owner.install();
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&base);
            let (value, receipt) = MemoCompletionReceipt::capture(&failed, || 13);
            receipt.replay();
            assert_eq!(value, 13);
            assert!(!receipt.reusable());
            assert_eq!(owner.errors().len(), 1);
            assert_eq!(scope.recorded_store_errors().len(), 1);
            assert_eq!(
                owner.errors()[0].id(),
                scope.recorded_store_errors()[0].id()
            );
        }
    }

    #[test]
    #[hardwon(
        "#12820: end_query store errors in a usage memo teardown were dropped for enclosing queries without a policy owner"
    )]
    fn usage_memo_forwards_end_query_store_error_without_policy_owner() {
        use crate::analyzer::i_analyzer::{AnalyzerQueryContext, PolicyCompletionOwner};
        use crate::analyzer::{AnalyzerQueryScope, CodeUnitIndex, QueryReadIncomplete};
        use brokk_bifrost_store_api::error::StoreError;

        #[derive(Clone)]
        struct EndQueryStoreFailureAnalyzer {
            inner: MultiAnalyzer,
            message: &'static str,
        }

        impl CodeUnitIndex for EndQueryStoreFailureAnalyzer {
            fn project(&self) -> &dyn crate::Project {
                self.inner.project()
            }
            fn languages(&self) -> std::collections::BTreeSet<crate::Language> {
                self.inner.languages()
            }
            fn all_declarations(&self) -> Box<dyn Iterator<Item = crate::CodeUnit> + '_> {
                self.inner.all_declarations()
            }
            fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = crate::CodeUnit> + '_> {
                self.inner.definitions(fq_name)
            }
            fn lookup_candidates_by_identifier(
                &self,
                identifier: &str,
            ) -> std::collections::BTreeSet<crate::CodeUnit> {
                self.inner.lookup_candidates_by_identifier(identifier)
            }
            fn search_definitions(
                &self,
                pattern: &str,
                case_sensitive: bool,
            ) -> std::collections::BTreeSet<crate::CodeUnit> {
                self.inner.search_definitions(pattern, case_sensitive)
            }
            fn enclosing_code_unit(
                &self,
                file: &crate::ProjectFile,
                range: &crate::Range,
            ) -> Option<crate::CodeUnit> {
                self.inner.enclosing_code_unit(file, range)
            }
            fn enclosing_code_unit_for_lines(
                &self,
                file: &crate::ProjectFile,
                start_line: usize,
                end_line: usize,
            ) -> Option<crate::CodeUnit> {
                self.inner
                    .enclosing_code_unit_for_lines(file, start_line, end_line)
            }
            fn get_skeleton(&self, cu: &crate::CodeUnit) -> Option<String> {
                self.inner.get_skeleton(cu)
            }
            fn get_skeleton_header(&self, cu: &crate::CodeUnit) -> Option<String> {
                self.inner.get_skeleton_header(cu)
            }
            fn get_sources(
                &self,
                cu: &crate::CodeUnit,
                include_comments: bool,
            ) -> std::collections::BTreeSet<String> {
                self.inner.get_sources(cu, include_comments)
            }
        }

        impl IAnalyzer for EndQueryStoreFailureAnalyzer {
            fn records_query_reads(&self) -> bool {
                self.inner.records_query_reads()
            }
            fn read_ledger_attached(&self) -> bool {
                self.inner.read_ledger_attached()
            }
            fn current_thread_read_ledger(
                &self,
            ) -> Option<std::sync::Arc<crate::analyzer::ReadLedger>> {
                self.inner.current_thread_read_ledger()
            }
            fn record_read(&self, key: ReadKey) {
                self.inner.record_read(key);
            }
            fn record_unattributed_reads(&self, count: usize) {
                self.inner.record_unattributed_reads(count);
            }
            fn refuse_read_reuse(&self) {
                self.inner.refuse_read_reuse();
            }
            fn mark_execution_dependent_reads(&self, count: usize) {
                self.inner.mark_execution_dependent_reads(count);
            }
            fn record_budget_dependences(&self, count: usize) {
                self.inner.record_budget_dependences(count);
            }
            fn join_reuse_verdict(
                &self,
                verdict: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
            ) {
                self.inner.join_reuse_verdict(verdict);
            }
            fn record_query_incomplete(&self, reason: QueryReadIncomplete) {
                self.inner.record_query_incomplete(reason);
            }
            fn begin_query(&self, context: &std::sync::Arc<AnalyzerQueryContext>) {
                self.inner.begin_query(context);
            }
            fn end_query(&self, context: &std::sync::Arc<AnalyzerQueryContext>) {
                self.inner.end_query(context);
                context.record_store_error(StoreError::new(self.message));
            }
            fn update_with_listing(
                &self,
                changed_files: &std::collections::BTreeSet<crate::ProjectFile>,
                listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
            ) -> Self {
                Self {
                    inner: self.inner.update_with_listing(changed_files, listing),
                    message: self.message,
                }
            }
            fn update_all(&self) -> Self {
                Self {
                    inner: self.inner.update_all(),
                    message: self.message,
                }
            }
            fn is_access_expression(
                &self,
                file: &crate::ProjectFile,
                start_byte: usize,
                end_byte: usize,
            ) -> bool {
                self.inner.is_access_expression(file, start_byte, end_byte)
            }
            fn find_nearest_declaration(
                &self,
                file: &crate::ProjectFile,
                start_byte: usize,
                end_byte: usize,
                ident: &str,
            ) -> Option<crate::analyzer::DeclarationInfo> {
                self.inner
                    .find_nearest_declaration(file, start_byte, end_byte, ident)
            }
        }

        assert!(PolicyCompletionOwner::current().is_none());

        let base = MultiAnalyzer::default();
        let failing = EndQueryStoreFailureAnalyzer {
            inner: base.clone(),
            message: "end_query teardown store failure",
        };
        let memo = query_read_memo::<u8, usize>();

        // Ordinary non-capturing caller scope without a PolicyCompletionOwner.
        {
            let scope = AnalyzerQueryScope::new(&base);
            let value = query_reentrant_memo_value(&memo, &failing, &0, || 7, |_| true);
            assert_eq!(*value, 7);
            assert!(
                matches!(
                    scope.store_error(),
                    Some(ref err) if err.to_string().contains("end_query teardown store failure")
                ),
                "caller without a policy owner must observe end_query store error: {:?}",
                scope.store_error()
            );
            assert!(
                matches!(
                    scope.read_completion(),
                    Err(QueryReadIncomplete::StoreFailure(ref err))
                        if err.to_string().contains("end_query teardown store failure")
                ),
                "caller without a policy owner must observe incomplete read_completion: {:?}",
                scope.read_completion()
            );
            assert_eq!(
                scope.recorded_store_errors().len(),
                1,
                "end_query store error must reach caller context once"
            );
            drop(value);
        }

        // Capturing caller scope and capture_memo_reads route without a PolicyCompletionOwner.
        {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&base);
            let (value, admission) =
                capture_memo_reads(QueryMemoOwner::CallBinding, &failing, || 9);
            assert_eq!(value, 9);
            assert!(
                admission.admitted().is_none(),
                "end_query store failure must refuse shared memo admission"
            );
            let reasons = scope.captured_read_incompleteness();
            assert!(
                matches!(
                    reasons.as_slice(),
                    [QueryReadIncomplete::StoreFailure(err)]
                        if err.to_string().contains("end_query teardown store failure")
                ),
                "capturing caller must observe one StoreFailure cause: {reasons:?}"
            );
            assert_eq!(scope.recorded_store_errors().len(), 1);
        }

        // Healthy retry proves the failed fill was not retained.
        let clean = AnalyzerQueryScope::new(&base);
        assert_eq!(
            *query_reentrant_memo_value(&memo, &base, &0, || 11, |_| true),
            11
        );
        assert!(clean.read_completion().is_ok());

        // AdvisoryRead boundary stops propagation to outer callers.
        {
            let outer = AnalyzerQueryScope::new(&base);
            let advisory = AnalyzerQueryScope::for_advisory_read(&base);
            let value = query_reentrant_memo_value(&memo, &failing, &1, || 15, |_| true);
            assert_eq!(*value, 15);
            assert_eq!(advisory.recorded_store_errors().len(), 1);
            assert!(outer.store_error().is_none());
            assert!(outer.read_completion().is_ok());
            drop(value);
        }

        // With a PolicyCompletionOwner present, direct capture shares one error identity.
        {
            let owner = std::sync::Arc::new(PolicyCompletionOwner::default());
            let _installed = owner.install();
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&base);
            let (value, receipt) = MemoCompletionReceipt::capture(&failing, || 13);
            receipt.replay();
            assert_eq!(value, 13);
            assert!(!receipt.reusable());
            assert_eq!(owner.errors().len(), 1);
            assert_eq!(scope.recorded_store_errors().len(), 1);
            assert_eq!(
                owner.errors()[0].id(),
                scope.recorded_store_errors()[0].id()
            );
        }
    }

    #[test]
    #[hardwon("#13575: a product reuse refusal made a request-local expression memo rebuild")]
    fn request_local_memo_reuses_a_refused_fill_and_replays_its_refusal() {
        let analyzer = MultiAnalyzer::default();
        let memo = query_read_memo::<u8, usize>();
        let fills = std::cell::Cell::new(0);
        let (first, first_reads) = capture_query_reads(&analyzer, || {
            *query_reentrant_request_local_memo_value(
                &memo,
                &analyzer,
                &0,
                || {
                    fills.set(fills.get() + 1);
                    analyzer.refuse_read_reuse();
                    7
                },
                |_| true,
            )
        });
        assert_eq!(first, 7);
        assert_eq!(fills.get(), 1);
        assert!(first_reads.reuse_refused());

        let (hit, hit_reads) = capture_query_reads(&analyzer, || {
            *query_reentrant_request_local_memo_value(
                &memo,
                &analyzer,
                &0,
                || panic!("a request-local refused fill was rebuilt"),
                |_| true,
            )
        });
        assert_eq!(hit, 7);
        assert_eq!(fills.get(), 1);
        assert!(hit_reads.reuse_refused());
    }

    #[test]
    // #18681 relies on this: a heap recursion cut joins an execution
    // dependence, and no reader in the same request may see the cut-shaped
    // value as a plain hit.
    fn request_local_memo_does_not_retain_an_execution_dependent_fill() {
        let analyzer = MultiAnalyzer::default();
        let memo = query_read_memo::<u8, usize>();
        let fills = std::cell::Cell::new(0);
        let read = || {
            capture_query_reads(&analyzer, || {
                *query_reentrant_request_local_memo_value(
                    &memo,
                    &analyzer,
                    &0,
                    || {
                        fills.set(fills.get() + 1);
                        crate::analyzer::i_analyzer::join_execution_dependence(&analyzer);
                        7
                    },
                    |_| true,
                )
            })
        };
        // Unlike a refused reuse, the fill is not kept even for this request:
        // the second reader rebuilds it and sees its own execution dependence.
        for expected_fills in 1..=2 {
            let (value, reads) = read();
            assert_eq!(value, 7);
            assert_eq!(fills.get(), expected_fills);
            assert!(reads.execution_dependences() > 0);
        }
    }

    #[test]
    #[hardwon(
        "f3fffc13b78d: a cache fill that consumed a request-local value computed under an execution failure must not be published as complete, with no reason inherited from the enclosing request"
    )]
    #[hardwon("#12288: completion-only admission treated unknown cause-less stops as stable")]
    fn cache_fill_consuming_a_failed_request_local_value_is_refused() {
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete, ReadLedger};
        let analyzer = MultiAnalyzer::default();
        let _request = AnalyzerQueryScope::new(&analyzer);
        let memo = query_read_memo::<u8, usize>();
        // A cross-request cache fill is admitted by its own scope's completion
        // and its own ledger, as `QueryCacheFill::is_complete` decides.
        let fill = || {
            let ledger = std::sync::Arc::new(ReadLedger::new());
            let scope =
                AnalyzerQueryScope::with_read_ledger(&analyzer, std::sync::Arc::clone(&ledger));
            (scope, ledger)
        };
        let admitted = |scope: &AnalyzerQueryScope<'_>, ledger: &ReadLedger| {
            scope.read_completion().is_ok()
                && ledger.execution_dependences() == 0
                && !ledger.reuse_refused()
        };
        let operational = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable,
            ),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        {
            let (scope, ledger) = fill();
            let value = query_memo_value(&memo, &analyzer, &0, || {
                analyzer.record_query_incomplete(operational.clone());
                1
            });
            assert_eq!(*value, 1);
            assert!(!admitted(&scope, &ledger), "the fill's own build failed");
        }
        {
            // The failed value was not retained, so a later fill in the same
            // request does not consume it: it computes from its own reads, and
            // the enclosing request's failure does not make its answer partial.
            let (scope, ledger) = fill();
            let value = query_memo_value(&memo, &analyzer, &0, || 2);
            assert_eq!(*value, 2);
            assert!(admitted(&scope, &ledger));
        }
        // Completion-only admission uses the same classifier even when no
        // read channels have been projected into the receipt yet.
        let (_, unknown) = MemoCompletionReceipt::capture(&analyzer, || {
            analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    "unregistered_proof_stop",
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            });
        });
        assert!(
            !unknown.reusable(),
            "an unknown cause-less stop cannot be retained"
        );
        let stable = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                "not_found",
            ),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        {
            let (scope, ledger) = fill();
            let value = query_memo_value(&memo, &analyzer, &1, || {
                analyzer.record_query_incomplete(stable.clone());
                3
            });
            assert_eq!(*value, 3);
            assert!(!admitted(&scope, &ledger));
        }
        {
            // A retained value that was built under a gap replays the gap into
            // its consumer's own receipt, so the consuming fill is refused.
            let (scope, ledger) = fill();
            let value = query_memo_value(&memo, &analyzer, &1, || panic!("warm hit rebuilt"));
            assert_eq!(*value, 3);
            assert!(!admitted(&scope, &ledger));
        }
    }

    #[test]
    #[hardwon("#11234: restored mutable memo hits dropped deterministic incompleteness")]
    fn restored_query_state_replays_incomplete_fill_on_hit() {
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        let analyzer = MultiAnalyzer::default();
        for &owner in QueryMemoOwner::ALL {
            let key = ReadKey::Configuration(StableDigest::sha256(b"incomplete mutable request"));
            let gap = QueryReadIncomplete::SemanticEvidenceGap(
                "test-only unresolved semantic premise".into(),
            );
            let fill = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (value, admission) = capture_memo_reads(owner, &analyzer, || {
                analyzer.record_read(key.clone());
                analyzer.record_query_incomplete(gap.clone());
                37
            });
            assert_eq!(value, 37);
            assert_eq!(
                fill.captured_read_incompleteness(),
                vec![gap.clone()],
                "{owner:?}"
            );
            drop(fill);
            let receipt = admission.admitted().expect("deterministic fill admitted");
            for _ in 0..2 {
                let hit = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let (_, reads) =
                    capture_query_reads(&analyzer, || replay_memo_reads(&receipt, &analyzer));
                assert_eq!(reads.keys(), vec![key.clone()], "{owner:?}");
                assert_eq!(
                    hit.captured_read_incompleteness(),
                    vec![gap.clone()],
                    "{owner:?}"
                );
            }
            // An early return can leave the old derived state in place. The
            // shared capture must replay its prior receipt before the builder
            // has any opportunity to return without doing work.
            let mut state = vec![37];
            let (answer, next) = capture_mutable_memo_reads(
                owner,
                &analyzer,
                &mut state,
                Some(&RequestReadState(RequestReadDisposition::Admitted(receipt))),
                Vec::clear,
                |_| Err::<(), ()>(()),
            );
            assert_eq!(answer, Err(()));
            assert_eq!(state, vec![37]);
            let next = next.expect("deterministic prior state remains admitted");
            let hit = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (_, reads) = capture_query_reads(&analyzer, || next.replay(&analyzer));
            assert_eq!(reads.keys(), vec![key], "{owner:?}");
            assert_eq!(hit.captured_read_incompleteness(), vec![gap], "{owner:?}");
        }
    }

    #[test]
    #[hardwon(
        "#11234: refusing a receipt left operationally filled mutable products retained; #11997: explicit reuse refusal was ignored"
    )]
    fn registered_memo_owners_obey_shared_admission_and_rollback() {
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        let analyzer = MultiAnalyzer::default();
        for &owner in QueryMemoOwner::ALL {
            for reason in [
                QueryReadIncomplete::Cancelled,
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                        "budget",
                    ),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                },
                QueryReadIncomplete::StoreFailure(brokk_bifrost_store_api::error::StoreError::new(
                    "test store failure",
                )),
            ] {
                let mut state = vec![1];
                let (_, receipt) = capture_mutable_memo_reads(
                    owner,
                    &analyzer,
                    &mut state,
                    None,
                    Vec::clear,
                    |state| {
                        state.push(2);
                        analyzer.record_query_incomplete(reason);
                    },
                );
                assert!(receipt.is_none(), "{owner:?}");
                assert!(state.is_empty(), "{owner:?}");
            }
            // A soft deadline can end a fill without a typed reason. Its
            // execution dependence must reject the value and all mutations too.
            let mut state = vec![1];
            let (_, receipt) = capture_mutable_memo_reads(
                owner,
                &analyzer,
                &mut state,
                None,
                Vec::clear,
                |state| {
                    state.push(2);
                    analyzer.mark_execution_dependent_reads(1);
                },
            );
            assert!(receipt.is_none(), "{owner:?}");
            assert!(state.is_empty(), "{owner:?}");
            // A request-scoped advisory has no incomplete-read reason or
            // execution count. #12820: explicit refusal denies admission but
            // preserves the successful state needed by this request.
            let (_, receipt) = capture_mutable_memo_reads(
                owner,
                &analyzer,
                &mut state,
                None,
                Vec::clear,
                |state| {
                    state.push(2);
                    analyzer.refuse_read_reuse();
                },
            );
            let receipt = receipt.expect("successful current-only state survives");
            assert!(
                receipt.admitted().is_none(),
                "{owner:?}: explicit reuse refusal"
            );
            assert_eq!(state, vec![2], "{owner:?}: current request needs its state");
            let (_, later) = capture_query_reads(&analyzer, || receipt.replay(&analyzer));
            assert!(
                later.reuse_refused(),
                "{owner:?}: a later consumer must refuse"
            );
            state.clear();
            let (answer, receipt) = capture_mutable_memo_reads(
                owner,
                &analyzer,
                &mut state,
                None,
                Vec::clear,
                |state| {
                    state.push(3);
                    41
                },
            );
            assert_eq!(answer, 41);
            let receipt = receipt.expect("complete fill admitted");
            for _ in 0..2 {
                let hit = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                receipt.replay(&analyzer);
                assert!(hit.captured_read_incompleteness().is_empty(), "{owner:?}");
                assert_eq!(state, vec![3]);
            }
        }
    }

    #[test]
    #[hardwon(
        "#11234: truncated producer heads must recompute instead of becoming stable memo hits; #11997: complete heads ignored explicit reuse refusal"
    )]
    fn weighted_partial_flow_memo_rejects_operational_heads() {
        use crate::analyzer::semantic::partial_flow::{PartialFlowOutcome, ProcedurePartialFlows};
        use crate::analyzer::semantic::{CancellationToken, SemanticBudget, SemanticRequest};
        use crate::analyzer::workspace_authority::{ReplayingMemo, memo_attribution};
        use std::{
            cell::{Cell, RefCell},
            collections::HashMap,
            sync::Arc,
        };
        let analyzer = MultiAnalyzer::default();
        for (outcome, refuse_reuse) in [
            (PartialFlowOutcome::Truncated, false),
            (PartialFlowOutcome::ExceededBudget, false),
            (PartialFlowOutcome::Error, false),
            (PartialFlowOutcome::Complete, false),
            (PartialFlowOutcome::Complete, true),
        ] {
            let retained = outcome == PartialFlowOutcome::Complete && !refuse_reuse;
            let operational = outcome != PartialFlowOutcome::Complete;
            let memo = ReplayingMemo::new(RefCell::new(HashMap::new()));
            let fills = Cell::new(0);
            let derived = Cell::new(false);
            let discards = Cell::new(0);
            for _ in 0..2 {
                let _scope = crate::analyzer::AnalyzerQueryScope::for_advisory_read(&analyzer);
                let cancellation = CancellationToken::new();
                let mut budget = SemanticBudget::default();
                let answer = memo.read(&memo_attribution(&analyzer), |map, capture| {
                    if let Some(entry) = map.borrow().get(&()).cloned() {
                        return Ok(entry);
                    }
                    let admission = try_capture_partial_flow_memo_entry(
                        QueryMemoOwner::CompositionPartialFlow,
                        &analyzer,
                        capture,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                        |_| {
                            fills.set(fills.get() + 1);
                            derived.set(true);
                            if refuse_reuse {
                                analyzer.refuse_read_reuse();
                            }
                            Ok::<_, std::convert::Infallible>(Arc::new(ProcedurePartialFlows::new(
                                outcome,
                                Some("original producer cause".into()),
                                Vec::new(),
                                Vec::new(),
                                false,
                                true,
                                Vec::new(),
                            )))
                        },
                        |head| head.retained_bytes(),
                        || {
                            derived.set(false);
                            discards.set(discards.get() + 1);
                        },
                    )
                    .unwrap();
                    match admission {
                        MemoValueAdmission::Admitted(entry) => {
                            map.borrow_mut().insert((), Arc::clone(&entry));
                            Ok(entry)
                        }
                        MemoValueAdmission::Unretained(head) => Err(head),
                    }
                });
                let head = match answer {
                    Ok(entry) => Arc::clone(&entry),
                    Err(head) => head,
                };
                assert_eq!(derived.get(), !operational);
                assert_eq!(head.outcome, outcome);
                assert_eq!(head.detail.as_deref(), Some("original producer cause"));
                assert_eq!(
                    memo.account(|map| usize::from(!map.borrow().is_empty())) != 0,
                    retained,
                );
            }
            assert_eq!(discards.get(), if operational { 2 } else { 0 });
            assert_eq!(fills.get(), if retained { 1 } else { 2 });
        }
    }

    #[test]
    #[hardwon("#11234: a failed composition producer left request-local artifact refs behind")]
    fn weighted_partial_flow_memo_rolls_back_producer_errors() {
        use crate::analyzer::semantic::partial_flow::ProcedurePartialFlows;
        use crate::analyzer::semantic::{CancellationToken, SemanticBudget, SemanticRequest};
        use crate::analyzer::workspace_authority::{
            ReplayingMemo, ReplayingMemoEntry, memo_attribution,
        };
        use std::{cell::Cell, sync::Arc};
        type Entry =
            Arc<ReplayingMemoEntry<AdmittedMemoValue<Arc<ProcedurePartialFlows>>, ReadKey>>;
        let analyzer = MultiAnalyzer::default();
        let memo = ReplayingMemo::new(());
        let derived = Cell::new(false);
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::default();
        let result = memo.read(
            &memo_attribution(&analyzer),
            |_, capture| -> Result<Entry, &str> {
                let admission = try_capture_partial_flow_memo_entry(
                    QueryMemoOwner::CompositionPartialFlow,
                    &analyzer,
                    capture,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    |_| {
                        derived.set(true);
                        Err::<Arc<ProcedurePartialFlows>, _>("producer store failure")
                    },
                    |head| head.retained_bytes(),
                    || derived.set(false),
                )?;
                drop(admission);
                panic!("the failed producer must return its error");
            },
        );
        assert_eq!(result.err(), Some("producer store failure"));
        assert!(
            !derived.get(),
            "shared admission must roll back before propagating Err"
        );
    }

    #[test]
    fn restored_query_state_replays_reads_from_an_uncaptured_build() {
        let analyzer = MultiAnalyzer::default();
        let key = ReadKey::Configuration(StableDigest::sha256(b"query state input"));
        let (value, receipt) = capture_memo_reads(QueryMemoOwner::CallBinding, &analyzer, || {
            analyzer.record_read(key.clone());
            analyzer.record_unattributed_read();
            37
        });
        let receipt = receipt.admitted().expect("complete fill admitted");
        assert_eq!(value, 37);
        for _ in 0..2 {
            let (_, reads) =
                capture_query_reads(&analyzer, || replay_memo_reads(&receipt, &analyzer));
            assert_eq!(reads.keys(), vec![key.clone()]);
            assert_eq!(reads.unattributed_reads(), 1);
        }
    }
}

#[cfg(test)]
mod native_operation_failure_tests {
    use super::is_native_operation_failure;

    // The shared native point layer (native_points.rs) reports these three kinds
    // when the operation itself failed. An unprojectable or missing answer is
    // not one, so a retained request keeps its candidate artifacts after it.
    #[test]
    fn only_operation_failures_release_a_retained_request() {
        for kind in ["native_stale", "native_store_error", "native_unavailable"] {
            assert!(is_native_operation_failure(kind), "{kind}");
        }
        for kind in [
            "native_type_projection_unavailable",
            "native_reference_missing",
            "incomplete_binding",
        ] {
            assert!(!is_native_operation_failure(kind), "{kind}");
        }
    }
}
