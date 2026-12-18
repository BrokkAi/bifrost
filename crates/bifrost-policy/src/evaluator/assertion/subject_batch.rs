//! Complete subject selections shared inside one serial coordinator batch.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use brokk_bifrost_analysis::analyzer::ReadKey;
use brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentity;
use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_judged;
use brokk_bifrost_rql_api::structural::search::scope::{
    NativeProducerObserver, NativeProducerProvenance,
};
use brokk_bifrost_rql_api::structural::search::unit_results::UnitExecutionResult;

use crate::unit_execution::{reserve_unit_rows_with_receipt, unit_byte_grant_fits};

use super::*;

/// A repeated query's identity inside the batch: its canonical JSON and whether
/// its consumer opts into depth-bound probing.
///
/// The same query text runs with the depth-bound subproduct for a match policy
/// that declares `inconclusive-on [depth_bound_reached]`, and without it for
/// every other consumer. A product computed without the subproduct must never
/// satisfy an opt-in consumer, so the opt-in bit is part of the key.
///
/// The last element is the consumer's pipeline row lane, which follows the
/// languages its policy can match (#16267): a product a wider lane completed
/// must not answer a consumer whose own lane would have stopped short.
type QueryKey = (String, bool, bool, Option<String>, usize);

pub(crate) fn match_guard_batch_identity(policy: &LoadedPolicy) -> Option<String> {
    let PolicyAnalysis::Match { spec } = &policy.definition().analysis else {
        return None;
    };
    if spec.guards.barriers.is_empty() {
        return None;
    }
    let guards = spec
        .guards
        .barriers
        .iter()
        .map(crate::canonical::guard_barrier_to_json)
        .collect::<Vec<_>>();
    Some(serde_json::Value::Array(guards).to_string())
}

/// Bound to one immutable analyzer and the coordinator's pinned model scope.
///
/// A subject is the query a policy selects its rows with: a non-relational
/// assertion policy's subject selector, or a match policy's executable
/// selector. The full canonical query includes captures, authored union order,
/// filters, projection and execution controls. All query limits must also
/// match. The execution scope is always the whole workspace, or one seed file
/// of it on the unit path, and the selected AST-id set is always unrestricted:
/// this entry point cannot accept a row-family session or source selection. In
/// particular, consumer-correlated occurrence and scope products never enter
/// this cache.
///
/// Only queries with multiple consumers retain a product. Aggregate retained
/// rows, evidence records and dependency keys share one weight budget, bounded
/// by the batch's pipeline-row limit; exceeding it simply executes normally.
/// Arc shares the immutable subject rows without copying their owned evidence.
/// A reused product replays its dependency reads into every consumer's open
/// ledgers, so a unit served from here is published under exactly the reads
/// that its own execution would have recorded.
pub(crate) struct SubjectQueryBatch<'a> {
    analyzer: &'a dyn IAnalyzer,
    pub(crate) anchor_hosts: Arc<crate::anchor_verifier::AnchorHostCache>,
    content: Option<WorkspaceContentIdentity>,
    limits: brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits,
    repeated: HashSet<QueryKey>,
    observers: HashMap<QueryKey, Arc<BatchObservers>>,
    retained: Mutex<RetainedProducts>,
}

/// One verifier for each distinct bound among eligible consumers, including
/// consumers that arrive only after the shared rows have been retained.
#[derive(Debug)]
struct BatchObservers(Vec<Arc<crate::anchor_verifier::AnchorVerifier>>);

impl NativeProducerObserver for BatchObservers {
    fn observe(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        producer: NativeProducerProvenance,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        crate::anchor_verifier::AnchorVerifier::observe_many(
            &self.0,
            analyzer,
            file,
            producer,
            cancellation,
        )
    }

    fn interrupted(&self) {
        if let Some(observer) = self.0.first() {
            observer.interrupted();
        }
    }
}

type BoundObservers = BTreeMap<BTreeSet<Language>, Arc<crate::anchor_verifier::AnchorVerifier>>;

fn register_observer(
    observers: &mut HashMap<QueryKey, BoundObservers>,
    key: QueryKey,
    anchor: BTreeSet<Language>,
    hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) {
    observers
        .entry(key)
        .or_default()
        .entry(anchor.clone())
        .or_insert_with(|| {
            Arc::new(crate::anchor_verifier::AnchorVerifier::with_host_cache(
                Some(anchor),
                hosts.clone(),
            ))
        });
}

/// Every product the batch holds, behind one lock so that reserving weight and
/// inserting a product are one critical section: two workers that both passed
/// the cap check would otherwise retain past the bound.
#[derive(Default)]
struct RetainedProducts {
    subjects: HashMap<QueryKey, Arc<SubjectProduct<Arc<ExecutedQueryRows>>>>,
    /// A match selector's unit executions, keyed by the seed file a sliced
    /// unit covers, or by `None` for the whole-workspace unit a widened match
    /// policy runs.
    units: HashMap<(QueryKey, Option<ProjectFile>), Arc<SubjectProduct<UnitExecutionResult>>>,
    weight: usize,
}

struct SubjectProduct<T> {
    rows: T,
    reads: Vec<ReadKey>,
    persistence_refusals: usize,
}

/// What the batch needs to know about a product to decide whether to keep it.
trait RetainableRows: Clone {
    fn copy_with_budget(&self, _budget: Option<&Arc<ExecutionMemoryBudget>>) -> Option<Self> {
        Some(self.clone())
    }

    fn replay_fits(&self, _max_bytes: usize, _budget: Option<&Arc<ExecutionMemoryBudget>>) -> bool {
        true
    }

    /// Whether these rows are the whole answer: complete, untruncated and
    /// diagnostic-free. Nothing else is ever served to a second consumer.
    fn exhaustive(&self) -> bool;
    /// Retained rows plus evidence records, before dependency keys.
    fn weight(&self) -> usize;
    /// The execution's reuse verdict, which the batch's capture joins.
    fn reuse(&self) -> ReuseVerdict;
}

impl RetainableRows for Arc<ExecutedQueryRows> {
    fn exhaustive(&self) -> bool {
        self.completion == CodeQueryCompletion::Complete
            && !self.truncated
            && self.diagnostics.is_empty()
    }

    fn weight(&self) -> usize {
        self.items.len().saturating_add(self.evidence.len())
    }

    fn reuse(&self) -> ReuseVerdict {
        self.reuse
    }
}

impl RetainableRows for UnitExecutionResult {
    fn copy_with_budget(&self, budget: Option<&Arc<ExecutionMemoryBudget>>) -> Option<Self> {
        // The copied rows, receipt and bounded sample share one reservation;
        // refusal skips this optional reuse and runs the query normally.
        let mut reservation =
            reserve_unit_rows_with_receipt(self, budget.expect("unit copy needs a budget").clone())
                .ok()?;
        let mut copy = self.clone();
        // Cloning may reduce spare capacity in the sample's vectors and strings.
        if let Some(reservation) = Arc::get_mut(&mut reservation) {
            reservation.release(
                self.gap_sites
                    .retained_heap_bytes()
                    .saturating_sub(copy.gap_sites.retained_heap_bytes()),
            );
        }
        copy.memory_reservation = Some(reservation);
        Some(copy)
    }

    fn replay_fits(&self, max_bytes: usize, budget: Option<&Arc<ExecutionMemoryBudget>>) -> bool {
        unit_byte_grant_fits(
            budget.expect("unit replay needs a budget"),
            max_bytes,
            self.budgeted_work.peak_tracked_bytes,
        )
    }

    fn exhaustive(&self) -> bool {
        self.completion == CodeQueryCompletion::Complete
            && !self.truncated
            && self.diagnostics.is_empty()
    }

    fn weight(&self) -> usize {
        // One unit row carries both its item and its evidence.
        self.rows
            .len()
            .saturating_mul(2)
            .saturating_add(self.depth_answer_row_count())
    }

    fn reuse(&self) -> ReuseVerdict {
        self.reuse
    }
}

/// The batch's handle on one repeated match selector's unit executions.
pub(crate) struct SharedQueryUnits<'b> {
    batch: &'b SubjectQueryBatch<'b>,
    query: QueryKey,
}

impl SharedQueryUnits<'_> {
    pub(crate) fn observe_scope<'s>(
        &self,
        scope: CodeQueryExecutionScope<'s>,
    ) -> CodeQueryExecutionScope<'s> {
        self.batch.observe_scope(&self.query, scope)
    }
    /// `execute`'s unit product for `seed` (`None` is the whole workspace),
    /// executed once for every consumer of this selector.
    pub(crate) fn execute(
        &self,
        seed: Option<&ProjectFile>,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
        budget: &Arc<ExecutionMemoryBudget>,
        execute: impl FnOnce() -> UnitExecutionResult,
    ) -> UnitExecutionResult {
        self.batch
            .reuse_or_execute(
                analyzer,
                cancellation,
                |retained| &mut retained.units,
                (self.query.clone(), seed.cloned()),
                Some(budget),
                execute,
            )
            .0
    }
}

pub(in crate::evaluator) struct ConsumedSubjectRows {
    rows: Arc<ExecutedQueryRows>,
    _local_charge: Option<brokk_bifrost_core::execution_memory_budget::LocalOnlyMemoryReservation>,
}

#[cfg(test)]
impl ConsumedSubjectRows {
    pub(in crate::evaluator) fn shared_rows(&self) -> &Arc<ExecutedQueryRows> {
        &self.rows
    }
}

impl std::ops::Deref for ConsumedSubjectRows {
    type Target = ExecutedQueryRows;

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

impl From<ExecutedQueryRows> for ConsumedSubjectRows {
    fn from(rows: ExecutedQueryRows) -> Self {
        Self {
            rows: Arc::new(rows),
            _local_charge: None,
        }
    }
}

impl<'a> SubjectQueryBatch<'a> {
    #[cfg(test)]
    pub(crate) fn new<'p>(
        analyzer: &'a dyn IAnalyzer,
        policies: impl Iterator<Item = &'p LoadedPolicy>,
        budget: &PolicyBudget,
    ) -> Self {
        Self::new_with_host_cache(
            analyzer,
            policies,
            budget,
            &|_| *budget,
            crate::anchor_verifier::AnchorHostCache::new(None),
        )
    }

    pub(crate) fn new_with_host_cache<'p>(
        analyzer: &'a dyn IAnalyzer,
        policies: impl Iterator<Item = &'p LoadedPolicy>,
        budget: &PolicyBudget,
        policy_budget: &dyn Fn(&LoadedPolicy) -> PolicyBudget,
        anchor_hosts: Arc<crate::anchor_verifier::AnchorHostCache>,
    ) -> Self {
        let mut consumers = HashMap::<QueryKey, usize>::new();
        let mut observers = HashMap::<QueryKey, BoundObservers>::new();
        for policy in policies {
            let budget = &policy_budget(policy);
            // Invalid selectors still fail in the ordinary evaluator. Planning
            // reuse must neither replace nor preempt that policy-local result.
            // Only a match policy can opt into depth-bound probing; an assertion
            // subject query never does.
            let (query, depth_opt_in, guard_identity) = match &policy.definition().analysis {
                PolicyAnalysis::Assertion { spec } if spec.relational.is_none() => {
                    (assertion_subject_query(policy, budget).ok(), false, None)
                }
                PolicyAnalysis::Match { .. } => (
                    match_policy_query(policy)
                        .ok()
                        .and_then(|query| executable_match_query(query, budget).ok()),
                    policy.definition().completion_on_depth_bound_reached,
                    match_guard_batch_identity(policy),
                ),
                _ => (None, false, None),
            };
            if let Some(query) = query {
                let key = (
                    query.to_canonical_json().to_string(),
                    depth_opt_in,
                    policy.definition().barrier_out_at_sinks(),
                    guard_identity,
                    budget.query_limits().max_pipeline_rows,
                );
                *consumers.entry(key.clone()).or_default() += 1;
                let output_bearing = match &policy.definition().analysis {
                    PolicyAnalysis::Match { .. } => true,
                    PolicyAnalysis::Assertion { spec } => spec
                        .asserts
                        .iter()
                        .any(|assertion| !is_file_set_assertion(spec, assertion.id().as_str())),
                    _ => false,
                };
                if output_bearing
                    && let Some(anchor) = crate::anchor_domain::positive_anchor_languages(policy)
                {
                    register_observer(&mut observers, key, anchor, &anchor_hosts);
                }
            }
        }
        Self {
            analyzer,
            anchor_hosts,
            content: analyzer.workspace_content_identity(),
            limits: budget.query_limits(),
            repeated: consumers
                .into_iter()
                .filter_map(|(query, count)| (count > 1).then_some(query))
                .collect(),
            observers: observers
                .into_iter()
                .map(|(key, observers)| {
                    (
                        key,
                        Arc::new(BatchObservers(observers.into_values().collect())),
                    )
                })
                .collect(),
            retained: Mutex::new(RetainedProducts::default()),
        }
    }

    fn observe_scope<'s>(
        &self,
        key: &QueryKey,
        scope: CodeQueryExecutionScope<'s>,
    ) -> CodeQueryExecutionScope<'s> {
        match self.observers.get(key) {
            Some(observer) => scope.with_native_producer_observer(observer.clone()),
            None => scope,
        }
    }

    pub(in crate::evaluator) fn execute(
        &self,
        query: &CodeQuery,
        context: &PolicyEvaluationContext<'_>,
        budget: &PolicyBudget,
        depth_opt_in: bool,
        barrier_out_at_sinks: bool,
    ) -> ConsumedSubjectRows {
        self.execute_with_guards(
            query,
            context,
            context.flow_resources(),
            budget,
            depth_opt_in,
            barrier_out_at_sinks,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::evaluator) fn execute_with_guards(
        &self,
        query: &CodeQuery,
        context: &PolicyEvaluationContext<'_>,
        flow_resources: brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
        budget: &PolicyBudget,
        depth_opt_in: bool,
        barrier_out_at_sinks: bool,
        guard_identity: Option<String>,
    ) -> ConsumedSubjectRows {
        let memory = context.execution_memory_budget(budget);
        let observer_key = (
            query.to_canonical_json().to_string(),
            depth_opt_in,
            barrier_out_at_sinks,
            guard_identity.clone(),
            budget.query_limits().max_pipeline_rows,
        );
        let execute = || {
            let _timing = brokk_bifrost_analysis::profiling::scope("policy.subject_scan");
            let executed = match context.workspace {
                Some(workspace) => execute_code_query_unit_only_in_scope(
                    workspace.analyzer(),
                    flow_resources,
                    Some(workspace),
                    query,
                    budget.query_limits(),
                    context.cancellation,
                    self.observe_scope(
                        &observer_key,
                        CodeQueryExecutionScope::whole_workspace()
                            .with_execution_memory_budget(memory.clone())
                            .with_depth_bound_status(depth_opt_in)
                            .with_barrier_out_at_sinks(barrier_out_at_sinks),
                    ),
                ),
                None => execute_code_query_unit_only_in_scope(
                    context.analyzer,
                    flow_resources,
                    None,
                    query,
                    budget.query_limits(),
                    context.cancellation,
                    self.observe_scope(
                        &observer_key,
                        CodeQueryExecutionScope::whole_workspace()
                            .with_execution_memory_budget(memory.clone())
                            .with_depth_bound_status(depth_opt_in)
                            .with_barrier_out_at_sinks(barrier_out_at_sinks),
                    ),
                ),
            };
            Arc::new(ExecutedQueryRows::of_semantic(executed))
        };
        let (rows, reused) = match self.repeated_key(
            query,
            context.analyzer,
            budget.query_limits(),
            depth_opt_in,
            barrier_out_at_sinks,
            guard_identity,
        ) {
            Some(key) => self.reuse_or_execute(
                context.analyzer,
                context.cancellation,
                |retained| &mut retained.subjects,
                key,
                None,
                execute,
            ),
            None => (execute(), false),
        };
        let local_charge = if reused {
            // The producer's reservation keeps the allocation charged once
            // to the request for as long as any consumer holds these rows.
            let bytes = rows
                ._memory_reservation
                .as_ref()
                .map_or(0, |charge| charge.bytes())
                .saturating_add(
                    rows._owner_reservation
                        .as_ref()
                        .map_or(0, |charge| charge.bytes()),
                );
            match memory.try_reserve_local_only(bytes) {
                Ok(charge) => Some(charge),
                Err(error) => {
                    let mut diagnostics = Vec::new();
                    brokk_bifrost_rql_api::engine::wrappers::push_memory_budget_diagnostic(
                        &mut diagnostics,
                        error,
                        "shared_assertion_subject",
                    );
                    return ExecutedQueryRows {
            gap_sites: Default::default(),
                        gap_receipt: GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown),
                        items: Vec::new(),
                        evidence: Vec::new(),
                        completion: CodeQueryCompletion::Incomplete {
                            codes: vec![CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted],
                        },
                        depth_bound_status: rows.depth_bound_status,
                        truncated: false,
                        diagnostics,
                        work: rows.work,
                        reuse: ReuseVerdict::ExecutionDependent(
                            brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal,
                        ),
                        candidate_sites: None,
                        _memory_reservation: None,
                        _owner_reservation: None,
                    }.into();
                }
            }
        } else {
            None
        };
        ConsumedSubjectRows {
            rows,
            _local_charge: local_charge,
        }
    }

    /// The handle a match policy's unit executions of `query` go through, when
    /// another policy of this batch executes the same query with the same
    /// `depth_opt_in`.
    ///
    /// Unit products are executed with the workspace oracles, so every caller
    /// must hold them; a unit run without them answers a different question
    /// under the same key.
    /// The unguarded handle, for tests of the shared-unit contract.
    #[cfg(test)]
    pub(crate) fn query_units(
        &self,
        query: &CodeQuery,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits,
        depth_opt_in: bool,
        barrier_out_at_sinks: bool,
    ) -> Option<SharedQueryUnits<'_>> {
        self.query_units_with_guards(
            query,
            analyzer,
            workspace,
            limits,
            depth_opt_in,
            barrier_out_at_sinks,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn query_units_with_guards(
        &self,
        query: &CodeQuery,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits,
        depth_opt_in: bool,
        barrier_out_at_sinks: bool,
        guard_identity: Option<String>,
    ) -> Option<SharedQueryUnits<'_>> {
        assert!(
            workspace.is_some(),
            "shared query units are executed with the workspace oracles"
        );
        self.repeated_key(
            query,
            analyzer,
            limits,
            depth_opt_in,
            barrier_out_at_sinks,
            guard_identity,
        )
        .map(|query| SharedQueryUnits { batch: self, query })
    }

    /// `query`'s key when this batch may serve it: more than one policy
    /// consumes it with the same `depth_opt_in`, under this batch's limits and
    /// content snapshot.
    fn repeated_key(
        &self,
        query: &CodeQuery,
        analyzer: &dyn IAnalyzer,
        limits: brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits,
        depth_opt_in: bool,
        barrier_out_at_sinks: bool,
        guard_identity: Option<String>,
    ) -> Option<QueryKey> {
        assert!(
            std::ptr::addr_eq(self.analyzer, analyzer),
            "subject batches belong to exactly one analyzer snapshot"
        );
        // The row lane is part of the key; every other limit is the batch's.
        let batch_limits = brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits {
            max_pipeline_rows: limits.max_pipeline_rows,
            ..self.limits
        };
        if self.repeated.is_empty()
            || batch_limits != limits
            || self.content.is_none()
            || self.content != analyzer.workspace_content_identity()
        {
            return None;
        }
        let key = (
            query.to_canonical_json().to_string(),
            depth_opt_in,
            barrier_out_at_sinks,
            guard_identity,
            limits.max_pipeline_rows,
        );
        self.repeated.contains(&key).then_some(key)
    }

    /// The retained product under `key`, its reads replayed, or `execute`'s
    /// rows, retained when they are exhaustive, bounded and within the weight
    /// budget.
    fn reuse_or_execute<K: Eq + Hash, T: RetainableRows>(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
        products: fn(&mut RetainedProducts) -> &mut HashMap<K, Arc<SubjectProduct<T>>>,
        key: K,
        budget: Option<&Arc<ExecutionMemoryBudget>>,
        execute: impl FnOnce() -> T,
    ) -> (T, bool) {
        let cancelled = || {
            cancellation.is_some_and(CancellationToken::is_cancelled)
                || analyzer
                    .active_query_cancellation()
                    .is_some_and(|token| token.is_cancelled())
        };
        if cancelled() {
            return (execute(), false);
        }
        let cached = {
            let mut retained = self
                .retained
                .lock()
                .expect("policy subject batch products mutex poisoned");
            products(&mut retained).get(&key).cloned()
        };
        if let Some(product) = cached
            && product
                .rows
                .replay_fits(self.limits.max_pipeline_bytes, budget)
            && let Some(rows) = product.rows.copy_with_budget(budget)
        {
            // Replay through the analyzer, not the producer's closed ledger:
            // every currently open consumer ledger must observe these reads.
            brokk_bifrost_analysis::analyzer::replay_query_read_keys(
                analyzer,
                product.reads.iter().cloned(),
                0,
                product.persistence_refusals,
            );
            if cancelled() {
                drop(rows);
                return (execute(), false);
            }
            brokk_bifrost_analysis::profiling::note("policy.subject_query reused");
            return (rows, true);
        }

        let (rows, reads) = capture_query_reads_judged(analyzer, || {
            let rows = execute();
            let reuse = rows.reuse();
            (rows, reuse)
        });
        if rows.exhaustive() && !cancelled() && reads.is_bounded() {
            let persistence_refusals = reads.persistence_refusals();
            let reads = reads.keys();
            let weight = rows.weight().saturating_add(reads.len());
            let mut retained = self
                .retained
                .lock()
                .expect("policy subject batch products mutex poisoned");
            let total = retained.weight.saturating_add(weight);
            if total <= self.limits.max_pipeline_rows
                && !products(&mut retained).contains_key(&key)
                && let Some(rows) = rows.copy_with_budget(budget)
            {
                retained.weight = total;
                products(&mut retained).insert(
                    key,
                    Arc::new(SubjectProduct {
                        rows,
                        reads,
                        persistence_refusals,
                    }),
                );
            }
        }
        (rows, false)
    }
}

#[cfg(test)]
mod tests {
    mod contract_tests;
    use brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, AnalyzerQueryScope, Language};
    use brokk_bifrost_test_macros::hardwon;

    use crate::PolicyRegistry;
    use crate::inline_project::InlineTestProject;

    use super::*;

    const SOURCE: &str = "fn work(mut values: Vec<i32>) { for _ in 0..2 { values.sort(); } }";

    fn registry() -> PolicyRegistry {
        let source = include_str!(
            "../../../policy-packs/bifrost.code-smells/policies/loop-invariant-sort.rqlp"
        );
        let sources = [
            (
                "test.first",
                source.replace("bifrost.performance.loop-invariant-sort", "test.first"),
            ),
            (
                "test.second",
                source.replace("bifrost.performance.loop-invariant-sort", "test.second"),
            ),
        ];
        crate::test_support::registry_with_policies(&sources, "valid production policy")
    }

    #[test]
    #[hardwon(
        "#2586: a reused subject result must replay its read dependencies into the consumer ledger"
    )]
    fn complete_subjects_replay_reads_to_the_consumers_ledger() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let registry = registry();
        let budget = PolicyBudget::default();
        let batch = SubjectQueryBatch::new(workspace.analyzer(), registry.policies(), &budget);
        let policy = registry.policies().next().unwrap();
        let query = assertion_subject_query(policy, &budget).unwrap();
        let flow_state = brokk_bifrost_flow::FlowWorkspaceState::default();
        let context = PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: workspace.analyzer(),
            workspace: Some(&workspace),
            flow_state: &flow_state,
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: None,
            identifier_typos: None,
        };
        use brokk_bifrost_core::execution_memory_budget::RequestMemoryBudget;
        let shared = RequestMemoryBudget::new(budget.max_pipeline_bytes());
        let producer =
            ExecutionMemoryBudget::new(budget.max_pipeline_bytes(), Some(shared.clone()));
        let consumer =
            ExecutionMemoryBudget::new(budget.max_pipeline_bytes(), Some(shared.clone()));
        let first_reads = Arc::new(ReadLedger::new());
        let first = {
            let _memory = PolicyMemoryScope::install(producer.clone());
            let _scope = AnalyzerQueryScope::with_read_ledger(
                workspace.analyzer(),
                Arc::clone(&first_reads),
            );
            batch.execute(&query, &context, &budget, false, false)
        };
        let request_charge = shared.live_bytes();
        let retained = producer.local_live_bytes();
        let second_reads = Arc::new(ReadLedger::new());
        let second = {
            let _memory = PolicyMemoryScope::install(consumer.clone());
            let _scope = AnalyzerQueryScope::with_read_ledger(
                workspace.analyzer(),
                Arc::clone(&second_reads),
            );
            batch.execute(&query, &context, &budget, false, false)
        };
        assert!(retained > 0);
        assert_eq!(consumer.local_live_bytes(), retained);
        assert_eq!(shared.live_bytes(), request_charge);
        let narrow = ExecutionMemoryBudget::new(retained - 1, Some(shared.clone()));
        let refused = {
            let _memory = PolicyMemoryScope::install(narrow.clone());
            batch.execute(&query, &context, &budget, false, false)
        };
        assert!(matches!(
            refused.completion,
            CodeQueryCompletion::Incomplete { .. }
        ));
        assert_eq!(narrow.local_live_bytes(), 0);
        assert_eq!(shared.live_bytes(), request_charge);
        assert_eq!(first.completion, CodeQueryCompletion::Complete);
        assert!(!first.items.is_empty());
        assert!(
            Arc::ptr_eq(&first.rows, &second.rows),
            "execute one subject scan"
        );
        assert!(!first_reads.is_empty(), "record actual source dependencies");
        assert!(first_reads.is_bounded());
        assert_eq!(first_reads.keys(), second_reads.keys());
        assert_eq!(
            first_reads.unattributed_reads(),
            second_reads.unattributed_reads()
        );
    }

    #[test]
    #[hardwon("#9737: a cached subject product lost its persistence refusal on replay")]
    fn cached_subject_replays_persistence_refusal() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let registry = registry();
        let budget = PolicyBudget::default();
        let batch = SubjectQueryBatch::new(workspace.analyzer(), registry.policies(), &budget);
        let policy = registry.policies().next().unwrap();
        let query = assertion_subject_query(policy, &budget).unwrap();
        let flow_state = brokk_bifrost_flow::FlowWorkspaceState::default();
        let context = PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: workspace.analyzer(),
            workspace: Some(&workspace),
            flow_state: &flow_state,
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: None,
            identifier_typos: None,
        };
        let first_reads = Arc::new(ReadLedger::new());
        let first = {
            let _scope = AnalyzerQueryScope::with_read_ledger(
                workspace.analyzer(),
                Arc::clone(&first_reads),
            );
            batch.reuse_or_execute(
                workspace.analyzer(),
                None,
                |retained| &mut retained.subjects,
                (
                    query.to_canonical_json().to_string(),
                    false,
                    false,
                    None,
                    budget.query_limits().max_pipeline_rows,
                ),
                None,
                || {
                    let detailed = brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace(
                        &workspace,
                        context.flow_resources(),
                        &query,
                        budget.query_limits(),
                        context.cancellation,
                    );
                    brokk_bifrost_analysis::analyzer::i_analyzer::record_persistence_refusals(
                        workspace.analyzer(),
                        1,
                    );
                    Arc::new(ExecutedQueryRows::of_detailed(detailed))
                },
            ).0
        };
        let second_reads = Arc::new(ReadLedger::new());
        let second = {
            let _scope = AnalyzerQueryScope::with_read_ledger(
                workspace.analyzer(),
                Arc::clone(&second_reads),
            );
            batch.execute(&query, &context, &budget, false, false)
        };
        assert!(Arc::ptr_eq(&first, &second.rows));
        assert_eq!(first_reads.persistence_refusals(), 1);
        assert_eq!(second_reads.persistence_refusals(), 1);
        assert_eq!(first_reads.keys(), second_reads.keys());
    }

    #[test]
    #[hardwon("#2586: a complete scan must not be reused under narrower budgets or cancellation")]
    fn cancellation_and_narrower_budgets_cannot_reuse_complete_subjects() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", SOURCE)
            .file("other.rs", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let registry = registry();
        let budget = PolicyBudget::default();
        let batch = SubjectQueryBatch::new(workspace.analyzer(), registry.policies(), &budget);
        let policy = registry.policies().next().unwrap();
        let query = assertion_subject_query(policy, &budget).unwrap();
        let flow_state = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut context = PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: workspace.analyzer(),
            workspace: Some(&workspace),
            flow_state: &flow_state,
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: None,
            identifier_typos: None,
        };
        let complete = batch.execute(&query, &context, &budget, false, false);
        assert_eq!(complete.completion, CodeQueryCompletion::Complete);
        let mut limits = budget.query_limits();
        limits.max_scanned_source_bytes = 1;
        let narrow = PolicyBudget::builder()
            .with_query_limits(limits)
            .unwrap()
            .build()
            .unwrap();
        let bounded = batch.execute(&query, &context, &narrow, false, false);
        let independent = ExecutedQueryRows::of_detailed(
            brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &query,
                narrow.query_limits(),
                None,
            ),
        );
        assert_ne!(bounded.completion, CodeQueryCompletion::Complete);
        assert_eq!(bounded.completion, independent.completion);
        assert_eq!(bounded.work, independent.work);

        let token = CancellationToken::new();
        token.cancel();
        context.cancellation = Some(&token);
        let cancelled = batch.execute(&query, &context, &budget, false, false);
        assert_eq!(cancelled.completion, CodeQueryCompletion::Cancelled);
        assert!(!Arc::ptr_eq(&complete.rows, &cancelled.rows));
        context.cancellation = None;
        let _scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &token);
        let cancelled = batch.execute(&query, &context, &budget, false, false);
        assert!(!Arc::ptr_eq(&complete.rows, &cancelled.rows));
    }

    #[test]
    #[hardwon("#2586: incomplete subject scans must not become reusable products")]
    fn incomplete_subjects_are_not_published() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let registry = registry();
        let mut limits = PolicyBudget::default().query_limits();
        limits.max_scanned_source_bytes = 1;
        let budget = PolicyBudget::builder()
            .with_query_limits(limits)
            .unwrap()
            .build()
            .unwrap();
        let batch = SubjectQueryBatch::new(workspace.analyzer(), registry.policies(), &budget);
        let query = assertion_subject_query(registry.policies().next().unwrap(), &budget).unwrap();
        let flow_state = brokk_bifrost_flow::FlowWorkspaceState::default();
        let context = PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: workspace.analyzer(),
            workspace: Some(&workspace),
            flow_state: &flow_state,
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: None,
            identifier_typos: None,
        };
        let rows = batch.execute(&query, &context, &budget, false, false);
        assert_ne!(rows.completion, CodeQueryCompletion::Complete);
        assert!(
            batch
                .retained
                .lock()
                .expect("policy subject batch products mutex poisoned")
                .subjects
                .is_empty()
        );
    }
}
