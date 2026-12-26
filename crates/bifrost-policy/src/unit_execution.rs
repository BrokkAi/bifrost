//! The family-agnostic unit path: how any policy's work is looked up, reused,
//! recomputed and published.
//!
//! Nothing here knows which family it is serving. A match policy's selector, an
//! assertion policy's subject selector and a relational binding's query are the
//! same question to this module -- a `CodeQuery` whose plan the RQL crate
//! classifies as partitionable -- and an assertion policy's per-file assert is
//! the same question again with a different partition and a different product.
//! What differs between families is what a unit *is* and what its product
//! means, which is the caller's business; what is the same is the algorithm
//! around it, which is this module's.
//!
//! The algorithm applied to one policy is: classify, enumerate, key, prefetch,
//! verify or recompute within the remaining physical budget, publish complete
//! units, and merge rows with reported incompleteness. Every step that can refuse returns a typed [`WidenReason`], which
//! the caller reports beside a full evaluation rather than swallowing.
//!
//! Reuse follows one contract: publish a unit only with the read ledger that
//! licenses it, and verify every ledger entry against the head workspace before
//! reuse. A summary read identity excludes the workspace digest because the
//! unit's `File` and `Artifact` keys verify the precise workspace inputs. A
//! result-cache hit records no read set and cannot publish a unit. Query units
//! charge only recomputed physical work and return partial rows at budget walls.
//! Reused typestate root products replay their solver, semantic, execution,
//! artifact-lease, and finding-lane charges. A typestate root
//! key includes its compiled protocol and binding-plan hashes, so a product from
//! one compiled plan is not served under another. Adding an admitted partition
//! or product kind requires updating the `policy_units` check constraint.

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::time::{Duration, Instant};

use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::invalidation::{
    ArtifactVerdict, BudgetMode, DerivedArtifactId, DerivedArtifactKind, InvalidationReason,
    RetentionReason,
};
use brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger;
use brokk_bifrost_analysis::analyzer::read_ledger::{FactSubject, WorkspaceFactFamily};
use brokk_bifrost_analysis::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
use brokk_bifrost_analysis::analyzer::semantic::{
    IcfgProvider, SemanticWork, StableDigest, WorkspaceIcfgProvider, WorkspaceRelativePath,
    type_flow_adapter,
};
use brokk_bifrost_analysis::analyzer::usages::CallRelationLimits;
use brokk_bifrost_analysis::analyzer::{
    AnalyzerQueryScope, HeadInputs, IAnalyzer, Language, LookupMemo, LookupReplayLimits,
    NoSummaryAnswers, Oid, ProjectFile, ReadKey, ReadVerdict, SummaryAnswers, WorkspaceAnalyzer,
    verify_read_set_for_artifact,
};
use brokk_bifrost_analysis::hash::HashMap;
use brokk_bifrost_analysis::path_utils::rel_path_string;
use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryReservation};
use brokk_bifrost_flow_lib::engine::FieldSlotIndex;
use brokk_bifrost_flow_lib::engine::FieldSlotIndexCache;
use brokk_bifrost_flow_lib::value_flow::ValueFlowCache;
use brokk_bifrost_rql_api::engine::wrappers::{
    continue_selector_empty_operand_zero, continue_selector_intersect_prefix,
    estimated_unit_row_bytes, execute_code_query_unit, execute_code_query_unit_only_in_scope,
    execute_intersect_prefix, merge_unit_rows_in_scope, plan_refused_source_gaps,
    push_skipped_unit_diagnostic, push_unit_budget_diagnostic,
};
use brokk_bifrost_rql_api::query::partition::{PlanPartitioning, PlanWidenDetail};
use brokk_bifrost_rql_api::query::{CodeQuery, QueryValueKind};
use brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits;
use brokk_bifrost_rql_api::structural::search::intersect_prefix::{
    CompleteEmptyFromOperandZero, IntersectPrefixProduct,
};
use brokk_bifrost_rql_api::structural::search::scope::{
    CodeQueryExecutionScope, NativeProducerObserver,
};
use brokk_bifrost_rql_api::structural::search::unit_limits::{
    plan_seed_files, remaining_unit_limits,
};
use brokk_bifrost_rql_api::structural::search::unit_results::{
    MergedUnitRows, UnitExecutionResult,
};
use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRow;
use brokk_bifrost_rql_api::structural::search::{
    difference_scope_requires_whole, plan_has_unanalyzed_embedding_leaves,
    plan_unanalyzed_embedding_gaps,
};

use super::budget::PolicyBudget;
use super::definition::PolicyId;
use super::evaluator::SubjectQueryBatch;
use super::resolved::LoadedPolicy;
use super::units::{
    IncrementalMode, OutputRefusalCause, PolicyIncrementalContext, PolicyIncrementalRun,
    PolicyUnit, PolicyUnitKey, PolicyUnitProduct, StagedUnits, UnitPartition, UnitPhaseMetrics,
    WidenReason,
};

/// What one policy's sliced attempt did, whether or not it widened.
///
/// The counts describe the attempt rather than the outcome: a policy that
/// enumerated forty units and recomputed one before the merge reached a cap
/// reports both numbers, because that is the diagnosis a reader needs and a
/// widened policy reporting zeros would hide it.
#[derive(Debug)]
pub(crate) struct UnitAttempt {
    total: u64,
    reused: u64,
    recomputed: u64,
    unbounded: u64,
    all_recomputed_published: bool,
    execution_stable: bool,
    /// Seed-order positions of fresh refused units whose product cannot stand
    /// in for a recomputation: execution was unstable or a cause is not
    /// answer content, judged for that unit alone (#9947). A published unit's
    /// execution is always stable.
    unkept_positions: Vec<usize>,
    widen_detail: Option<PlanWidenDetail>,
    output_refusals: std::collections::BTreeMap<OutputRefusalCause, u64>,
}

impl Default for UnitAttempt {
    fn default() -> Self {
        Self {
            total: 0,
            reused: 0,
            recomputed: 0,
            unbounded: 0,
            all_recomputed_published: true,
            execution_stable: true,
            unkept_positions: Vec::new(),
            widen_detail: None,
            output_refusals: Default::default(),
        }
    }
}

/// A refusal cause that follows from the unit's answer, not from how this
/// execution ran.
fn is_answer_content_refusal(cause: &OutputRefusalCause) -> bool {
    matches!(
        cause,
        OutputRefusalCause::DiagnosticsOpen
            | OutputRefusalCause::NotCompleteOrAuthoredProven
            | OutputRefusalCause::AttributionRunExhausted
            | OutputRefusalCause::OmittedFindings
            | OutputRefusalCause::OmittedBarriers
            | OutputRefusalCause::UndecidedBarrierChecks
            | OutputRefusalCause::IncompleteOrTruncatedFinding
            | OutputRefusalCause::IncompleteOrTruncatedWitness
            // This receipt also covers composition budget stops.
            // execution_stable separately excludes environmental failures.
            | OutputRefusalCause::ExecutionDependentReceipt
    )
}

impl UnitAttempt {
    pub(crate) fn all_recomputed_published(&self) -> bool {
        self.all_recomputed_published
    }

    /// Whether no unit of this attempt came from a stored product.
    pub(crate) fn replayed_nothing(&self) -> bool {
        self.reused == 0
    }

    /// Fresh products can replace the cold loop only when execution was stable
    /// and every refusal follows from answer content. New causes fail closed.
    pub(crate) fn refused_only_for_answer_content(&self) -> bool {
        self.execution_stable
            && !self.output_refusals.is_empty()
            && self.output_refusals.keys().all(is_answer_content_refusal)
    }

    /// Seed-order positions of fresh refused units that must be computed
    /// again, because the same judgement `refused_only_for_answer_content`
    /// makes for the whole attempt fails for that unit.
    pub(crate) fn unkept_positions(&self) -> &[usize] {
        &self.unkept_positions
    }

    /// Record why one fresh Output unit at `position` was not published.
    pub(crate) fn record_unit_refusal(
        &mut self,
        position: usize,
        execution_stable: bool,
        unit: String,
        causes: Vec<OutputRefusalCause>,
    ) {
        if !(execution_stable && !causes.is_empty() && causes.iter().all(is_answer_content_refusal))
        {
            self.unkept_positions.push(position);
        }
        self.record_output_refusal(unit, causes);
    }

    pub(crate) fn record_output_refusal(&mut self, unit: String, causes: Vec<OutputRefusalCause>) {
        if !causes.is_empty() {
            brokk_bifrost_analysis::profiling::note_with(|| {
                format!("policy.output.refusal unit={unit} causes={causes:?}")
            });
            for cause in causes {
                *self.output_refusals.entry(cause).or_default() += 1;
            }
        }
    }

    pub(crate) fn set_widen_detail(&mut self, detail: Option<PlanWidenDetail>) {
        self.widen_detail = detail;
    }
    /// Count `count` more units this attempt will decide about.
    pub(crate) fn enumerated(&mut self, count: usize) {
        self.total = self
            .total
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
    }

    pub(crate) fn reused(&mut self) {
        brokk_bifrost_core::profile_count!("units.reused", 1);
        self.reused = self.reused.saturating_add(1);
    }

    pub(crate) fn recomputed(&mut self) {
        brokk_bifrost_core::profile_count!("units.recomputed", 1);
        self.recomputed = self.recomputed.saturating_add(1);
    }

    /// How many units this attempt decided about.
    #[cfg(test)]
    pub(crate) const fn total(&self) -> u64 {
        self.total
    }

    pub(crate) fn unbounded(&mut self) {
        brokk_bifrost_core::profile_count!("units.unbounded", 1);
        self.unbounded = self.unbounded.saturating_add(1);
    }

    /// The review entry this attempt became, with `widen_reason` set when the
    /// policy was evaluated whole after all.
    pub(crate) fn into_run(
        self,
        policy_id: PolicyId,
        widen_reason: Option<WidenReason>,
    ) -> PolicyIncrementalRun {
        PolicyIncrementalRun {
            policy_id,
            mode: match widen_reason {
                None => IncrementalMode::Sliced,
                Some(_) => IncrementalMode::Full,
            },
            units_total: self.total,
            units_reused: self.reused,
            units_recomputed: self.recomputed,
            units_unbounded: self.unbounded,
            lookups_replayed: 0,
            output_refusals: self.output_refusals,
            composition_searches: Default::default(),
            discarded_source_inventory: None,
            widen_reason,
            base_units_reused: 0,
            base_units_recomputed: 0,
            base_lookups_replayed: 0,
            base_widen_reason: None,
            widen_detail: self.widen_detail,
            base_widen_detail: None,
        }
    }
}

/// Head-only field-slot answers, pinned for this policy's verification query.
/// The language map has at most one entry per language; its acquired snapshots
/// die with the verification query. The byte-capped cache
/// and value-flow resources belong to the head run and are shared with evaluation.
struct HeadFieldSlotAnswers<'a> {
    workspace: &'a WorkspaceAnalyzer,
    summaries: NoSummaryAnswers,
    models: SemanticModelInput,
    slots: RefCell<HashMap<Language, Option<Arc<FieldSlotIndex>>>>,
    cache: FieldSlotIndexCache,
    #[cfg(test)]
    builds: Cell<usize>,
    values: ValueFlowCache,
    allotment: brokk_bifrost_rql_api::structural::search::root_allotment::CodeQueryRootAllotment,
}

impl<'a> HeadFieldSlotAnswers<'a> {
    fn new(
        workspace: &'a WorkspaceAnalyzer,
        flow: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        limits: &CodeQueryExecutionLimits,
    ) -> Self {
        let allotment =
            brokk_bifrost_rql_api::structural::search::root_allotment::CodeQueryRootAllotment::from_execution_limits(
                limits,
            );
        Self {
            workspace,
            summaries: NoSummaryAnswers,
            models: SemanticModelInput::capture(workspace.analyzer()),
            slots: RefCell::default(),
            cache: allotment
                .summary_state(workspace, &flow.type_flow_summaries())
                .field_slot_indexes(),
            values: flow.value_flow_cache(),
            allotment,
            #[cfg(test)]
            builds: Cell::new(0),
        }
    }

    fn acquire(&self, language: Language) -> Option<Arc<FieldSlotIndex>> {
        let adapter = type_flow_adapter(language)?;
        let provider =
            WorkspaceIcfgProvider::with_semantic_model_input(self.workspace, self.models.clone());
        let cancellation = self
            .workspace
            .analyzer()
            .active_query_cancellation()
            .unwrap_or_default();
        let mut budget = self.allotment.semantic_budget();
        // Verification asks only for complete, content-determined answers.
        // Refused acquisitions invalidate the unit instead of proving absence.
        match FieldSlotIndex::acquire(
            self.workspace,
            adapter,
            provider.behavior_identity(),
            self.models.clone(),
            &self.cache,
            self.values.clone(),
            &mut budget,
            &cancellation,
        ) {
            Ok(acquired) if acquired.index.is_shareable() && !cancellation.is_cancelled() => {
                #[cfg(test)]
                if acquired.kind
                    == brokk_bifrost_flow::type_flow::FieldSlotIndexAcquisitionKind::Built
                {
                    self.builds.set(self.builds.get() + 1);
                }
                Some(acquired.index)
            }
            Ok(_) | Err(_) => None,
        }
    }
}

impl SummaryAnswers for HeadFieldSlotAnswers<'_> {
    fn summary_content(&self, identity: StableDigest) -> Option<StableDigest> {
        self.summaries.summary_content(identity)
    }

    fn workspace_fact(
        &self,
        family: WorkspaceFactFamily,
        language: Language,
        subject: &FactSubject,
    ) -> Option<StableDigest> {
        if family != WorkspaceFactFamily::FieldSlots {
            return self.summaries.workspace_fact(family, language, subject);
        }
        if self
            .workspace
            .analyzer()
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
        {
            return None;
        }
        if !matches!(subject, FactSubject::Class { .. } | FactSubject::Whole) {
            return None;
        }
        let mut slots = self.slots.borrow_mut();
        let index = slots
            .entry(language)
            .or_insert_with(|| self.acquire(language))
            .as_ref()?;
        match subject {
            FactSubject::Class { class } => Some(index.class_content(*class)),
            FactSubject::Whole => Some(index.digest()),
            _ => unreachable!("field-slot subjects checked above"),
        }
    }
}

/// The reuse decision for one policy's units, and the state it amortizes.
///
/// One of these is built per policy and lives for the whole of its sliced
/// attempt: the head inputs every verification compares against, the limits a
/// replayed lookup re-runs under, and the memo that keeps one lookup from being
/// replayed once per unit. The memo is also the verification budget -- a pass
/// that needs more distinct answers than a whole evaluation would open files
/// has stopped being cheaper than the evaluation it avoids.
pub(crate) struct UnitReuse<'a> {
    incremental: &'a PolicyIncrementalContext<'a>,
    policy_id: &'a PolicyId,
    budget: &'a PolicyBudget,
    memory_budget: Arc<ExecutionMemoryBudget>,
    row_node_counts: HashMap<PolicyUnitKey, usize>,
    head_inputs: HeadInputs,
    replay_limits: LookupReplayLimits,
    limits: CodeQueryExecutionLimits,
    memo: LookupMemo,
    answers: HeadFieldSlotAnswers<'a>,
    /// Where this attempt's time went, handed to the incremental context once
    /// when the attempt ends so the per-unit loop never takes its lock.
    phase: Cell<UnitPhaseMetrics>,
    /// The units this attempt recomputed, provisional until the caller
    /// commits them through `take_staged`. Dropping the reuse discards them.
    staged: RefCell<StagedUnits>,
}

impl Drop for UnitReuse<'_> {
    fn drop(&mut self) {
        // While unwinding, a poisoned metrics mutex would turn this into a
        // second panic and abort the process; losing one attempt's metrics is
        // the cheaper outcome.
        if std::thread::panicking() {
            return;
        }
        let mut phase = self.phase.get();
        phase.lookup_replay = self.memo.replay_elapsed();
        phase.lookups_replayed =
            u64::try_from(self.memo.lookups_replayed()).expect("lookup replay count fits u64");
        self.incremental.add_unit_metrics(self.policy_id, phase);
    }
}

impl<'a> UnitReuse<'a> {
    pub(crate) fn new(
        policy: &'a LoadedPolicy,
        incremental: &'a PolicyIncrementalContext<'a>,
        budget: &'a PolicyBudget,
        flow: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    ) -> Self {
        Self::continuing(policy, incremental, budget, flow, StagedUnits::default())
    }

    /// Continue an attempt whose earlier phase already staged units, so this
    /// phase reads them and commits them with its own.
    pub(crate) fn continuing(
        policy: &'a LoadedPolicy,
        incremental: &'a PolicyIncrementalContext<'a>,
        budget: &'a PolicyBudget,
        flow: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        staged: StagedUnits,
    ) -> Self {
        let limits = budget.query_limits();
        let memory_budget = crate::evaluator::policy_memory_budget(limits.max_pipeline_bytes);
        staged.register_eviction(&memory_budget);
        Self {
            incremental,
            policy_id: &policy.definition().metadata.id,
            budget,
            memory_budget,
            row_node_counts: HashMap::default(),
            head_inputs: incremental.inputs().head_inputs(policy),
            replay_limits: lookup_replay_limits(&limits),
            limits,
            memo: LookupMemo::with_max_replays(limits.max_scanned_files),
            answers: HeadFieldSlotAnswers::new(incremental.workspace(), flow, &limits),
            phase: Cell::default(),
            staged: RefCell::new(staged),
        }
    }

    pub(crate) fn with_memory_budget(mut self, budget: Arc<ExecutionMemoryBudget>) -> Self {
        self.staged.borrow().register_eviction(&budget);
        self.memory_budget = budget;
        self
    }

    pub(crate) fn retained_staging(&self) -> bool {
        !self.staged.borrow().was_evicted()
    }

    /// Hand over the units this attempt staged, to commit or to pass to the
    /// attempt's next phase.
    pub(crate) fn take_staged(&self) -> StagedUnits {
        let staged = self.staged.take();
        self.staged.borrow().register_eviction(&self.memory_budget);
        staged
    }

    /// Publish the units that fit. Record a replayable key list only when
    /// every recomputed unit was staged.
    pub(crate) fn commit_attempt_units(&self, attempt: &UnitAttempt, keys: Vec<PolicyUnitKey>) {
        let staged = self.take_staged();
        if attempt.all_recomputed_published() {
            self.incremental
                .commit_units(self.policy_id.clone(), staged, keys);
        } else {
            self.incremental.commit_publishable_units(staged, &keys);
        }
    }

    /// The incremental context this reuse decides against.
    pub(crate) const fn incremental(&self) -> &'a PolicyIncrementalContext<'a> {
        self.incremental
    }

    /// Count `elapsed` as time one unit spent recomputing.
    pub(crate) fn record_recompute(&self, elapsed: Duration) {
        let mut phase = self.phase.get();
        phase.recompute += elapsed;
        self.phase.set(phase);
    }

    /// Load every key this policy will ask about, in one batch.
    ///
    /// A persisted store answers one query instead of one per partition. A
    /// store that cannot answer has said nothing about what was published, so
    /// the policy widens instead of reading its silence as absence.
    pub(crate) fn prefetch(
        &mut self,
        keys: &[PolicyUnitKey],
        row_node_count: Option<usize>,
    ) -> Result<(), WidenReason> {
        brokk_bifrost_core::profile_count!(
            "units.prefetched",
            u64::try_from(keys.len()).expect("unit key count fits u64")
        );
        let started = Instant::now();
        if let Some(nodes) = row_node_count {
            self.row_node_counts
                .extend(keys.iter().cloned().map(|key| (key, nodes)));
        }
        let max_peak = self
            .limits
            .max_pipeline_bytes
            .min(self.memory_budget.local_capacity_bytes())
            .min(
                self.memory_budget
                    .shared()
                    .map_or(usize::MAX, |shared| shared.capacity_bytes()),
            );
        let loaded = self
            .incremental
            .store()
            .lock()
            .expect("policy-unit store mutex poisoned")
            .prefetch_with_peak_limit(keys, self.budget, row_node_count, max_peak);
        let mut phase = self.phase.get();
        phase.prefetch += started.elapsed();
        self.phase.set(phase);
        if let Err(error) = loaded {
            let policy_id = self.policy_id;
            brokk_bifrost_analysis::profiling::note_with(|| {
                format!("policy.units policy={policy_id} store_error={error}")
            });
            return Err(WidenReason::ProductLoadFailed);
        }
        Ok(())
    }

    /// The published product for `key`, when the head still reads what its unit
    /// read.
    ///
    /// `Ok(None)` means the unit must be recomputed: either nothing was
    /// published under its key, a recorded read moved, or its optional replay
    /// could not certify reuse. `Err` means evidence needed for safely slicing
    /// the policy is missing, so the whole policy must be evaluated.
    pub(crate) fn published(
        &mut self,
        key: &PolicyUnitKey,
    ) -> Result<Option<PolicyUnitProduct>, WidenReason> {
        self.published_with_reads(key)
            .map(|value| value.map(|(product, _)| product))
    }

    fn published_with_reads(
        &mut self,
        key: &PolicyUnitKey,
    ) -> Result<Option<(PolicyUnitProduct, Vec<ReadKey>)>, WidenReason> {
        let started = Instant::now();
        let replayed_before = self.memo.replay_elapsed();
        let result = self.published_inner(key);
        // Lookup replay runs inside verification; it is reported on its own,
        // so `verify` keeps only the rest of the decision and the two add up.
        let replay = self.memo.replay_elapsed() - replayed_before;
        let mut phase = self.phase.get();
        phase.verify += started.elapsed().saturating_sub(replay);
        self.phase.set(phase);
        result
    }

    fn published_inner(
        &mut self,
        key: &PolicyUnitKey,
    ) -> Result<Option<(PolicyUnitProduct, Vec<ReadKey>)>, WidenReason> {
        // A repeated consumer must see this attempt's writes. Use the same
        // verification and accounting path as a committed product; publication
        // remains atomic with recording the complete policy unit set.
        let unit = self.staged.borrow().get(key);
        let unit = match unit {
            Some(unit) => Some(unit),
            None => self
                .incremental
                .store()
                .lock()
                .expect("policy-unit store mutex poisoned")
                .load(
                    key,
                    self.budget,
                    &self.memory_budget,
                    self.row_node_counts.get(key).copied(),
                )
                .map_err(|error| {
                    let policy_id = self.policy_id;
                    brokk_bifrost_analysis::profiling::note_with(|| {
                        format!("policy.units policy={policy_id} store_error={error}")
                    });
                    WidenReason::ProductLoadFailed
                })?,
        };
        let Some(unit) = unit else {
            if matches!(key.partition, UnitPartition::Output { .. }) {
                brokk_bifrost_analysis::profiling::note_with(|| {
                    format!("policy.units output_key_miss key={:?}", key)
                });
            }
            return Ok(None);
        };
        if unit.budget_mode() != BudgetMode::Exhaustive {
            return Err(WidenReason::UnitNotExhaustive);
        }
        // A whole evaluation of this policy may open `max_scanned_files` files.
        // The memo charges each replayed lookup that may open a source file,
        // so a verification pass that executes that many charged replays has
        // stopped being cheaper than the evaluation it is avoiding, even when
        // memory pressure evicts or refuses cached replay entries. Replays
        // answered from retained evidence or store metadata open no source
        // file and are not charged (`replay_charges_scan_budget`).
        if self.memo.replay_budget_exceeded()
            || self.memo.charged_replays() >= self.limits.max_scanned_files
        {
            return Err(WidenReason::VerificationBudgetExceeded);
        }
        let artifact = DerivedArtifactId::new(
            DerivedArtifactKind::PolicyEvaluationUnit,
            unit.read_digest().digest(),
        );
        // The store holds one unit per key, whichever run published it last:
        // a full scan of another revision, an earlier head of the same pull
        // request. Only its name-index reads are proved relative to a
        // snapshot; every other read is checked against this head itself. So
        // a unit without index reads is verified wherever it came from, and
        // one with index reads that holds on neither snapshot this comparison
        // is between is recomputed rather than verified against the wrong
        // difference.
        let (verified_on, changed) = match self.incremental.changed_since(unit.snapshots()) {
            Some((snapshot, changed)) => (Some(snapshot), changed),
            None if !unit.reads_name_index() => (None, self.incremental.changed()),
            None => {
                let policy_id = self.policy_id;
                brokk_bifrost_analysis::profiling::note_with(|| {
                    format!(
                        "policy.units policy={policy_id} partition={:?} foreign_snapshots={:?}",
                        key.partition,
                        unit.snapshots()
                    )
                });
                self.incremental
                    .verdicts()
                    .record(ArtifactVerdict::Invalidated(
                        InvalidationReason::InputContentChanged {
                            artifact,
                            before: unit.snapshots()[0],
                            after: self.incremental.snapshot(),
                        },
                    ));
                return Ok(None);
            }
        };
        brokk_bifrost_core::profile_count!("units.verified", 1);
        let verdict = verify_read_set_for_artifact(
            artifact,
            self.incremental.workspace(),
            changed,
            &self.head_inputs,
            unit.reads(),
            self.replay_limits,
            // Ordinary summaries remain unanswered; field-slot reads are
            // checked against a complete snapshot acquired from this head.
            &self.answers,
            &mut self.memo,
        );
        if self.memo.replay_budget_exceeded() {
            return Err(WidenReason::VerificationBudgetExceeded);
        }
        match verdict {
            ReadVerdict::Unchanged => {
                self.incremental
                    .verdicts()
                    .record(ArtifactVerdict::Retained(
                        RetentionReason::InputsUnchanged { artifact },
                    ));
                // Verification proved the unit's index answers on
                // `verified_on` are its answers on this head too, and on the
                // base when no probe names a moved name. Recording that is
                // what lets the next check in a chain, whose base is this
                // head, verify the unit again instead of recomputing it.
                if let Some(verified_on) = verified_on
                    && unit.reads_name_index()
                {
                    let attested = self
                        .incremental
                        .publication_snapshots(unit.reads())
                        .into_iter()
                        .filter(|snapshot| !unit.snapshots().contains(snapshot))
                        .collect::<Vec<_>>();
                    if !attested.is_empty() {
                        self.incremental
                            .store()
                            .lock()
                            .expect("policy-unit store mutex poisoned")
                            .attest(key, unit.read_digest(), verified_on, &attested);
                    }
                }
                Ok(Some(unit.into_product_and_reads()))
            }
            ReadVerdict::Changed(changed) => {
                let missing = matches!(
                    changed.reason,
                    InvalidationReason::ReverseDependencyEvidenceMissing { .. }
                        | InvalidationReason::ContentIdentityEvidenceMissing { .. }
                );
                // Which read moved is the only diagnosis a reader of a
                // surprising recomputation can act on, and the counts cannot
                // carry it. Costs one relaxed load when timing is off.
                let policy_id = self.policy_id;
                brokk_bifrost_analysis::profiling::note_with(|| {
                    format!(
                        "policy.units policy={policy_id} partition={:?} read={:?} invalidated={:?}",
                        key.partition, changed.key, changed.reason
                    )
                });
                self.incremental
                    .verdicts()
                    .record(ArtifactVerdict::Invalidated(changed.reason));
                if missing {
                    return Err(WidenReason::ReverseDependencyEvidenceMissing);
                }
                Ok(None)
            }
        }
    }

    /// Stage one recomputed unit under the reads that produced it.
    ///
    /// The caller takes the staged products (`take_staged`) and commits them
    /// with the complete unit-key set of a successful sliced policy
    /// (`commit_units`), or on their own when the attempt staged them as
    /// publishable by themselves (`commit_publishable_units`, #9947). A refused
    /// sibling never decides whether one is committed.
    pub(crate) fn publish(
        &self,
        key: PolicyUnitKey,
        product: PolicyUnitProduct,
        reads: Vec<ReadKey>,
        reservation: Option<Arc<MemoryReservation>>,
    ) -> bool {
        let workspace = self.incremental.workspace();
        let seed_parse_variant = match &key.partition {
            UnitPartition::Seed { rel_path, .. }
            | UnitPartition::Binding { rel_path, .. }
            | UnitPartition::AssertFile { rel_path, .. }
            | UnitPartition::Root { rel_path, .. }
            | UnitPartition::Selector { rel_path, .. }
            | UnitPartition::Prefix { rel_path, .. }
            | UnitPartition::Output { rel_path, .. } => {
                let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
                    workspace.analyzer().project().root().to_path_buf(),
                    std::path::Path::new(rel_path.as_ref()),
                );
                let Some(variant) = workspace.analyzer().selected_parse_variant(&file) else {
                    return false;
                };
                Some(variant)
            }
            UnitPartition::Whole | UnitPartition::Operand { .. } => None,
        };
        let snapshots = self.incremental.publication_snapshots(&reads);
        self.staged.borrow_mut().stage(
            PolicyUnit::new(
                key,
                seed_parse_variant,
                product,
                reads,
                BudgetMode::Exhaustive,
                snapshots,
            ),
            reservation,
        );
        true
    }
}

/// Run one unit's execution under a fresh ledger, and return its product with
/// the reads that licence publishing it.
///
/// The ledger is what makes a product reusable at all: it names every input the
/// execution read, in a form another workspace can be checked against. Absent
/// reads mean the ledger could not attribute every read, which makes the
/// product unbounded and therefore never publishable -- but the product itself
/// is still the answer this run computed, and the caller uses it.
#[cfg(test)]
pub(crate) fn recompute_unit<T>(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
    unit_label: impl FnOnce() -> String,
    run: impl FnOnce() -> T,
) -> (T, Option<Vec<ReadKey>>, Duration) {
    let (product, reads, elapsed, _) =
        recompute_unit_judged(analyzer, cancellation, unit_label, || {
            (run(), ReuseVerdict::Content)
        });
    (product, reads, elapsed)
}

/// What made a unit's receipt unbounded: the ledger's channels at the end of the
/// execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ReceiptDependences {
    /// The execution dependences of the receipt that no refused budget charge
    /// caused: a cancellation, a change of the analysis generation, a store
    /// failure, a provider failure that marked the execution, and so on. A rerun
    /// may not repeat any of them. The ledger records the cause of each
    /// dependence as it is marked, and nested captures forward the cause with
    /// the count, so this is exact however many times a refusal was forwarded.
    pub(crate) non_budget_dependences: usize,
    pub(crate) unattributed_reads: usize,
    pub(crate) reuse_refused: bool,
    pub(crate) persistence_refusals: usize,
}

/// [`recompute_unit`] for tests that read the receipt's channels.
#[cfg(test)]
pub(crate) fn recompute_unit_observed<T>(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
    unit_label: impl FnOnce() -> String,
    run: impl FnOnce() -> T,
) -> (T, Option<Vec<ReadKey>>, Duration, ReceiptDependences) {
    recompute_unit_judged(analyzer, cancellation, unit_label, || {
        (run(), ReuseVerdict::Content)
    })
}

/// [`recompute_unit`] that returns the execution's own reuse verdict, which
/// joins the unit ledger's before the ledger is read, and also reports why the
/// receipt is unbounded: the ledger's channels at the end of the execution. A
/// caller that can tell which execution dependences it explains uses them to
/// judge whether a rerun repeats.
///
/// Every production unit boundary calls this body directly. Nested generic
/// return frames materialize the unit product twice, and on the Go
/// result-contract selector chain that extra copy is about 23 KiB, which
/// overflows the 2 MiB Windows test-thread stack (#11474).
pub(crate) fn recompute_unit_judged<T>(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
    unit_label: impl FnOnce() -> String,
    run: impl FnOnce() -> (T, ReuseVerdict),
) -> (T, Option<Vec<ReadKey>>, Duration, ReceiptDependences) {
    let unit_label = unit_label();
    let ledger = Arc::new(ReadLedger::new());
    let generation_before = analyzer.project().analysis_generation();
    let unit_boundary;
    let product = {
        let started = Instant::now();
        let _reads = AnalyzerQueryScope::with_policy_unit_read_ledger(
            analyzer,
            Arc::clone(&ledger),
            unit_label.clone(),
        );
        let (product, verdict) = run();
        ledger.join_verdict(verdict);
        unit_boundary = cancellation.is_some_and(CancellationToken::is_cancelled)
            || analyzer
                .active_query_cancellation()
                .is_some_and(|token| token.is_cancelled())
            || analyzer.project().analysis_generation() != generation_before
            || _reads.store_error().is_some();
        if unit_boundary {
            brokk_bifrost_analysis::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=unit_boundary cancelled={} snapshot={} store={}",
                    file!(),
                    line!(),
                    cancellation.is_some_and(CancellationToken::is_cancelled)
                        || analyzer
                            .active_query_cancellation()
                            .is_some_and(|token| token.is_cancelled()),
                    analyzer.project().analysis_generation() != generation_before,
                    _reads.store_error().is_some()
                )
            });
            let _refusal = brokk_bifrost_analysis::profiling::read_refusal_scope(
                brokk_bifrost_analysis::profiling::enabled().then(|| {
                    brokk_bifrost_analysis::profiling::ReadRefusal {
                        kind: "execution_dependent",
                        reason: format!(
                            "UnitBoundary(cancelled={}, snapshot={}, store={})",
                            cancellation.is_some_and(CancellationToken::is_cancelled)
                                || analyzer
                                    .active_query_cancellation()
                                    .is_some_and(|token| token.is_cancelled()),
                            analyzer.project().analysis_generation() != generation_before,
                            _reads.store_error().is_some()
                        ),
                        origin: std::panic::Location::caller(),
                    }
                }),
            );
            ledger.mark_execution_dependent();
            ledger.join_verdict(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
        }
        (product, started.elapsed())
    };
    let (product, elapsed) = product;
    let reads = ledger.publishable_keys().map(policy_unit_reads);
    if reads.is_none() {
        note_refused_unit(&ledger, || unit_label);
    }
    let channels = ledger.channels();
    (
        product,
        reads,
        elapsed,
        ReceiptDependences {
            non_budget_dependences: channels
                .execution_dependences
                .saturating_sub(channels.budget_dependences),
            unattributed_reads: channels.unattributed_reads,
            reuse_refused: channels.reuse_refused,
            persistence_refusals: channels.persistence_refusals,
        },
    )
}

/// Whether a unit that stopped on the shared budget repeats on a rerun, so the
/// refusals its receipt records are the one execution dependence that does not
/// make the rerun differ.
///
/// The keep-fresh arm requires a stable execution only because a provider
/// failure or a cancellation may not repeat. A semantic budget stop in an
/// attempt that replayed nothing repeats from the same state. A receipt is
/// unbounded after a ledger refusal, so the unit is stable only when every
/// execution dependence in its receipt was caused by a refused budget charge:
/// the ledger records the cause of each dependence when it is marked and nested
/// captures forward the cause with the count (`non_budget_dependences` is what
/// is left). A provider failure that marked the execution before the unit met
/// its refusal therefore keeps the unit unstable, whether or not the stopped
/// product kept the provider record of the partial result it replaced. The unit
/// must also have been refused itself (`own_refusals` is its refusal delta on
/// the shared ledger, so a refusal that began before the unit is not counted)
/// and have left no read unattributed, refused for reuse or kept from
/// persistence. The product's own stability (provider and cancellation records,
/// read incompleteness) is judged by `refusal_stable`. The receipt itself stays
/// unusable: the caller never uses it to stage the unit.
fn unit_execution_stable(
    receipt_usable: bool,
    stop_repeats: bool,
    channels: &ReceiptDependences,
    own_refusals: usize,
    refusal_stable: bool,
) -> bool {
    (receipt_usable || (stop_repeats && stopped_by_own_refusals(channels, own_refusals)))
        && refusal_stable
}

fn stopped_by_own_refusals(channels: &ReceiptDependences, own_refusals: usize) -> bool {
    own_refusals > 0
        && channels.non_budget_dependences == 0
        && channels.unattributed_reads == 0
        && !channels.reuse_refused
        && channels.persistence_refusals == 0
}

fn policy_unit_reads(reads: Vec<ReadKey>) -> Vec<ReadKey> {
    debug_assert!(
        !reads.iter().any(|key| matches!(
            key,
            ReadKey::Lookup {
                kind: brokk_bifrost_analysis::analyzer::LookupKind::CertifiedDefinitionAnswer,
                ..
            }
        )),
        "policy unit received a protocol certificate: {reads:?}"
    );
    reads
}

#[cfg(all(test, debug_assertions))]
mod certified_read_projection_tests {
    #[cfg(debug_assertions)]
    use super::*;

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "policy unit received a protocol certificate")]
    fn policy_unit_rejects_protocol_certificates() {
        use brokk_bifrost_analysis::analyzer::semantic::read_ledger::CertifiedDefinitionKind;
        let raw = ReadKey::index(
            brokk_bifrost_analysis::analyzer::IndexFamily::DefinitionExact,
            "target",
        );
        let certificate = ReadKey::lookup(
            brokk_bifrost_analysis::analyzer::LookupKind::CertifiedDefinitionAnswer,
            brokk_bifrost_analysis::analyzer::LookupQuestion::certified_definition(
                CertifiedDefinitionKind::Exact,
                "target",
                [brokk_bifrost_analysis::analyzer::Language::Rust],
            ),
            brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest::sha256([]),
        );
        policy_unit_reads(vec![raw, certificate]);
    }
}

/// Report one refused unit, after its reads have finished recording.
/// Labels and provenance are diagnostic only; this does not decide admission.
pub(crate) fn note_refused_unit(ledger: &ReadLedger, unit_label: impl FnOnce() -> String) {
    brokk_bifrost_analysis::profiling::note_with(|| {
        // A missing origin is a diagnostics gap, never a reason to panic.
        let (kind, reason, origin) = match ledger.first_refusal() {
            Some(first) => (
                first.kind,
                first.reason,
                format!("{}:{}", first.origin.file(), first.origin.line()),
            ),
            None => ("unknown", "unknown".to_string(), "unknown".to_string()),
        };
        format!(
            "policy.units unbounded {} cause=ledger_refused kind={kind} reason={reason} origin={origin} unattributed={} execution={}",
            unit_label(),
            ledger.unattributed_reads(),
            ledger.execution_dependences(),
        )
    });
}

/// The limits a replayed lookup re-runs its funnel under.
///
/// The policy's own full lanes, not whatever a unit had left when it recorded
/// the answer: a complete answer replays identically under limits at least as
/// wide as the ones that produced it, and a narrower replay would report a
/// budget artifact as a change.
fn lookup_replay_limits(limits: &CodeQueryExecutionLimits) -> LookupReplayLimits {
    LookupReplayLimits {
        call_relations: CallRelationLimits {
            receiver_budget: limits.receiver_budget,
            max_files: limits.max_scanned_files,
            max_source_bytes: limits.max_scanned_source_bytes,
            max_candidates: limits.max_pipeline_rows,
        },
        structural: brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryLimits {
            max_source_bytes: limits.max_scanned_source_bytes,
            max_fact_nodes: limits.max_fact_nodes,
        },
        max_usage_files: limits.max_scanned_files,
        max_usages: limits.max_pipeline_rows,
        stored_semantic_ir_source_bytes: limits.max_scanned_source_bytes,
        semantic: SemanticWork::default_limits(),
    }
}

/// What a query unit executes against.
///
/// The workspace file list is computed once per policy and handed to every
/// unit: the scanners that still need the whole enumeration get it without
/// re-deriving it, which is what keeps unit-wise execution linear in the file
/// count rather than quadratic.
pub(crate) struct UnitQueryExecution<'a> {
    pub(crate) memory_budget: Arc<ExecutionMemoryBudget>,
    pub(crate) analyzer: &'a dyn IAnalyzer,
    pub(crate) flow_state:
        brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    /// The generation-bound workspace oracles, when this family's whole
    /// execution uses them. A unit that ran without them where the whole run
    /// had them would produce different rows, not fewer.
    pub(crate) workspace: Option<&'a WorkspaceAnalyzer>,
    pub(crate) cancellation: Option<&'a CancellationToken>,
    pub(crate) limits: CodeQueryExecutionLimits,
    pub(crate) depth_opt_in: bool,
    pub(crate) barrier_out_at_sinks: bool,
    pub(crate) workspace_files: &'a [ProjectFile],
    /// The policy batch whose other consumers of the same query a unit's
    /// execution is shared with. A unit it serves replays the reads of the
    /// execution that produced it, so it publishes under the same ledger.
    pub(crate) subject_batch: Option<&'a SubjectQueryBatch<'a>>,
    /// The batch identity of this policy's guard-barrier configuration, so a
    /// guarded policy's unit products never mix with an unguarded policy's.
    pub(crate) guard_identity: Option<String>,
}

impl UnitQueryExecution<'_> {
    fn replay_peak_fits(&self, peak_tracked_bytes: usize) -> bool {
        unit_byte_grant_fits(
            &self.memory_budget,
            self.limits.max_pipeline_bytes,
            peak_tracked_bytes,
        )
    }
}

pub(crate) fn unit_byte_grant_fits(
    memory_budget: &ExecutionMemoryBudget,
    max_pipeline_bytes: usize,
    unit_peak: usize,
) -> bool {
    memory_budget
        .local_live_bytes()
        .checked_add(unit_peak)
        .is_some_and(|required| required <= max_pipeline_bytes)
        && memory_budget.can_admit_peak_bytes(unit_peak)
}

/// The seed file one query unit covers, as a partition spelling needs it.
pub(crate) struct SeedPartition {
    pub(crate) language: Language,
    pub(crate) rel_path: String,
    pub(crate) blob: Oid,
    /// The root set-operator cut digest and the digest of its operands, when
    /// the query takes the prefix slice. A unit then stores this seed's
    /// operand rows, not its answer, so it is keyed by the cut it serves.
    pub(crate) prefix: Option<(StableDigest, StableDigest)>,
}

impl SeedPartition {
    /// One unit per seed file, which is what a policy's own query uses.
    pub(crate) fn seed(self) -> UnitPartition {
        match self.prefix {
            Some((cut, input)) => UnitPartition::Prefix {
                language: self.language,
                rel_path: self.rel_path.into_boxed_str(),
                blob: self.blob,
                cut,
                input,
            },
            None => UnitPartition::Seed {
                language: self.language,
                rel_path: self.rel_path.into_boxed_str(),
                blob: self.blob,
            },
        }
    }

    /// One unit per seed file of one named row binding, which is what a
    /// relational policy uses: it runs one query per binding over the same
    /// seeds, and two of them must not share a key.
    pub(crate) fn binding(self, binding: &str) -> UnitPartition {
        match self.prefix {
            // Two bindings over the same set operands would otherwise spell
            // the same prefix key, and a policy's unit-key set lists each unit
            // once (#9583), so the binding is part of the prefix's input.
            Some((cut, input)) => UnitPartition::Prefix {
                language: self.language,
                rel_path: self.rel_path.into_boxed_str(),
                blob: self.blob,
                cut,
                input: StableDigest::sha256(
                    serde_json::to_string(&[input.to_string().as_str(), binding])
                        .expect("a prefix input and binding name are JSON"),
                ),
            },
            None => UnitPartition::Binding {
                binding: Box::from(binding),
                language: self.language,
                rel_path: self.rel_path.into_boxed_str(),
                blob: self.blob,
            },
        }
    }
}

fn control_reaches_prefix(
    demand: &brokk_bifrost_rql_api::structural::search::control_demand::ControlReachesDemand,
    path: &str,
) -> (StableDigest, StableDigest) {
    (
        StableDigest::sha256("bifrost.rql.control-reaches.continuation.v1"),
        demand.file_digest(path),
    )
}

/// The rows one query produced, merged from its units, and the units it was
/// merged from.
///
/// The keys are carried out rather than recorded here because they are the
/// policy's statement of what its product was assembled from, and a policy may
/// assemble its product from more than one query.
pub(crate) struct SlicedQuery {
    pub(crate) merged: MergedUnitRows,
    pub(crate) keys: Vec<PolicyUnitKey>,
}

/// A query-local prefix, merge, and suffix contract. The generic evaluator
/// owns lookup, read capture, publication, and ordered product collection.
/// Instances supply only the product and budget rules that differ.
#[derive(Debug)]
pub(crate) enum UnitDecodeError {
    Corrupt,
    GrantRefused,
    Widen(WidenReason),
}

pub(crate) trait UnitSlice {
    type Capture<'a>;
    type Seed;
    type Prefix;
    type Error;
    type BudgetState: Default;
    type Allowance: Copy;
    type Merged;
    type Output;

    fn before_lookup(
        &self,
        _state: &mut Self::BudgetState,
        _seed: &Self::Seed,
    ) -> Result<(), WidenReason> {
        Ok(())
    }

    fn remaining(&self, state: &Self::BudgetState) -> Option<Self::Allowance>;
    fn prefix(
        &self,
        seed: &Self::Seed,
        allowance: Self::Allowance,
    ) -> Result<Self::Prefix, Self::Error>;
    fn decode(
        &self,
        seed: &Self::Seed,
        product: PolicyUnitProduct,
        reads: &[ReadKey],
    ) -> Result<Self::Prefix, UnitDecodeError>;
    fn encode(&self, prefix: &Self::Prefix) -> PolicyUnitProduct;
    /// Reserve any copied rows before encoding an optional publication.
    fn reserve_publication(
        &self,
        _prefix: &Self::Prefix,
    ) -> Result<Option<Arc<MemoryReservation>>, WidenReason> {
        Ok(None)
    }

    fn charge(&self, _state: &mut Self::BudgetState, _prefix: &Self::Prefix) {}
    /// False means the observation stopped on cancellation; no further
    /// products may be treated as complete for this slice.
    fn admitted_replay(
        &self,
        _seed: &Self::Seed,
        _prefix: &Self::Prefix,
        _cancellation: Option<&CancellationToken>,
    ) -> bool {
        true
    }
    fn has_replay_observer(&self) -> bool {
        false
    }
    fn observation_interrupted(&self) {}
    fn fits(&self, _state: &Self::BudgetState, _prefix: &Self::Prefix) -> bool {
        true
    }
    fn capture<'a>(&self, _analyzer: &'a dyn IAnalyzer) -> Self::Capture<'a>;
    /// Add reads made while preparing a shared input to this unit's receipt.
    /// Called inside the recompute capture, before the unit executes.
    fn replay_preparation_reads(&self, _analyzer: &dyn IAnalyzer, _seed: &Self::Seed) {}
    fn after_recompute(
        &self,
        _prefix: &mut Self::Prefix,
        _capture: &Self::Capture<'_>,
        _cancellation: Option<&CancellationToken>,
    ) {
    }
    fn validate(&self, _seed: &Self::Seed, _prefix: &Self::Prefix) -> Result<(), WidenReason> {
        Ok(())
    }
    fn publishable(&self, _prefix: &Self::Prefix) -> bool {
        true
    }
    fn publication_refusal_causes(&self, _prefix: &Self::Prefix) -> Vec<OutputRefusalCause> {
        Vec::new()
    }
    fn refusal_execution_stable(&self, _prefix: &Self::Prefix) -> bool {
        false
    }
    /// The reuse verdict an execution returned with its product, joined into
    /// the unit's ledger. A slice whose product carries a query execution's
    /// verdict returns it; the default is for products no query produced.
    fn reuse_verdict(&self, _result: &Result<Self::Prefix, Self::Error>) -> ReuseVerdict {
        ReuseVerdict::Content
    }
    /// Execute a unit and return its own refusal evidence with the result.
    /// Most slices cannot refuse a semantic ledger. Output overrides this to
    /// return the count from its independent ledger, including error exits.
    fn prefix_with_refusals(
        &self,
        seed: &Self::Seed,
        allowance: Self::Allowance,
    ) -> (Result<Self::Prefix, Self::Error>, usize) {
        (self.prefix(seed, allowance), 0)
    }
    /// Whether `prefix` stopped on the shared budget in a way that repeats when
    /// the same attempt runs again from the same state. Such a unit's own
    /// refusals are then the one execution dependence that does not make a rerun
    /// differ (see [`discounted_refusals`]).
    fn budget_stop_repeats(&self, _prefix: &Self::Prefix) -> bool {
        false
    }
    fn observes_output_refusals(&self) -> bool {
        false
    }
    /// Whether a recomputed product depended on execution state its reads
    /// cannot reproduce, such as a refused or exhausted budget, so its reads
    /// do not license publication. Such a unit counts as unbounded.
    fn execution_dependent(&self, _prefix: &Self::Prefix) -> bool {
        false
    }
    fn set_reads(&self, _prefix: &mut Self::Prefix, _reads: &[ReadKey]) {}
    fn missing_reads(
        &self,
        attempt: &mut UnitAttempt,
        _prefix: &mut Self::Prefix,
    ) -> Result<(), WidenReason> {
        attempt.unbounded();
        Ok(())
    }
    fn failure(&self, error: Self::Error, products: Vec<Self::Prefix>) -> Self::Output;
    fn merge(&self, products: impl IntoIterator<Item = Self::Prefix>) -> Self::Merged;
    fn suffix(&self, merged: Self::Merged, skipped: usize) -> Self::Output;
    /// The output when cancellation stopped the loop with `cancelled` units
    /// not visited. It must carry the slice's own cancellation, so the policy
    /// run is recorded as stopped, never as complete or as cut by a budget
    /// (`skipped` still counts only the units refused for budget) (#14830).
    fn cancelled(&self, merged: Self::Merged, skipped: usize, cancelled: usize) -> Self::Output;
}

/// Reuse or recompute each prefix in seed order, then merge and finish once.
pub(crate) fn evaluate_reusable_slice<'a, S: UnitSlice>(
    slice: &S,
    seeds: impl IntoIterator<Item = (S::Seed, &'a PolicyUnitKey)>,
    reuse: &mut UnitReuse<'_>,
    attempt: &mut UnitAttempt,
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
) -> Result<S::Output, WidenReason> {
    evaluate_reusable_slice_with_state(
        slice,
        seeds,
        &mut S::BudgetState::default(),
        reuse,
        attempt,
        analyzer,
        cancellation,
    )
}

/// Shares the charged budget with a subsequent slice of the same query.
pub(crate) fn evaluate_reusable_slice_with_state<'a, S: UnitSlice>(
    slice: &S,
    seeds: impl IntoIterator<Item = (S::Seed, &'a PolicyUnitKey)>,
    state: &mut S::BudgetState,
    reuse: &mut UnitReuse<'_>,
    attempt: &mut UnitAttempt,
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
) -> Result<S::Output, WidenReason> {
    // Only the observer needs the analyzer's active token as well as the
    // explicit one. Combine them once per slice, preserving the cancellation
    // behavior of unrelated slice implementations.
    let has_replay_observer = slice.has_replay_observer();
    let active_cancellation = has_replay_observer
        .then(|| analyzer.active_query_cancellation())
        .flatten();
    let combined = match (cancellation, active_cancellation.as_ref()) {
        (Some(explicit), Some(active)) => Some(explicit.combined_with(active)),
        _ => None,
    };
    let cancellation = combined
        .as_ref()
        .or(cancellation)
        .or(active_cancellation.as_ref());
    let mut skipped = 0;
    let mut products = Vec::new();
    let mut seeds = seeds.into_iter();
    while let Some((seed, key)) = seeds.next() {
        // Stop at cancellation and report every unit not yet visited in one
        // step. Visiting each one only to observe the token made a stop cost
        // O(remaining units): 18k and 110k units on one large workspace (#14830).
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            slice.observation_interrupted();
            // The remaining length without draining the iterator: draining
            // would clone every remaining seed. Production callers zip slice
            // iterators, whose size is exact.
            let cancelled = 1 + seeds.size_hint().0;
            brokk_bifrost_analysis::profiling::note_with(|| {
                format!(
                    "policy.units cancelled policy={} remaining={cancelled} visited={}",
                    reuse.policy_id,
                    products.len() + skipped
                )
            });
            // The unvisited units were never computed, so no caller may record
            // this attempt's key list as a complete unit set.
            attempt.all_recomputed_published = false;
            return Ok(slice.cancelled(slice.merge(products), skipped, cancelled));
        }
        slice.before_lookup(state, &seed)?;
        let decoded = match reuse.published_with_reads(key)? {
            Some((product, reads)) => match slice.decode(&seed, product, &reads) {
                Ok(prefix) => Some(prefix),
                Err(UnitDecodeError::Corrupt | UnitDecodeError::GrantRefused) => None,
                Err(UnitDecodeError::Widen(reason)) => return Err(reason),
            },
            None => None,
        };
        let prefix = match decoded.filter(|prefix| {
            // A failed fit does not count admitted reuse or debit the
            // cumulative execution allowance. Recompute it under that grant.
            slice.validate(&seed, prefix).is_ok()
                && !cancellation.is_some_and(CancellationToken::is_cancelled)
                && slice.fits(state, prefix)
        }) {
            Some(prefix) => {
                attempt.reused();
                if !slice.admitted_replay(&seed, &prefix, cancellation) {
                    attempt.all_recomputed_published = false;
                    let cancelled = 1 + seeds.size_hint().0;
                    return Ok(slice.cancelled(slice.merge(products), skipped, cancelled));
                }
                slice.charge(state, &prefix);
                prefix
            }
            None => {
                if has_replay_observer && cancellation.is_some_and(CancellationToken::is_cancelled)
                {
                    slice.observation_interrupted();
                    attempt.all_recomputed_published = false;
                    let cancelled = 1 + seeds.size_hint().0;
                    return Ok(slice.cancelled(slice.merge(products), skipped, cancelled));
                }
                let Some(allowance) = slice.remaining(state) else {
                    attempt.all_recomputed_published = false;
                    skipped += 1;
                    continue;
                };
                attempt.recomputed();
                let capture = slice.capture(analyzer);
                let recompute_cpu =
                    matches!(key.partition, UnitPartition::Output { .. }).then(|| {
                        crate::phase_cpu::Scope::new(crate::phase_cpu::Phase::OutputRecompute)
                    });
                let ((mut result, own_refusals), reads, elapsed, channels) = recompute_unit_judged(
                    analyzer,
                    cancellation,
                    || format!("policy={} partition={:?}", reuse.policy_id, key.partition),
                    || {
                        slice.replay_preparation_reads(analyzer, &seed);
                        let (result, own_refusals) = slice.prefix_with_refusals(&seed, allowance);
                        let verdict = slice.reuse_verdict(&result);
                        ((result, own_refusals), verdict)
                    },
                );
                drop(recompute_cpu);
                if let Ok(prefix) = &mut result {
                    slice.after_recompute(prefix, &capture, cancellation);
                }
                reuse.record_recompute(elapsed);
                let mut prefix = match result {
                    Ok(prefix) => prefix,
                    Err(error) => {
                        attempt.all_recomputed_published = false;
                        return Ok(slice.failure(error, products));
                    }
                };
                slice.charge(state, &prefix);
                // The receipt is unbounded after a ledger refusal, which does not
                // make a rerun differ when the unit's stop repeats; every other
                // dependence keeps the unit unstable. The receipt itself stays
                // unusable: `reads` is not touched, so the unit is never staged.
                let unit_stable = unit_execution_stable(
                    reads.is_some(),
                    slice.budget_stop_repeats(&prefix),
                    &channels,
                    own_refusals,
                    slice.refusal_execution_stable(&prefix),
                );
                attempt.execution_stable &= unit_stable;
                let execution_dependent = slice.execution_dependent(&prefix);
                let reads = reads.filter(|_| !execution_dependent);
                match reads {
                    Some(reads) => {
                        slice.set_reads(&mut prefix, &reads);
                        slice.validate(&seed, &prefix)?;
                        if slice.publishable(&prefix) {
                            // An unstable Output execution is not publishable, so
                            // the cold loop may keep every published product.
                            debug_assert!(
                                unit_stable || !slice.observes_output_refusals(),
                                "a published Output unit's execution was stable"
                            );
                            match slice.reserve_publication(&prefix) {
                                Ok(reservation) => {
                                    attempt.all_recomputed_published &= reuse.publish(
                                        key.clone(),
                                        slice.encode(&prefix),
                                        reads,
                                        reservation,
                                    );
                                }
                                Err(_) => attempt.all_recomputed_published = false,
                            }
                        } else {
                            attempt.all_recomputed_published = false;
                            let causes = slice.publication_refusal_causes(&prefix);
                            if slice.observes_output_refusals() {
                                attempt.record_unit_refusal(
                                    products.len(),
                                    unit_stable,
                                    format!("{:?}", key.partition),
                                    if causes.is_empty() {
                                        vec![OutputRefusalCause::PublishableFalse]
                                    } else {
                                        causes
                                    },
                                );
                            }
                        }
                    }
                    None => {
                        attempt.all_recomputed_published = false;
                        let causes = slice.publication_refusal_causes(&prefix);
                        if slice.observes_output_refusals() {
                            attempt.record_unit_refusal(
                                products.len(),
                                unit_stable,
                                format!("{:?}", key.partition),
                                [
                                    vec![if execution_dependent {
                                        OutputRefusalCause::ExecutionDependentReceipt
                                    } else {
                                        OutputRefusalCause::UnusableReceipt
                                    }],
                                    causes,
                                ]
                                .concat(),
                            );
                        }
                        slice.missing_reads(attempt, &mut prefix)?;
                    }
                }
                prefix
            }
        };
        slice.validate(&seed, &prefix)?;
        products.push(prefix);
    }
    Ok(slice.suffix(slice.merge(products), skipped))
}

/// A run budget has one set of shared counters across slices, but physical
/// step slots belong to each slice's own plan and cannot be added across a
/// probe and its fallback.
fn charge_shared_slice_budget(
    state: &mut (
        brokk_bifrost_rql_api::structural::results::CodeQueryExecutionWork,
        brokk_bifrost_rql_api::structural::results::CodeQueryBudgetedWork,
    ),
    work: brokk_bifrost_rql_api::structural::results::CodeQueryExecutionWork,
    budgeted: &brokk_bifrost_rql_api::structural::results::CodeQueryBudgetedWork,
) {
    state.0 = state.0.saturating_add(work);
    let mut shared = budgeted.clone();
    shared.step_outputs = Some(Vec::new());
    state.1 = state.1.saturating_add(&shared);
}

struct FileQuerySlice<'a, F> {
    query: &'a CodeQuery,
    execution: &'a UnitQueryExecution<'a>,
    execute: F,
    require_seed_path: bool,
    crossed_seed: std::cell::Cell<bool>,
    sample_reservations: std::cell::RefCell<Vec<(Arc<MemoryReservation>, MemoryReservation)>>,
    observer: Option<Arc<crate::anchor_verifier::AnchorVerifier>>,
}

fn unit_rows_belong_to_seed(seed: &ProjectFile, rows: &UnitExecutionResult) -> bool {
    let path = rel_path_string(seed);
    rows.rows.iter().all(|row| {
        !row.evidence.nonportable_native_path
            && row.evidence.rel_path.as_ref() == path
            && row.item.path.as_ref() == path
    })
}

impl<'a, F> UnitSlice for FileQuerySlice<'a, F>
where
    F: Fn((&'a ProjectFile, CodeQueryExecutionLimits)) -> UnitExecutionResult,
{
    type Capture<'b> = AnalyzerQueryScope<'b>;
    type Seed = &'a ProjectFile;
    type Prefix = UnitExecutionResult;
    type Error = std::convert::Infallible;
    type BudgetState = (
        brokk_bifrost_rql_api::structural::results::CodeQueryExecutionWork,
        brokk_bifrost_rql_api::structural::results::CodeQueryBudgetedWork,
    );
    type Allowance = CodeQueryExecutionLimits;
    type Merged = MergedUnitRows;
    type Output = MergedUnitRows;

    fn observation_interrupted(&self) {
        if let Some(observer) = &self.observer {
            observer.interrupted();
        }
    }

    fn has_replay_observer(&self) -> bool {
        self.observer.is_some()
    }

    fn admitted_replay(
        &self,
        seed: &Self::Seed,
        rows: &Self::Prefix,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        if let Some(observer) = &self.observer {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                observer.interrupted();
                return false;
            }
            let seed_path = rel_path_string(seed);
            for row in &rows.rows {
                let file = (!row.evidence.nonportable_native_path
                    && row.evidence.rel_path.as_ref() == seed_path
                    && row.item.path.as_ref() == seed_path)
                    .then_some(*seed);
                if !observer.record_replay(self.execution.analyzer, file, cancellation) {
                    return false;
                }
            }
        }
        true
    }

    fn remaining(&self, state: &Self::BudgetState) -> Option<Self::Allowance> {
        remaining_unit_limits(self.execution.limits, &state.0, &state.1)
    }

    fn prefix(
        &self,
        file: &Self::Seed,
        allowance: Self::Allowance,
    ) -> Result<Self::Prefix, Self::Error> {
        let mut rows = (self.execute)((file, allowance));
        if self.require_seed_path && !unit_rows_belong_to_seed(file, &rows) {
            self.crossed_seed.set(true);
            return Ok(rows);
        }
        match reserve_live_unit_sample(&mut rows, self.execution.memory_budget.clone()) {
            Ok(Some(reservation)) => self.sample_reservations.borrow_mut().push(reservation),
            Ok(None) => {}
            Err(_) => rows.memory_reservation = None,
        }
        Ok(rows)
    }

    fn decode(
        &self,
        seed: &Self::Seed,
        product: PolicyUnitProduct,
        _reads: &[ReadKey],
    ) -> Result<Self::Prefix, UnitDecodeError> {
        let mut rows = product.into_rows().ok_or(UnitDecodeError::Corrupt)?;
        if self.require_seed_path && !unit_rows_belong_to_seed(seed, &rows) {
            return Err(UnitDecodeError::Corrupt);
        }
        if !self
            .execution
            .replay_peak_fits(rows.budgeted_work.peak_tracked_bytes)
        {
            return Err(UnitDecodeError::GrantRefused);
        }
        rows.memory_reservation = Some(
            reserve_unit_rows_with_receipt(&rows, self.execution.memory_budget.clone())
                .map_err(|_| UnitDecodeError::GrantRefused)?,
        );
        Ok(rows)
    }

    fn encode(&self, prefix: &Self::Prefix) -> PolicyUnitProduct {
        PolicyUnitProduct::Rows(prefix.clone())
    }

    fn reserve_publication(
        &self,
        prefix: &Self::Prefix,
    ) -> Result<Option<Arc<MemoryReservation>>, WidenReason> {
        let bytes = prefix.rows.iter().fold(
            prefix
                .gap_receipt
                .estimated_branch_owner_bytes()
                .saturating_add(prefix.gap_sites.retained_heap_bytes()),
            |total, row| total.saturating_add(estimated_unit_row_bytes(row)),
        );
        self.execution
            .memory_budget
            .try_reserve_optional(bytes)
            .map(|reservation| Some(Arc::new(reservation)))
            .map_err(|_| WidenReason::MergedLimitReached)
    }

    fn validate(&self, _seed: &Self::Seed, rows: &Self::Prefix) -> Result<(), WidenReason> {
        if self.crossed_seed.get() {
            return Err(WidenReason::PlanCrossesSeeds);
        }
        if rows.memory_reservation.is_none() {
            return Err(WidenReason::MergedLimitReached);
        }
        Ok(())
    }

    fn missing_reads(
        &self,
        attempt: &mut UnitAttempt,
        _prefix: &mut Self::Prefix,
    ) -> Result<(), WidenReason> {
        attempt.unbounded();
        if self.crossed_seed.get() {
            return Err(WidenReason::PlanCrossesSeeds);
        }
        Ok(())
    }

    fn charge(&self, state: &mut Self::BudgetState, rows: &Self::Prefix) {
        charge_shared_slice_budget(state, rows.work, &rows.budgeted_work);
    }

    fn fits(&self, state: &Self::BudgetState, rows: &Self::Prefix) -> bool {
        let Some(allowance) = self.remaining(state) else {
            return false;
        };
        // A product must have been complete under its own physical plan caps.
        // The cumulative step-output proof belongs to the final merge.
        if rows
            .reached_limit(
                self.query,
                &allowance,
                self.execution.limits.max_pipeline_rows,
                self.query.limit,
            )
            .is_some()
        {
            return false;
        }
        remaining_unit_limits(allowance, &rows.work, &rows.budgeted_work).is_some()
    }

    fn capture<'b>(&self, analyzer: &'b dyn IAnalyzer) -> Self::Capture<'b> {
        AnalyzerQueryScope::capturing_read_incompleteness(analyzer)
    }

    fn after_recompute(
        &self,
        rows: &mut Self::Prefix,
        scope: &Self::Capture<'_>,
        cancellation: Option<&CancellationToken>,
    ) {
        let active_cancellation = self.execution.analyzer.active_query_cancellation();
        fold_unit_execution_state(rows, scope, cancellation.or(active_cancellation.as_ref()));
    }

    fn publishable(&self, rows: &Self::Prefix) -> bool {
        check_exhaustive_rows(rows).is_ok()
            && !difference_scope_requires_whole(&self.query.plan, &rows.completion)
    }

    fn reuse_verdict(&self, result: &Result<Self::Prefix, Self::Error>) -> ReuseVerdict {
        match result {
            Ok(rows) => rows.reuse,
            Err(error) => match *error {},
        }
    }

    fn failure(&self, error: Self::Error, _products: Vec<Self::Prefix>) -> Self::Output {
        match error {}
    }

    fn merge(&self, products: impl IntoIterator<Item = Self::Prefix>) -> Self::Merged {
        let mut products: Vec<_> = products.into_iter().collect();
        // The units' samples become one bounded merged sample here; release
        // their charges before allocating merged rows. The final report sample
        // is charged separately by its retained-size census.
        for product in &mut products {
            if let Some(reservation) = product.memory_reservation.as_mut().and_then(Arc::get_mut) {
                reservation.release(product.gap_sites.retained_heap_bytes());
            }
        }
        self.sample_reservations.borrow_mut().clear();
        merge_unit_rows_in_scope(
            self.query,
            products,
            CodeQueryExecutionScope::whole_workspace()
                .with_execution_memory_budget(Arc::clone(&self.execution.memory_budget))
                .with_depth_bound_status(self.execution.depth_opt_in)
                .with_barrier_out_at_sinks(self.execution.barrier_out_at_sinks),
        )
    }

    fn cancelled(&self, merged: Self::Merged, skipped: usize, _cancelled: usize) -> Self::Output {
        let mut rows = self.suffix(merged, skipped);
        brokk_bifrost_rql_api::engine::wrappers::fold_query_read_incompleteness(
            &mut rows.diagnostics,
            [brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled],
        );
        // Unvisited seeds certify no absent frontier, and a census of the
        // visited seeds only is not the workspace's count.
        rows.mark_truncated();
        rows.budgeted_work.candidate_sites = None;
        rows
    }

    fn suffix(&self, mut merged: Self::Merged, skipped: usize) -> Self::Output {
        merged.apply_result_limit(self.query.limit);
        if skipped > 0 {
            merged.mark_truncated();
            push_skipped_unit_diagnostic(
                &mut merged.diagnostics,
                skipped,
                self.execution.limits,
                &merged.work,
                &merged.budgeted_work,
            );
        }
        merged
    }
}

fn reserve_unit_rows_and_extra(
    rows: &[UnitRow],
    extra_bytes: usize,
    memory_budget: Arc<ExecutionMemoryBudget>,
) -> Result<Arc<MemoryReservation>, WidenReason> {
    let mut reservation = MemoryReservation::new(memory_budget);
    for row in rows {
        reservation
            .reserve(estimated_unit_row_bytes(row))
            .map_err(|_| WidenReason::MergedLimitReached)?;
    }
    reservation
        .reserve(extra_bytes)
        .map_err(|_| WidenReason::MergedLimitReached)?;
    Ok(Arc::new(reservation))
}

// Replayed units own their decoded sample and receipt alongside their rows.
// Refusing this optional reservation only prevents reuse/publication.
pub(crate) fn reserve_unit_rows_with_receipt(
    rows: &UnitExecutionResult,
    memory_budget: Arc<ExecutionMemoryBudget>,
) -> Result<Arc<MemoryReservation>, WidenReason> {
    let extra = rows
        .gap_receipt
        .estimated_branch_owner_bytes()
        .saturating_add(rows.gap_sites.retained_heap_bytes());
    reserve_unit_rows_and_extra(&rows.rows, extra, memory_budget)
}

// A live RQL unit already charged its rows and receipt. Its own reservation
// may be shared, so retain a separate sample-only guard in that case.
fn reserve_live_unit_sample(
    rows: &mut UnitExecutionResult,
    memory_budget: Arc<ExecutionMemoryBudget>,
) -> Result<Option<(Arc<MemoryReservation>, MemoryReservation)>, WidenReason> {
    let required = rows.rows.iter().fold(
        rows.gap_receipt
            .estimated_branch_owner_bytes()
            .saturating_add(rows.gap_sites.retained_heap_bytes()),
        |total, row| total.saturating_add(estimated_unit_row_bytes(row)),
    );
    let Some(reservation) = rows.memory_reservation.as_mut() else {
        rows.memory_reservation = Some(reserve_unit_rows_with_receipt(rows, memory_budget)?);
        return Ok(None);
    };
    // A shared subject copy may already include the sample charge.
    let bytes = required.saturating_sub(reservation.bytes());
    if let Some(reservation) = Arc::get_mut(reservation) {
        reservation
            .reserve(bytes)
            .map_err(|_| WidenReason::MergedLimitReached)?;
        Ok(None)
    } else {
        let mut sample = MemoryReservation::new(memory_budget);
        sample
            .reserve(bytes)
            .map_err(|_| WidenReason::MergedLimitReached)?;
        Ok(Some((Arc::clone(reservation), sample)))
    }
}

struct OperandProbe {
    rows: UnitExecutionResult,
    _sample_reservation: Option<(Arc<MemoryReservation>, MemoryReservation)>,
    reads: Vec<ReadKey>,
    reads_closed: bool,
}

struct OperandProbeSlice<'a> {
    query: &'a CodeQuery,
    execution: &'a UnitQueryExecution<'a>,
}

impl UnitSlice for OperandProbeSlice<'_> {
    type Capture<'a> = AnalyzerQueryScope<'a>;
    type Seed = ProjectFile;
    type Prefix = OperandProbe;
    type Error = std::convert::Infallible;
    type BudgetState = (
        brokk_bifrost_rql_api::structural::results::CodeQueryExecutionWork,
        brokk_bifrost_rql_api::structural::results::CodeQueryBudgetedWork,
    );
    type Allowance = CodeQueryExecutionLimits;
    type Merged = Vec<OperandProbe>;
    type Output = (Vec<OperandProbe>, usize);

    fn remaining(&self, state: &Self::BudgetState) -> Option<Self::Allowance> {
        remaining_unit_limits(self.execution.limits, &state.0, &state.1)
    }
    fn prefix(
        &self,
        file: &Self::Seed,
        allowance: Self::Allowance,
    ) -> Result<Self::Prefix, Self::Error> {
        #[cfg(any(test, feature = "test-support"))]
        let probe_action = self
            .execution
            .analyzer
            .test_hooks()
            .take_operand_probe_action_for_test();
        #[cfg(any(test, feature = "test-support"))]
        if probe_action == Some(brokk_bifrost_analysis::analyzer::OperandProbeTestAction::Cancel) {
            self.execution
                .cancellation
                .expect("probe cancellation test requires a run token")
                .cancel();
        }
        // The continuation checks seed-list membership. Pin this seed's
        // content even when the operand emits no other reads.
        let seed_read = self
            .execution
            .analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| {
                provider.structural_language()
                    == brokk_bifrost_analysis::analyzer::languages::analyzed_file_language(file)
            })
            .and_then(|provider| provider.structural_file_read_key(file))
            .expect("probe seed must have a structural file read key");
        self.execution.analyzer.record_read(seed_read);
        let rows = execute_code_query_unit(
            self.execution.analyzer,
            self.execution.flow_state.clone(),
            self.execution.workspace,
            self.query,
            allowance,
            self.execution.cancellation,
            CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(file),
                self.execution.workspace_files,
            )
            .with_execution_memory_budget(Arc::clone(&self.execution.memory_budget))
            .with_depth_bound_status(self.execution.depth_opt_in)
            .with_barrier_out_at_sinks(self.execution.barrier_out_at_sinks),
        );
        let mut rows = rows;
        #[cfg(any(test, feature = "test-support"))]
        if probe_action
            == Some(brokk_bifrost_analysis::analyzer::OperandProbeTestAction::ReceiptOnlyEmpty)
        {
            rows.rows.clear();
            assert_eq!(
                rows.completion,
                brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
            );
            rows.gap_receipt = brokk_bifrost_rql_api::GapReceipt::Gap(
                brokk_bifrost_rql_api::GapAttribution::Unknown,
            );
        }
        #[cfg(any(test, feature = "test-support"))]
        if probe_action
            == Some(brokk_bifrost_analysis::analyzer::OperandProbeTestAction::IncompleteEmpty)
        {
            // An injected incomplete probe names its cause like a real one:
            // a truncated result without one is refused.
            rows.rows.clear();
            rows.truncated = true;
            rows.diagnostics
                .push(brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic::new(
                    brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic {
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        undecided_call_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::SemanticResultsOmitted,
                        impact: brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: "workspace",
                        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("test-injected incomplete operand probe"),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
                        ambiguity_sites: Vec::new(),
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    },
                ));
            rows.gap_receipt = brokk_bifrost_rql_api::structural::results::GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
            );
            rows.completion = brokk_bifrost_rql_api::structural::results::code_query_completion(
                true,
                &rows.diagnostics,
            );
        }
        let sample_reservation =
            match reserve_live_unit_sample(&mut rows, self.execution.memory_budget.clone()) {
                Ok(reservation) => reservation,
                Err(_) => {
                    rows.memory_reservation = None;
                    None
                }
            };
        Ok(OperandProbe {
            rows,
            _sample_reservation: sample_reservation,
            reads: Vec::new(),
            reads_closed: true,
        })
    }
    fn decode(
        &self,
        _seed: &Self::Seed,
        product: PolicyUnitProduct,
        reads: &[ReadKey],
    ) -> Result<Self::Prefix, UnitDecodeError> {
        let PolicyUnitProduct::Prefix(json, peak) = product else {
            return Err(UnitDecodeError::Corrupt);
        };
        if !self.execution.replay_peak_fits(peak) {
            return Err(UnitDecodeError::GrantRefused);
        }
        let mut rows = crate::units::deserialize_policy_unit_rows(&json)
            .map_err(|_| UnitDecodeError::Corrupt)?;
        if !matches!(rows.gap_receipt, brokk_bifrost_rql_api::GapReceipt::NoGap) {
            return Err(UnitDecodeError::Corrupt);
        }
        if !rows.has_valid_step_outputs(self.query) {
            return Err(UnitDecodeError::Corrupt);
        }
        if rows.budgeted_work.peak_tracked_bytes != peak {
            return Err(UnitDecodeError::Corrupt);
        }
        rows.memory_reservation = Some(
            reserve_unit_rows_with_receipt(&rows, self.execution.memory_budget.clone())
                .map_err(|_| UnitDecodeError::GrantRefused)?,
        );
        Ok(OperandProbe {
            rows,
            _sample_reservation: None,
            reads: reads.to_vec(),
            reads_closed: true,
        })
    }
    fn validate(&self, _seed: &Self::Seed, probe: &Self::Prefix) -> Result<(), WidenReason> {
        probe
            .rows
            .memory_reservation
            .as_ref()
            .map(|_| ())
            .ok_or(WidenReason::MergedLimitReached)
    }
    fn encode(&self, probe: &Self::Prefix) -> PolicyUnitProduct {
        PolicyUnitProduct::Prefix(
            crate::units::serialize_policy_unit_rows(&probe.rows).expect("probe rows serialize"),
            probe.rows.budgeted_work.peak_tracked_bytes,
        )
    }
    fn reuse_verdict(&self, result: &Result<Self::Prefix, Self::Error>) -> ReuseVerdict {
        match result {
            Ok(probe) => probe.rows.reuse,
            Err(error) => match *error {},
        }
    }
    fn charge(&self, state: &mut Self::BudgetState, probe: &Self::Prefix) {
        charge_shared_slice_budget(state, probe.rows.work, &probe.rows.budgeted_work);
    }
    fn fits(&self, state: &Self::BudgetState, probe: &Self::Prefix) -> bool {
        let Some(allowance) = self.remaining(state) else {
            return false;
        };
        probe
            .rows
            .reached_limit(
                self.query,
                &allowance,
                self.execution.limits.max_pipeline_rows,
                self.query.limit,
            )
            .is_none()
    }
    fn capture<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Self::Capture<'a> {
        AnalyzerQueryScope::capturing_read_incompleteness(analyzer)
    }
    fn after_recompute(
        &self,
        probe: &mut Self::Prefix,
        scope: &Self::Capture<'_>,
        cancellation: Option<&CancellationToken>,
    ) {
        let active = self.execution.analyzer.active_query_cancellation();
        probe.reads_closed = scope.captured_read_incompleteness().is_empty()
            && !cancellation
                .or(active.as_ref())
                .is_some_and(CancellationToken::is_cancelled);
        fold_unit_execution_state(&mut probe.rows, scope, cancellation.or(active.as_ref()));
    }
    fn missing_reads(
        &self,
        attempt: &mut UnitAttempt,
        probe: &mut Self::Prefix,
    ) -> Result<(), WidenReason> {
        attempt.unbounded();
        probe.reads_closed = false;
        probe.reads.clear();
        Ok(())
    }
    fn set_reads(&self, probe: &mut Self::Prefix, reads: &[ReadKey]) {
        probe.reads = reads.to_vec();
    }
    fn publishable(&self, probe: &Self::Prefix) -> bool {
        probe.reads_closed
            && matches!(
                probe.rows.gap_receipt,
                brokk_bifrost_rql_api::GapReceipt::NoGap
            )
            && check_exhaustive_rows(&probe.rows).is_ok()
    }
    fn failure(&self, error: Self::Error, _products: Vec<Self::Prefix>) -> Self::Output {
        match error {}
    }
    fn merge(&self, products: impl IntoIterator<Item = Self::Prefix>) -> Self::Merged {
        products.into_iter().collect()
    }
    /// The caller treats a cancelled token, or fewer probes than seeds, as an
    /// incomplete probe.
    fn cancelled(&self, merged: Self::Merged, skipped: usize, _cancelled: usize) -> Self::Output {
        self.suffix(merged, skipped)
    }

    fn suffix(&self, products: Self::Merged, skipped: usize) -> Self::Output {
        (products, skipped)
    }
}

struct IntersectPrefixSlice<'a> {
    query: &'a CodeQuery,
    execution: &'a UnitQueryExecution<'a>,
    seeds: &'a [ProjectFile],
    policy_id: &'a PolicyId,
    observer: Option<Arc<crate::anchor_verifier::AnchorVerifier>>,
}

fn content_incomplete_prefix(prefix: &IntersectPrefixProduct) -> bool {
    use brokk_bifrost_rql_api::structural::results::{
        CodeQueryCompletion, CodeQueryDiagnosticImpact, Incompleteness,
    };
    if prefix.completion == CodeQueryCompletion::Complete
        || prefix
            .diagnostics
            .iter()
            .any(|d| d.code.is_execution_state())
    {
        return false;
    }
    let mut incomplete = prefix
        .diagnostics
        .iter()
        .filter(|d| {
            matches!(
                d.impact,
                CodeQueryDiagnosticImpact::Incomplete | CodeQueryDiagnosticImpact::Invalid
            )
        })
        .peekable();
    incomplete.peek().is_some() && incomplete.all(|d| d.incompleteness == Incompleteness::Content)
}

impl UnitSlice for IntersectPrefixSlice<'_> {
    type Capture<'a> = AnalyzerQueryScope<'a>;
    type Seed = ProjectFile;
    type Prefix = IntersectPrefixProduct;
    type Error = std::convert::Infallible;
    type BudgetState = (
        brokk_bifrost_rql_api::structural::results::CodeQueryExecutionWork,
        brokk_bifrost_rql_api::structural::results::CodeQueryBudgetedWork,
    );
    type Allowance = CodeQueryExecutionLimits;
    type Merged = Vec<IntersectPrefixProduct>;
    type Output = MergedUnitRows;

    fn validate(&self, seed: &Self::Seed, prefix: &Self::Prefix) -> Result<(), WidenReason> {
        // Incomplete prefixes are recomputed for this seed; decoded products are Complete.
        if !self
            .execution
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
            && content_incomplete_prefix(prefix)
        {
            // Receipt-bearing captures may discard operands; they still need whole evaluation.
            brokk_bifrost_analysis::profiling::note_with(|| {
                format!(
                    "policy.units intersect_prefix_widen policy={} seed={} reads_closed={} codes={:?}",
                    self.policy_id,
                    rel_path_string(seed),
                    prefix.reads_closed,
                    prefix
                        .diagnostics
                        .iter()
                        .map(|d| d.code)
                        .collect::<Vec<_>>()
                )
            });
            return Err(WidenReason::UnitDiagnostics);
        }
        Ok(())
    }

    fn remaining(&self, state: &Self::BudgetState) -> Option<Self::Allowance> {
        remaining_unit_limits(self.execution.limits, &state.0, &state.1)
    }

    fn prefix(
        &self,
        file: &Self::Seed,
        allowance: Self::Allowance,
    ) -> Result<Self::Prefix, Self::Error> {
        Ok(execute_intersect_prefix(
            self.execution.analyzer,
            self.execution.flow_state.clone(),
            self.execution.workspace,
            self.query,
            allowance,
            self.execution.cancellation,
            CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(file),
                self.execution.workspace_files,
            )
            .with_execution_memory_budget(Arc::clone(&self.execution.memory_budget))
            .with_depth_bound_status(self.execution.depth_opt_in)
            .with_barrier_out_at_sinks(self.execution.barrier_out_at_sinks),
        ))
    }

    fn decode(
        &self,
        file: &Self::Seed,
        product: PolicyUnitProduct,
        reads: &[ReadKey],
    ) -> Result<Self::Prefix, UnitDecodeError> {
        let PolicyUnitProduct::Prefix(json, peak) = product else {
            return Err(UnitDecodeError::Corrupt);
        };
        if !self.execution.replay_peak_fits(peak) {
            return Err(UnitDecodeError::GrantRefused);
        }
        let value = serde_json::from_str(&json).map_err(|_| UnitDecodeError::Corrupt)?;
        let mut prefix = IntersectPrefixProduct::decode_product_json_with_limits(
            self.execution.analyzer,
            self.execution.workspace,
            self.execution.limits,
            &self.query.plan,
            file.clone(),
            reads.to_vec(),
            value,
        )
        .map_err(|_| UnitDecodeError::Corrupt)?;
        if prefix.budgeted_work.peak_tracked_bytes != peak {
            return Err(UnitDecodeError::Corrupt);
        }
        prefix
            .reserve_decoded_rows(Arc::clone(&self.execution.memory_budget))
            .map_err(|_| UnitDecodeError::GrantRefused)?;
        Ok(prefix)
    }

    fn encode(&self, prefix: &Self::Prefix) -> PolicyUnitProduct {
        PolicyUnitProduct::Prefix(
            crate::units::encode_with_shapes(
                &prefix
                    .encode_product_json(&self.query.plan)
                    .expect("publishable intersect prefix has an encodable product"),
                &[crate::units::compact_json_shape(&prefix.work).expect("work serializes")],
                &[crate::units::max_code_query_execution_work_shape()],
            )
            .expect("intersect prefix shape"),
            prefix.budgeted_work.peak_tracked_bytes,
        )
    }

    fn reuse_verdict(&self, result: &Result<Self::Prefix, Self::Error>) -> ReuseVerdict {
        match result {
            Ok(prefix) => prefix.reuse,
            Err(error) => match *error {},
        }
    }

    fn charge(&self, state: &mut Self::BudgetState, prefix: &Self::Prefix) {
        charge_shared_slice_budget(state, prefix.work, &prefix.budgeted_work);
    }

    fn fits(&self, state: &Self::BudgetState, prefix: &Self::Prefix) -> bool {
        let Some(allowance) = self.remaining(state) else {
            return false;
        };
        if prefix.reached_limit(self.query, &allowance).is_some() {
            return false;
        }
        remaining_unit_limits(allowance, &prefix.work, &prefix.budgeted_work).is_some()
    }

    fn capture<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Self::Capture<'a> {
        AnalyzerQueryScope::capturing_read_incompleteness(analyzer)
    }

    fn after_recompute(
        &self,
        prefix: &mut Self::Prefix,
        capture: &Self::Capture<'_>,
        cancellation: Option<&CancellationToken>,
    ) {
        if !capture.captured_read_incompleteness().is_empty()
            || cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            prefix.reads_closed = false;
        }
    }

    fn set_reads(&self, prefix: &mut Self::Prefix, reads: &[ReadKey]) {
        prefix.reads = reads.to_vec();
    }

    fn missing_reads(
        &self,
        attempt: &mut UnitAttempt,
        prefix: &mut Self::Prefix,
    ) -> Result<(), WidenReason> {
        attempt.unbounded();
        prefix.reads_closed = false;
        Ok(())
    }

    fn publishable(&self, prefix: &Self::Prefix) -> bool {
        prefix.reads_closed
            && prefix.completion
                == brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
            && prefix
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.incompleteness.execution_cause().is_none())
            && prefix.encode_product_json(&self.query.plan).is_ok()
    }

    fn failure(&self, error: Self::Error, _products: Vec<Self::Prefix>) -> Self::Output {
        match error {}
    }

    fn merge(&self, products: impl IntoIterator<Item = Self::Prefix>) -> Self::Merged {
        products.into_iter().collect()
    }

    /// The continuation in `suffix` plans the whole seed inventory before it
    /// observes the token, so a cancelled prefix answers directly: no rows,
    /// the cancellation, and no candidate census.
    fn cancelled(&self, products: Self::Merged, _: usize, _cancelled: usize) -> Self::Output {
        // The policy's own depth opt-in decides whether a status is reported,
        // as the probes' terminal answer does. An empty merge is not an
        // exhausted workspace, so it is truncated: a reported status is
        // Unknown, never NotReached.
        let mut rows = merge_unit_rows_in_scope(
            self.query,
            std::iter::empty(),
            CodeQueryExecutionScope::whole_workspace()
                .with_execution_memory_budget(Arc::clone(&self.execution.memory_budget))
                .with_depth_bound_status(self.execution.depth_opt_in),
        );
        rows.mark_truncated();
        // Keep what the visited prefixes did and said, but no rows: the
        // continuation that turns prefixes into answers never ran.
        for product in products {
            rows.work = rows.work.saturating_add(product.work);
            rows.budgeted_work = rows.budgeted_work.saturating_add(&product.budgeted_work);
            rows.diagnostics.extend(product.diagnostics);
        }
        brokk_bifrost_rql_api::engine::wrappers::fold_query_read_incompleteness(
            &mut rows.diagnostics,
            [brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled],
        );
        rows.budgeted_work.candidate_sites = None;
        rows
    }

    fn suffix(&self, products: Self::Merged, _skipped: usize) -> Self::Output {
        continue_selector_intersect_prefix(
            self.execution.analyzer,
            self.execution.flow_state.clone(),
            self.execution.workspace,
            self.query,
            self.execution.limits,
            self.execution.cancellation,
            self.seeds,
            products,
            crate::evaluator::observe_primary_scope(
                CodeQueryExecutionScope::whole_workspace()
                    .with_execution_memory_budget(Arc::clone(&self.execution.memory_budget))
                    .with_depth_bound_status(self.execution.depth_opt_in)
                    .with_barrier_out_at_sinks(self.execution.barrier_out_at_sinks),
                self.observer.as_ref(),
            ),
        )
        .into_merged_rows(self.query)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct QuerySlicingWiden {
    pub(crate) reason: WidenReason,
    pub(crate) detail: PlanWidenDetail,
}

pub(crate) fn query_slicing_widen_reason(query: &CodeQuery) -> Option<QuerySlicingWiden> {
    if let Some(detail) = query.plan.requires_workspace_field_index() {
        Some(QuerySlicingWiden {
            reason: WidenReason::WorkspacePreparationRequired,
            detail,
        })
    } else {
        match policy_partitioning(query) {
            PlanPartitioning::Whole(detail) => Some(QuerySlicingWiden {
                reason: WidenReason::PlanCrossesSeeds,
                detail,
            }),
            _ => None,
        }
    }
}

fn policy_partitioning(query: &CodeQuery) -> PlanPartitioning {
    let partitioning = PlanPartitioning::classify_for_prefix(&query.plan);
    if !matches!(partitioning, PlanPartitioning::Whole(_))
        && reachability_units::has_operator(&query.plan)
    {
        return PlanPartitioning::Prefix {
            cut: brokk_bifrost_rql_api::query::partition::IntersectCut::CallReachability,
        };
    }
    if let PlanPartitioning::Prefix { cut } = partitioning {
        // Every operand must produce the SAME single Declaration or Occurrence
        // kind, so the set operator compares rows of one identity space. The
        // whole query must also have one terminal kind; with an authored
        // suffix that kind can differ from the operands' (for example
        // CallSite), so it is checked separately.
        let operand_kinds = cut
            .operands(&query.plan)
            .iter()
            .map(|operand| {
                let operand_query = CodeQuery {
                    plan: operand.clone(),
                    ..query.clone()
                };
                match operand_query.validate_row_kinds().as_deref() {
                    Ok([kind @ (QueryValueKind::Declaration | QueryValueKind::Occurrence)]) => {
                        Some(*kind)
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        let shared_kind = match operand_kinds.split_first() {
            Some((Some(first), rest)) if rest.iter().all(|kind| kind == &Some(*first)) => {
                Some(*first)
            }
            _ => None,
        };
        if shared_kind.is_none() || !matches!(query.validate_row_kinds().as_deref(), Ok([_])) {
            return PlanPartitioning::classify(&query.plan);
        }
        return PlanPartitioning::Prefix { cut };
    }
    partitioning
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#8389: mixed Declaration and Occurrence root union entered Prefix"
)]
fn mixed_row_kind_root_union_stays_whole() {
    let query = CodeQuery::from_sexp(
        "(union (enclosing-decl (language rust (function))) (occurrences-in (language rust (scopes))))",
    )
    .expect("mixed row union parses");
    assert_eq!(
        query.validate_row_kinds().expect("valid row kinds"),
        [QueryValueKind::Declaration, QueryValueKind::Occurrence]
    );
    assert!(matches!(
        policy_partitioning(&query),
        PlanPartitioning::Whole(_)
    ));
}

/// Why the taint composition's frontier cannot evaluate `query` on one blob,
/// or `None` when it can.
///
/// The frontier reads one blob's rows and merges nothing, so it accepts what
/// [`query_slicing_widen_reason`] accepts plus an `except` over rows whose
/// identity names their file ([`PlanPartitioning::restricts_to_seed_file`]).
/// Unit reuse keeps the stricter rule: its per-file products must preserve
/// every key's representative, evidence and dependency reads while merging
/// deterministically across files ([`PlanPartitioning::classify`]). The
/// workspace field-index prepass would be repeated per blob either way. A plan
/// with a step that can move its rows out of the seed's file (a reverse or
/// forward relation, see `QueryStepOp::rows_may_leave_seed_file`) has rows
/// not at its seed's file, so one blob's slice does not hold the rows that lie in that
/// blob; the frontier evaluates it once over the workspace and indexes the
/// rows by where they lie.
pub(crate) fn frontier_slicing_widen_reason(query: &CodeQuery) -> Option<WidenReason> {
    if query.plan.requires_workspace_field_index().is_some() {
        Some(WidenReason::WorkspacePreparationRequired)
    } else if !PlanPartitioning::restricts_to_seed_file(&query.plan) {
        Some(WidenReason::PlanCrossesSeeds)
    } else {
        None
    }
}

/// Execute one query as the merge of one execution per seed file.
///
/// `Err` is the demand to evaluate the whole policy instead, with the reason
/// that demand exists. `Ok` contains correct rows and reports incompleteness
/// when units truncate, cannot record their reads, or exhaust the budget.
///
/// `partition` spells how one seed file's unit is keyed, because a policy may
/// run more than one query over the same seeds and two queries of one policy
/// must not share a key.
///
/// The merged product also names every refused source file in the plan's
/// seed scope (#14646). The units cannot: a unit charged with the workspace's
/// refusal inventory would be invalidated by any refusal, so this coordinator
/// adds the gaps on every run and never stores them in a unit, giving the
/// gaps the whole execution reports.
#[cfg(test)]
pub(crate) fn sliced_query_units(
    policy: &LoadedPolicy,
    query: &CodeQuery,
    reuse: &mut UnitReuse<'_>,
    execution: &UnitQueryExecution<'_>,
    partition: impl Fn(SeedPartition) -> UnitPartition,
    attempt: &mut UnitAttempt,
) -> Result<SlicedQuery, WidenReason> {
    let hosts = crate::anchor_verifier::AnchorHostCache::new(None);
    let observer = crate::evaluator::subject_anchor_verifier(policy, &hosts);
    sliced_query_units_with_observer(
        policy, query, reuse, execution, partition, attempt, observer,
    )
}

pub(crate) fn sliced_query_units_with_observer(
    policy: &LoadedPolicy,
    query: &CodeQuery,
    reuse: &mut UnitReuse<'_>,
    execution: &UnitQueryExecution<'_>,
    partition: impl Fn(SeedPartition) -> UnitPartition,
    attempt: &mut UnitAttempt,
    observer: Option<Arc<crate::anchor_verifier::AnchorVerifier>>,
) -> Result<SlicedQuery, WidenReason> {
    sliced_query_units_with_reaches(
        policy, query, reuse, execution, partition, attempt, None, observer,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sliced_query_units_with_reaches(
    policy: &LoadedPolicy,
    query: &CodeQuery,
    reuse: &mut UnitReuse<'_>,
    execution: &UnitQueryExecution<'_>,
    partition: impl Fn(SeedPartition) -> UnitPartition,
    attempt: &mut UnitAttempt,
    demand: Option<
        &Arc<brokk_bifrost_rql_api::structural::search::control_demand::ControlReachesDemand>,
    >,
    observer: Option<Arc<crate::anchor_verifier::AnchorVerifier>>,
) -> Result<SlicedQuery, WidenReason> {
    let incremental = reuse.incremental();
    if let Some(reason) = incremental.base_workspace_widen(&policy.definition().metadata.id) {
        return Err(reason);
    }
    if let Some(widen) = query_slicing_widen_reason(query) {
        attempt.set_widen_detail(Some(widen.detail));
        return Err(widen.reason);
    }
    // A changed-fact set that could not be completed is smaller than the truth,
    // and a smaller set would let a changed input pass verification.
    if !incremental.changed().is_complete() {
        return Err(WidenReason::ReverseDependencyEvidenceMissing);
    }

    if demand.is_some()
        && (policy_partitioning(query) != PlanPartitioning::BySeed
            || !PlanPartitioning::restricts_to_seed_file(&query.plan)
            || execution.subject_batch.is_some())
    {
        return Err(WidenReason::PlanCrossesSeeds);
    }

    // Refusal coverage executes outside the RQL unit capture. Preserve its
    // producer events separately so sliced replay sees the same sites as a
    // whole execution, without inferring origins from row-attribution paths.
    let refusal_capture = brokk_bifrost_rql_api::structural::results::GapSiteCapture::enter();
    let gaps = plan_refused_source_gaps(
        execution.analyzer,
        &query.plan,
        |_| true,
        execution.cancellation,
    );
    let refusal_sites = refusal_capture.finish();
    if gaps.requires_node_scoped_withholding
        || (!gaps.withheld_difference_paths.is_empty()
            && execution
                .workspace_files
                .iter()
                .any(|file| WorkspaceRelativePath::try_from_path(file.rel_path()).is_err()))
    {
        // Merged rows omit their set operand, intermediate rows, and any
        // pre-suffix nonportable rows that whole execution inspects at the
        // difference node. When either matters, run the whole set tree.
        return Err(WidenReason::PlanCrossesSeeds);
    }
    let template_gaps = if plan_has_unanalyzed_embedding_leaves(&query.plan) {
        let Some(template_files) = incremental.embedded_template_files(execution.analyzer) else {
            // Let whole execution emit the workspace listing incompleteness diagnostic.
            return Err(WidenReason::PlanCrossesSeeds);
        };
        plan_unanalyzed_embedding_gaps(
            &query.plan,
            template_files,
            |_| true,
            true,
            execution.cancellation,
        )
    } else {
        Default::default()
    };
    if template_gaps.requires_whole_execution {
        return Err(WidenReason::PlanCrossesSeeds);
    }
    let mut sliced = merged_query_units(
        policy, query, reuse, execution, partition, attempt, demand, observer,
    )?;
    if difference_scope_requires_whole(&query.plan, &sliced.merged.completion()) {
        return Err(WidenReason::PlanCrossesSeeds);
    }
    if gaps.withholds_all_difference_rows
        || gaps.cancelled
        || !gaps.withheld_difference_paths.is_empty()
    {
        attempt.all_recomputed_published = false;
    }
    // A prefix-sliced set finishes through a whole-workspace continuation,
    // whose root already reported the coverage; units alone never do.
    let covered = sliced.merged.diagnostics.iter().any(|diagnostic| {
        diagnostic.code
            == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::SourceAdmissionRefused
    });
    if !covered {
        sliced.merged.gap_sites.merge(refusal_sites);
        sliced.merged.union_unowned_gap_receipt(gaps.gap_receipt);
        if gaps.withholds_all_difference_rows || gaps.cancelled {
            sliced.merged.items.clear();
            sliced.merged.evidence.clear();
        } else if !gaps.withheld_difference_paths.is_empty() {
            // A rendered path can alias another native path. Only the
            // row's own native path can establish its file identity.
            let keep: Option<Vec<_>> = sliced
                .merged
                .evidence
                .iter()
                .map(|evidence| {
                    if evidence.nonportable_native_path {
                        return None;
                    }
                    WorkspaceRelativePath::new(&evidence.rel_path)
                        .ok()
                        .map(|path| !gaps.withheld_difference_paths.contains(path.as_str()))
                })
                .collect();
            if let Some(keep) = keep.filter(|keep| keep.len() == sliced.merged.items.len()) {
                let mut items_keep = keep.iter();
                sliced
                    .merged
                    .items
                    .retain(|_| *items_keep.next().expect("each item has evidence"));
                let mut evidence_keep = keep.into_iter();
                sliced
                    .merged
                    .evidence
                    .retain(|_| evidence_keep.next().expect("each evidence has an item"));
            } else {
                // The refused gap scopes every affected row's presence and
                // value to its path only if all evidence identifies its file.
                sliced.merged.items.clear();
                sliced.merged.evidence.clear();
                sliced.merged.union_unowned_gap_receipt(
                    brokk_bifrost_rql_api::structural::results::GapReceipt::Gap(
                        brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
                    ),
                );
            }
        }
        // As the whole execution's finalizer does: an incomplete answer
        // cannot certify a negative depth frontier, and a refused root can
        // add or shorten paths.
        if gaps.cancelled {
            sliced.merged.mark_truncated();
        } else if !gaps.diagnostics.is_empty() {
            sliced.merged.mark_depth_unknown();
        }
        sliced.merged.diagnostics.extend(gaps.diagnostics);
    }
    if template_gaps.cancelled {
        sliced.merged.items.clear();
        sliced.merged.evidence.clear();
        sliced.merged.mark_truncated();
    } else {
        sliced
            .merged
            .union_unowned_gap_receipt(template_gaps.gap_receipt);
        let mut added = false;
        for (diagnostic, origin) in template_gaps
            .diagnostics
            .into_iter()
            .zip(template_gaps.origins)
        {
            if !sliced.merged.diagnostics.contains(&diagnostic) {
                sliced.merged.gap_sites.record(diagnostic.code, origin);
                sliced.merged.diagnostics.push(diagnostic);
                added = true;
            }
        }
        if added {
            sliced.merged.mark_depth_unknown();
        }
    }
    // Coverage can add a file gap after the suffix applied the result cap.
    sliced.merged.apply_result_limit(query.limit);
    // The whole execution checks cancellation after the same coverage pass;
    // a deadline that expired during it is reported here as well, so deadline
    // reporting does not depend on whether the policy ran as units.
    if execution
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        // The whole execution projects no rows after cancelling.
        sliced.merged.items.clear();
        sliced.merged.evidence.clear();
        sliced.merged.mark_truncated();
        brokk_bifrost_rql_api::engine::wrappers::fold_query_read_incompleteness(
            &mut sliced.merged.diagnostics,
            vec![brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled],
        );
    }
    Ok(sliced)
}

/// The merge of one execution per seed file, before the coordinator's own
/// coverage report; see [`sliced_query_units`].
#[allow(clippy::too_many_arguments)]
fn merged_query_units(
    policy: &LoadedPolicy,
    query: &CodeQuery,
    reuse: &mut UnitReuse<'_>,
    execution: &UnitQueryExecution<'_>,
    partition: impl Fn(SeedPartition) -> UnitPartition,
    attempt: &mut UnitAttempt,
    demand: Option<
        &Arc<brokk_bifrost_rql_api::structural::search::control_demand::ControlReachesDemand>,
    >,
    observer: Option<Arc<crate::anchor_verifier::AnchorVerifier>>,
) -> Result<SlicedQuery, WidenReason> {
    let incremental = reuse.incremental();
    let seed_files = plan_seed_files(&query.plan, execution.workspace_files);
    attempt.enumerated(seed_files.len());
    let inputs = incremental.inputs();
    if matches!(
        policy_partitioning(query),
        PlanPartitioning::Prefix {
            cut: brokk_bifrost_rql_api::query::partition::IntersectCut::CallReachability,
        }
    ) {
        return reachability_units::sliced(
            policy,
            query,
            reuse,
            execution,
            partition,
            attempt,
            &seed_files,
        );
    }

    let prefix_digests = match policy_partitioning(query) {
        PlanPartitioning::Prefix { cut } => {
            let cut_digest = StableDigest::sha256("bifrost.rql.root_set.cut.v2");
            let operand_inputs: Vec<_> = cut
                .operands(&query.plan)
                .iter()
                .map(|operand| {
                    CodeQuery {
                        plan: operand.clone(),
                        ..query.clone()
                    }
                    .to_canonical_query_plan_json()
                })
                .collect();
            let input_digest = StableDigest::sha256(
                serde_json::to_string(&operand_inputs).expect("canonical operand inputs are JSON"),
            );
            Some((cut_digest, input_digest))
        }
        _ => None,
    };

    let mut keys = Vec::with_capacity(seed_files.len());
    for file in &seed_files {
        let language = brokk_bifrost_analysis::analyzer::languages::analyzed_file_language(file);
        let rel_path = rel_path_string(file);
        let Some(blob) = incremental.changed().head_blob(language, &rel_path) else {
            // Without the blob this path resolves to there is no content
            // identity to key the unit by, which is missing evidence rather
            // than evidence of sameness.
            return Err(WidenReason::ReverseDependencyEvidenceMissing);
        };
        let prefix = if let Some(demand) = demand {
            if !WorkspaceRelativePath::try_from_path(file.rel_path())
                .is_ok_and(|path| path.as_str() == rel_path)
            {
                return Err(WidenReason::PlanCrossesSeeds);
            }
            Some(control_reaches_prefix(demand, &rel_path))
        } else {
            prefix_digests
        };
        let partition = partition(SeedPartition {
            language,
            rel_path,
            blob,
            prefix,
        });
        keys.push(inputs.unit_key(policy, partition));
    }
    reuse.prefetch(
        &keys,
        Some(brokk_bifrost_rql_api::structural::search::unit_results::unit_plan_node_count(query)),
    )?;

    if let PlanPartitioning::Prefix { cut } = policy_partitioning(query)
        && matches!(
            cut.operator(&query.plan),
            brokk_bifrost_rql_api::query::SetOperator::Intersect
                | brokk_bifrost_rql_api::query::SetOperator::Except
        )
    {
        let operand = cut.operands(&query.plan)[0].clone();
        let effective_operand = CodeQuery {
            plan: operand.clone(),
            ..query.clone()
        };
        let probe_digest = StableDigest::sha256(
            serde_json::to_string(&effective_operand.to_canonical_query_plan_json())
                .expect("canonical probe input is JSON"),
        );
        let probe_cut = StableDigest::sha256("bifrost.rql.root_set.probe.v1");
        let probe_query = CodeQuery {
            plan: operand,
            limit: usize::MAX,
            ..query.clone()
        };
        let mut probe_keys = Vec::with_capacity(seed_files.len());
        for file in &seed_files {
            let language =
                brokk_bifrost_analysis::analyzer::languages::analyzed_file_language(file);
            let rel_path = rel_path_string(file);
            let Some(blob) = incremental.changed().head_blob(language, &rel_path) else {
                return Err(WidenReason::ReverseDependencyEvidenceMissing);
            };
            probe_keys.push(inputs.unit_key(
                policy,
                partition(SeedPartition {
                    language,
                    rel_path,
                    blob,
                    prefix: Some((probe_cut, probe_digest)),
                }),
            ));
        }
        reuse.prefetch(
            &probe_keys,
            Some(
                brokk_bifrost_rql_api::structural::search::unit_results::unit_plan_node_count(
                    &probe_query,
                ),
            ),
        )?;
        let probe_slice = OperandProbeSlice {
            query: &probe_query,
            execution,
        };
        let mut budget_state = Default::default();
        let (probes, skipped) = evaluate_reusable_slice_with_state(
            &probe_slice,
            seed_files.iter().cloned().zip(probe_keys.iter()),
            &mut budget_state,
            reuse,
            attempt,
            execution.analyzer,
            execution.cancellation,
        )?;
        let probe_complete =
            skipped == 0
                && !execution
                    .cancellation
                    .is_some_and(CancellationToken::is_cancelled)
                && probes.len() == seed_files.len()
                && probes.iter().all(|probe| {
                    probe.reads_closed
                    && !probe.reads.is_empty()
                    && matches!(probe.rows.gap_receipt, brokk_bifrost_rql_api::GapReceipt::NoGap)
                    && check_exhaustive_rows(&probe.rows).is_ok()
                    && probe.rows.completion
                        == brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
                });
        let all_empty = probe_complete && probes.iter().all(|probe| probe.rows.rows.is_empty());
        let cancelled = execution
            .cancellation
            .is_some_and(CancellationToken::is_cancelled);
        let budget_exhausted =
            remaining_unit_limits(execution.limits, &budget_state.0, &budget_state.1).is_none();
        let terminal = cancelled || skipped > 0 || budget_exhausted;
        let probe_products: Vec<_> = probes
            .into_iter()
            .map(|probe| (probe.rows, probe.reads))
            .collect();
        if all_empty && !terminal {
            #[cfg(any(test, feature = "test-support"))]
            execution
                .analyzer
                .test_hooks()
                .record_empty_operand_probe_shortcut_for_test();
            let merged = continue_selector_empty_operand_zero(
                execution.analyzer,
                execution.flow_state.clone(),
                execution.workspace,
                query,
                execution.limits,
                execution.cancellation,
                &seed_files,
                CompleteEmptyFromOperandZero {
                    probes: probe_products,
                },
                CodeQueryExecutionScope::whole_workspace()
                    .with_execution_memory_budget(Arc::clone(&execution.memory_budget))
                    .with_depth_bound_status(execution.depth_opt_in)
                    .with_barrier_out_at_sinks(execution.barrier_out_at_sinks),
            )
            .into_merged_rows(query);
            return Ok(SlicedQuery {
                merged,
                keys: probe_keys,
            });
        }
        let probe_rows: Vec<_> = probe_products.into_iter().map(|(rows, _)| rows).collect();
        if terminal {
            let mut merged = merge_unit_rows_in_scope(
                &probe_query,
                probe_rows,
                CodeQueryExecutionScope::whole_workspace()
                    .with_execution_memory_budget(Arc::clone(&execution.memory_budget))
                    .with_depth_bound_status(execution.depth_opt_in)
                    .with_barrier_out_at_sinks(execution.barrier_out_at_sinks),
            );
            // Probe rows are operand rows, never root set answers.
            merged.items.clear();
            merged.evidence.clear();
            merged.mark_truncated();
            // Every terminal cause is named, so the truncation is explained:
            // probes that used up the physical limits exactly skip no unit,
            // yet leave no room for the continuation.
            if skipped > 0 {
                push_skipped_unit_diagnostic(
                    &mut merged.diagnostics,
                    skipped,
                    execution.limits,
                    &budget_state.0,
                    &budget_state.1,
                );
            } else if budget_exhausted {
                push_unit_budget_diagnostic(
                    &mut merged.diagnostics,
                    execution.limits,
                    &budget_state.0,
                    &budget_state.1,
                );
            }
            if cancelled {
                brokk_bifrost_rql_api::engine::wrappers::fold_query_read_incompleteness(
                    &mut merged.diagnostics,
                    [brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled],
                );
                // The probes' census stopped with them; it is not the
                // workspace's count (#14830).
                merged.budgeted_work.candidate_sites = None;
            }
            return Ok(SlicedQuery {
                merged,
                keys: probe_keys,
            });
        }
        let slice = IntersectPrefixSlice {
            query,
            execution,
            seeds: &seed_files,
            policy_id: reuse.policy_id,
            observer: observer.clone(),
        };
        let mut merged = evaluate_reusable_slice_with_state(
            &slice,
            seed_files.iter().cloned().zip(keys.iter()),
            &mut budget_state,
            reuse,
            attempt,
            execution.analyzer,
            execution.cancellation,
        )?;
        for probe in probe_rows {
            merged.work = merged.work.saturating_add(probe.work);
            merged.budgeted_work.peak_tracked_bytes = merged
                .budgeted_work
                .peak_tracked_bytes
                .max(probe.budgeted_work.peak_tracked_bytes);
            merged.budgeted_work.admission = merged
                .budgeted_work
                .admission
                .saturating_add(probe.budgeted_work.admission);
            merged.budgeted_work.provenance_steps = merged
                .budgeted_work
                .provenance_steps
                .saturating_add(probe.budgeted_work.provenance_steps);
            merged.budgeted_work.import_files_resolved = merged
                .budgeted_work
                .import_files_resolved
                .saturating_add(probe.budgeted_work.import_files_resolved);
            merged.budgeted_work.import_edges_resolved = merged
                .budgeted_work
                .import_edges_resolved
                .saturating_add(probe.budgeted_work.import_edges_resolved);
            merged.diagnostics.extend(probe.diagnostics);
            if probe.truncated {
                merged.mark_truncated();
            }
        }
        keys.extend(probe_keys);
        return Ok(SlicedQuery { merged, keys });
    }

    if prefix_digests.is_some() {
        let slice = IntersectPrefixSlice {
            query,
            execution,
            seeds: &seed_files,
            policy_id: reuse.policy_id,
            observer: observer.clone(),
        };
        let mut budget_state = Default::default();
        let merged = evaluate_reusable_slice_with_state(
            &slice,
            seed_files.iter().cloned().zip(keys.iter()),
            &mut budget_state,
            reuse,
            attempt,
            execution.analyzer,
            execution.cancellation,
        )?;
        if merged.completion()
            == brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
            && merged
                .reached_limit(&execution.limits, query.limit)
                .is_some()
        {
            return Err(WidenReason::MergedLimitReached);
        }
        return Ok(SlicedQuery { merged, keys });
    }

    let slice = FileQuerySlice {
        require_seed_path: demand.is_some(),
        crossed_seed: std::cell::Cell::new(false),
        sample_reservations: std::cell::RefCell::new(Vec::new()),
        observer: observer.clone(),
        query,
        execution,
        execute: |(file, remaining)| {
            let shared = execution.subject_batch.and_then(|batch| {
                batch.query_units_with_guards(
                    query,
                    execution.analyzer,
                    execution.workspace,
                    remaining,
                    execution.depth_opt_in,
                    execution.barrier_out_at_sinks,
                    execution.guard_identity.clone(),
                )
            });
            let execute = || {
                let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
                    format!("policy.query_unit[{}]", rel_path_string(file))
                });
                let scope = CodeQueryExecutionScope::for_seed_files(
                    std::slice::from_ref(file),
                    execution.workspace_files,
                )
                .with_execution_memory_budget(Arc::clone(&execution.memory_budget))
                .with_depth_bound_status(execution.depth_opt_in)
                .with_barrier_out_at_sinks(execution.barrier_out_at_sinks)
                .with_control_reaches_demand(demand.cloned().map(Ok));
                let scope = match &shared {
                    Some(shared) => shared.observe_scope(scope),
                    None => crate::evaluator::observe_primary_scope(scope, observer.as_ref()),
                };
                if policy_partitioning(query) == PlanPartitioning::BySeed
                    && query.result_detail
                        == brokk_bifrost_rql_api::query::CodeQueryResultDetail::Full
                    && shared.is_none()
                {
                    execute_code_query_unit_only_in_scope(
                        execution.analyzer,
                        execution.flow_state.clone(),
                        execution.workspace,
                        query,
                        remaining,
                        execution.cancellation,
                        scope,
                    )
                } else {
                    execute_code_query_unit(
                        execution.analyzer,
                        execution.flow_state.clone(),
                        execution.workspace,
                        query,
                        remaining,
                        execution.cancellation,
                        scope,
                    )
                }
            };
            match &shared {
                Some(shared) => shared.execute(
                    Some(file),
                    execution.analyzer,
                    execution.cancellation,
                    &execution.memory_budget,
                    execute,
                ),
                None => execute(),
            }
        },
    };
    let merged = evaluate_reusable_slice(
        &slice,
        seed_files.iter().zip(keys.iter()),
        reuse,
        attempt,
        execution.analyzer,
        execution.cancellation,
    )?;
    if merged.completion()
        == brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
        && merged
            .reached_limit(&execution.limits, query.limit)
            .is_some()
    {
        return Err(WidenReason::MergedLimitReached);
    }
    Ok(SlicedQuery { merged, keys })
}

/// Preserve operational failures observed inside nested unit scopes, including
/// failures that arrive after the executor has rendered its rows.
fn fold_unit_execution_state(
    rows: &mut UnitExecutionResult,
    scope: &AnalyzerQueryScope<'_>,
    cancellation: Option<&CancellationToken>,
) {
    let mut reasons = scope.captured_read_incompleteness();
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        reasons.push(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled);
    }
    if !reasons.is_empty() {
        rows.union_unowned_gap_receipt(
            brokk_bifrost_rql_api::structural::results::GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
            ),
        );
    }
    brokk_bifrost_rql_api::engine::wrappers::fold_query_read_incompleteness(
        &mut rows.diagnostics,
        reasons,
    );
    rows.completion = brokk_bifrost_rql_api::structural::results::code_query_completion(
        rows.truncated,
        &rows.diagnostics,
    );
}

/// Truncation prevents a partition from representing its complete rows.
/// Deterministic diagnostics are additive; operational causes cannot authorize replay.
pub(super) fn check_exhaustive_rows(rows: &UnitExecutionResult) -> Result<(), WidenReason> {
    // A unit that stopped or was invalid before it counted any step has no
    // per-step counts to store, so it is not a product.
    if rows.truncated || rows.budgeted_work.step_outputs.is_none() {
        return Err(WidenReason::UnitNotExhaustive);
    }
    if rows.diagnostics.iter().any(|diagnostic| {
        diagnostic.code.is_execution_state()
            || diagnostic.incompleteness.execution_cause().is_some()
    }) {
        return Err(WidenReason::UnitDiagnostics);
    }
    Ok(())
}

#[cfg(test)]
mod cache_fill_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::common::{QueryCacheCell, complete_query_cache_cell};
    use brokk_bifrost_analysis::analyzer::store::StoreError;
    use brokk_bifrost_cpp_analysis::CppAnalyzer;
    use brokk_bifrost_rql_api::engine::wrappers::merge_unit_rows;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#6522: a cached receipt-only probe cannot certify an empty operand")]
    fn receipt_only_empty_probe_is_not_admitted_or_replayed() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "fn present() {}\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let files = analyzer.analyzed_files();
        let query = CodeQuery::from_sexp("(language rust (function :name \"absent\"))").unwrap();
        let limits = CodeQueryExecutionLimits::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let execution = UnitQueryExecution {
            memory_budget:
                brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
            analyzer,
            flow_state: (&flow).into(),
            workspace: Some(&workspace),
            cancellation: None,
            limits,
            depth_opt_in: false,
            barrier_out_at_sinks: false,
            workspace_files: &files,
            subject_batch: None,
            guard_identity: None,
        };
        let slice = OperandProbeSlice {
            query: &query,
            execution: &execution,
        };
        let mut probe = slice.prefix(&files[0], limits).unwrap();
        assert!(probe.rows.rows.is_empty());
        assert_eq!(
            probe.rows.completion,
            brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
        );
        for receipt in [
            brokk_bifrost_rql_api::GapReceipt::Gap(brokk_bifrost_rql_api::GapAttribution::Unknown),
            brokk_bifrost_rql_api::GapReceipt::for_file(
                WorkspaceRelativePath::new("src/lib.rs").unwrap(),
            ),
        ] {
            probe.rows.gap_receipt = receipt;
            assert!(!slice.publishable(&probe));
            let product = slice.encode(&probe);
            assert!(slice.decode(&files[0], product, &[]).is_err());
        }
    }

    #[test]
    #[hardwon(
        "5849600a4049: eager route prefill made structural-only Rust policies derive crate routes"
    )]
    fn rust_route_prefill_cold_and_warm_unit_slices_agree() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='slice_routes'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn first() {}\npub fn second() {}\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let files = analyzer.analyzed_files();
        let file = files
            .iter()
            .find(|file| file.rel_path() == std::path::Path::new("src/lib.rs"))
            .unwrap();
        let branch = serde_json::json!({"languages": ["rust"], "match": {"kind": "function"}});
        let query =
            CodeQuery::from_json(&serde_json::json!({"intersect": [branch.clone(), branch]}))
                .unwrap();
        let limits = CodeQueryExecutionLimits::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let execution = UnitQueryExecution {
            memory_budget:
                brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
            analyzer,
            flow_state: (&flow).into(),
            workspace: Some(&workspace),
            cancellation: None,
            limits,
            depth_opt_in: false,
            barrier_out_at_sinks: false,
            workspace_files: &files,
            subject_batch: None,
            guard_identity: None,
        };
        for name in [
            "FileQuerySlice",
            "OperandProbeSlice",
            "IntersectPrefixSlice",
        ] {
            // A fresh outer scope owns a cold route memo for this slice.
            let _outer = AnalyzerQueryScope::new(analyzer);
            let mut cold = None;
            for _ in 0..2 {
                let ledger = Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
                let _reads = AnalyzerQueryScope::with_read_ledger(analyzer, ledger.clone());
                let capture = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
                let answer = match name {
                    "FileQuerySlice" => {
                        let slice = FileQuerySlice {
                            require_seed_path: false,
                            crossed_seed: std::cell::Cell::new(false),
                            sample_reservations: std::cell::RefCell::new(Vec::new()),
                            observer: None,
                            query: &query,
                            execution: &execution,
                            execute: |(seed, allowance): (
                                &ProjectFile,
                                CodeQueryExecutionLimits,
                            )| {
                                execute_code_query_unit(
                                    analyzer,
                                    &flow,
                                    Some(&workspace),
                                    &query,
                                    allowance,
                                    None,
                                    CodeQueryExecutionScope::for_seed_files(
                                        std::slice::from_ref(seed),
                                        &files,
                                    ),
                                )
                            },
                        };
                        let rows = slice.prefix(&file, limits).unwrap();
                        serde_json::json!({"rows": rows.rows, "completion": rows.completion, "diagnostics": rows.diagnostics})
                    }
                    "OperandProbeSlice" => {
                        let slice = OperandProbeSlice {
                            query: &query,
                            execution: &execution,
                        };
                        let rows = slice.prefix(file, limits).unwrap().rows;
                        serde_json::json!({"rows": rows.rows, "completion": rows.completion, "diagnostics": rows.diagnostics})
                    }
                    "IntersectPrefixSlice" => {
                        let slice = IntersectPrefixSlice {
                            query: &query,
                            execution: &execution,
                            seeds: &files,
                            policy_id: &PolicyId::new("test").unwrap(),
                            observer: None,
                        };
                        // A capped or operationally stopped prefix must stay on
                        // the withheld continuation, not widen as Content.
                        use brokk_bifrost_rql_api::structural::results::{
                            CodeQueryCompletion, CodeQueryDiagnostic, CodeQueryDiagnosticCode,
                            CodeQueryDiagnosticImpact, DiagnosticExecutionCause, Incompleteness,
                        };
                        for cause in [
                            Incompleteness::ConfiguredCap,
                            Incompleteness::Operational(DiagnosticExecutionCause::Budget),
                        ] {
                            let mut stopped = slice.prefix(file, limits).unwrap();
                            stopped.reads = ledger.publishable_keys().expect("prefix read proof");
                            assert!(!stopped.reads.is_empty());
                            assert!(stopped.reads_closed);
                            stopped.completion = CodeQueryCompletion::Incomplete {
                                codes: vec![CodeQueryDiagnosticCode::SemanticResultsOmitted],
                            };
                            stopped.diagnostics = vec![CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                                has_non_utf8_refusal: false, refusal_sites: Default::default(), undecided_call_sites: Default::default(),
                                incompleteness: cause, code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                                impact: CodeQueryDiagnosticImpact::Incomplete, language: "rust", message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("test stop"),
                                exhausted_roots: Vec::new(), withheld_rows_path: None,
                                origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
                                ambiguity_sites: Vec::new(), step_index: None, step_op: None, no_rows_reason: None,
                                cause_codes: Vec::new(), branch: Vec::new(), related: Vec::new(), source: None,
                                call_relation_facts: None, uses_omissions: Vec::new(),
                            })];
                            assert!(slice.validate(file, &stopped).is_ok());
                            let withheld = slice.suffix(vec![stopped], 0);
                            assert!(withheld.items.is_empty());
                            assert_ne!(withheld.completion(), CodeQueryCompletion::Complete);
                        }
                        let prefix = slice.prefix(file, limits).unwrap();
                        let rows = slice.suffix(vec![prefix], 0);
                        let completion = rows.completion();
                        serde_json::json!({"items": rows.items, "completion": completion, "diagnostics": rows.diagnostics})
                    }
                    _ => unreachable!(),
                };
                let incomplete = format!("{:?}", capture.captured_read_incompleteness());
                let reads = ledger
                    .publishable_keys()
                    .unwrap_or_else(|| panic!("{name} must publish: {incomplete}"));
                assert!(!reads.is_empty(), "{name} must retain its structural reads");
                let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                    brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer,
                >(analyzer)
                .unwrap();
                let host = rust.derivations().unwrap();
                for family in [
                    "derivation:rust_broad_file_units:v1",
                    "derivation:rust_unit_routes:v2",
                ] {
                    let counters = host.counters(
                        brokk_bifrost_analysis::analyzer::semantic::derivation::DerivationKindId(
                            family,
                        ),
                    );
                    assert_eq!(counters.recomputed, 0, "{name}: {family}: {counters:?}");
                    assert_eq!(
                        counters.current_hits + counters.verified_unchanged + counters.unavailable,
                        0,
                        "{name}: {family}: {counters:?}"
                    );
                }
                let result = (answer, incomplete);
                if let Some(cold) = &cold {
                    assert_eq!(cold, &result, "{name} cold/warm");
                } else {
                    cold = Some(result);
                }
            }
        }
    }

    #[test]
    #[hardwon("#11825: optional route preparation made structural overlay queries incomplete")]
    fn rust_route_prefill_keeps_structural_overlay_complete_and_route_use_typed() {
        use brokk_bifrost_analysis::analyzer::resolve_analyzer;
        use brokk_bifrost_rust_analysis::RustAnalyzer;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='overlay_routes'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn base() {}\n")
            .build();
        let mut workspace = fixture.certified_workspace_analyzer(Default::default());
        crate::test_support::prepare_test_resolution(workspace.analyzer());
        for (source, topology_kept) in [
            ("pub fn changed() {}\n", true),
            (
                "pub mod nested { pub fn added() {} }\npub fn changed() {}\n",
                false,
            ),
        ] {
            let file = fixture.file("src/lib.rs");
            file.write(source).expect("write the changed source");
            workspace = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
            crate::test_support::prepare_test_resolution(workspace.analyzer());
            let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
            let analyzer: &dyn IAnalyzer = rust;
            let files = vec![file.clone()];
            let query = CodeQuery::from_json(&serde_json::json!({
                "languages": ["rust"], "match": {"kind": "function", "name": "changed"},
            }))
            .unwrap();
            let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
            let limits = CodeQueryExecutionLimits::default();
            let execution = UnitQueryExecution {
                memory_budget:
                    brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
                analyzer,
                flow_state: (&flow).into(),
                workspace: Some(&workspace),
                cancellation: None,
                limits,
                depth_opt_in: false,
                barrier_out_at_sinks: false,
                workspace_files: &files,
                subject_batch: None,
                guard_identity: None,
            };
            let _outer = AnalyzerQueryScope::new(analyzer);
            let execute = |(seed, allowance): (&ProjectFile, CodeQueryExecutionLimits)| {
                execute_code_query_unit(
                    analyzer,
                    &flow,
                    Some(&workspace),
                    &query,
                    allowance,
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
                )
            };
            {
                let structural = FileQuerySlice {
                    require_seed_path: false,
                    crossed_seed: std::cell::Cell::new(false),
                    sample_reservations: std::cell::RefCell::new(Vec::new()),
                    observer: None,
                    query: &query,
                    execution: &execution,
                    execute: &execute,
                };
                let capture = structural.capture(analyzer);
                let mut rows = structural.prefix(&&file, limits).unwrap();
                structural.after_recompute(&mut rows, &capture, None);
                assert_eq!(
                    rows.rows.len(),
                    1,
                    "the changed source must supply the structural row"
                );
                assert_eq!(
                    rows.completion,
                    brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete,
                    "{:?}",
                    rows.diagnostics
                );
                assert!(capture.captured_read_incompleteness().is_empty());
            }
            let consuming = FileQuerySlice {
                require_seed_path: false,
                crossed_seed: std::cell::Cell::new(false),
                sample_reservations: std::cell::RefCell::new(Vec::new()),
                observer: None,
                query: &query,
                execution: &execution,
                execute: |(seed, allowance): (&ProjectFile, CodeQueryExecutionLimits)| {
                    // Test classification is a real route consumer of this policy unit.
                    if let Err(reason) = analyzer.file_is_test_only(seed) {
                        analyzer.record_query_incomplete(reason);
                    }
                    execute((seed, allowance))
                },
            };
            let capture = consuming.capture(analyzer);
            let mut rows = consuming.prefix(&&file, limits).unwrap();
            consuming.after_recompute(&mut rows, &capture, None);
            // A saved source edit is published content, so the route consumer
            // certifies both a kept and a changed topology without a membership
            // overlay. The typed `file_is_test_only` refusal below is still the
            // route-use coverage this test pins.
            let _ = topology_kept;
            assert_eq!(
                rows.completion,
                brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete,
                "{:?}",
                rows.diagnostics
            );
            assert!(rows.diagnostics.is_empty(), "{:?}", rows.diagnostics);
            assert!(capture.captured_read_incompleteness().is_empty());
        }
    }

    #[test]
    #[hardwon("#12410: provider call-path coverage could authorize unit replay as Content")]
    fn merged_union_rows_reach_the_root_result_cap_across_seed_files() {
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_rql_api::structural::search::MergedLimit;
        use brokk_bifrost_rust_analysis::RustAnalyzer;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("a.rs", "pub fn first() {}")
            .file("b.rs", "pub fn second() {}")
            .build();
        let analyzer = RustAnalyzer::from_project(fixture.project().clone());
        let branch = serde_json::json!({"languages": ["rust"], "match": {"kind": "function"}});
        let query = CodeQuery::from_json(&serde_json::json!({
            "union": [branch.clone(), branch],
            "limit": 2,
        }))
        .expect("structural union query");
        let files = analyzer.analyzed_files();
        assert_eq!(files.len(), 2);
        let products = files
            .iter()
            .map(|file| {
                let rows = execute_code_query_unit(
                    &analyzer,
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    None,
                    &query,
                    Default::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
                );
                assert_eq!(
                    rows.rows.len(),
                    2,
                    "both branch rows remain until the shared merge"
                );
                assert!(check_exhaustive_rows(&rows).is_ok());
                let mut provider_rows = rows.clone();
                provider_rows
                    .diagnostics
                    .push(brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic::new(
                        brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic {
                            has_non_utf8_refusal: false,
                            refusal_sites: Default::default(),
                            undecided_call_sites: Default::default(),
                            incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                                brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider,
                            ),
                            code:
                                brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::SemanticResultsOmitted,
                            impact: brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticImpact::Incomplete,
                            language: "rust",
                            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("call-reachability provider coverage"),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: None,
                            origin_paths:
                                brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
                            ambiguity_sites: Vec::new(),
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                            branch: Vec::new(),
                            related: Vec::new(),
                            source: None,
                            call_relation_facts: None,
                            uses_omissions: Vec::new(),
                        },
                    ));
                assert!(matches!(
                    check_exhaustive_rows(&provider_rows),
                    Err(WidenReason::UnitDiagnostics)
                ));
                let replay: UnitExecutionResult =
                    serde_json::from_str(&serde_json::to_string(&provider_rows).unwrap()).unwrap();
                assert!(matches!(
                    check_exhaustive_rows(&replay),
                    Err(WidenReason::UnitDiagnostics)
                ));
                rows
            })
            .collect::<Vec<_>>();
        let merged = brokk_bifrost_rql_api::engine::wrappers::merge_unit_rows(&query, products);
        assert_eq!(merged.items.len(), 2);
        for (item, evidence) in merged.items.iter().zip(&merged.evidence) {
            let item_branches = item
                .provenance
                .iter()
                .map(|trace| trace.branch.as_slice())
                .collect::<Vec<_>>();
            let evidence_branches = evidence
                .provenance
                .iter()
                .map(|trace| trace.branch.as_slice())
                .collect::<Vec<_>>();
            assert_eq!(item_branches, vec![&[0][..], &[1][..]]);
            assert_eq!(evidence_branches, item_branches);
        }
        assert_eq!(
            merged.reached_limit(&Default::default(), query.limit),
            Some(MergedLimit::ResultLimit),
            "the two complete units together reach the root cap"
        );
    }

    #[test]
    #[hardwon("#8314: retained unbounded unit rows lost late store failure or cancellation")]
    fn recomputed_unit_operational_failure_reaches_the_merged_answer() {
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_rust_analysis::RustAnalyzer;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("app.rs", "pub fn value() -> i32 { 1 }")
            .build();
        let analyzer = RustAnalyzer::from_project(fixture.project().clone());
        let query = CodeQuery::from_json(&serde_json::json!({
            "languages": ["rust"], "match": {"kind": "function"}, "limit": 10,
        }))
        .unwrap();
        let files = analyzer.analyzed_files();
        for store_failure in [true, false] {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let cancellation = CancellationToken::new();
            let (mut rows, reads, _) = recompute_unit(
                &analyzer,
                Some(&cancellation),
                || "policy=test.operational partition=seed:app.rs".to_owned(),
                || {
                    let rows = execute_code_query_unit(
                        &analyzer,
                        &brokk_bifrost_flow::FlowWorkspaceState::default(),
                        None,
                        &query,
                        Default::default(),
                        None,
                        CodeQueryExecutionScope::for_seed_files(&files, &files),
                    );
                    assert_eq!(
                        rows.rows.len(),
                        1,
                        "the unit really executed before failure"
                    );
                    if store_failure {
                        analyzer.record_query_failure(StoreError::new(
                            "injected late unit store failure",
                        ));
                    } else {
                        cancellation.cancel();
                    }
                    rows
                },
            );
            assert!(reads.is_none());
            fold_unit_execution_state(&mut rows, &scope, Some(&cancellation));
            let merged = brokk_bifrost_rql_api::engine::wrappers::merge_unit_rows(&query, [rows]);
            assert_eq!(merged.items.len(), 1, "retain the answer already computed");
            assert_ne!(
                merged.completion(),
                brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
            );
            assert!(
                merged
                    .diagnostics
                    .iter()
                    .any(|diagnostic| if store_failure {
                        diagnostic.message == "injected late unit store failure"
                    } else {
                        diagnostic.code == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::Cancelled
                    })
            );
        }
    }

    /// A crate with an unknown Cargo target key answers its route questions as
    /// partial. The
    /// policy unit that asked must not report that crate as clean: the unknown
    /// reaches the merged answer as an incompleteness diagnostic that names the
    /// route evidence.
    #[test]
    #[hardwon("#9737: the whole route index answered fail-open negatives for partial crates")]
    fn partial_crate_route_unknown_reaches_the_policy_unit_as_incomplete() {
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_rust_analysis::RustAnalyzer;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"partial\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nmystery = true\n",
            )
            .file("src/lib.rs", "pub fn value() -> i32 { 1 }\n")
            .build();
        let analyzer = RustAnalyzer::from_project(fixture.project().clone());
        let query = CodeQuery::from_json(&serde_json::json!({
            "languages": ["rust"], "match": {"kind": "function"}, "limit": 10,
        }))
        .unwrap();
        let files = analyzer.analyzed_files();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let (mut rows, _, _) = recompute_unit(
            &analyzer,
            None,
            || "policy=test.route_evidence partition=whole".to_owned(),
            || {
                let rows = execute_code_query_unit(
                    &analyzer,
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    None,
                    &query,
                    Default::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(&files, &files),
                );
                // A unit that filters test code asks whether each file is
                // reachable only from test builds. The answer is `false` for
                // this partial crate, which is not a proof of "production".
                for file in &files {
                    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
                    assert!(
                        !analyzer
                            .file_is_test_only(file)
                            .expect("partial routes retain their answer")
                    );
                }
                rows
            },
        );
        fold_unit_execution_state(&mut rows, &scope, None);
        let merged = merge_unit_rows(&query, [rows]);
        assert_eq!(merged.items.len(), 1, "the function is still reported");
        assert_ne!(
            merged.completion(),
            brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete,
            "an unknown route answer is not a clean unit: {:?}",
            merged.diagnostics
        );
        assert!(
            merged.diagnostics.iter().any(|diagnostic| diagnostic
                .message
                .starts_with("Rust route evidence is incomplete")),
            "the diagnostic names the route evidence: {:?}",
            merged.diagnostics
        );
    }

    #[test]
    #[hardwon("#18181: a retained execution-dependent memo hit must fence policy unit publication")]
    fn execution_dependent_memo_hit_is_not_published() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;
        use brokk_bifrost_core::analyzer::memo_attribution::ReplayingMemo;
        use brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope;
        let fixture = InlineTestProject::with_language(Language::Cpp)
            .file("app.cpp", "int value = 1;")
            .build();
        let workspace = fixture.certified_workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let memo = ReplayingMemo::new(std::cell::RefCell::new(None));
        let builds = std::cell::Cell::new(0);
        let read = || {
            memo.read(&memo_attribution(analyzer), |slot, capture| {
                if let Some(entry) = slot.borrow().as_ref().cloned() {
                    return Ok::<_, ()>(entry);
                }
                builds.set(builds.get() + 1);
                let entry = Arc::new(capture.build(|| {
                    brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(
                        analyzer,
                    );
                    7
                }));
                assert!(
                    entry.execution_dependent(),
                    "the fill must record its dependence"
                );
                assert!(entry.retainable_in(MemoRetentionScope::Unit));
                *slot.borrow_mut() = Some(Arc::clone(&entry));
                Ok(entry)
            })
            .unwrap()
        };
        let (first, _) = capture_query_reads(analyzer, || *read());
        assert_eq!(first, 7);
        let ((answer, published, _), reader) = capture_query_reads(analyzer, || {
            recompute_unit(
                analyzer,
                None,
                || "policy=test.memo-hit".to_owned(),
                || *read(),
            )
        });
        assert_eq!(answer, 7);
        assert_eq!(builds.get(), 1, "the second read must hit");
        assert!(
            reader.execution_dependences() > 0,
            "the hit must replay its execution dependence"
        );
        assert!(
            published.is_none(),
            "an execution-dependent unit cannot be persisted"
        );
    }

    #[test]
    #[hardwon("#9737: a replayed persistence refusal must block policy unit publication")]
    fn persistence_refusal_blocks_policy_unit_publication() {
        let fixture = InlineTestProject::with_language(Language::Cpp)
            .file("app.cpp", "int value = 1;")
            .build();
        let analyzer = CppAnalyzer::from_project(fixture.project().clone());
        let (_, reads, _) = recompute_unit(
            &analyzer,
            None,
            || "policy=test.persistence partition=whole".to_owned(),
            || {
                let receipt = ReadLedger::new();
                receipt.refuse_persistence();
                brokk_bifrost_analysis::analyzer::i_analyzer::replay_query_reads(
                    &analyzer, &receipt,
                );
            },
        );
        assert!(reads.is_none());
        let (_, replayed_reads, _) = recompute_unit(
            &analyzer,
            None,
            || "policy=test.persistence partition=replayed".to_owned(),
            || {
                brokk_bifrost_analysis::analyzer::replay_query_read_keys(&analyzer, [], 0, 1);
            },
        );
        assert!(replayed_reads.is_none());
    }

    #[test]
    #[hardwon("#8410: refused unit ledgers omitted the first refusing read and its producer")]
    fn refused_unit_note_names_first_unattributed_read() {
        const CHILD: &str = "BIFROST_TEST_REFUSAL_NOTE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let fixture = InlineTestProject::with_language(Language::Cpp)
                .file("app.cpp", "int value = 1;")
                .build();
            let analyzer = CppAnalyzer::from_project(fixture.project().clone());
            let (_, reads, _) = recompute_unit(
                &analyzer,
                None,
                || "policy=test.refusal partition=seed:app.cpp".to_owned(),
                || {
                    let ledger = ReadLedger::new();
                    let _reason = brokk_bifrost_analysis::profiling::read_refusal_scope(Some(
                        brokk_bifrost_analysis::profiling::ReadRefusal {
                            kind: "unattributed",
                            reason: "Unattributed(CallContextUnavailable)".to_owned(),
                            origin: std::panic::Location::caller(),
                        },
                    ));
                    ledger.record_unattributed();
                    drop(_reason);
                    // Exercise nested-capture forwarding, rather than only a direct read.
                    brokk_bifrost_analysis::analyzer::i_analyzer::replay_query_reads(
                        &analyzer, &ledger,
                    );
                    analyzer.mark_execution_dependent();
                },
            );
            assert!(reads.is_none());
            let (_, reads, _) = recompute_unit(
                &analyzer,
                None,
                || "policy=test.refusal partition=execution-only".to_owned(),
                || {
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_nested_reads(
                        &analyzer,
                        || {
                            brokk_bifrost_analysis::analyzer::capture_query_reads(
                                &analyzer,
                                || {
                                    analyzer.record_unattributed_read();
                                    let _execution =
                                        brokk_bifrost_analysis::profiling::read_refusal_scope(
                                            Some(brokk_bifrost_analysis::profiling::ReadRefusal {
                                                kind: "execution_dependent",
                                                reason: "ExecutionDependent(TestExecutionCause)"
                                                    .to_owned(),
                                                origin: std::panic::Location::caller(),
                                            }),
                                        );
                                    analyzer.mark_execution_dependent();
                                },
                            );
                        },
                    );
                },
            );
            assert!(reads.is_none());
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "unit_execution::cache_fill_tests::refused_unit_note_names_first_unattributed_read",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("BIFROST_TIMING", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap().replace('\\', "/");
        let notes: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("cause=ledger_refused"))
            .collect();
        assert_eq!(notes.len(), 2, "{stderr}");
        assert!(
            notes[0].contains("policy=test.refusal partition=seed:app.cpp"),
            "{stderr}"
        );
        assert!(
            notes[0].contains("kind=unattributed reason=Unattributed(CallContextUnavailable)"),
            "{stderr}"
        );
        assert!(
            notes[0].contains("origin=crates/bifrost-policy/src/unit_execution.rs:"),
            "{stderr}"
        );
        assert!(notes[1].contains("partition=execution-only"), "{stderr}");
        assert!(
            notes[1]
                .contains("kind=execution_dependent reason=ExecutionDependent(TestExecutionCause)"),
            "{stderr}"
        );
        assert!(notes[1].contains("unattributed=0 execution=1"), "{stderr}");
        eprintln!("{}\n{}", notes[0], notes[1]);
    }

    #[test]
    #[hardwon(
        "#7876: removing global degraded-fill refusal must keep consuming policy units unbounded"
    )]
    fn a_degraded_cache_fill_keeps_only_its_consuming_policy_unit_unbounded() {
        let fixture = InlineTestProject::with_language(Language::Cpp)
            .file("app.cpp", "int value = 1;")
            .build();
        let analyzer = CppAnalyzer::from_project(fixture.project().clone());
        for reason in [
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(StoreError::new(
                "injected cache provider failure",
            )),
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                fixture.file("app.cpp"),
            ),
        ] {
            let cache = QueryCacheCell::new();
            let ((value, failure), reads, _) = recompute_unit(
                &analyzer,
                None,
                || "policy=test partition=test".to_owned(),
                || {
                    let scope = AnalyzerQueryScope::new(&analyzer);
                    let value = complete_query_cache_cell(&analyzer, &cache, || {
                        match &reason {
                            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(
                                error,
                            ) => analyzer.record_query_failure(error.clone()),
                            reason => analyzer.record_query_incomplete(reason.clone()),
                        }
                        17
                    });
                    (value, scope.read_completion())
                },
            );
            assert_eq!(
                value, 17,
                "the degraded build returned its best-effort answer"
            );
            assert_eq!(
                failure,
                Err(reason.clone()),
                "the failure reached the consuming request"
            );
            assert!(
                cache.get().is_none(),
                "the degraded value was not published: {reason:?}"
            );
            assert!(
                reads.is_none(),
                "the consuming policy unit must remain unbounded: {reason:?}"
            );

            let (value, reads, _) = recompute_unit(
                &analyzer,
                None,
                || "policy=test partition=test".to_owned(),
                || complete_query_cache_cell(&analyzer, &cache, || 29),
            );
            assert_eq!(value, 29, "a later request rebuilt the cache");
            assert_eq!(cache.get(), Some(&29));
            assert!(
                reads.is_some(),
                "a later clean policy unit remains bounded: {reason:?}"
            );
        }
    }
}

#[cfg(test)]
mod field_slot_verification_tests {
    use super::*;
    use crate::catalog::{CatalogRegistryLimits, TaintCatalogRegistry};
    use crate::inline_project::InlineTestProject;
    use crate::registry::{PolicyRegistry, PolicyRegistryLimits};
    use crate::units::{
        AssertFileProduct, IncrementalBaseState, PersistedPolicyUnitStore, PolicyUnitStore,
        UnitSnapshots, WorkspaceUnitInputs, workspace_snapshot,
    };
    use brokk_bifrost_analysis::analyzer::ChangedFacts;
    use brokk_bifrost_analysis::analyzer::semantic::ClassIdentity;
    use brokk_bifrost_analysis::analyzer::workspace_authority::{
        AuthorityInputs, record_workspace_authority_read,
    };
    use brokk_bifrost_analysis::{AnalyzerConfig, FilesystemProject};
    use brokk_bifrost_flow::type_flow::field_slot_class_identity;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Mutex;

    /// Force the budget to reclaim every optional entry, as memory pressure
    /// would. A byte capacity calibrated from another head build's occupancy
    /// cannot guarantee a one-entry `lookup-outgoing-coverage` region: the
    /// baseline and the capacity come from different builds, so a baseline
    /// that lands one entry lower admits a second entry instead of evicting
    /// the first.
    fn reclaim_optional_entries(retention: &brokk_bifrost_core::retention_budget::RetentionBudget) {
        let capacity = usize::try_from(retention.capacity_bytes())
            .expect("test retention capacity fits usize");
        let reclaim = brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
            retention, capacity,
        );
        retention.run_pending_tasks();
        drop(reclaim);
        let stats = retention
            .snapshot()
            .regions
            .into_iter()
            .find(|region| region.name == "lookup-outgoing-coverage")
            .expect("outgoing coverage region")
            .stats;
        assert_eq!(
            stats.entries, 0,
            "forced reclamation must evict the resident coverage entry: {stats:?}"
        );
        assert!(
            stats.evictions >= 1,
            "forced reclamation must count an eviction: {stats:?}"
        );
    }

    #[test]
    #[hardwon("#12820: an optional bounded replay forced whole-policy widening")]
    fn optional_replay_refusal_misses_unit_but_missing_identity_still_widens() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion};
        use brokk_bifrost_analysis::analyzer::read_verification::{
            LookupReplayAnswer, replay_lookup,
        };

        let fixture = InlineTestProject::with_language(Language::Rust)
            .with_git()
            .file(
                "Cargo.toml",
                "[package]\nname='optional_replay'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub fn target() {}\npub fn caller() { target(); }\n",
            )
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let cancellation = brokk_bifrost_core::CancellationToken::new();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let target = workspace
            .analyzer()
            .get_definitions("optional_replay.target")
            .into_iter()
            .next()
            .expect("real target declaration");
        let question = LookupQuestion::declaration(&target);
        let digest = replay_lookup(
            &workspace,
            LookupKind::Callers,
            &question,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
        )
        .expect("wide callers answer");
        let read = ReadKey::lookup(LookupKind::Callers, question, digest);
        let registry = crate::test_support::registry_with_policy(
            "test:optional-verification",
            r#"(policy :id "test.optional-verification" :name "Optional" :message "Optional"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language rust (function)))))"#,
            "optional verification",
        );
        let policy = registry.policies().next().unwrap();
        let changed = ChangedFacts::between(&workspace, &workspace);
        let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
        let snapshot = workspace_snapshot(&workspace).unwrap();
        let mut persisted = PersistedPolicyUnitStore::new(Arc::clone(workspace.store().unwrap()));
        let mut cases = Vec::new();
        for (label, reads) in [
            ("optional", vec![read.clone()]),
            (
                "missing",
                vec![ReadKey::Artifact {
                    id: DerivedArtifactId::semantic_artifact(StableDigest::sha256(b"unlocated")),
                    rel_path: None,
                }],
            ),
        ] {
            let key = inputs.unit_key(
                policy,
                UnitPartition::AssertFile {
                    language: Language::Rust,
                    rel_path: "src/lib.rs".into(),
                    blob: changed.head_blob(Language::Rust, "src/lib.rs").unwrap(),
                    subjects: StableDigest::sha256(label.as_bytes()),
                },
            );
            persisted.publish(PolicyUnit::new(
                key.clone(),
                Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
                PolicyUnitProduct::AssertFile(AssertFileProduct {
                    gap_sites: Default::default(),
                    gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                    memory_budget_refused: false,
                    retention: crate::units::AssertFileRetention::None,
                    findings: Vec::new(),
                    unconcluded: Vec::new(),
                    row_completions: Vec::new(),
                    diagnostics: Vec::new(),
                    work: Default::default(),
                }),
                reads,
                BudgetMode::Exhaustive,
                vec![snapshot],
            ));
            cases.push(key);
        }
        assert_eq!(persisted.flush().unwrap(), 2);
        drop(persisted);
        let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
            workspace.store().unwrap(),
        )));
        let context = PolicyIncrementalContext::new(
            &store,
            &workspace,
            &changed,
            inputs,
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: snapshot,
                head: snapshot,
            },
        );
        let budget = PolicyBudget::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
        // Real incoming projection cannot read even this small source under one byte.
        reuse.replay_limits.call_relations.max_source_bytes = 1;
        reuse.prefetch(&cases, None).unwrap();
        for _ in 0..2 {
            assert!(
                reuse
                    .published(&cases[0])
                    .expect("optional miss must not widen")
                    .is_none()
            );
            let ReadKey::Lookup { kind, question, .. } = &read else {
                unreachable!()
            };
            assert_eq!(
                reuse.memo.answer(
                    &workspace,
                    *kind,
                    question,
                    reuse.replay_limits,
                    &NoSummaryAnswers
                ),
                LookupReplayAnswer::Unavailable,
            );
            assert!(matches!(
                reuse.published(&cases[1]),
                Err(WidenReason::ReverseDependencyEvidenceMissing)
            ));
        }
        let verdicts = context.verdicts().recent();
        assert!(verdicts.iter().any(|verdict| matches!(
            verdict,
            ArtifactVerdict::Invalidated(InvalidationReason::VerificationUnavailable { dependency, .. })
                if *dependency == read.canonical_digest()
        )));
        assert!(verdicts.iter().any(|verdict| matches!(
            verdict,
            ArtifactVerdict::Invalidated(
                InvalidationReason::ReverseDependencyEvidenceMissing { .. }
            )
        )));
    }

    #[test]
    #[hardwon("#14928: a Rust relational lookup reused a placement-dependent negative answer")]
    fn rust_relational_placement_read_replays_empty_and_present_answers() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::read_verification::{
            NoSummaryAnswers, replay_lookup,
        };
        use brokk_bifrost_core::analyzer::definition_lookup::{
            DefinitionLanguageScope, RelationalBatchOutcome, RelationalDefinitionQuery,
            RelationalDefinitionRequest, RelationalDefinitionValue, RelationalName,
        };

        let fixture = InlineTestProject::with_language(Language::Rust)
            .with_git()
            .file(
                "Cargo.toml",
                "[package]\nname = \"placement_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\nmembers = [\"unrelated\"]\n",
            )
            .file("src/lib.rs", "#[path = \"generated.rs\"] pub mod prior;\n")
            .file("src/generated.rs", "pub struct Widget;\n")
            .file("unrelated/Cargo.toml", "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("unrelated/src/lib.rs", "pub fn body() -> u32 { 1 }\n")
            .build();
        // Raw updates below have no session lease, so opportunistic
        // collection could retire the revision they are reconciling.
        let base = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        crate::test_support::prepare_test_resolution(base.analyzer());
        let read = |workspace: &WorkspaceAnalyzer, name: &str| {
            crate::test_support::prepare_test_resolution(workspace.analyzer());
            let analyzer = workspace.analyzer();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let (answer, ledger) = capture_query_reads(analyzer, || {
                analyzer.relational_definition_batch_for_active_query(&[
                    RelationalDefinitionRequest {
                        ordinal: 0,
                        language_scope: DefinitionLanguageScope::Language(Language::Rust),
                        name: RelationalName::stable(
                            brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path_fq(
                                Language::Rust,
                                name,
                                brokk_bifrost_core::analyzer::fq_name::segment_interner(),
                            ),
                        ),
                        query: RelationalDefinitionQuery::ExactName,
                    },
                ])
            });
            let RelationalBatchOutcome::Complete(rows) = answer else {
                panic!("{answer:?}")
            };
            let RelationalDefinitionValue::Definitions(definitions) = &rows[0].value else {
                panic!("{rows:?}")
            };
            (definitions.len(), ledger.keys())
        };
        let (absent, absent_reads) = read(&base, "placement_probe.Widget");
        let (present, present_reads) = read(&base, "placement_probe.prior.Widget");
        assert_eq!((absent, present), (0, 1));

        let observations = [absent_reads, present_reads]
            .map(|reads| {
                let keys = reads
                    .iter()
                    .filter_map(|key| {
                        if let ReadKey::Lookup {
                            kind: LookupKind::RustDeclarationPlacements,
                            question,
                            digest,
                        } = key
                        {
                            Some((question, digest))
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>();
                assert!(
                    keys.iter().any(|(question, _)| matches!(
                        question,
                        brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion::Name { .. }
                    )),
                    "missing named placement observation for {reads:?}"
                );
                keys.into_iter()
                    .map(|(question, digest)| {
                        assert_eq!(
                            replay_lookup(
                                &base,
                                LookupKind::RustDeclarationPlacements,
                                question,
                                Default::default(),
                                &NoSummaryAnswers
                            ),
                            Some(*digest)
                        );
                        (question.clone(), *digest)
                    })
                    .collect::<Vec<_>>()
            })
            .concat();
        let body = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            fixture.root(),
            "unrelated/src/lib.rs",
        );
        body.write("pub fn body() -> u32 { 2 }\n").unwrap();
        fixture.commit("edit an unrelated crate body");
        let same_placement = base.update(&std::collections::BTreeSet::from([body]));
        crate::test_support::prepare_test_resolution(same_placement.analyzer());
        for (question, digest) in &observations {
            assert_eq!(
                replay_lookup(
                    &same_placement,
                    LookupKind::RustDeclarationPlacements,
                    question,
                    Default::default(),
                    &NoSummaryAnswers
                ),
                Some(*digest),
                "an unrelated body edit leaves placements equal"
            );
        }

        let host = brokk_bifrost_analysis::analyzer::ProjectFile::new(fixture.root(), "src/lib.rs");
        host.write("include!(\"generated.rs\");\n").unwrap();
        fixture.commit("place unchanged declaration");
        let warm = same_placement.update(&std::collections::BTreeSet::from([host]));
        assert_eq!(read(&warm, "placement_probe.Widget").0, 1);
        assert_eq!(read(&warm, "placement_probe.prior.Widget").0, 0);

        for (question, digest) in observations {
            let replayed = replay_lookup(
                &warm,
                LookupKind::RustDeclarationPlacements,
                &question,
                Default::default(),
                &NoSummaryAnswers,
            );
            assert!(
                replayed.is_some_and(|changed| changed != digest),
                "{replayed:?}"
            );
        }
    }

    #[test]
    #[hardwon("#18748: scoped PathAbsent replay rejected genuinely missing files on every rerun")]
    fn scoped_missing_path_receipt_reuses_published_unit() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use std::path::PathBuf;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .with_git()
            .file("src/lib.rs", "pub fn target() {}\n")
            .build();
        let project = FileSetProject::from_listing(
            fixture.root().to_path_buf(),
            [PathBuf::from("src/lib.rs")],
            vec![WorkspaceFileOmission {
                directory_entries: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::NotSelected,
                link_target: None,
                bounded: None,
            }],
        )
        .with_project_build(Arc::new(FilesystemProject::new(fixture.root()).unwrap()))
        .with_live_sources_subset()
        .with_listing_certified(true);
        let workspace =
            WorkspaceAnalyzer::build_scoped_persisted(Arc::new(project), AnalyzerConfig::default())
                .unwrap();
        let changed = ChangedFacts::between(&workspace, &workspace);
        assert!(changed.is_complete());
        let snapshot = workspace_snapshot(&workspace).unwrap();
        let registry = crate::test_support::registry_with_policy(
            "test:18748-scoped-absence",
            r#"(policy :id "test.18748-scoped-absence" :name "Scoped" :message "Scoped"
                :severity warning :analysis (analysis :type match
                :selector (rql (language rust (function)))))"#,
            "Scoped absence",
        );
        let policy = registry.policies().next().unwrap();
        let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
        let partition = UnitPartition::AssertFile {
            language: Language::Rust,
            rel_path: "src/lib.rs".into(),
            blob: changed.head_blob(Language::Rust, "src/lib.rs").unwrap(),
            subjects: StableDigest::sha256(b"target"),
        };
        let key = inputs.unit_key(policy, partition);
        let mut store = PersistedPolicyUnitStore::new(Arc::clone(workspace.store().unwrap()));
        store.publish(PolicyUnit::new(
            key.clone(),
            Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
            PolicyUnitProduct::AssertFile(AssertFileProduct {
                gap_sites: Default::default(),
                gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                retention: crate::units::AssertFileRetention::None,
                memory_budget_refused: false,
                findings: Vec::new(),
                unconcluded: Vec::new(),
                row_completions: Vec::new(),
                diagnostics: Vec::new(),
                work: Default::default(),
            }),
            vec![ReadKey::PathAbsent {
                language: Language::Rust,
                rel_path: "src/missing.rs".into(),
            }],
            BudgetMode::Exhaustive,
            vec![snapshot],
        ));
        assert_eq!(store.flush().unwrap(), 1);
        let store = Mutex::new(store);
        let budget = PolicyBudget::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let reusable = || {
            let context = PolicyIncrementalContext::new(
                &store,
                &workspace,
                &changed,
                WorkspaceUnitInputs::of(&workspace, None, None),
                IncrementalBaseState::Evaluated,
                UnitSnapshots::of(snapshot),
            );
            let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
            reuse.prefetch(std::slice::from_ref(&key), None).unwrap();
            reuse.published(&key)
        };
        assert!(
            matches!(reusable(), Ok(Some(_))),
            "unchanged missing path must reuse the persisted unit"
        );
        std::fs::write(
            fixture.root().join("src/missing.rs"),
            "pub fn appeared() {}\n",
        )
        .unwrap();
        match reusable() {
            Err(WidenReason::ReverseDependencyEvidenceMissing) => {}
            Ok(Some(_)) => panic!("present unselected path incorrectly reused persisted unit"),
            _ => panic!("expected absence proof refusal"),
        }
    }

    #[test]
    #[hardwon(
        "#14928: a second Rust include outside an unchanged caller invalidates its persisted native definition read"
    )]
    fn rust_native_placement_read_invalidates_a_warm_policy_unit() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion};
        use brokk_bifrost_tools::searchtools::{
            DefinitionReferenceQuery, GetDefinitionParams, get_definitions_by_location,
        };

        for (other_file, include_path) in [
            ("src/a/inside.rs", "target.rs"),
            ("src/outside.rs", "a/target.rs"),
        ] {
            let fixture = InlineTestProject::with_language(Language::Rust)
                .with_git()
                .file("Cargo.toml", "[package]\nname = \"placement_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
                .file("src/lib.rs", "pub mod a; pub mod outside;\n")
                .file("src/a/mod.rs", "include!(\"target.rs\");\npub fn pick() -> E { E::A }\npub mod inside;\n")
                .file("src/a/target.rs", "pub enum E { A }\n")
                .file("src/a/inside.rs", "")
                .file("src/outside.rs", "")
                .build();
            let build = || {
                WorkspaceAnalyzer::build_persisted(
                    Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
                    AnalyzerConfig::default(),
                )
                .unwrap()
            };
            let read = |workspace: &WorkspaceAnalyzer| {
                let analyzer = workspace.analyzer();
                let _scope = AnalyzerQueryScope::new(analyzer);
                capture_query_reads(analyzer, || {
                    get_definitions_by_location(
                        analyzer,
                        GetDefinitionParams {
                            references: vec![DefinitionReferenceQuery {
                                path: "src/a/mod.rs".into(),
                                line: Some(2),
                                column: Some(25),
                            }],
                        },
                    )
                })
            };
            let base = build();
            let (before, ledger) = read(&base);
            assert_eq!(before.results[0].status, "resolved", "{before:#?}");
            let placement = ledger
                .keys()
                .into_iter()
                .find(|key| {
                    matches!(key, ReadKey::Lookup {
                    kind: LookupKind::RustDeclarationPlacements,
                    question: LookupQuestion::File { rel_path },
                    ..
                } if &**rel_path == "src/a/target.rs")
                })
                .unwrap_or_else(|| {
                    panic!(
                        "native definition did not record its target placement: {:?}",
                        ledger.keys()
                    )
                });

            // Keep just the dependency under test, so a changed source or
            // name-index read cannot independently invalidate the stored unit.
            let registry = crate::test_support::registry_with_policy(
                "test:14928-include",
                r#"(policy :id "test.14928-include" :name "Placement" :message "Placement"
                    :severity warning :analysis (analysis :type match
                    :selector (rql (language rust (function)))))"#,
                "Rust placement",
            );
            let policy = registry.policies().next().unwrap();
            let base_inputs = WorkspaceUnitInputs::of(&base, None, None);
            let base_snapshot = workspace_snapshot(&base).unwrap();
            let unchanged = ChangedFacts::between(&base, &base);
            let partition = UnitPartition::AssertFile {
                language: Language::Rust,
                rel_path: "src/a/mod.rs".into(),
                blob: unchanged.head_blob(Language::Rust, "src/a/mod.rs").unwrap(),
                subjects: StableDigest::sha256(b"placement_probe.a.pick"),
            };
            let key = base_inputs.unit_key(policy, partition.clone());
            let mut store = PersistedPolicyUnitStore::new(Arc::clone(base.store().unwrap()));
            store.publish(PolicyUnit::new(
                key.clone(),
                Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
                PolicyUnitProduct::AssertFile(AssertFileProduct {
                    gap_sites: Default::default(),
                    gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                    retention: crate::units::AssertFileRetention::None,
                    memory_budget_refused: false,
                    findings: Vec::new(),
                    unconcluded: Vec::new(),
                    row_completions: Vec::new(),
                    diagnostics: Vec::new(),
                    work: Default::default(),
                }),
                vec![placement],
                BudgetMode::Exhaustive,
                vec![base_snapshot],
            ));
            assert_eq!(store.flush().unwrap(), 1);
            let store = Mutex::new(store);
            let budget = PolicyBudget::default();
            let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
            let check_reuse =
                |workspace: &WorkspaceAnalyzer, changed: &ChangedFacts, reusable: bool| {
                    let inputs = WorkspaceUnitInputs::of(workspace, None, None);
                    assert_eq!(key, inputs.unit_key(policy, partition.clone()));
                    let context = PolicyIncrementalContext::new(
                        &store,
                        workspace,
                        changed,
                        inputs,
                        IncrementalBaseState::Evaluated,
                        UnitSnapshots {
                            base: base_snapshot,
                            head: workspace_snapshot(workspace).unwrap(),
                        },
                    );
                    let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
                    reuse.prefetch(std::slice::from_ref(&key), None).unwrap();
                    assert_eq!(
                        reuse.published(&key).unwrap().is_some(),
                        reusable,
                        "{other_file}"
                    );
                };
            check_reuse(&base, &unchanged, true);

            std::fs::write(
                fixture.root().join(other_file),
                format!("include!(\"{include_path}\");\n"),
            )
            .unwrap();
            fixture.commit("add second include");
            let warm = base.update(&std::collections::BTreeSet::from([
                brokk_bifrost_analysis::analyzer::ProjectFile::new(
                    fixture.root().to_path_buf(),
                    other_file,
                ),
            ]));
            let changed = ChangedFacts::between(&base, &warm);
            check_reuse(&warm, &changed, false);
            let (warm_answer, _) = read(&warm);
            let (cold_answer, _) = read(&build());
            assert_eq!(warm_answer.results[0].status, cold_answer.results[0].status);
            assert_eq!(
                warm_answer.results[0].status, "incomplete",
                "{warm_answer:#?}"
            );
            assert!(warm_answer.results[0].definitions.is_empty());
            assert!(cold_answer.results[0].definitions.is_empty());
        }
    }

    #[test]
    #[hardwon(
        "#8837: pre-presence policy receipts without configuration reads reused across revisions"
    )]
    fn old_epoch_receipt_cannot_reuse_on_unchanged_base_to_head() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .with_git()
            .file("app.cs", "class App {}\n")
            .file("other.cs", "class Other {}\n")
            .build();
        let build = || {
            WorkspaceAnalyzer::build_persisted(
                Arc::new(FilesystemProject::new(fixture.root()).expect("project")),
                AnalyzerConfig::default(),
            )
            .expect("workspace")
        };
        let base = build();
        let base_snapshot = workspace_snapshot(&base).expect("base snapshot");
        let registry = crate::test_support::registry_with_policy(
            "test:8837-epoch",
            r#"(policy :id "test.8837-epoch" :name "Epoch" :message "Epoch"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language csharp (class)))))"#,
            "epoch receipt",
        );
        let policy = registry.policies().next().expect("policy");
        let old_inputs =
            WorkspaceUnitInputs::of(&base, None, None).with_previous_epoch(&base, None);
        let partition = UnitPartition::AssertFile {
            language: Language::CSharp,
            rel_path: "app.cs".into(),
            blob: ChangedFacts::between(&base, &base)
                .head_blob(Language::CSharp, "app.cs")
                .expect("unchanged blob"),
            subjects: StableDigest::sha256(b"App"),
        };
        let old_key = old_inputs.unit_key(policy, partition.clone());
        let mut persisted = PersistedPolicyUnitStore::new(Arc::clone(base.store().expect("store")));
        persisted.publish(PolicyUnit::new(
            old_key.clone(),
            Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
            PolicyUnitProduct::AssertFile(AssertFileProduct {
                gap_sites: Default::default(),
                gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                memory_budget_refused: false,
                retention: crate::units::AssertFileRetention::None,
                findings: Vec::new(),
                unconcluded: Vec::new(),
                row_completions: Vec::new(),
                diagnostics: Vec::new(),
                work: Default::default(),
            }),
            Vec::new(), // Legacy receipt has no name-index or C# configuration read.
            BudgetMode::Exhaustive,
            vec![StableDigest::sha256(b"foreign old snapshot")],
        ));
        assert_eq!(persisted.flush().expect("persist receipt"), 1);
        drop(persisted);

        std::fs::write(fixture.root().join("other.cs"), "class Other { int X; }\n")
            .expect("unrelated edit");
        fixture.commit("unrelated edit");
        let head = build();
        let changed = ChangedFacts::between(&base, &head);
        assert_eq!(
            changed.head_blob(Language::CSharp, "app.cs"),
            Some(match &partition {
                UnitPartition::AssertFile { blob, .. } => *blob,
                _ => unreachable!(),
            }),
        );
        let inputs = WorkspaceUnitInputs::of(&head, None, None);
        assert_eq!(old_inputs.configuration(), inputs.configuration());
        assert_eq!(old_inputs.models(), inputs.models());
        let current_key = inputs.unit_key(policy, partition);
        let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
            head.store().expect("store"),
        )));
        let context = PolicyIncrementalContext::new(
            &store,
            &head,
            &changed,
            inputs,
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: base_snapshot,
                head: workspace_snapshot(&head).expect("head snapshot"),
            },
        );
        let budget = PolicyBudget::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
        reuse
            .prefetch(std::slice::from_ref(&old_key), None)
            .expect("fetch old receipt");
        assert!(
            reuse
                .published(&old_key)
                .expect("verify foreign receipt")
                .is_some(),
            "without the epoch boundary, a foreign receipt with no reads verifies"
        );
        reuse
            .prefetch(std::slice::from_ref(&current_key), None)
            .expect("fetch current receipt");
        assert!(
            reuse
                .published(&current_key)
                .expect("current lookup")
                .is_none(),
            "the current epoch must exclude the old receipt before verification"
        );
    }

    #[test]
    #[hardwon("#6522: coverage joined after the result cap can displace a retained match")]
    fn late_coverage_gap_at_result_limit_matches_whole() {
        for (gap_path, gap_source) in [
            ("views/show.erb", "<%= hit() %>".to_owned()),
            ("refused.rb", format!("{} = 1\n", "x".repeat(20_000))),
        ] {
            let fixture = InlineTestProject::with_language(Language::Ruby)
                .with_git()
                .file("good.rb", "hit()\n")
                .file(gap_path, gap_source)
                .build();
            let workspace = WorkspaceAnalyzer::build_persisted(
                Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
                AnalyzerConfig::default(),
            )
            .unwrap();
            let source = "(language ruby (call :name \"hit\"))";
            let registry = crate::test_support::registry_with_policy(
                "test:late-gap",
                &format!(
                    r#"(policy :id "test.late-gap" :name "Late gap" :message "Matched" :severity warning :analysis (analysis :type match :selector (rql {source})))"#
                ),
                "policy",
            );
            let policy = registry.policies().next().unwrap();
            let changed = ChangedFacts::between(&workspace, &workspace);
            let snapshot = workspace_snapshot(&workspace).unwrap();
            let store = Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
            let context = PolicyIncrementalContext::new(
                &store,
                &workspace,
                &changed,
                WorkspaceUnitInputs::of(&workspace, None, None),
                IncrementalBaseState::Evaluated,
                UnitSnapshots {
                    base: snapshot,
                    head: snapshot,
                },
            );
            let limits = CodeQueryExecutionLimits::default();
            let budget = PolicyBudget::default();
            let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
            let files = workspace.analyzer().analyzed_files();
            let execution = UnitQueryExecution {
                analyzer: workspace.analyzer(),
                flow_state: (&flow).into(),
                workspace: Some(&workspace),
                cancellation: None,
                limits,
                memory_budget:
                    brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
                depth_opt_in: false,
                workspace_files: &files,
                subject_batch: None,
                barrier_out_at_sinks: false,
                guard_identity: None,
            };
            for limit in [2, 1] {
                let mut query = CodeQuery::from_sexp(source).unwrap();
                query.limit = limit;
                let whole = execute_code_query_unit(
                    workspace.analyzer(),
                    &flow,
                    Some(&workspace),
                    &query,
                    limits,
                    None,
                    CodeQueryExecutionScope::whole_workspace(),
                );
                let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
                let sliced = sliced_query_units(
                    policy,
                    &query,
                    &mut reuse,
                    &execution,
                    SeedPartition::seed,
                    &mut UnitAttempt::default(),
                );
                assert_eq!(whole.rows.len(), 1, "{gap_path} {limit}");
                if limit == 1 {
                    assert!(whole.gap_receipt.is_unknown());
                    assert!(matches!(sliced, Err(WidenReason::MergedLimitReached)));
                } else {
                    let mut sliced = sliced.expect("below-limit direct seed is sliceable");
                    assert_eq!(
                        whole.gap_receipt, sliced.merged.gap_receipt,
                        "{gap_path} {limit}"
                    );
                    assert!(matches!(&sliced.merged.gap_receipt,
                        brokk_bifrost_rql_api::GapReceipt::Gap(brokk_bifrost_rql_api::GapAttribution::FilesWithCauses { causes, .. })
                        if causes.contains(brokk_bifrost_rql_api::structural::results::GapCause::Unclassified)));
                    assert!(
                        whole.gap_receipt.file_paths().is_some_and(|paths| paths
                            .paths()
                            .iter()
                            .any(|path| path.as_str() == gap_path)),
                        "{whole:?}"
                    );
                    sliced.merged.apply_result_limit(1);
                    assert!(sliced.merged.gap_receipt.is_unknown());
                }
            }
        }
    }

    #[test]
    #[hardwon("#15246: a refused exclusion file discarded another file's certified policy unit")]
    fn sliced_except_keeps_clean_file_when_another_source_is_refused() {
        assert_sliced_except_keeps_clean_file(
            Language::Rust,
            "good.rs",
            "fn keep() {}\n",
            "refused.rs",
            &format!("fn skip() {{ let {} = 0; }}\n", "x".repeat(20_000)),
            r#"(except (language rust (function :name "keep"))
                       (language rust (function :name "skip")))"#,
            brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::SourceAdmissionRefused,
            1,
        );
    }

    #[test]
    #[hardwon("#15246: each local exclusion in a left-associative chain owns its refusal")]
    fn sliced_except_nested_left_spine_matches_whole() {
        assert_sliced_except_keeps_clean_file(
            Language::Python,
            "good.py",
            "class Keep: pass\n",
            "refused.py",
            &format!("class Skip1:\n    {} = 0\n", "x".repeat(20_000)),
            r#"(except (except (language python (class :name "Keep"))
                               (language python (class :name "Skip1")))
                       (language python (class :name "Skip2")))"#,
            brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::SourceAdmissionRefused,
            1,
        );
    }

    #[test]
    #[hardwon("#15246: file-of preserves the native file of recovered structural seed rows")]
    fn sliced_except_file_of_recovered_syntax_matches_whole() {
        assert_sliced_except_keeps_clean_file(
            Language::Rust,
            "good.rs",
            "fn keep() {}\n",
            "broken.rs",
            "fn skip( {\n",
            r#"(except (file-of (language rust (function :name "keep")))
                       (file-of (language rust (function :name "skip"))))"#,
            brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
            2,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn assert_sliced_except_keeps_clean_file(
        language: Language,
        good_path: &str,
        good_source: &str,
        gap_path: &str,
        gap_source: &str,
        source: &str,
        gap_code: brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode,
        expected_units: u64,
    ) {
        let fixture = InlineTestProject::with_language(language)
            .with_git()
            .file(good_path, good_source)
            .file(gap_path, gap_source)
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let registry = crate::test_support::registry_with_policy(
            "test:except-gap",
            &format!(
                r#"(policy :id "test.except-gap" :name "Except gap" :message "Matched" :severity warning
                    :analysis (analysis :type match :selector (rql {source})))"#,
            ),
            "policy",
        );
        let policy = registry.policies().next().unwrap();
        let query = CodeQuery::from_sexp(source).unwrap();
        let changed = ChangedFacts::between(&workspace, &workspace);
        let snapshot = workspace_snapshot(&workspace).unwrap();
        let store = Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
        let context = PolicyIncrementalContext::new(
            &store,
            &workspace,
            &changed,
            WorkspaceUnitInputs::of(&workspace, None, None),
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: snapshot,
                head: snapshot,
            },
        );
        let limits = CodeQueryExecutionLimits::default();
        let whole = brokk_bifrost_rql::structural::search::execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            limits,
            None,
        );
        assert_eq!(whole.evidence.len(), 1, "{whole:#?}");
        assert_eq!(
            whole.evidence[0].file.rel_path(),
            std::path::Path::new(good_path)
        );
        let budget = PolicyBudget::builder()
            .with_query_limits(limits)
            .unwrap()
            .build()
            .unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let files = workspace.analyzer().analyzed_files();
        let execution = UnitQueryExecution {
            analyzer: workspace.analyzer(),
            flow_state: (&flow).into(),
            workspace: Some(&workspace),
            cancellation: None,
            limits,
            memory_budget:
                brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
            depth_opt_in: false,
            workspace_files: &files,
            subject_batch: None,
            barrier_out_at_sinks: false,
            guard_identity: None,
        };
        let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
        let mut attempt = UnitAttempt::default();
        let sliced = sliced_query_units(
            policy,
            &query,
            &mut reuse,
            &execution,
            SeedPartition::seed,
            &mut attempt,
        )
        .expect("file-local Except is sliceable");
        assert_eq!(attempt.total, expected_units, "{attempt:?}");
        assert_eq!(
            sliced.merged.items.len(),
            1,
            "{:?}",
            sliced.merged.diagnostics
        );
        assert_eq!(sliced.merged.evidence.len(), 1);
        assert_eq!(sliced.merged.evidence[0].rel_path.as_ref(), good_path);
        assert!(
            sliced
                .merged
                .diagnostics
                .iter()
                .any(|gap| { gap.code == gap_code && gap.message.contains(gap_path) })
        );
    }

    #[test]
    #[hardwon("#15246: a new refusal cannot filter all branches of a cached union")]
    fn sliced_except_mixed_union_widens_before_touching_warm_units() {
        let source = r#"(union
            (except (where "good.rs" (language rust (function :name "keep")))
                    (where "other.rs" (language rust (function :name "skip"))))
            (where "good.rs" (language rust (function :name "sibling"))))"#;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .with_git()
            .file("good.rs", "fn keep() {}\nfn sibling() {}\n")
            .file("other.rs", "fn skip() {}\n")
            .build();
        let build = || {
            WorkspaceAnalyzer::build_persisted(
                Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
                AnalyzerConfig::default(),
            )
            .unwrap()
        };
        let base = build();
        let registry = crate::test_support::registry_with_policy(
            "test:mixed-except-gap",
            &format!(
                r#"(policy :id "test.mixed-except-gap" :name "Except gap" :message "Matched" :severity warning
                    :analysis (analysis :type match :selector (rql {source})))"#
            ),
            "policy",
        );
        let policy = registry.policies().next().unwrap();
        let query = CodeQuery::from_sexp(source).unwrap();
        let base_snapshot = workspace_snapshot(&base).unwrap();
        let store = Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
        let limits = CodeQueryExecutionLimits::default();
        let budget = PolicyBudget::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let run = |workspace: &WorkspaceAnalyzer,
                   context: &PolicyIncrementalContext<'_>,
                   attempt: &mut UnitAttempt| {
            let files = workspace.analyzer().analyzed_files();
            let execution = UnitQueryExecution {
                analyzer: workspace.analyzer(),
                flow_state: (&flow).into(),
                workspace: Some(workspace),
                cancellation: None,
                limits,
                memory_budget:
                    brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
                depth_opt_in: false,
                workspace_files: &files,
                subject_batch: None,
                barrier_out_at_sinks: false,
                guard_identity: None,
            };
            let mut reuse = UnitReuse::new(policy, context, &budget, &flow);
            let result = sliced_query_units(
                policy,
                &query,
                &mut reuse,
                &execution,
                SeedPartition::seed,
                attempt,
            );
            (result, reuse.take_staged())
        };
        let base_changed = ChangedFacts::between(&base, &base);
        let base_context = PolicyIncrementalContext::new(
            &store,
            &base,
            &base_changed,
            WorkspaceUnitInputs::of(&base, None, None),
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: base_snapshot,
                head: base_snapshot,
            },
        );
        let (cold, staged) = run(&base, &base_context, &mut UnitAttempt::default());
        let cold = cold.expect("complete mixed set is sliceable");
        assert_eq!(cold.merged.evidence.len(), 2);
        assert!(cold.keys.iter().any(|key| staged.get(key).is_some()));
        base_context.commit_units(policy.definition().metadata.id.clone(), staged, cold.keys);

        let mut warm_attempt = UnitAttempt::default();
        let (warm, _) = run(&base, &base_context, &mut warm_attempt);
        assert_eq!(warm.unwrap().merged.evidence.len(), 2);
        assert!(warm_attempt.reused > 0, "{warm_attempt:?}");

        std::fs::write(
            fixture.root().join("other.rs"),
            format!("fn skip() {{ let {} = 0; }}\n", "x".repeat(20_000)),
        )
        .unwrap();
        fixture.commit("refuse exclusion source");
        let head = build();
        let head_changed = ChangedFacts::between(&base, &head);
        let head_context = PolicyIncrementalContext::new(
            &store,
            &head,
            &head_changed,
            WorkspaceUnitInputs::of(&head, None, None),
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: base_snapshot,
                head: workspace_snapshot(&head).unwrap(),
            },
        );
        let mut refused = UnitAttempt::default();
        let (widened, _) = run(&head, &head_context, &mut refused);
        assert!(matches!(widened, Err(WidenReason::PlanCrossesSeeds)));
        assert_eq!(refused.total, 0, "{refused:?}");
        assert_eq!(refused.reused, 0, "{refused:?}");
        let whole = brokk_bifrost_rql::structural::search::execute_code_query_detailed(
            head.analyzer(),
            &query,
            limits,
            None,
        );
        assert_eq!(whole.evidence.len(), 2, "{whole:#?}");
        assert!(whole.result.diagnostics.iter().any(|gap| {
            gap.code() == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::SourceAdmissionRefused
        }));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15246: sliced and whole Except refusal withholding must agree on literal-backslash Unix paths"
    )]
    fn sliced_except_withholds_nonportable_unix_backslash_path_like_whole_execution() {
        #[derive(Clone, Copy)]
        enum CaseShape {
            Direct,
            Nested,
            SuffixFilter,
        }
        for (matching_file, sibling_file, expect_kept, shape, expect_widen) in [
            // #20816 refuses the non-exact Unix path as selected path evidence,
            // so changed facts are incomplete and sliced execution widens before
            // the nonportable-workspace guard.
            ("src\\keep.rs", None, false, CaseShape::Direct, true),
            (
                "src/keep.rs",
                Some("other\\unrelated.rs"),
                true,
                CaseShape::Direct,
                true,
            ),
            (
                "src/keep.rs",
                Some("src\\keep.rs"),
                true,
                CaseShape::Direct,
                false,
            ),
            // #20816 refuses this native row as path evidence inside the nested
            // difference too, so slicing widens; the healthy file's row survives.
            ("src\\keep.rs", None, true, CaseShape::Nested, true),
            // The refused native sibling never enters the analyzed row set, so
            // the healthy row survives the suffix; slicing still widens.
            (
                "src/keep.rs",
                Some("other\\drop.rs"),
                true,
                CaseShape::SuffixFilter,
                true,
            ),
        ] {
            let mut fixture = InlineTestProject::with_language(Language::Rust)
                .with_git()
                .file(matching_file, "fn keep() {}\n")
                .file(
                    "refused.rs",
                    format!("fn skip() {{ let {} = 0; }}\n", "x".repeat(20_000)),
                );
            if matches!(shape, CaseShape::Nested) {
                fixture = fixture.file("good.rs", "fn keep() {}\n");
            }
            if let Some(sibling @ ("other\\unrelated.rs" | "other\\drop.rs")) = sibling_file {
                let body = if sibling == "other\\drop.rs" {
                    "fn drop() {}\n"
                } else {
                    "fn unrelated() {}\n"
                };
                fixture = fixture.file(sibling, body);
            }
            let fixture = fixture.build();
            let workspace = WorkspaceAnalyzer::build_persisted(
                Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
                AnalyzerConfig::default(),
            )
            .unwrap();
            // The persisted analyzer currently requires unique rendered paths.
            // Mount the empty sibling after indexing the analyzed snapshot.
            if let Some("src\\keep.rs") = sibling_file {
                std::fs::write(fixture.root().join("src\\keep.rs"), "").unwrap();
            }
            let difference = r#"(except (language rust (function :name "keep"))
                                       (language rust (function :name "skip")))"#;
            let source = match shape {
                CaseShape::Direct => difference.to_owned(),
                CaseShape::Nested => format!(
                    r#"(except {difference}
                                  (where "src/keep.rs" (language rust (function :name "keep"))))"#
                ),
                CaseShape::SuffixFilter => r#"(filter :where ((name eq "keep"))
                    (except (language rust (function))
                            (language rust (function :name "skip"))))"#
                    .to_owned(),
            };
            let registry = crate::test_support::registry_with_policy(
                "test:except-backslash-gap",
                &format!(
                    r#"(policy :id "test.except-backslash-gap" :name "Except gap" :message "Matched" :severity warning
                        :analysis (analysis :type match :selector (rql {source})))"#
                ),
                "policy",
            );
            let policy = registry.policies().next().unwrap();
            let query = CodeQuery::from_sexp(&source).unwrap();
            let limits = CodeQueryExecutionLimits::default();
            let whole = brokk_bifrost_rql::structural::search::execute_code_query_detailed(
                workspace.analyzer(),
                &query,
                limits,
                None,
            );
            let expected_len = usize::from(expect_kept);
            assert_eq!(
                whole.evidence.len(),
                expected_len,
                "matching={matching_file} sibling={sibling_file:?}: {whole:#?}"
            );

            if sibling_file == Some("src\\keep.rs") {
                let portable =
                    brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowEvidence::project(
                        &whole.evidence[0],
                    );
                let mut native = whole.evidence[0].clone();
                native.file = ProjectFile::new(fixture.root(), "src\\keep.rs");
                let native =
                    brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowEvidence::project(
                        &native,
                    );
                assert_eq!(native.rel_path, portable.rel_path);
                assert!(native.nonportable_native_path);
                assert!(!portable.nonportable_native_path);
                assert_eq!(
                    serde_json::to_value(&native).unwrap()["nonportable_native_path"],
                    true
                );
                assert!(
                    serde_json::to_value(&portable)
                        .unwrap()
                        .get("nonportable_native_path")
                        .is_none()
                );
            }

            let changed = ChangedFacts::between(&workspace, &workspace);
            let snapshot = workspace_snapshot(&workspace).unwrap();
            let store = Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
            let context = PolicyIncrementalContext::new(
                &store,
                &workspace,
                &changed,
                WorkspaceUnitInputs::of(&workspace, None, None),
                IncrementalBaseState::Evaluated,
                UnitSnapshots {
                    base: snapshot,
                    head: snapshot,
                },
            );
            let budget = PolicyBudget::builder()
                .with_query_limits(limits)
                .unwrap()
                .build()
                .unwrap();
            let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
            let mut files = workspace.analyzer().analyzed_files();
            if expect_widen {
                let native_path = sibling_file.unwrap_or(matching_file);
                let native = ProjectFile::new(fixture.root(), native_path);
                if !files.contains(&native) {
                    files.push(native);
                }
            }
            let execution = UnitQueryExecution {
                analyzer: workspace.analyzer(),
                flow_state: (&flow).into(),
                workspace: Some(&workspace),
                cancellation: None,
                limits,
                memory_budget:
                    brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
                depth_opt_in: false,
                workspace_files: &files,
                subject_batch: None,
                barrier_out_at_sinks: false,
                guard_identity: None,
            };
            let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
            let mut attempt = UnitAttempt::default();
            let sliced = sliced_query_units(
                policy,
                &query,
                &mut reuse,
                &execution,
                SeedPartition::seed,
                &mut attempt,
            );
            if expect_widen {
                assert!(
                    matches!(
                        sliced,
                        Err(WidenReason::PlanCrossesSeeds
                            | WidenReason::ReverseDependencyEvidenceMissing)
                    ),
                    "matching={matching_file} sibling={sibling_file:?}"
                );
                assert_eq!(attempt.total, 0);
                continue;
            }
            let sliced = sliced.expect("file-local Except is sliceable");
            assert_eq!(
                sliced.merged.items.len(),
                expected_len,
                "matching={matching_file} sibling={sibling_file:?}: {:?}",
                sliced.merged.items
            );
            assert_eq!(
                sliced.merged.evidence.len(),
                expected_len,
                "matching={matching_file} sibling={sibling_file:?}: {:?}",
                sliced.merged.evidence
            );
        }
    }

    #[test]
    #[hardwon(
        "2fd06a51df9c: budget-skipped seed units incorrectly certified a negative depth frontier"
    )]
    fn depth_units_stop_after_a_complete_seed_without_certifying_absence() {
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .with_git()
            .file("a.ts", "export function a() {}\nexport function aa() {}\n")
            .file("b.ts", "export function b() {}\n")
            .file("c.ts", "export function c() {}\n")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let registry = crate::test_support::registry_with_policy(
            "test:budget-units",
            r#"(policy
            :id "test.budget-units" :name "Budget units" :message "Matched" :severity warning
            :analysis (analysis :type match :completion (inconclusive-on [depth_bound_reached]) :selector (rql (callers :depth 1 (enclosing-decl (language typescript (function :name "missing")))))))"#,
            "policy",
        );
        let policy = registry.policies().next().unwrap();
        let changed = ChangedFacts::between(&workspace, &workspace);
        assert!(changed.is_complete());
        let snapshot = workspace_snapshot(&workspace).unwrap();
        let store = Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
        let context = PolicyIncrementalContext::new(
            &store,
            &workspace,
            &changed,
            WorkspaceUnitInputs::of(&workspace, None, None),
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: snapshot,
                head: snapshot,
            },
        );
        let limits = CodeQueryExecutionLimits {
            max_scanned_files: 1,
            ..Default::default()
        };
        let budget = PolicyBudget::builder()
            .with_query_limits(limits)
            .unwrap()
            .build()
            .unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let query = CodeQuery::from_sexp(
            r#"(callers :depth 1 (enclosing-decl (language typescript (function :name "missing"))))"#,
        )
        .unwrap();
        let files = workspace.analyzer().analyzed_files();
        let first = execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            CodeQueryExecutionScope::for_seed_files(&files[..1], &files)
                .with_depth_bound_status(true),
        );
        assert!(!first.truncated);
        assert_eq!(
            first.depth_bound_status,
            Some(brokk_bifrost_rql_api::structural::results::DepthBoundStatus::NotReached)
        );
        let execution = UnitQueryExecution {
            memory_budget:
                brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
            analyzer: workspace.analyzer(),
            flow_state: (&flow).into(),
            workspace: Some(&workspace),
            cancellation: None,
            limits,
            depth_opt_in: true,
            barrier_out_at_sinks: false,
            workspace_files: &files,
            subject_batch: None,
            guard_identity: None,
        };
        let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
        let mut attempt = UnitAttempt::default();
        let sliced = sliced_query_units(
            policy,
            &query,
            &mut reuse,
            &execution,
            SeedPartition::seed,
            &mut attempt,
        )
        .expect("budget exhaustion must not widen");
        assert_eq!(attempt.recomputed, 1);
        assert_eq!(attempt.total, 3);
        assert_eq!(
            sliced.merged.depth_bound_status,
            Some(brokk_bifrost_rql_api::structural::results::DepthBoundStatus::Unknown)
        );
        assert!(sliced.merged.truncated);
        assert_ne!(
            sliced.merged.completion(),
            brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
        );
        assert!(
            sliced
                .merged
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code
                    == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && diagnostic.message.contains("skipped 2 units"))
        );
        let staged = reuse.take_staged();
        for (index, key) in sliced.keys.into_iter().enumerate() {
            assert_eq!(
                staged.get(&key).is_some(),
                index == 0,
                "only the completed first unit may be published"
            );
        }
    }

    #[test]
    #[hardwon(
        "#8287: physical budget walls widened sliced policies instead of reporting partial rows"
    )]
    fn sliced_units_stop_at_the_request_budget_without_publishing_partial_units() {
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .with_git()
            .file("a.ts", "export function a() {}\nexport function aa() {}\n")
            .file("b.ts", "export function b() {}\n")
            .file("c.ts", "export function c() {}\n")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let registry = crate::test_support::registry_with_policy(
            "test:budget-units",
            r#"(policy
            :id "test.budget-units" :name "Budget units" :message "Matched" :severity warning
            :analysis (analysis :type match :selector (rql (language typescript (function)))))"#,
            "policy",
        );
        let policy = registry.policies().next().unwrap();
        let changed = ChangedFacts::between(&workspace, &workspace);
        assert!(changed.is_complete());
        let snapshot = workspace_snapshot(&workspace).unwrap();
        let store = Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
        let context = PolicyIncrementalContext::new(
            &store,
            &workspace,
            &changed,
            WorkspaceUnitInputs::of(&workspace, None, None),
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: snapshot,
                head: snapshot,
            },
        );
        let limits = CodeQueryExecutionLimits {
            max_scanned_files: 1,
            ..Default::default()
        };
        let budget = PolicyBudget::builder()
            .with_query_limits(limits)
            .unwrap()
            .build()
            .unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let query = CodeQuery::from_json(&serde_json::json!({
            "languages": ["typescript"], "match": {"kind": "function"}, "limit": 1,
        }))
        .unwrap();
        let files = workspace.analyzer().analyzed_files();
        let execution = UnitQueryExecution {
            memory_budget:
                brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
            analyzer: workspace.analyzer(),
            flow_state: (&flow).into(),
            workspace: Some(&workspace),
            cancellation: None,
            limits,
            depth_opt_in: false,
            barrier_out_at_sinks: false,
            workspace_files: &files,
            subject_batch: None,
            guard_identity: None,
        };
        let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
        let mut attempt = UnitAttempt::default();
        let sliced = sliced_query_units(
            policy,
            &query,
            &mut reuse,
            &execution,
            SeedPartition::seed,
            &mut attempt,
        )
        .expect("budget exhaustion must not widen");
        assert_eq!(attempt.recomputed, 1);
        assert_eq!(attempt.total, 3);
        assert_eq!(sliced.merged.items.len(), 1);
        assert!(sliced.merged.truncated);
        assert_ne!(
            sliced.merged.completion(),
            brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
        );
        assert!(
            sliced
                .merged
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code
                    == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && diagnostic.message.contains("skipped 2 units"))
        );
        let staged = reuse.take_staged();
        for key in sliced.keys {
            assert!(
                staged.get(&key).is_none(),
                "truncated and skipped units must not be published"
            );
        }
    }

    #[test]
    #[hardwon(
        "#2445: unit verification could not answer FieldSlots reads, so such units never reused"
    )]
    fn field_slot_unit_reuses_across_commits_and_recomputes_after_first_write() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("app.py", "class Client:\n    pass\n")
            .file("other.py", "def other():\n    return 1\n")
            .file(
                "writer.py",
                "from app import Client\n\ndef write(client: Client):\n    pass\n",
            )
            .file(
                "policy.rqlp",
                r#"(policy
              :schema-version 1 :id "test.field-slot-unit" :name "Field-slot unit"
              :message "No reads" :severity warning
              :analysis (analysis :type assertion
                :subject (rql :schema-version 1 (function :capture "at"))
                :asserts [(assert :id no-reads :at "at" :role value_reference :expect none)]))"#,
            )
            .build();
        let build = || {
            WorkspaceAnalyzer::build_persisted(
                Arc::new(FilesystemProject::new(fixture.root()).expect("project")),
                AnalyzerConfig::default(),
            )
            .expect("persisted workspace")
        };
        let base = build();
        let catalogs = Arc::new(TaintCatalogRegistry::new_without_workspace(
            CatalogRegistryLimits::default(),
        ));
        let mut registry = PolicyRegistry::new_for_workspace(
            fixture.root().to_path_buf(),
            catalogs,
            PolicyRegistryLimits::default(),
        )
        .expect("registry");
        let policy = registry
            .load_policy_path("policy.rqlp")
            .expect("policy")
            .clone();
        let second_source = std::fs::read_to_string(fixture.root().join("policy.rqlp"))
            .unwrap()
            .replace("test.field-slot-unit", "test.second-field-slot-unit");
        let second_policy = registry
            .register_policy_bytes_with_analyzer(
                crate::source::PolicySourceIdentity::new("second.rqlp"),
                second_source.as_bytes(),
                base.analyzer(),
            )
            .expect("second policy")
            .clone();
        let budget = PolicyBudget::default();
        let class = ClassIdentity::Workspace(
            base.analyzer()
                .get_definitions("app.Client")
                .into_iter()
                .next()
                .expect("Client"),
        );
        let subjects = [
            FactSubject::Class {
                class: field_slot_class_identity(&class),
            },
            FactSubject::Whole,
        ];
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let answers = HeadFieldSlotAnswers::new(&base, &flow, &budget.query_limits());
        let index = answers
            .acquire(Language::Python)
            .expect("complete base field slots");
        let before = [
            index.class_content(field_slot_class_identity(&class)),
            index.digest(),
        ];
        // Exercise the recorder -> persisted unit -> head verifier boundary.
        // Query build reads are subsumed by these exact Class/Whole receipts,
        // as in the RQL producer; no dispatch question obscures verification.
        let (product, reads, _) = recompute_unit(
            base.analyzer(),
            None,
            || "policy=test partition=test".to_owned(),
            || {
                for (subject, answer) in subjects.iter().zip(before) {
                    record_workspace_authority_read(
                        base.analyzer(),
                        WorkspaceFactFamily::FieldSlots,
                        AuthorityInputs::Fact {
                            language: Language::Python,
                            subject: subject.clone(),
                            answer,
                        },
                    );
                }
                PolicyUnitProduct::AssertFile(AssertFileProduct {
                    gap_sites: Default::default(),
                    gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                    memory_budget_refused: false,
                    retention: crate::units::AssertFileRetention::None,
                    findings: Vec::new(),
                    unconcluded: Vec::new(),
                    row_completions: Vec::new(),
                    diagnostics: Vec::new(),
                    work: Default::default(),
                })
            },
        );
        let reads = reads.expect("bounded unit receipt");
        assert_eq!(
            reads.len(),
            2,
            "both FieldSlots reads must really be recorded: {reads:?}"
        );
        let unchanged = ChangedFacts::between(&base, &base);
        let key = WorkspaceUnitInputs::of(&base, None, None).unit_key(
            &policy,
            UnitPartition::AssertFile {
                language: Language::Python,
                rel_path: "app.py".into(),
                blob: unchanged
                    .head_blob(Language::Python, "app.py")
                    .expect("app blob"),
                subjects: StableDigest::sha256(b"Client"),
            },
        );
        let base_snapshot = workspace_snapshot(&base).expect("base snapshot");
        let mut store = PersistedPolicyUnitStore::new(Arc::clone(base.store().expect("store")));
        store.publish(PolicyUnit::new(
            key.clone(),
            Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
            product,
            reads,
            BudgetMode::Exhaustive,
            vec![base_snapshot],
        ));
        assert_eq!(store.flush().expect("persist unit"), 1);
        drop(store);

        std::fs::write(
            fixture.root().join("other.py"),
            "def other():\n    return 2\n",
        )
        .expect("unrelated edit");
        fixture.commit("unrelated second commit");
        let head = build();
        let changed = ChangedFacts::between(&base, &head);
        let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
            head.store().expect("head store"),
        )));
        let context = PolicyIncrementalContext::new(
            &store,
            &head,
            &changed,
            WorkspaceUnitInputs::of(&head, None, None),
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: base_snapshot,
                head: workspace_snapshot(&head).expect("head snapshot"),
            },
        );
        let mut reuse = UnitReuse::new(&policy, &context, &budget, &flow);
        reuse
            .prefetch(std::slice::from_ref(&key), None)
            .expect("load unit");
        assert!(
            reuse
                .published(&key)
                .expect("verify unchanged receipts")
                .is_some(),
            "the persisted policy unit must reuse after an unrelated commit"
        );
        for (subject, expected) in subjects.iter().zip(before) {
            assert_eq!(
                reuse.answers.workspace_fact(
                    WorkspaceFactFamily::FieldSlots,
                    Language::Python,
                    subject
                ),
                Some(expected)
            );
        }
        let second_reuse = UnitReuse::new(&second_policy, &context, &budget, &flow);
        for (subject, expected) in subjects.iter().zip(before) {
            assert_eq!(
                second_reuse.answers.workspace_fact(
                    WorkspaceFactFamily::FieldSlots,
                    Language::Python,
                    subject
                ),
                Some(expected),
                "second policy verifies the same FieldSlots receipts"
            );
        }

        let first_index = reuse
            .answers
            .acquire(Language::Python)
            .expect("first policy snapshot");
        let second_index = second_reuse
            .answers
            .acquire(Language::Python)
            .expect("second policy snapshot");
        assert!(
            Arc::ptr_eq(&first_index, &second_index),
            "two policies must use the same head cache, including nonpersistable products"
        );
        assert_eq!(
            reuse.answers.builds.get() + second_reuse.answers.builds.get(),
            1,
            "one head field-slot build across policies"
        );
        let evaluation_cache =
            brokk_bifrost_rql_api::structural::search::root_allotment::CodeQueryRootAllotment::from_execution_limits(
                &budget.query_limits(),
            )
            .summary_state(&head, &flow.type_flow_summaries())
            .field_slot_indexes();
        let provider =
            WorkspaceIcfgProvider::with_semantic_model_input(&head, reuse.answers.models.clone());
        let evaluation = FieldSlotIndex::acquire(
            &head,
            type_flow_adapter(Language::Python).unwrap(),
            provider.behavior_identity(),
            reuse.answers.models.clone(),
            &evaluation_cache,
            flow.value_flow_cache(),
            &mut reuse.answers.allotment.semantic_budget(),
            &CancellationToken::default(),
        )
        .expect("evaluation snapshot");
        assert_eq!(
            evaluation.kind,
            brokk_bifrost_flow::type_flow::FieldSlotIndexAcquisitionKind::MemoryHit
        );
        assert!(Arc::ptr_eq(&first_index, &evaluation.index));
        drop(second_reuse);
        drop(reuse);
        drop(context);

        std::fs::write(
            fixture.root().join("writer.py"),
            "from app import Client\n\ndef write(client: Client):\n    client.extra = 1\n",
        )
        .expect("first write in unimported file");
        fixture.commit("first class field write");
        let edited = build();
        let changed = ChangedFacts::between(&head, &edited);
        let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
            edited.store().expect("edited store"),
        )));
        let context = PolicyIncrementalContext::new(
            &store,
            &edited,
            &changed,
            WorkspaceUnitInputs::of(&edited, None, None),
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: workspace_snapshot(&head).expect("previous snapshot"),
                head: workspace_snapshot(&edited).expect("edited snapshot"),
            },
        );
        let mut reuse = UnitReuse::new(&policy, &context, &budget, &flow);
        reuse
            .prefetch(std::slice::from_ref(&key), None)
            .expect("load edited unit");
        assert!(
            reuse
                .published(&key)
                .expect("verify edited receipts")
                .is_none(),
            "the unchanged consumer must recompute after a first write elsewhere"
        );
        for (subject, old) in subjects.iter().zip(before) {
            let answer = reuse
                .answers
                .workspace_fact(WorkspaceFactFamily::FieldSlots, Language::Python, subject)
                .expect("complete edited snapshot");
            assert_ne!(
                answer, old,
                "both Class and Whole answers must see the new store"
            );
        }
    }

    #[test]
    fn discovery_replays_do_not_exhaust_scan_budget() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{
            FactSubject, LookupKind, LookupQuestion, WorkspaceFactFamily,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::collections::BTreeSet;

        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .with_git()
            .file("shared.ts", "export function helper() {}\n")
            .file(
                "a.ts",
                "import { helper } from './shared';\nexport function a() { helper(); }\n",
            )
            .file(
                "b.ts",
                "import { helper } from './shared';\nexport function b() { helper(); }\n",
            )
            .file(
                "c.ts",
                "import { helper } from './shared';\nexport function c() { helper(); }\n",
            )
            .file("other.ts", "export const other = 1;\n")
            .build();
        let languages = BTreeSet::from([Language::TypeScript]);
        let base = WorkspaceAnalyzer::build_persisted_for_languages(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
            &languages,
        )
        .unwrap();
        let base_snapshot = workspace_snapshot(&base).unwrap();
        let base_changed = ChangedFacts::between(&base, &base);
        let base_inputs = WorkspaceUnitInputs::of(&base, None, None);
        let registry = crate::test_support::registry_with_policy(
            "test:discovery-replay-budget",
            r#"(policy :id "test.discovery-replay-budget" :name "Discovery replay budget" :message "Call"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language typescript (function)))))"#,
            "replay budget",
        );
        let policy = registry.policies().next().unwrap();
        let mut persisted = PersistedPolicyUnitStore::new(Arc::clone(base.store().unwrap()));
        let mut unit_keys = Vec::new();
        for (rel_path, fn_name) in [("a.ts", "a"), ("b.ts", "b"), ("c.ts", "c")] {
            let (language, family) = match rel_path {
                "a.ts" => (
                    Language::Python,
                    WorkspaceFactFamily::UnitDependencyDiscoveryEvidence,
                ),
                "b.ts" => (
                    Language::Java,
                    WorkspaceFactFamily::UnitDependencyDiscoveryEvidence,
                ),
                _ => (
                    Language::Rust,
                    WorkspaceFactFamily::DependencyDiscoveryEvidence,
                ),
            };
            let discovery_read = ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question: LookupQuestion::WorkspaceFact {
                    family,
                    language,
                    subject: FactSubject::Whole,
                },
                digest:
                    brokk_bifrost_analysis::analyzer::semantic_model::dependency_boundary_digest(
                        None,
                    ),
            };
            let key = base_inputs.unit_key(
                policy,
                UnitPartition::AssertFile {
                    language: Language::TypeScript,
                    rel_path: rel_path.into(),
                    blob: base_changed
                        .head_blob(Language::TypeScript, rel_path)
                        .unwrap(),
                    subjects: StableDigest::sha256(fn_name.as_bytes()),
                },
            );
            persisted.publish(PolicyUnit::new(
                key.clone(),
                Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
                PolicyUnitProduct::AssertFile(AssertFileProduct {
                    gap_sites: Default::default(),
                    gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                    memory_budget_refused: false,
                    retention: crate::units::AssertFileRetention::None,
                    findings: Vec::new(),
                    unconcluded: Vec::new(),
                    row_completions: Vec::new(),
                    diagnostics: Vec::new(),
                    work: Default::default(),
                }),
                vec![discovery_read],
                BudgetMode::Exhaustive,
                vec![base_snapshot],
            ));
            unit_keys.push(key);
        }
        assert_eq!(persisted.flush().unwrap(), 3);
        drop(persisted);

        std::fs::write(fixture.root().join("other.ts"), "export const other = 2;\n").unwrap();
        fixture.commit("edit other.ts");

        let query_limits = CodeQueryExecutionLimits {
            max_scanned_files: 2,
            ..Default::default()
        };
        let policy_budget = PolicyBudget::builder()
            .with_query_limits(query_limits)
            .unwrap()
            .build()
            .unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

        let retention = RetentionBudget::for_test_capacity(64 << 20);
        let head = WorkspaceAnalyzer::build_persisted_for_languages_with_budget(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
            &languages,
            &retention,
        )
        .unwrap();
        let changed = ChangedFacts::between(&base, &head);
        let inputs = WorkspaceUnitInputs::of(&head, None, None);
        let head_snapshot = workspace_snapshot(&head).unwrap();
        let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
            head.store().unwrap(),
        )));
        let context = PolicyIncrementalContext::new(
            &store,
            &head,
            &changed,
            inputs,
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: base_snapshot,
                head: head_snapshot,
            },
        );
        let mut reuse = UnitReuse::new(policy, &context, &policy_budget, &flow);
        reuse.prefetch(&unit_keys, None).unwrap();
        for key in &unit_keys {
            assert!(
                reuse
                    .published(key)
                    .expect("discovery replay must fit the scan budget")
                    .is_some()
            );
        }
        assert_eq!(reuse.memo.charged_replays(), 0);
        assert_eq!(reuse.memo.lookups_replayed(), 3);
    }

    #[test]
    #[hardwon(
        "#12820: lookup replay budget counted cache residency, so eviction let verification exceed max_scanned_files"
    )]
    fn outgoing_replay_budget_guard_counts_replays_when_region_evicts_or_refuses() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion};
        use brokk_bifrost_analysis::analyzer::{
            QueryScope, capture_query_reads, usages::call_relations::CallRelationService,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::collections::BTreeSet;

        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .with_git()
            .file("shared.ts", "export function helper() {}\n")
            .file(
                "a.ts",
                "import { helper } from './shared';\nexport function a() { helper(); }\n",
            )
            .file(
                "b.ts",
                "import { helper } from './shared';\nexport function b() { helper(); }\n",
            )
            .file(
                "c.ts",
                "import { helper } from './shared';\nexport function c() { helper(); }\n",
            )
            .file("other.ts", "export const other = 1;\n")
            .build();
        let languages = BTreeSet::from([Language::TypeScript]);
        let base = WorkspaceAnalyzer::build_persisted_for_languages(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
            &languages,
        )
        .unwrap();
        let base_snapshot = workspace_snapshot(&base).unwrap();
        let base_changed = ChangedFacts::between(&base, &base);
        let base_inputs = WorkspaceUnitInputs::of(&base, None, None);
        let registry = crate::test_support::registry_with_policy(
            "test:12820-replay-budget",
            r#"(policy :id "test.12820-replay-budget" :name "Replay budget" :message "Call"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language typescript (function)))))"#,
            "replay budget",
        );
        let policy = registry.policies().next().unwrap();
        let replay_limits = LookupReplayLimits::default();
        let mut persisted = PersistedPolicyUnitStore::new(Arc::clone(base.store().unwrap()));
        let mut unit_keys = Vec::new();
        for (rel_path, fn_name) in [("a.ts", "a"), ("b.ts", "b"), ("c.ts", "c")] {
            let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(fixture.root(), rel_path);
            let caller = base
                .analyzer()
                .get_declarations(&file)
                .into_iter()
                .find(|unit| unit.identifier() == fn_name)
                .expect("caller declaration");
            let scope = AnalyzerQueryScope::new(base.analyzer());
            let (_, reads) = capture_query_reads(base.analyzer(), || {
                CallRelationService::outgoing_bounded(
                    base.analyzer(),
                    scope.token(),
                    &caller,
                    replay_limits.call_relations,
                    None,
                )
            });
            let question = LookupQuestion::declaration(&caller);
            let callees_read = reads
                .keys()
                .into_iter()
                .find(|key| {
                    matches!(
                        key,
                        ReadKey::Lookup {
                            kind: LookupKind::Callees,
                            question: recorded,
                            ..
                        } if *recorded == question
                    )
                })
                .expect("recorded Callees read");
            let key = base_inputs.unit_key(
                policy,
                UnitPartition::AssertFile {
                    language: Language::TypeScript,
                    rel_path: rel_path.into(),
                    blob: base_changed
                        .head_blob(Language::TypeScript, rel_path)
                        .unwrap(),
                    subjects: StableDigest::sha256(fn_name.as_bytes()),
                },
            );
            persisted.publish(PolicyUnit::new(
                key.clone(),
                Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
                PolicyUnitProduct::AssertFile(AssertFileProduct {
                    gap_sites: Default::default(),
                    gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                    memory_budget_refused: false,
                    retention: crate::units::AssertFileRetention::None,
                    findings: Vec::new(),
                    unconcluded: Vec::new(),
                    row_completions: Vec::new(),
                    diagnostics: Vec::new(),
                    work: Default::default(),
                }),
                vec![callees_read],
                BudgetMode::Exhaustive,
                vec![base_snapshot],
            ));
            unit_keys.push(key);
        }
        assert_eq!(persisted.flush().unwrap(), 3);
        drop(persisted);

        std::fs::write(fixture.root().join("other.ts"), "export const other = 2;\n").unwrap();
        fixture.commit("edit other.ts");

        let query_limits = CodeQueryExecutionLimits {
            max_scanned_files: 2,
            ..Default::default()
        };
        let policy_budget = PolicyBudget::builder()
            .with_query_limits(query_limits)
            .unwrap()
            .build()
            .unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

        let run_case = |capacity_bytes: u64, before_second_unit: Option<fn(&RetentionBudget)>| {
            let retention = RetentionBudget::for_test_capacity(capacity_bytes);
            let head = WorkspaceAnalyzer::build_persisted_for_languages_with_budget(
                Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
                AnalyzerConfig::default(),
                &languages,
                &retention,
            )
            .unwrap();
            let changed = ChangedFacts::between(&base, &head);
            let inputs = WorkspaceUnitInputs::of(&head, None, None);
            let head_snapshot = workspace_snapshot(&head).unwrap();
            let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
                head.store().unwrap(),
            )));
            let context = PolicyIncrementalContext::new(
                &store,
                &head,
                &changed,
                inputs,
                IncrementalBaseState::Evaluated,
                UnitSnapshots {
                    base: base_snapshot,
                    head: head_snapshot,
                },
            );
            let mut reuse = UnitReuse::new(policy, &context, &policy_budget, &flow);
            reuse.prefetch(&unit_keys, None).unwrap();
            assert!(
                reuse.published(&unit_keys[0]).unwrap().is_some(),
                "capacity={capacity_bytes}: first unit within max_scanned_files=2"
            );
            if let Some(reclaim) = before_second_unit {
                reclaim(&retention);
            }
            assert!(
                reuse.published(&unit_keys[1]).unwrap().is_some(),
                "capacity={capacity_bytes}: second unit reaches max_scanned_files=2"
            );
            let stats_after_two = retention
                .snapshot()
                .regions
                .into_iter()
                .find(|region| region.name == "lookup-outgoing-coverage")
                .expect("outgoing coverage region")
                .stats;
            let third = reuse.published(&unit_keys[2]);
            drop(reuse);
            let replayed = context
                .unit_phase_metrics(&policy.definition().metadata.id)
                .expect("unit phase metrics")
                .lookups_replayed;
            (stats_after_two, third, replayed)
        };

        let (ample_stats, ample_third, ample_replayed) = run_case(64 << 20, None);
        assert_eq!(ample_stats.entries, 2);
        assert!(matches!(
            ample_third,
            Err(WidenReason::VerificationBudgetExceeded)
        ));
        assert_eq!(ample_replayed, 2);

        // Zero capacity refuses every outgoing coverage admission up front;
        // the guard must still count each replay.
        let (refused_stats, refused_third, refused_replayed) = run_case(0, None);
        assert_eq!(refused_stats.entries, 0, "{refused_stats:?}");
        assert_eq!(refused_stats.refused_admissions, 2, "{refused_stats:?}");

        // Reclaim unit 0's coverage entry before unit 1, so unit 2 checks the
        // replay budget with an evicted entry. The reclamation is structural;
        // a byte capacity calibrated from another build admits two entries
        // whenever that build's baseline lands one entry lower.
        let (evicted_stats, evicted_third, evicted_replayed) =
            run_case(64 << 20, Some(reclaim_optional_entries));
        assert_eq!(evicted_stats.entries, 1, "{evicted_stats:?}");
        assert!(evicted_stats.evictions >= 1, "{evicted_stats:?}");
        assert!(
            matches!(evicted_third, Err(WidenReason::VerificationBudgetExceeded)),
            "evicting earlier coverage entries must not let replay exceed max_scanned_files: {evicted_third:?}"
        );
        assert_eq!(evicted_replayed, ample_replayed);

        assert!(
            matches!(refused_third, Err(WidenReason::VerificationBudgetExceeded)),
            "refused coverage admissions must still count toward max_scanned_files: {refused_third:?}"
        );
        assert_eq!(refused_replayed, ample_replayed);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: checking lookups_replayed only before each unit let a mid-unit eviction replay A again and exceed max_scanned_files"
    )]
    fn outgoing_replay_budget_widens_mid_unit_when_eviction_needs_third_replay() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion};
        use brokk_bifrost_analysis::analyzer::{
            QueryScope, capture_query_reads, usages::call_relations::CallRelationService,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::collections::BTreeSet;

        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .with_git()
            .file("shared.ts", "export function helper() {}\n")
            .file(
                "a.ts",
                "import { helper } from './shared';\nexport function a() { helper(); }\n",
            )
            .file(
                "b.ts",
                "import { helper } from './shared';\nexport function b() { helper(); }\n",
            )
            .file("other.ts", "export const other = 1;\n")
            .build();
        let languages = BTreeSet::from([Language::TypeScript]);
        let base = WorkspaceAnalyzer::build_persisted_for_languages(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
            &languages,
        )
        .unwrap();
        let base_snapshot = workspace_snapshot(&base).unwrap();
        let base_changed = ChangedFacts::between(&base, &base);
        let base_inputs = WorkspaceUnitInputs::of(&base, None, None);
        let registry = crate::test_support::registry_with_policy(
            "test:12820-mid-unit-replay-budget",
            r#"(policy :id "test.12820-mid-unit-replay-budget" :name "Mid-unit replay budget" :message "Call"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language typescript (function)))))"#,
            "mid-unit replay budget",
        );
        let policy = registry.policies().next().unwrap();
        let replay_limits = LookupReplayLimits::default();
        let record_callees_read = |rel_path: &str, fn_name: &str| {
            let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(fixture.root(), rel_path);
            let caller = base
                .analyzer()
                .get_declarations(&file)
                .into_iter()
                .find(|unit| unit.identifier() == fn_name)
                .expect("caller declaration");
            let scope = AnalyzerQueryScope::new(base.analyzer());
            let (_, reads) = capture_query_reads(base.analyzer(), || {
                CallRelationService::outgoing_bounded(
                    base.analyzer(),
                    scope.token(),
                    &caller,
                    replay_limits.call_relations,
                    None,
                )
            });
            let question = LookupQuestion::declaration(&caller);
            reads
                .keys()
                .into_iter()
                .find(|key| {
                    matches!(
                        key,
                        ReadKey::Lookup {
                            kind: LookupKind::Callees,
                            question: recorded,
                            ..
                        } if *recorded == question
                    )
                })
                .expect("recorded Callees read")
        };
        let callees_a = record_callees_read("a.ts", "a");
        let callees_b = record_callees_read("b.ts", "b");

        let mut persisted = PersistedPolicyUnitStore::new(Arc::clone(base.store().unwrap()));
        let unit_ba_key = base_inputs.unit_key(
            policy,
            UnitPartition::AssertFile {
                language: Language::TypeScript,
                rel_path: "b.ts".into(),
                blob: base_changed
                    .head_blob(Language::TypeScript, "b.ts")
                    .unwrap(),
                subjects: StableDigest::sha256(b"b-then-a"),
            },
        );
        let empty_product = || {
            PolicyUnitProduct::AssertFile(AssertFileProduct {
                gap_sites: Default::default(),
                gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                memory_budget_refused: false,
                retention: crate::units::AssertFileRetention::None,
                findings: Vec::new(),
                unconcluded: Vec::new(),
                row_completions: Vec::new(),
                diagnostics: Vec::new(),
                work: Default::default(),
            })
        };
        persisted.publish(PolicyUnit::new(
            unit_ba_key.clone(),
            Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
            empty_product(),
            vec![callees_b, callees_a],
            BudgetMode::Exhaustive,
            vec![base_snapshot],
        ));
        assert_eq!(persisted.flush().unwrap(), 1);
        drop(persisted);

        // Reload unit_ba to observe the persisted verification order [first, second].
        // Publishing unit_0 with [second] guarantees unit_ba checks `first` first
        // (spending replay 2 and evicting `second` from the 1-entry region) and then
        // misses on `second` (attempting replay 3).
        let mut reader = PersistedPolicyUnitStore::new(Arc::clone(base.store().unwrap()));
        reader
            .prefetch(
                std::slice::from_ref(&unit_ba_key),
                &PolicyBudget::default(),
                None,
            )
            .unwrap();
        let reloaded_reads = reader
            .load(
                &unit_ba_key,
                &PolicyBudget::default(),
                &ExecutionMemoryBudget::unlimited(),
                None,
            )
            .unwrap()
            .unwrap()
            .reads()
            .to_vec();
        assert_eq!(reloaded_reads.len(), 2);
        let second_read = reloaded_reads[1].clone();
        drop(reader);

        let unit_a_key = base_inputs.unit_key(
            policy,
            UnitPartition::AssertFile {
                language: Language::TypeScript,
                rel_path: "a.ts".into(),
                blob: base_changed
                    .head_blob(Language::TypeScript, "a.ts")
                    .unwrap(),
                subjects: StableDigest::sha256(b"a"),
            },
        );
        let mut persisted = PersistedPolicyUnitStore::new(Arc::clone(base.store().unwrap()));
        persisted.publish(PolicyUnit::new(
            unit_a_key.clone(),
            Some(brokk_bifrost_analysis::gitblob::ParseVariant::Empty),
            empty_product(),
            vec![second_read],
            BudgetMode::Exhaustive,
            vec![base_snapshot],
        ));
        assert_eq!(persisted.flush().unwrap(), 1);
        drop(persisted);

        std::fs::write(fixture.root().join("other.ts"), "export const other = 2;\n").unwrap();
        fixture.commit("edit other.ts");

        let query_limits = CodeQueryExecutionLimits {
            max_scanned_files: 2,
            ..Default::default()
        };
        let policy_budget = PolicyBudget::builder()
            .with_query_limits(query_limits)
            .unwrap()
            .build()
            .unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let unit_keys = [unit_a_key, unit_ba_key];

        let run_case = |capacity_bytes: u64, before_second_unit: Option<fn(&RetentionBudget)>| {
            let retention = RetentionBudget::for_test_capacity(capacity_bytes);
            let head = WorkspaceAnalyzer::build_persisted_for_languages_with_budget(
                Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
                AnalyzerConfig::default(),
                &languages,
                &retention,
            )
            .unwrap();
            let changed = ChangedFacts::between(&base, &head);
            let inputs = WorkspaceUnitInputs::of(&head, None, None);
            let head_snapshot = workspace_snapshot(&head).unwrap();
            let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
                head.store().unwrap(),
            )));
            let context = PolicyIncrementalContext::new(
                &store,
                &head,
                &changed,
                inputs,
                IncrementalBaseState::Evaluated,
                UnitSnapshots {
                    base: base_snapshot,
                    head: head_snapshot,
                },
            );
            let mut reuse = UnitReuse::new(policy, &context, &policy_budget, &flow);
            reuse.prefetch(&unit_keys, None).unwrap();
            assert!(
                reuse.published(&unit_keys[0]).unwrap().is_some(),
                "capacity={capacity_bytes}: unit A spends 1 of 2 replays"
            );
            if let Some(reclaim) = before_second_unit {
                reclaim(&retention);
            }
            let second = reuse.published(&unit_keys[1]);
            let stats = retention
                .snapshot()
                .regions
                .into_iter()
                .find(|region| region.name == "lookup-outgoing-coverage")
                .expect("outgoing coverage region")
                .stats;
            drop(reuse);
            let replayed = context
                .unit_phase_metrics(&policy.definition().metadata.id)
                .expect("unit phase metrics")
                .lookups_replayed;
            (stats, second, replayed)
        };

        // Ample capacity keeps A resident while unit 1 replays B, so A is a
        // cache hit and unit 1 completes in 2 total replays.
        let (ample_stats, ample_second, ample_replayed) = run_case(64 << 20, None);
        assert_eq!(ample_stats.entries, 2, "{ample_stats:?}");
        assert!(
            matches!(ample_second, Ok(Some(_))),
            "ample region should reuse A without a third replay: {ample_second:?}"
        );
        assert_eq!(ample_replayed, 2);

        // Reclaim A before unit 1, so unit 1 replays B (2nd replay) and then
        // misses on A; that miss would be a 3rd replay and must widen instead.
        // The reclamation is structural; a byte capacity calibrated from
        // another build admits two entries whenever that build's baseline
        // lands one entry lower.
        let (evicted_stats, evicted_second, evicted_replayed) =
            run_case(64 << 20, Some(reclaim_optional_entries));
        assert_eq!(evicted_stats.entries, 1, "{evicted_stats:?}");
        assert!(evicted_stats.evictions >= 1, "{evicted_stats:?}");
        assert!(
            matches!(evicted_second, Err(WidenReason::VerificationBudgetExceeded)),
            "mid-unit replay miss beyond max_scanned_files=2 must widen: {evicted_second:?}"
        );
        assert_eq!(
            evicted_replayed, 2,
            "budget must stop before executing a third replay"
        );
    }
}

#[cfg(test)]
#[path = "unit_execution/replay_byte_grant_tests.rs"]
mod replay_byte_grant_tests;

#[cfg(test)]
#[path = "unit_execution/field_slot_shareability_tests.rs"]
mod field_slot_shareability_tests;

#[cfg(test)]
mod budget_stop_stability_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#10403: a unit's own budget stop made the keep-fresh arm recompute everything")]
    fn a_stop_whose_only_dependences_are_budget_refusals_is_stable() {
        let none = ReceiptDependences::default();
        // A usable receipt is stable whatever else holds.
        assert!(unit_execution_stable(true, false, &none, 0, true));
        // Unbounded only by the unit's own budget refusals, however often nested
        // captures forwarded them, and the stop repeats.
        assert!(unit_execution_stable(false, true, &none, 1, true));
        assert!(unit_execution_stable(false, true, &none, 2, true));
        // The discount never applies to a unit whose stop does not repeat.
        assert!(!unit_execution_stable(false, false, &none, 1, true));
        // The product's own stability judgement still decides.
        assert!(!unit_execution_stable(false, true, &none, 1, false));
    }

    #[test]
    fn any_other_dependence_keeps_the_unit_unstable() {
        let none = ReceiptDependences::default();
        // A refusal that began before the unit is not in its delta, and a unit
        // with no refusal of its own has nothing to discount.
        assert!(!unit_execution_stable(false, true, &none, 0, true));
        for other in [
            // A provider failure, a cancellation, a generation change or a store
            // failure marked the execution.
            ReceiptDependences {
                non_budget_dependences: 1,
                ..none
            },
            ReceiptDependences {
                unattributed_reads: 1,
                ..none
            },
            ReceiptDependences {
                reuse_refused: true,
                ..none
            },
            ReceiptDependences {
                persistence_refusals: 1,
                ..none
            },
        ] {
            assert!(
                !unit_execution_stable(false, true, &other, 1, true),
                "{other:?}"
            );
        }
    }
}

#[cfg(test)]
mod budget_cause_channel_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::semantic::{SemanticBudget, SemanticWork};
    use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language};
    use brokk_bifrost_rust_analysis::RustAnalyzer;
    use brokk_bifrost_test_macros::hardwon;

    /// One unit that meets a semantic budget refusal, with or without an earlier
    /// provider failure that marked its execution, and with the refusal inside a
    /// nested capture or not. A nested capture forwards what it recorded to the
    /// unit once per level, so only the recorded cause can tell the two kinds of
    /// dependence apart.
    #[test]
    #[hardwon("#10403: a provider failure before a budget refusal in one unit was judged stable")]
    fn the_cause_of_each_execution_dependence_reaches_the_unit_receipt() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("app.rs", "pub fn value() -> i32 { 1 }")
            .build();
        let analyzer = RustAnalyzer::from_project(fixture.project().clone());
        let over = SemanticWork {
            program_points: 2,
            ..SemanticWork::default()
        };
        for provider_failure in [false, true] {
            for nested in [false, true] {
                let mut budget = SemanticBudget::uniform(1).unwrap();
                let refusals_before = budget.refusal_count();
                let (_, reads, _, dependences) = recompute_unit_observed(
                    &analyzer,
                    None,
                    || "policy=test.cause partition=seed:app.rs".to_owned(),
                    || {
                        let mut unit = || {
                            if provider_failure {
                                // A transient provider failure marks the execution
                                // and leaves no record in a stopped product.
                                analyzer.mark_execution_dependent();
                            }
                            assert!(budget.admit(over).is_err());
                        };
                        if nested {
                            capture_query_reads(&analyzer, unit);
                        } else {
                            unit();
                        }
                    },
                );
                let own_refusals = budget.refusal_count() - refusals_before;
                assert!(reads.is_none(), "the receipt is unbounded after a refusal");
                assert!(own_refusals > 0);
                assert_eq!(
                    dependences.non_budget_dependences > 0,
                    provider_failure,
                    "provider_failure={provider_failure} nested={nested}: {dependences:?}"
                );
                assert_eq!(
                    unit_execution_stable(false, true, &dependences, own_refusals, true),
                    !provider_failure,
                    "provider_failure={provider_failure} nested={nested}: {dependences:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod materialization_cause_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::CancellationToken;
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::semantic::{
        SemanticBudget, SemanticOutcome, SemanticRequest,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
    use brokk_bifrost_test_macros::hardwon;

    /// A materialization that ends in a cancellation is an execution dependence
    /// no budget refusal caused, and one that ends in a budget outcome is a
    /// budget dependence only; an earlier version counted both as one kind.
    #[test]
    #[hardwon("#10403: a cancelled materialization was counted as a budget dependence")]
    fn a_materialization_outcome_marks_the_dependence_of_its_cause() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("app.rs", "pub fn value() -> i32 { 1 }")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let analyzer = workspace.analyzer();
        let file = project.file("app.rs");
        for cancelled in [true, false] {
            let cancellation = CancellationToken::default();
            if cancelled {
                cancellation.cancel();
            }
            let mut budget = if cancelled {
                SemanticBudget::default()
            } else {
                SemanticBudget::uniform(1).unwrap()
            };
            let refusals_before = budget.refusal_count();
            let ((outcome, counts), reads, _, dependences) = recompute_unit_observed(
                analyzer,
                None,
                || "policy=test.materialization partition=seed:app.rs".to_owned(),
                || {
                    let (outcome, captured) = capture_query_reads(analyzer, || {
                        workspace
                            .materialize_program_semantics(
                                &file,
                                &mut SemanticRequest::new(&mut budget, &cancellation),
                            )
                            .expect("materialization")
                    });
                    (
                        outcome,
                        (
                            captured.execution_dependences(),
                            captured.budget_dependences(),
                        ),
                    )
                },
            );
            let (executions, budgets) = counts;
            let own_refusals = budget.refusal_count() - refusals_before;
            assert!(
                reads.is_none(),
                "cancelled={cancelled}: receipt is unbounded"
            );
            assert!(executions > 0, "cancelled={cancelled}");
            if cancelled {
                assert!(
                    matches!(outcome, SemanticOutcome::Cancelled { .. }),
                    "{outcome:?}"
                );
                assert_eq!(own_refusals, 0);
                // No budget refusal caused any of the dependences.
                assert_eq!(budgets, 0, "executions={executions}");
                assert_eq!(dependences.non_budget_dependences, executions);
            } else {
                assert!(
                    matches!(outcome, SemanticOutcome::ExceededBudget { .. }),
                    "{outcome:?}"
                );
                assert!(own_refusals > 0);
                // Every dependence follows a refusal, the ledger's or the
                // workspace's own mark of the refused outcome.
                assert_eq!(budgets, executions);
                assert_eq!(dependences.non_budget_dependences, 0, "{dependences:?}");
                assert!(unit_execution_stable(
                    false,
                    true,
                    &dependences,
                    own_refusals,
                    true
                ));
            }
        }
    }
}

#[cfg(test)]
mod fresh_refusal_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#9947: fresh refused products must not survive unstable execution")]
    fn fresh_refusals_require_stable_execution_and_known_causes() {
        let mut attempt = UnitAttempt::default();
        assert!(!attempt.refused_only_for_answer_content());
        attempt.record_output_refusal(
            "output".into(),
            vec![OutputRefusalCause::ExecutionDependentReceipt],
        );
        assert!(attempt.refused_only_for_answer_content());
        attempt.execution_stable = false;
        assert!(!attempt.refused_only_for_answer_content());
        attempt.execution_stable = true;
        attempt.record_output_refusal("output".into(), vec![OutputRefusalCause::UnusableReceipt]);
        assert!(!attempt.refused_only_for_answer_content());
    }
}

#[cfg(test)]
mod call_reachability_operand_tests;

mod reachability_units;

#[cfg(test)]
mod cancellation_tests;

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15414: full, empty and distinct endpoint demands cannot replay each other's binding units"
)]
fn control_reaches_partitions_isolate_demand_and_ignore_other_files() {
    use brokk_bifrost_rql_api::structural::search::control_demand::ControlReachesDemand;

    let memory = ExecutionMemoryBudget::unlimited();
    let partition = |demand: Option<&ControlReachesDemand>| {
        SeedPartition {
            language: Language::JavaScript,
            rel_path: "app.js".into(),
            blob: Oid::from_bytes(&[7; 20]).unwrap(),
            prefix: demand.map(|demand| control_reaches_prefix(demand, "app.js")),
        }
        .binding("reaches")
    };
    let empty = ControlReachesDemand::new(false, Arc::clone(&memory)).unwrap();
    let demand = |sources: &[&str], target: Option<&str>| {
        let mut demand = ControlReachesDemand::new(target.is_some(), Arc::clone(&memory)).unwrap();
        for source in sources {
            demand.insert(false, "app.js", source).unwrap();
        }
        if let Some(target) = target {
            demand.insert(true, "app.js", target).unwrap();
        }
        demand
    };
    let a = demand(&["a", "b"], None);
    let b = demand(&["a"], Some("b"));
    let mut reordered_a = demand(&["b", "a", "a"], None);
    reordered_a
        .insert(false, "elsewhere.js", "foreign")
        .unwrap();
    let keys = [
        partition(None),
        partition(Some(&a)),
        partition(Some(&b)),
        partition(Some(&empty)),
    ];
    assert!(matches!(keys[0], UnitPartition::Binding { .. }));
    assert!(
        keys[1..]
            .iter()
            .all(|key| matches!(key, UnitPartition::Prefix { .. }))
    );
    for (index, key) in keys.iter().enumerate() {
        assert!(!keys[..index].contains(key));
    }
    assert_eq!(partition(Some(&reordered_a)), keys[1]);
    assert_eq!(partition(None), keys[0]);
}
