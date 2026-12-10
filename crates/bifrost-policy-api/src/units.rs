//! Data contracts for incremental policy evaluation.

use brokk_bifrost_rql_api::query::partition::PlanWidenDetail;
use serde::Serialize;

use crate::PolicyId;

/// Observations of composition searches; never used for evaluation.
///
/// A search that ended in an error, or whose provider recorded a failure,
/// counts in `searches_errored` (and `zero_compiled_errored`) and in none of
/// the finding or incompleteness counts: an errored search is not a complete
/// empty search.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CompositionSearchMetrics {
    pub searches_total: u64,
    pub searches_errored: u64,
    pub zero_compiled_sources: u64,
    pub zero_compiled_errored: u64,
    pub zero_compiled_with_frontier_sources: u64,
    pub zero_compiled_with_findings: u64,
    pub zero_compiled_incomplete: u64,
    pub frontier_bound_sources: u64,
}

impl CompositionSearchMetrics {
    fn is_empty(&self) -> bool {
        self.searches_total == 0
    }
}

/// How this run obtained the base revision's findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncrementalBaseState {
    /// The base revision was exported, built and evaluated by this run.
    Evaluated,
    /// An earlier run had already evaluated this exact base, so the identities
    /// it concluded were read from the store and the base was neither
    /// exported, built nor evaluated.
    Reused,
}

impl IncrementalBaseState {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::Evaluated => "evaluated",
            Self::Reused => "reused",
        }
    }
}

/// Whether one policy was evaluated unit by unit or in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncrementalMode {
    Sliced,
    Full,
}

impl IncrementalMode {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::Sliced => "sliced",
            Self::Full => "full",
        }
    }
}

/// Why one policy was evaluated in full instead of unit by unit.
///
/// Widening is always reported. A run that could not bound a unit exactly, or
/// could not merge its units into the bytes a whole evaluation would have
/// produced, evaluates the whole policy and says which of these was true --
/// never silently omits anything, and never claims a reuse it cannot prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidenReason {
    /// The family has no per-partition product at all (taint and flow today,
    /// and every family this milestone has not sliced yet).
    WholePolicyFamily,
    /// The plan's rows are not the concatenation of its per-seed rows.
    PlanCrossesSeeds,
    /// The plan needs workspace-wide preparation that is not safely shared
    /// across independent seed units. Evaluate it once before attempting units.
    WorkspacePreparationRequired,
    /// A unit performed reads the ledger could not name.
    UnitUnbounded,
    /// A unit's own execution was truncated or ran under a bounded budget.
    UnitNotExhaustive,
    /// A unit reported a query diagnostic, which is not additive across
    /// partitions.
    UnitDiagnostics,
    /// The merged product reached a cap the whole execution enforces globally,
    /// so the whole execution might have truncated somewhere in its own order.
    MergedLimitReached,
    /// Verifying the recorded reads would have cost more than the evaluation
    /// it is trying to avoid.
    VerificationBudgetExceeded,
    /// The evidence a verification needs does not exist: an incomplete
    /// changed-fact set, a lookup the head cannot answer, or a base
    /// evaluation the run refused to trust and therefore compared nothing
    /// against.
    ReverseDependencyEvidenceMissing,
    /// A published product could not be loaded.
    ProductLoadFailed,
    /// Reuse was turned off for this run (`--no-incremental`, or
    /// `PolicyEvaluationOptions::with_incremental(false)`). Nothing was
    /// looked up and nothing was published; the policy was evaluated exactly
    /// as a run with no units evaluates it.
    IncrementalDisabled,
}

impl WidenReason {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::WholePolicyFamily => "whole_policy_family",
            Self::PlanCrossesSeeds => "plan_crosses_seeds",
            Self::WorkspacePreparationRequired => "workspace_preparation_required",
            Self::UnitUnbounded => "unit_unbounded",
            Self::UnitNotExhaustive => "unit_not_exhaustive",
            Self::UnitDiagnostics => "unit_diagnostics",
            Self::MergedLimitReached => "merged_limit_reached",
            Self::VerificationBudgetExceeded => "verification_budget_exceeded",
            Self::ReverseDependencyEvidenceMissing => "reverse_dependency_evidence_missing",
            Self::ProductLoadFailed => "product_load_failed",
            Self::IncrementalDisabled => "incremental_disabled",
        }
    }
}

/// Why one recomputed Output unit was not published, counted per unit in
/// `PolicyIncrementalRun::output_refusals`. Observational: these labels do
/// not change publication, keys or diagnostics. One unit can have several
/// causes, so the counts overlap and do not sum to the number of refused
/// units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputRefusalCause {
    DiagnosticsOpen,
    NotCompleteOrAuthoredProven,
    AttributionRunExhausted,
    OmittedFindings,
    OmittedBarriers,
    UndecidedBarrierChecks,
    IncompleteOrTruncatedFinding,
    IncompleteOrTruncatedWitness,
    PublishableFalse,
    /// `OutputUnitSlice::execution_dependent` was true, so the unit's receipt
    /// was not kept. For Output units that predicate is "report evidence is
    /// incomplete or diagnostics are open", the same test as not publishable;
    /// it does not by itself show that the result depended on budget,
    /// cancellation or other execution state.
    ExecutionDependentReceipt,
    UnusableReceipt,
    InnerEvaluationError,
    ProjectionFailure,
}

/// What one policy's evaluation did with its units.
///
/// The counts describe the sliced attempt even when it widened, because "this
/// policy enumerated forty units and recomputed one before the merge reached a
/// cap" is the diagnosis a reader needs, and a widened policy that reported
/// zeros would hide it.
///
/// The `base_` fields say the same of the base revision's evaluation of this
/// policy in the same run. They are zero when the run evaluated no base -- it
/// served the base from a stored evaluation, or reuse was off -- and a base
/// that reused every unit an earlier scan of that revision published reports
/// them all as reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyIncrementalRun {
    pub policy_id: PolicyId,
    pub mode: IncrementalMode,
    pub units_total: u64,
    pub units_reused: u64,
    pub units_recomputed: u64,
    pub units_unbounded: u64,
    pub lookups_replayed: u64,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub output_refusals: std::collections::BTreeMap<OutputRefusalCause, u64>,
    #[serde(skip_serializing_if = "CompositionSearchMetrics::is_empty")]
    pub composition_searches: CompositionSearchMetrics,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discarded_source_inventory: Option<Box<crate::DiscardedSourceInventory>>,
    /// Why the policy was evaluated whole. With `units_total` zero and a
    /// workspace-total reason (`merged_limit_reached`,
    /// `verification_budget_exceeded`), the head did not attempt units: the
    /// reason was predicted from this run's base evaluation rather than
    /// observed on the head.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub widen_reason: Option<WidenReason>,
    /// The plan eligibility or merged-limit detail of query-unit widening. Taint selector
    /// fallback details are not currently copied here; only their widening
    /// reason is retained in range diagnostics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub widen_detail: Option<PlanWidenDetail>,
    pub base_units_reused: u64,
    pub base_units_recomputed: u64,
    pub base_lookups_replayed: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_widen_reason: Option<WidenReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_widen_detail: Option<PlanWidenDetail>,
}

impl PolicyIncrementalRun {
    /// One policy whose family has no per-partition product.
    ///
    /// Taint and flow are whole by design: their solve is one batch over
    /// every region at once, and no partition of it has a product. They are
    /// evaluated exactly as a run with no units evaluates them, and say so.
    pub const fn whole_family(policy_id: PolicyId) -> Self {
        Self::evaluated_in_full(policy_id, WidenReason::WholePolicyFamily)
    }

    /// One policy evaluated whole, for `reason`.
    ///
    /// The counts are zero because nothing was enumerated: a policy that
    /// never attempted a sliced evaluation has no units to report, which is a
    /// different statement from a sliced attempt that widened and reports what
    /// it had enumerated when it did.
    pub const fn evaluated_in_full(policy_id: PolicyId, reason: WidenReason) -> Self {
        Self {
            policy_id,
            mode: IncrementalMode::Full,
            units_total: 0,
            units_reused: 0,
            units_recomputed: 0,
            units_unbounded: 0,
            lookups_replayed: 0,
            output_refusals: std::collections::BTreeMap::new(),
            composition_searches: CompositionSearchMetrics {
                searches_total: 0,
                searches_errored: 0,
                zero_compiled_sources: 0,
                zero_compiled_errored: 0,
                zero_compiled_with_frontier_sources: 0,
                zero_compiled_with_findings: 0,
                zero_compiled_incomplete: 0,
                frontier_bound_sources: 0,
            },
            discarded_source_inventory: None,
            widen_reason: Some(reason),
            widen_detail: None,
            base_units_reused: 0,
            base_units_recomputed: 0,
            base_lookups_replayed: 0,
            base_widen_reason: None,
            base_widen_detail: None,
        }
    }

    /// Record what the base evaluation of the same policy did with its units.
    fn with_base(mut self, base: &Self) -> Self {
        assert_eq!(
            self.policy_id, base.policy_id,
            "a base run describes the same policy as the head run it annotates"
        );
        self.base_units_reused = base.units_reused;
        self.base_units_recomputed = base.units_recomputed;
        self.base_lookups_replayed = base.lookups_replayed;
        self.base_widen_reason = base.widen_reason;
        self.base_widen_detail = base.widen_detail;
        self
    }
}

/// What one batch reused, per policy.
///
/// Carried beside the report rather than inside it: Milestone 3 adds the
/// report section, its retained-size accounting and its renderer. Until then
/// this is the structural evidence a test reads to prove that a byte-identical
/// report was produced by doing less work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyIncrementalReview {
    base: IncrementalBaseState,
    policies: Vec<PolicyIncrementalRun>,
}

/// The three review enums serialize as their stable labels, which are stated
/// once beside the variants rather than a second time in a serde attribute:
/// the label is the wire contract, and a rename that changed one and not the
/// other would ship two spellings of the same state.
impl Serialize for IncrementalBaseState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_stable_label(self.stable_label(), serializer)
    }
}

impl Serialize for IncrementalMode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_stable_label(self.stable_label(), serializer)
    }
}

impl Serialize for WidenReason {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_stable_label(self.stable_label(), serializer)
    }
}

fn serialize_stable_label<S: serde::Serializer>(
    label: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(label)
}

impl PolicyIncrementalReview {
    /// Construct the review from an evaluation base and its policy runs.
    #[doc(hidden)]
    pub fn new(base: IncrementalBaseState, policies: Vec<PolicyIncrementalRun>) -> Self {
        Self { base, policies }
    }

    /// The review of a diff-base run that reused nothing, with `reason` said
    /// once per policy that ran.
    ///
    /// Every `--diff-base` run carries this section, whether or not it reused
    /// anything, because the section is charged to the report's retention
    /// budget: one present in a reusing run and absent in the forced-full run
    /// it must equal byte for byte would move the retention boundary between
    /// them. A run that reused nothing evaluated its base itself, which is
    /// what `Evaluated` says.
    pub fn evaluated_in_full(
        policy_ids: impl IntoIterator<Item = PolicyId>,
        reason: WidenReason,
    ) -> Self {
        Self {
            base: IncrementalBaseState::Evaluated,
            policies: policy_ids
                .into_iter()
                .map(|policy_id| PolicyIncrementalRun::evaluated_in_full(policy_id, reason))
                .collect(),
        }
    }

    pub const fn base(&self) -> IncrementalBaseState {
        self.base
    }

    /// This review with each policy annotated by what the base evaluation of
    /// that policy, in the same run, did with its units.
    ///
    /// A policy the base did not evaluate keeps zero base counts: there was
    /// no base work for it to describe.
    pub fn with_base_runs(self, base: &Self) -> Self {
        let policies = self
            .policies
            .into_iter()
            .map(|run| match base.policy(&run.policy_id) {
                Some(base_run) => run.with_base(base_run),
                None => run,
            })
            .collect();
        Self {
            base: self.base,
            policies,
        }
    }

    pub fn policies(&self) -> &[PolicyIncrementalRun] {
        &self.policies
    }

    /// How many units this batch reused instead of recomputing.
    pub fn reused_units(&self) -> u64 {
        self.policies
            .iter()
            .fold(0, |total, run| total.saturating_add(run.units_reused))
    }

    /// How many units this batch recomputed.
    pub fn recomputed_units(&self) -> u64 {
        self.policies
            .iter()
            .fold(0, |total, run| total.saturating_add(run.units_recomputed))
    }

    /// One policy's run, by identifier.
    pub fn policy(&self, policy_id: &PolicyId) -> Option<&PolicyIncrementalRun> {
        self.policies.iter().find(|run| &run.policy_id == policy_id)
    }
}
