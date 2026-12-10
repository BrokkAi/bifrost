//! Request-local data-flow work budgets.

use std::{error::Error, fmt};

use brokk_bifrost_analysis::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use brokk_bifrost_analysis::analyzer::semantic::CancellationToken;
use brokk_bifrost_core::analyzer::work_budget::{
    BudgetLedger, WorkBudgetExceeded, define_work_dimensions,
};

use super::direction::{DataflowDirectionRequest, DataflowQueryPlanConfig};

define_work_dimensions! {
    /// One independently limited source of solver growth.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum SolverBudgetDimension;
    /// Work performed or limits applied by one data-flow solve.
    ///
    /// Serializable because a reused policy evaluation unit replays the exact
    /// solver charge its own solve made, and that charge outlives the process
    /// that measured it.
    #[derive(
        Debug, Default, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
    )]
    #[serde(deny_unknown_fields)]
    pub struct SolverWork;
    all: pub [17];
    InternedFacts => interned_facts = 100_000,
    // Fact-only propagation charges these four coupled lanes together: each
    // retained program-point/fact state is reached through evaluated transfer
    // rows and their canonical outputs. Keep one finite envelope for the
    // relation instead of letting a lower sibling lane reject work already
    // admitted by the others. Eight million completes the source-dense Python
    // procedures in the repository policy scan while the independent fact,
    // summary, coverage, witness, and retained-output bounds remain unchanged.
    ReachedStates => reached_states = 8_000_000,
    FlowEvaluations => flow_evaluations = 8_000_000,
    CallbackRows => callback_rows = 8_000_000,
    PropagatedOutputs => propagated_outputs = 8_000_000,
    EndSummaries => end_summaries = 1_000_000,
    IncomingCalls => incoming_calls = 1_000_000,
    ProviderMaterializations => provider_materializations = 100_000,
    SummaryApplications => summary_applications = 4_000_000,
    CoverageRows => coverage_rows = 1_000_000,
    WitnessRelations => witness_relations = 4_000_000,
    IdeRelations => ide_relations = 4_000_000,
    EdgeFunctions => edge_functions = 1_000_000,
    EdgeFunctionOperations => edge_function_operations = 4_000_000,
    IdeValues => ide_values = 1_000_000,
    ValueOperations => value_operations = 4_000_000,
    IdePropagations => ide_propagations = 8_000_000,
}

/// Exact failed solver-budget charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SolverBudgetExceeded {
    dimension: SolverBudgetDimension,
    limit: usize,
    attempted: usize,
    // A refused ledger charge carries its `BudgetRefused` verdict. A limit
    // the caller compared itself, without a refusal, carries `Content`.
    reuse: ReuseVerdict,
}

impl SolverBudgetExceeded {
    pub const fn new(
        dimension: SolverBudgetDimension,
        limit: usize,
        attempted: usize,
        reuse: ReuseVerdict,
    ) -> Self {
        Self {
            dimension,
            limit,
            attempted,
            reuse,
        }
    }

    pub const fn dimension(self) -> SolverBudgetDimension {
        self.dimension
    }

    pub const fn limit(self) -> usize {
        self.limit
    }

    pub const fn attempted(self) -> usize {
        self.attempted
    }
}

impl From<WorkBudgetExceeded<SolverBudgetDimension>> for SolverBudgetExceeded {
    fn from(exceeded: WorkBudgetExceeded<SolverBudgetDimension>) -> Self {
        Self {
            dimension: exceeded.dimension(),
            limit: exceeded.limit(),
            attempted: exceeded.attempted(),
            reuse: exceeded.reuse_verdict(),
        }
    }
}

impl CarriesReuseVerdict for SolverBudgetExceeded {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse
    }
}

impl fmt::Display for SolverBudgetExceeded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "solver budget {} exceeded: attempted {}, limit {}",
            self.dimension.label(),
            self.attempted,
            self.limit
        )
    }
}

impl Error for SolverBudgetExceeded {}

/// Why propagation stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SolverTermination {
    FixedPoint,
    Cancelled,
    ExceededBudget(SolverBudgetExceeded),
}

impl SolverTermination {
    pub const fn is_fixed_point(self) -> bool {
        matches!(self, Self::FixedPoint)
    }

    pub const fn budget_exceeded(self) -> Option<SolverBudgetExceeded> {
        match self {
            Self::ExceededBudget(exceeded) => Some(exceeded),
            _ => None,
        }
    }

    /// The verdict of the budget refusal that stopped propagation, or
    /// `Content`. A cancellation reports through its token, not here.
    pub fn budget_verdict(self) -> ReuseVerdict {
        self.budget_exceeded()
            .map_or(ReuseVerdict::Content, |exceeded| {
                CarriesReuseVerdict::reuse_verdict(&exceeded)
            })
    }
}

/// Seventeen-dimensional request-local work budget.
///
/// `callback_rows` is the single deterministic cap for each unique seed or
/// transfer relation collected from clients. If a complete relation fits that
/// cap, the kernel sorts it and atomically checks the exact fact, state,
/// callback-row, and propagated-output charge. Problem implementations must
/// still stop emitting when requested and return cooperatively to bound their
/// own CPU work. Summary tabulation additionally limits retained end summaries,
/// waiting incoming calls, semantic-provider cache misses, matched-return
/// applications, retained incomplete-coverage rows, and retained witness
/// relations independently. IDE solves additionally bound retained transition
/// and dependency relations, unique edge functions, edge-function algebra,
/// unique client values, and value-domain algebra. `ide_propagations` bounds
/// graph expansion, jump-function scheduling (including cache hits), and
/// concrete entry-value propagation independently of retained graph size.
/// Fact-only solves never charge those IDE-specific dimensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolverBudget {
    ledger: BudgetLedger<SolverWork>,
}

impl SolverBudget {
    pub fn new(limits: SolverWork) -> Self {
        Self {
            ledger: BudgetLedger::with_zero_usage(limits),
        }
    }

    pub fn uniform(limit: usize) -> Self {
        Self::new(SolverWork::uniform(limit))
    }

    pub fn refusal_count(&self) -> usize {
        self.ledger.refusal_count()
    }

    /// A copy that owns its refusal counter (see [`BudgetLedger::detached`]).
    pub fn detached(&self) -> Self {
        Self {
            ledger: self.ledger.detached(),
        }
    }

    pub const fn limits(&self) -> SolverWork {
        self.ledger.limits()
    }

    pub const fn used(&self) -> SolverWork {
        self.ledger.used()
    }

    pub const fn remaining(&self) -> SolverWork {
        self.limits().saturating_sub(self.used())
    }

    /// Check one atomic charge without mutating this budget.
    pub fn check(&self, work: SolverWork) -> Result<(), SolverBudgetExceeded> {
        self.ledger.check(work).map_err(Into::into)
    }

    /// Check a prospective replay without recording a refused charge.
    pub fn replay_fits(&self, work: SolverWork) -> bool {
        self.ledger.check_without_recording(work).is_ok()
    }

    /// Atomically charge work; a failed charge leaves the budget unchanged.
    pub fn charge(&mut self, work: SolverWork) -> Result<(), SolverBudgetExceeded> {
        self.ledger.charge(work).map_err(Into::into)
    }

    /// Clone and charge this budget, returning a staged value for later commit.
    pub fn staged_charge(&self, work: SolverWork) -> Result<Self, SolverBudgetExceeded> {
        self.ledger
            .staged_charge(work)
            .map(|ledger| Self { ledger })
            .map_err(Into::into)
    }
}

impl Default for SolverBudget {
    fn default() -> Self {
        Self::new(SolverWork::default_limits())
    }
}

/// Borrowed controls for one data-flow solve.
#[derive(Debug)]
pub struct DataflowRequest<'request> {
    pub budget: &'request mut SolverBudget,
    pub cancellation: &'request CancellationToken,
    query_plan_config: DataflowQueryPlanConfig,
}

impl<'request> DataflowRequest<'request> {
    pub const fn new(
        budget: &'request mut SolverBudget,
        cancellation: &'request CancellationToken,
    ) -> Self {
        Self {
            budget,
            cancellation,
            query_plan_config: DataflowQueryPlanConfig::new(DataflowDirectionRequest::Auto),
        }
    }

    /// Return a request carrying a query-plan configuration.
    pub const fn with_query_plan_config(
        mut self,
        query_plan_config: DataflowQueryPlanConfig,
    ) -> Self {
        self.query_plan_config = query_plan_config;
        self
    }

    /// Return the direction-planning controls owned by this request.
    pub const fn query_plan_config(&self) -> DataflowQueryPlanConfig {
        self.query_plan_config
    }

    pub const fn remaining_witness_relations(&self) -> usize {
        self.budget.remaining().witness_relations
    }

    /// Reserve solver work with cancellation checkpoints around staging.
    ///
    /// The second check catches cancellation observed during staging. The
    /// token remains cooperative rather than synchronized with assignment, so
    /// cancellation may still race immediately after the final checkpoint.
    pub fn reserve(&mut self, work: SolverWork) -> Option<SolverTermination> {
        if self.cancellation.is_cancelled() {
            return Some(SolverTermination::Cancelled);
        }
        let staged = match self.budget.staged_charge(work) {
            Ok(staged) => staged,
            Err(exceeded) => return Some(SolverTermination::ExceededBudget(exceeded)),
        };
        if self.cancellation.is_cancelled() {
            return Some(SolverTermination::Cancelled);
        }
        *self.budget = staged;
        None
    }

    /// Atomically reserve required work while treating one independent charge
    /// as best-effort.
    ///
    /// `Ok(Ok(()))` means both charges were committed, while `Ok(Err(_))`
    /// means only the required charge was committed because the optional
    /// charge did not fit; that refusal carries the verdict the caller joins.
    /// Cancellation and required-budget failures commit neither.
    pub fn reserve_optional_witness_relations(
        &mut self,
        required: SolverWork,
        witness_relations: usize,
    ) -> Result<Result<(), SolverBudgetExceeded>, SolverTermination> {
        if self.cancellation.is_cancelled() {
            return Err(SolverTermination::Cancelled);
        }
        let required = self
            .budget
            .staged_charge(required)
            .map_err(SolverTermination::ExceededBudget)?;
        // The last checkpoint precedes the optional charge: once that charge
        // is refused, its refusal is returned, never dropped for a
        // cancellation observed after it.
        if self.cancellation.is_cancelled() {
            return Err(SolverTermination::Cancelled);
        }
        let optional = SolverWork {
            witness_relations,
            ..SolverWork::default()
        };
        let (staged, optional_retained) = match required.staged_charge(optional) {
            Ok(combined) => (combined, Ok(())),
            Err(refused) => (required, Err(refused)),
        };
        *self.budget = staged;
        Ok(optional_retained)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#8389: solver replay preflight recorded refused work")]
    fn replay_fit_does_not_record_a_refusal() {
        let budget = SolverBudget::uniform(1);
        let work = SolverWork {
            interned_facts: 2,
            ..SolverWork::default()
        };
        assert!(!budget.replay_fits(work));
        assert_eq!(budget.refusal_count(), 0);
        assert!(budget.check(work).is_err());
        assert_eq!(budget.refusal_count(), 1);
    }

    #[test]
    fn failed_budget_charge_is_atomic_and_identifies_dimension() {
        let mut budget = SolverBudget::new(SolverWork {
            interned_facts: 2,
            reached_states: 10,
            flow_evaluations: 10,
            callback_rows: 10,
            propagated_outputs: 10,
            end_summaries: 10,
            incoming_calls: 10,
            provider_materializations: 10,
            summary_applications: 10,
            coverage_rows: 10,
            witness_relations: 10,
            ..SolverWork::default()
        });
        budget
            .charge(SolverWork {
                interned_facts: 2,
                ..SolverWork::default()
            })
            .unwrap();
        let before = budget.used();

        let exceeded = budget
            .charge(SolverWork {
                interned_facts: 1,
                ..SolverWork::default()
            })
            .unwrap_err();

        assert_eq!(exceeded.dimension(), SolverBudgetDimension::InternedFacts);
        assert_eq!(exceeded.limit(), 2);
        assert_eq!(exceeded.attempted(), 3);
        assert_eq!(budget.used(), before);
    }

    #[test]
    fn staged_charge_does_not_mutate_source_budget() {
        let budget = SolverBudget::uniform(4);

        let staged = budget
            .staged_charge(SolverWork {
                reached_states: 3,
                ..SolverWork::default()
            })
            .unwrap();

        assert_eq!(budget.used(), SolverWork::default());
        assert_eq!(staged.used().reached_states, 3);
        assert_eq!(staged.used().saturating_sub(budget.used()), staged.used());
    }

    #[test]
    fn request_reservation_does_not_commit_after_cancellation() {
        let cancellation = CancellationToken::cancel_after_checks_for_test(2);
        let mut budget = SolverBudget::uniform(4);
        let mut request = DataflowRequest::new(&mut budget, &cancellation);

        assert_eq!(
            request.reserve(SolverWork {
                reached_states: 3,
                ..SolverWork::default()
            }),
            Some(SolverTermination::Cancelled)
        );
        assert_eq!(request.budget.used(), SolverWork::default());
    }

    #[test]
    fn request_reservation_commits_once_when_active() {
        let cancellation = CancellationToken::default();
        let mut budget = SolverBudget::uniform(4);
        let mut request = DataflowRequest::new(&mut budget, &cancellation);
        let charge = SolverWork {
            reached_states: 3,
            ..SolverWork::default()
        };

        assert_eq!(request.reserve(charge), None);
        assert_eq!(request.budget.used(), charge);
    }

    #[test]
    fn optional_reservation_commits_required_work_when_optional_work_does_not_fit() {
        let cancellation = CancellationToken::default();
        let mut budget = SolverBudget::new(SolverWork {
            reached_states: 1,
            witness_relations: 0,
            ..SolverWork::uniform(10)
        });
        let mut request = DataflowRequest::new(&mut budget, &cancellation);

        assert_eq!(
            request
                .reserve_optional_witness_relations(
                    SolverWork {
                        reached_states: 1,
                        ..SolverWork::default()
                    },
                    1,
                )
                .map(|optional| optional.is_ok()),
            Ok(false)
        );
        assert_eq!(request.budget.used().reached_states, 1);
        assert_eq!(request.budget.used().witness_relations, 0);
    }
}
