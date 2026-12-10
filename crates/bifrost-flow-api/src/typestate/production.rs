//! Typestate production-cache contracts.

use std::fmt;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractObject, CallSiteId, DeclarationLocator, SemanticExecutionBudget,
    SemanticExecutionBudgetCharge, SemanticExecutionBudgetSnapshot, SemanticLocator, SemanticWork,
    SignedIntegerMagnitude, ValueId,
};

use super::fact::TypestateSummaryResult;
use super::summary::{ProtocolSummaryCacheStatus, ProtocolSummaryError, ProtocolSummarySolveError};
use crate::dataflow::reusable_summary::{SummaryPort, SummaryPublicationError};

/// Monotonic cache lifecycle counts. Evictions count retained entries.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProductionSummaryLifecycleCounters {
    pub hits: usize,
    pub misses: usize,
    pub rejections: usize,
    pub evictions: usize,
    pub recomputations: usize,
}

impl ProductionSummaryLifecycleCounters {
    pub fn saturating_add_assign(&mut self, other: Self) {
        self.hits = self.hits.saturating_add(other.hits);
        self.misses = self.misses.saturating_add(other.misses);
        self.rejections = self.rejections.saturating_add(other.rejections);
        self.evictions = self.evictions.saturating_add(other.evictions);
        self.recomputations = self.recomputations.saturating_add(other.recomputations);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypestateProductionCacheStatus {
    Hit,
    MissPublished,
    MissIncomplete,
    MissCapacityRejected,
}

/// A call that a precise callee summary resolves, whose callee may first
/// initialize its declaring type (#13668). Class initialization (`<clinit>`:
/// static blocks and static field initializers, possibly in another file) is
/// not part of any callee body, so the summary does not cover it. The fact is
/// derived from the callee's shape and declaring type, and retained with the
/// bounded in-memory result cache, never persisted. A consumer closes it only
/// with a fact that proves class
/// initialization cannot affect its protocol state, such as a tracked resource
/// proven non-escaping; until one exists it stays open and the answer is
/// inconclusive.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClassInitialization {
    pub caller: SemanticLocator,
    pub call: CallSiteId,
    pub class: DeclarationLocator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RootCallClosureIncompleteReason {
    BudgetStop,
    CoverageRefused,
    OpenCall,
    OpenEffect,
    ExternalCall,
    UnprovenCall,
    OutstandingObligation,
    UnavailableProjection,
}

#[cfg(test)]
mod root_call_closure_tests {
    use super::{RootCallClosure, RootCallClosureIncompleteReason};

    #[test]
    fn reached_inventory_requires_a_complete_closure() {
        let complete = RootCallClosure::new(Vec::new(), Vec::new(), Vec::new());
        assert_eq!(complete.complete_reached(), Some(&[][..]));
        let stopped = RootCallClosure::new(
            Vec::new(),
            vec![RootCallClosureIncompleteReason::BudgetStop],
            Vec::new(),
        );
        assert!(stopped.complete_reached().is_none());
    }
}

/// Live provider-execution state whose work must be reproduced on an exact hit.
#[derive(Debug, Clone, Copy)]
pub enum ProductionTypestateExecutionContext<'a> {
    Workspace,
    Policy(&'a SemanticExecutionBudget),
}

impl ProductionTypestateExecutionContext<'_> {
    #[doc(hidden)]
    pub fn snapshot(self) -> Option<SemanticExecutionBudgetSnapshot> {
        match self {
            Self::Workspace => None,
            Self::Policy(budget) => Some(budget.snapshot()),
        }
    }

    #[doc(hidden)]
    pub fn semantic_allowance_key(self, remaining: SemanticWork) -> SemanticWork {
        match self {
            Self::Workspace => remaining,
            // A standalone policy evaluator owns one repository per batch and
            // one configured budget class for all policies. Presentation-only
            // compilation can consume slightly different bookkeeping work;
            // accepted hits replay their exact solve charge and are published
            // only when no budget boundary affected the result.
            Self::Policy(_) => SemanticWork::default(),
        }
    }

    #[doc(hidden)]
    pub fn charge_since(
        self,
        snapshot: Option<&SemanticExecutionBudgetSnapshot>,
    ) -> Option<Option<SemanticExecutionBudgetCharge>> {
        match self {
            Self::Workspace => Some(None),
            Self::Policy(budget) => budget
                .charge_since(snapshot.expect("policy execution context retains an exact snapshot"))
                .map(Some),
        }
    }

    #[doc(hidden)]
    pub fn replay_charge(
        self,
        snapshot: Option<&SemanticExecutionBudgetSnapshot>,
        charge: Option<&SemanticExecutionBudgetCharge>,
    ) -> bool {
        match (self, snapshot, charge) {
            (Self::Workspace, None, None) => true,
            (Self::Policy(budget), Some(snapshot), Some(charge)) => {
                budget.replay_charge(snapshot, charge)
            }
            _ => false,
        }
    }
}

/// Query-lifetime proof of the represented local call graph. A refused
/// admission or an open boundary prevents exclusion of any observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootCallClosure {
    complete: bool,
    reached: Vec<SemanticLocator>,
    incomplete_reasons: Vec<RootCallClosureIncompleteReason>,
    class_initializations: Vec<ClassInitialization>,
}

impl RootCallClosure {
    /// Completeness is derived: a closure is complete exactly when no reason
    /// stopped it.
    #[doc(hidden)]
    pub fn new(
        reached: Vec<SemanticLocator>,
        incomplete_reasons: Vec<RootCallClosureIncompleteReason>,
        class_initializations: Vec<ClassInitialization>,
    ) -> Self {
        Self {
            complete: incomplete_reasons.is_empty(),
            reached,
            incomplete_reasons,
            class_initializations,
        }
    }

    #[doc(hidden)]
    pub fn heap_bytes(&self) -> usize {
        self.reached
            .capacity()
            .saturating_mul(std::mem::size_of::<SemanticLocator>())
            .saturating_add(
                self.reached
                    .iter()
                    .map(crate::dataflow::semantic_locator_heap_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(
                self.incomplete_reasons
                    .capacity()
                    .saturating_mul(std::mem::size_of::<RootCallClosureIncompleteReason>()),
            )
            .saturating_add(
                self.class_initializations
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ClassInitialization>()),
            )
            .saturating_add(
                self.class_initializations
                    .iter()
                    .map(|initialization| {
                        crate::dataflow::semantic_locator_heap_bytes(&initialization.caller)
                            .saturating_add(
                                crate::dataflow::summary_key::declaration_locator_heap_bytes(
                                    &initialization.class,
                                ),
                            )
                    })
                    .fold(0_usize, usize::saturating_add),
            )
    }

    pub fn excludes(&self, locator: &SemanticLocator) -> bool {
        self.complete && !self.reached.contains(locator)
    }

    pub const fn complete(&self) -> bool {
        self.complete
    }

    /// The represented root closure, only when every call/control obligation
    /// was completed. An incomplete closure cannot prove absence.
    pub fn complete_reached(&self) -> Option<&[SemanticLocator]> {
        self.complete.then_some(self.reached.as_slice())
    }

    pub fn incomplete_reasons(&self) -> &[RootCallClosureIncompleteReason] {
        &self.incomplete_reasons
    }

    /// Calls whose callee may run a class initializer that no summary covers.
    pub fn class_initializations(&self) -> &[ClassInitialization] {
        &self.class_initializations
    }

    /// Scoped call/control coverage justifies the summary dependencies this
    /// root consumes. External boundaries alone do not invalidate that proof.
    pub fn summary_completeness_justified(&self) -> bool {
        !self
            .incomplete_reasons
            .contains(&RootCallClosureIncompleteReason::CoverageRefused)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionTypestateSolveResult {
    projection_refusal: ProjectionRefusal,
    result: Arc<TypestateSummaryResult>,
    root_call_closure: RootCallClosure,
    cache_status: TypestateProductionCacheStatus,
    protocol_cache_status: Option<ProtocolSummaryCacheStatus>,
    published_protocol_summaries: usize,
    rejected_protocol_reuse: bool,
    lifecycle: ProductionSummaryLifecycleCounters,
}

impl ProductionTypestateSolveResult {
    /// A solve that was just computed or restored from the exact-result cache.
    /// A cache hit reuses no protocol summary, so it reports none.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        projection_refusal: ProjectionRefusal,
        result: Arc<TypestateSummaryResult>,
        root_call_closure: RootCallClosure,
        cache_status: TypestateProductionCacheStatus,
        protocol_cache_status: Option<ProtocolSummaryCacheStatus>,
        published_protocol_summaries: usize,
        rejected_protocol_reuse: bool,
        lifecycle: ProductionSummaryLifecycleCounters,
    ) -> Self {
        assert!(
            cache_status != TypestateProductionCacheStatus::Hit
                || (protocol_cache_status.is_none()
                    && published_protocol_summaries == 0
                    && !rejected_protocol_reuse),
            "an exact-result hit neither consults nor publishes protocol summaries"
        );
        Self {
            projection_refusal,
            result,
            root_call_closure,
            cache_status,
            protocol_cache_status,
            published_protocol_summaries,
            rejected_protocol_reuse,
            lifecycle,
        }
    }

    pub const fn projection_refused(&self) -> bool {
        matches!(self.projection_refusal, ProjectionRefusal::CallControl)
    }

    pub fn root_call_closure(&self) -> &RootCallClosure {
        &self.root_call_closure
    }
    pub fn result(&self) -> &TypestateSummaryResult {
        self.result.as_ref()
    }

    pub const fn cache_status(&self) -> TypestateProductionCacheStatus {
        self.cache_status
    }

    pub const fn protocol_cache_status(&self) -> Option<ProtocolSummaryCacheStatus> {
        self.protocol_cache_status
    }

    pub const fn published_protocol_summaries(&self) -> usize {
        self.published_protocol_summaries
    }

    pub const fn rejected_protocol_reuse(&self) -> bool {
        self.rejected_protocol_reuse
    }

    pub const fn lifecycle(&self) -> ProductionSummaryLifecycleCounters {
        self.lifecycle
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionRefusal {
    None,
    CallControl,
}

#[derive(Debug)]
pub enum ProductionTypestateSolveError {
    Protocol(ProtocolSummarySolveError),
    ProtocolKey(ProtocolSummaryError),
    SemanticPublication(SummaryPublicationError),
}

impl fmt::Display for ProductionTypestateSolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => error.fmt(formatter),
            Self::ProtocolKey(error) => error.fmt(formatter),
            Self::SemanticPublication(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ProductionTypestateSolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::ProtocolKey(error) => Some(error),
            Self::SemanticPublication(error) => Some(error),
        }
    }
}

impl From<SummaryPublicationError> for ProductionTypestateSolveError {
    fn from(error: SummaryPublicationError) -> Self {
        Self::SemanticPublication(error)
    }
}

/// The exact boundary or literal source of one immutable scalar snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectScalarSource {
    Port(SummaryPort),
    UnsignedInteger(u128),
    Boolean(bool),
    /// An exact structured string constant, spelled as its source text.
    ConstantString(Box<str>),
    IntegerOffset {
        source: ValueId,
        offset: SignedIntegerMagnitude,
    },
}

/// The source classification shared by typestate transfer consumers.
#[derive(Debug, Clone)]
pub enum TypestateTransferSource {
    Certified(Box<AbstractObject>),
    Uncertified,
    NoSource,
}
