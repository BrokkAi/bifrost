//! Type-flow result contracts: class-set statuses, absent-member findings,
//! root exhaustion evidence, and feedback limits. The solver stays in
//! `brokk-bifrost-flow`.

use super::site::{DynamicWriteEvidence, MemberAccessSite};
use super::summary_profile::TypeFlowSummaryProfile;
use crate::dataflow::budget::{SolverBudgetExceeded, SolverWork};
use crate::dataflow::witness::{SummaryWitness, SummaryWitnessError};
use brokk_bifrost_analysis::analyzer::ProjectFile;
use brokk_bifrost_analysis::analyzer::semantic::{
    ClassIdentity, ConstructorResultOrigin, MemberLookupHit, ProcedureHandle,
    SemanticBudgetExceeded, SemanticProcedureReference, SourceSite, SourceSpan, UnknownReason,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassSetStatus {
    Known,
    Partial,
    NoInformation,
    Inconclusive,
}

impl ClassSetStatus {
    /// Every status label, in enum declaration order. Row-field registries
    /// read this so the publishable value set cannot drift from the enum.
    pub const LABELS: &[&str] = &["known", "partial", "no_information", "inconclusive"];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Partial => "partial",
            Self::NoInformation => "no_information",
            Self::Inconclusive => "inconclusive",
        }
    }

    /// The weaker of two statuses: an inconclusive answer means the site was
    /// not fully answered, a partial answer means some value was unclassified,
    /// and a known answer outranks only no information at all.
    pub const fn weakest(self, other: Self) -> Self {
        const fn rank(status: ClassSetStatus) -> u8 {
            match status {
                ClassSetStatus::Inconclusive => 3,
                ClassSetStatus::Partial => 2,
                ClassSetStatus::Known => 1,
                ClassSetStatus::NoInformation => 0,
            }
        }
        if rank(self) >= rank(other) {
            self
        } else {
            other
        }
    }
}

/// The classes and Unknown reasons that reached one typed class-set site under
/// one root, plus the status a consumer may act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverClassSet {
    pub site: MemberAccessSite,
    pub classes: Vec<(ClassIdentity, SourceSite)>,
    /// One exact call or access result that introduced this receiver.
    /// Conservative value flow can add other meetings from the producer's
    /// inputs; consumers must independently prove the stable local binding,
    /// exact producer, and exhaustive member lookup before using this origin.
    pub constructor_origin: Option<ConstructorResultOrigin>,
    /// The exact call or access result passed the language's stable-local
    /// receiver proof. Consumers may use this only with exhaustive dispatch.
    pub exact_result_receiver_proven: bool,
    /// Exact declarations that proved a class in `classes` has this member.
    /// Retained so feedback consumes the same lookup verdict that authorized
    /// the Known set instead of repeating a language query.
    pub member_declarations: Vec<(ClassIdentity, MemberLookupHit)>,
    /// Unknown value-flow atoms or uncertain meetings, separated from
    /// member-lookup uncertainty so a consumer can use another structured
    /// member inventory without treating it as a complete class set.
    pub flow_unknown: Vec<UnknownReason>,
    pub unknown: Vec<UnknownReason>,
    pub dynamic_writes: Vec<DynamicWriteEvidence>,
    pub status: ClassSetStatus,
}

/// A member access with complete receiver classes and an admitted value
/// alternative whose class does not declare the member. Membership inferred
/// only by guarding an unmodeled producer is insufficient. This is not a proof
/// that every control-flow condition on a runtime path is jointly feasible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbsentMemberFinding {
    pub root: ProcedureHandle,
    pub site: MemberAccessSite,
    pub class: ClassIdentity,
    pub origin: SourceSite,
    /// The independently reconstructed evidence for this Proven finding.
    ///
    /// A retention-truncated marker is an `Ok` witness with an explicit
    /// truncation cause. An `Err` preserves why evidence could not be
    /// reconstructed without weakening the finding's class-set proof.
    pub witness: Result<SummaryWitness, SummaryWitnessError>,
    pub proof: AbsentMemberProof,
    /// Later accesses masked by the first failing access, in stable source order.
    pub also_fails_at: Vec<(ProjectFile, SourceSpan)>,
}

/// How strongly an [`AbsentMemberFinding`] is established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbsentMemberProof {
    /// The receiver set is complete: every value that reaches the site is
    /// classified, so the class is one of a closed set of alternatives.
    Proven,
    /// The class certainly reaches the site and lacks the member, but other
    /// receiver values may remain unclassified, a listed global dynamic write
    /// may install the member, or a declared parameter may rely on a single
    /// closed workspace-class annotation. `remainders` is the sorted set of
    /// Unknown reasons the receiver set carried.
    Conditional {
        remainders: Vec<UnknownReason>,
        unbounded_dynamic_writes: Vec<DynamicWriteEvidence>,
    },
}

impl AbsentMemberProof {
    /// Every tier label, in enum declaration order. Row-field registries read
    /// this so the publishable value set cannot drift from the enum.
    pub const LABELS: &[&str] = &["proven", "conditional"];

    pub const fn label(&self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Conditional { .. } => "conditional",
        }
    }

    pub const fn is_proven(&self) -> bool {
        matches!(self, Self::Proven)
    }
}

/// Whether one live root result may be persisted by a higher projection
/// layer without promoting request-local failure into a durable answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeFlowRootPersistenceStatus {
    Eligible,
    Ineligible(TypeFlowRootPersistenceRejection),
}

/// Engine-owned reason a root result must not cross a request boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeFlowRootPersistenceRejection {
    SolverIncomplete,
    SemanticBudget,
    ProviderFailure,
    FeedbackFallback,
}

/// A request-level fact that bars a root from durable publication although
/// its own solve stopped on no lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RootTransactionBar {
    /// Some plan attempt in this request observed a transient provider
    /// failure, which a later uncached lookup could hide.
    ProviderFailure,
    /// The result is an earlier feedback iteration's, returned because a
    /// later iteration stopped short.
    FeedbackFallback,
}

impl From<RootTransactionBar> for TypeFlowRootPersistenceRejection {
    fn from(bar: RootTransactionBar) -> Self {
        match bar {
            RootTransactionBar::ProviderFailure => Self::ProviderFailure,
            RootTransactionBar::FeedbackFallback => Self::FeedbackFallback,
        }
    }
}

/// The stage of one root's solve that could not pay a semantic charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SemanticExhaustionStage {
    /// The workspace field-slot index the plan read.
    FieldSlotIndex,
    /// Guard-binding, correlation, or field refinement during the plan build,
    /// including the source-refinement rounds that rebuild the plan.
    PlanRefinement,
    /// The value-flow solve of the root's plan.
    ValueFlowSolve,
}

impl SemanticExhaustionStage {
    pub const fn label(self) -> &'static str {
        match self {
            Self::FieldSlotIndex => "field_slot_index",
            Self::PlanRefinement => "plan_refinement",
            Self::ValueFlowSolve => "value_flow_solve",
        }
    }
}

/// The role of one independently bounded solver run inside a root's type-flow
/// transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeFlowSolvePhase {
    ExploratoryRefinement,
    RefinedPlan,
    SummaryMaintenance,
    ReusableTrial,
    Witness,
}

impl TypeFlowSolvePhase {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ExploratoryRefinement => "exploratory_refinement",
            Self::RefinedPlan => "refined_plan",
            Self::SummaryMaintenance => "summary_maintenance",
            Self::ReusableTrial => "reusable_trial",
            Self::Witness => "witness",
        }
    }
}

/// One lane that stopped a root short of a complete answer.
///
/// Every variant names the exact charge that failed where the charge was
/// typed. `Semantic { exceeded: None }` is the one lane the producing code
/// does not type today: the field-slot index's transient resolver-budget
/// stop, which records no dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RootExhaustedLane {
    /// The dataflow solver stopped before a fixed point on one solver lane.
    Solver(SolverBudgetExceeded),
    /// The solve was cancelled before a fixed point.
    Cancelled,
    /// A semantic-work lane was exhausted in one stage of the root's solve.
    Semantic {
        stage: SemanticExhaustionStage,
        exceeded: Option<SemanticBudgetExceeded>,
    },
}

/// Why one root retained incomplete evidence, kept per lane rather than as a
/// count so a consumer can attribute the root without an instrumented build.
///
/// Empty exactly when the root reached a fixed point and paid every semantic
/// charge its plan and solve asked for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RootIncompleteEvidence {
    /// Every lane that stopped this root, in the order the solve observed
    /// them: the solver stop first, then the semantic stages.
    pub lanes: Vec<RootExhaustedLane>,
    /// The feedback iteration whose plan produced this evidence, counting
    /// from zero.
    pub feedback_iteration: usize,
}

impl RootIncompleteEvidence {
    /// The completeness contract later consumers (#2943, #2945, #2949) build
    /// on: the root is complete exactly when its solve reached a fixed point
    /// and no plan refinement stopped short. A provider failure on the root
    /// never reaches interpretation (the plan build fails first), and
    /// solver-budget exhaustion terminates the solver before a fixed point.
    /// Discovery cancellation remains operational even if the solver reaches
    /// a fixed point over its retained inputs. Boundary-only incompleteness --
    /// an open dispatch arm, a callee the closure never mounted, the closure
    /// procedure cap --
    /// still terminates at a fixed point and is expressed per sink through
    /// the Unknown reasons, never through this predicate.
    pub fn complete(&self) -> bool {
        !self.lanes.iter().any(|lane| match lane {
            RootExhaustedLane::Solver(_) | RootExhaustedLane::Cancelled => true,
            RootExhaustedLane::Semantic { stage, .. } => {
                *stage == SemanticExhaustionStage::PlanRefinement
            }
        })
    }

    /// The semantic-work budget was exhausted while this root was discovered
    /// or solved. Executors surface this as their `semantic_budget_exhausted`
    /// diagnostic.
    pub fn semantic_budget_exhausted(&self) -> bool {
        self.lanes
            .iter()
            .any(|lane| matches!(lane, RootExhaustedLane::Semantic { .. }))
    }

    /// Whether a root with this evidence may be persisted. Stable typed open
    /// boundaries remain eligible; resource exhaustion, incomplete solves,
    /// transient provider failures, and feedback fallback do not. The lanes
    /// rank first, semantic exhaustion above solver incompleteness; a
    /// request-level `bar` decides only a root whose lanes are clean.
    #[doc(hidden)]
    pub fn persistence_status(
        &self,
        bar: Option<RootTransactionBar>,
    ) -> TypeFlowRootPersistenceStatus {
        if self.semantic_budget_exhausted() {
            TypeFlowRootPersistenceStatus::Ineligible(
                TypeFlowRootPersistenceRejection::SemanticBudget,
            )
        } else if !self.complete() {
            TypeFlowRootPersistenceStatus::Ineligible(
                TypeFlowRootPersistenceRejection::SolverIncomplete,
            )
        } else if let Some(bar) = bar {
            TypeFlowRootPersistenceStatus::Ineligible(bar.into())
        } else {
            TypeFlowRootPersistenceStatus::Eligible
        }
    }
}

/// Work and termination detail for one independently bounded solver run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeFlowSolveAttempt {
    pub phase: TypeFlowSolvePhase,
    pub work: SolverWork,
    pub budget_exhaustion: Option<SolverBudgetExceeded>,
}

/// Bound on discover-plan-solve passes for one root. One pass preserves the
/// pre-feedback behavior; later passes consume receiver hints derived from the
/// preceding result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FeedbackLimits {
    max_iterations: usize,
}

impl FeedbackLimits {
    pub fn new(max_iterations: usize) -> Self {
        assert!(
            max_iterations > 0,
            "type-flow feedback requires at least one solve iteration"
        );
        Self { max_iterations }
    }

    pub const fn max_iterations(self) -> usize {
        self.max_iterations
    }
}

impl Default for FeedbackLimits {
    fn default() -> Self {
        Self::new(3)
    }
}

impl TypeFlowRootResult {
    /// A freshly interpreted root: every reusable-summary counter starts at
    /// zero and the profile is empty. The solver fills the counters in place.
    #[doc(hidden)]
    pub fn new(
        root: SemanticProcedureReference,
        class_sets: Vec<ReceiverClassSet>,
        findings: Vec<AbsentMemberFinding>,
        solver_attempts: Vec<TypeFlowSolveAttempt>,
        incomplete_evidence: RootIncompleteEvidence,
        transaction_bar: Option<RootTransactionBar>,
    ) -> Self {
        Self {
            root,
            class_sets,
            findings,
            solver_attempts,
            incomplete_evidence,
            transaction_bar,
            reusable_summary_hits: 0,
            reusable_summary_misses: 0,
            reusable_root_summary_hits: 0,
            reusable_root_summary_observation_rejections: 0,
            published_summaries: 0,
            summary_profile: TypeFlowSummaryProfile::default(),
        }
    }

    /// Replace the request-level durable-publication bar.
    #[doc(hidden)]
    pub fn set_transaction_bar(&mut self, bar: Option<RootTransactionBar>) {
        self.transaction_bar = bar;
    }

    /// See [`RootIncompleteEvidence::complete`].
    pub fn complete(&self) -> bool {
        self.incomplete_evidence.complete()
    }

    /// See [`RootIncompleteEvidence::semantic_budget_exhausted`].
    pub fn semantic_budget_exhausted(&self) -> bool {
        self.incomplete_evidence.semantic_budget_exhausted()
    }

    /// Engine-owned durable-publication gate; see
    /// [`RootIncompleteEvidence::persistence_status`].
    pub fn persistence_status(&self) -> TypeFlowRootPersistenceStatus {
        self.incomplete_evidence
            .persistence_status(self.transaction_bar)
    }

    /// The first typed semantic charge this root could not pay, when any lane
    /// named one.
    #[doc(hidden)]
    pub fn semantic_exhaustion(&self) -> Option<SemanticBudgetExceeded> {
        self.incomplete_evidence
            .lanes
            .iter()
            .find_map(|lane| match lane {
                RootExhaustedLane::Semantic { exceeded, .. } => *exceeded,
                RootExhaustedLane::Solver(_) | RootExhaustedLane::Cancelled => None,
            })
    }

    #[doc(hidden)]
    pub fn mark_feedback_fallback(&mut self) {
        assert!(
            self.incomplete_evidence.lanes.is_empty(),
            "only a complete iteration is kept as a feedback fallback: {:?}",
            self.incomplete_evidence
        );
        self.transaction_bar = Some(RootTransactionBar::FeedbackFallback);
    }
}

/// Everything one root's solve concluded.
#[derive(Debug)]
pub struct TypeFlowRootResult {
    pub root: SemanticProcedureReference,
    pub class_sets: Vec<ReceiverClassSet>,
    pub findings: Vec<AbsentMemberFinding>,
    /// Complete ordered collection of independently bounded solver runs made
    /// while producing this root result.
    pub solver_attempts: Vec<TypeFlowSolveAttempt>,
    /// The lanes that stopped this root, empty when it answered completely.
    /// [`Self::complete`], [`Self::semantic_budget_exhausted`] and
    /// [`Self::persistence_status`] derive from it.
    pub incomplete_evidence: RootIncompleteEvidence,
    /// The request-level fact, when any, that bars this root from durable
    /// publication although its lanes are clean.
    transaction_bar: Option<RootTransactionBar>,
    /// Cross-root procedure-summary lookups served by a reusable class-set
    /// relation while computing this result.
    pub reusable_summary_hits: usize,
    /// Cross-root procedure-summary entry facts that had no reusable relation.
    pub reusable_summary_misses: usize,
    /// Witnessless trials whose exact Zero-entry root relation was restored
    /// from a reusable class-set summary.
    pub reusable_root_summary_hits: usize,
    /// Root-summary hits rejected because at least one current plan sink had
    /// no remapped Meeting. Such a missing row cannot distinguish a fresh
    /// `NotReached` result from an inconclusive one, so the root is solved
    /// normally instead.
    pub reusable_root_summary_observation_rejections: usize,
    /// Complete reusable entry relations whose semantic content was newly
    /// published or replaced. An attachment-only durable provenance refresh
    /// is excluded; when persistence is unavailable, a new in-memory relation
    /// is counted instead.
    pub published_summaries: usize,
    /// Typed attribution for summary preparation, lookup, and publication
    /// paths that could not reuse or retain a relation.
    pub summary_profile: TypeFlowSummaryProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldSlotIndexAcquisitionKind {
    MemoryHit,
    PersistentHit,
    Built,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldSlotIndexMissReason {
    NoSemanticKey,
    NoPersistentStore,
    KeyMiss,
    PersistenceValidation,
    StoreFailure,
    PersistenceReplayBudget,
    MemoryReplayBudget,
}
