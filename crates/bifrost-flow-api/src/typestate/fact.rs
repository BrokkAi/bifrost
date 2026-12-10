//! Typestate facts, uncertainty, errors, and the branded summary result.

use std::collections::BTreeSet;
use std::fmt;

use brokk_bifrost_core::hash::{HashMap, HashSet};

use super::binding::{
    BoundTypestateInitialSeed, CoverageCandidatePhase, CoverageDecisionKind,
    TypestateBindingContext, TypestateBindingPlan, TypestateBindingQuality,
    TypestateEventBindingId, TypestateObservationSite, TypestateSubjectId,
    TypestateTerminalBindingId,
};
use super::hash::{TypestateBindingPlanHash, TypestateProtocolHash};
use super::protocol::{CompiledProtocol, ProtocolStateId};
use crate::dataflow::backward_snapshot::BackwardSnapshotDataflowError;
use crate::dataflow::backward_snapshot::BackwardSnapshotDataflowResult;
use crate::dataflow::summary_result::{
    SummaryBoundaryKind, SummaryDataflowError, SummaryDataflowResult,
};
use crate::dataflow::witness::SummaryWitnessError;
use brokk_bifrost_analysis::analyzer::semantic::{
    CallSiteHandle, IcfgBoundaryKind, IcfgEdgeKind, ProcedureHandle, ProgramPointHandle,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TypestateUncertainty {
    AmbiguousDispatch = 0,
    UnknownCall = 1,
    ExternalCall = 2,
    Escape = 3,
    IncompleteAnalysis = 4,
    UnmatchedEvent = 5,
    ConditionalAlias = 6,
}

pub const MAX_TYPESTATE_CALLBACK_FACTS: usize = 8_192;

pub const MAX_TYPESTATE_CALLBACK_EXPANSIONS: usize = 65_536;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypestateUncertaintySet(u8);

impl TypestateUncertaintySet {
    pub const fn empty() -> Self {
        Self(0)
    }

    #[doc(hidden)]
    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, uncertainty: TypestateUncertainty) -> bool {
        self.0 & (1 << uncertainty as u8) != 0
    }

    #[doc(hidden)]
    pub const fn with(self, uncertainty: TypestateUncertainty) -> Self {
        Self(self.0 | (1 << uncertainty as u8))
    }

    #[doc(hidden)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypestateFact(#[doc(hidden)] pub TypestateFactKind);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum TypestateFactKind {
    Zero,
    State {
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        state: ProtocolStateId,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    },
    Violation {
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        violation: TypestateViolation,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    },
    NonViolation {
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        event_binding: TypestateEventBindingId,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    },
    Terminal {
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        terminal_binding: TypestateTerminalBindingId,
        state: ProtocolStateId,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypestateViolation {
    event_binding: TypestateEventBindingId,
    from: ProtocolStateId,
    to: ProtocolStateId,
}

impl TypestateViolation {
    #[doc(hidden)]
    pub const fn new(
        event_binding: TypestateEventBindingId,
        from: ProtocolStateId,
        to: ProtocolStateId,
    ) -> Self {
        Self {
            event_binding,
            from,
            to,
        }
    }

    pub const fn event_binding(self) -> TypestateEventBindingId {
        self.event_binding
    }

    pub const fn from(self) -> ProtocolStateId {
        self.from
    }

    pub const fn to(self) -> ProtocolStateId {
        self.to
    }
}

impl TypestateFact {
    pub const fn zero() -> Self {
        Self(TypestateFactKind::Zero)
    }

    #[doc(hidden)]
    pub fn matches_plan(
        &self,
        protocol: &CompiledProtocol,
        bindings: &TypestateBindingPlan,
    ) -> bool {
        fact_matches_plan(protocol, bindings, *self)
    }

    #[doc(hidden)]
    pub const fn state(
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        state: ProtocolStateId,
    ) -> Self {
        Self::summary_state(
            plan,
            subject,
            state,
            TypestateUncertaintySet::empty(),
            false,
        )
    }

    #[doc(hidden)]
    pub const fn summary_state(
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        state: ProtocolStateId,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) -> Self {
        Self(TypestateFactKind::State {
            plan,
            subject,
            state,
            uncertainty,
            abstained,
        })
    }

    #[doc(hidden)]
    pub const fn summary_violation(
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        event_binding: TypestateEventBindingId,
        from: ProtocolStateId,
        to: ProtocolStateId,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) -> Self {
        Self(TypestateFactKind::Violation {
            plan,
            subject,
            violation: TypestateViolation {
                event_binding,
                from,
                to,
            },
            uncertainty,
            abstained,
        })
    }

    #[doc(hidden)]
    pub const fn summary_non_violation(
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        event_binding: TypestateEventBindingId,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) -> Self {
        Self(TypestateFactKind::NonViolation {
            plan,
            subject,
            event_binding,
            uncertainty,
            abstained,
        })
    }

    #[doc(hidden)]
    pub const fn summary_terminal(
        plan: TypestateBindingPlanHash,
        subject: TypestateSubjectId,
        terminal_binding: TypestateTerminalBindingId,
        state: ProtocolStateId,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) -> Self {
        Self(TypestateFactKind::Terminal {
            plan,
            subject,
            terminal_binding,
            state,
            uncertainty,
            abstained,
        })
    }

    pub const fn subject(self) -> Option<TypestateSubjectId> {
        match self.0 {
            TypestateFactKind::Zero => None,
            TypestateFactKind::State { subject, .. }
            | TypestateFactKind::Violation { subject, .. }
            | TypestateFactKind::NonViolation { subject, .. }
            | TypestateFactKind::Terminal { subject, .. } => Some(subject),
        }
    }

    pub const fn binding_plan_hash(self) -> Option<TypestateBindingPlanHash> {
        match self.0 {
            TypestateFactKind::Zero => None,
            TypestateFactKind::State { plan, .. }
            | TypestateFactKind::Violation { plan, .. }
            | TypestateFactKind::NonViolation { plan, .. }
            | TypestateFactKind::Terminal { plan, .. } => Some(plan),
        }
    }

    pub const fn protocol_state(self) -> Option<ProtocolStateId> {
        match self.0 {
            TypestateFactKind::Zero => None,
            TypestateFactKind::State { state, .. } => Some(state),
            TypestateFactKind::Violation { violation, .. } => Some(violation.to),
            TypestateFactKind::NonViolation { .. } => None,
            TypestateFactKind::Terminal { state, .. } => Some(state),
        }
    }

    #[doc(hidden)]
    pub const fn state_observation(
        self,
    ) -> Option<(
        TypestateSubjectId,
        ProtocolStateId,
        TypestateUncertaintySet,
        bool,
    )> {
        match self.0 {
            TypestateFactKind::State {
                subject,
                state,
                uncertainty,
                abstained,
                ..
            } => Some((subject, state, uncertainty, abstained)),
            TypestateFactKind::Zero
            | TypestateFactKind::Violation { .. }
            | TypestateFactKind::NonViolation { .. }
            | TypestateFactKind::Terminal { .. } => None,
        }
    }

    pub const fn uncertainty(self) -> TypestateUncertaintySet {
        match self.0 {
            TypestateFactKind::Zero => TypestateUncertaintySet::empty(),
            TypestateFactKind::State { uncertainty, .. }
            | TypestateFactKind::Violation { uncertainty, .. }
            | TypestateFactKind::NonViolation { uncertainty, .. }
            | TypestateFactKind::Terminal { uncertainty, .. } => uncertainty,
        }
    }

    pub const fn abstained(self) -> bool {
        matches!(
            self.0,
            TypestateFactKind::State {
                abstained: true,
                ..
            } | TypestateFactKind::Violation {
                abstained: true,
                ..
            } | TypestateFactKind::NonViolation {
                abstained: true,
                ..
            } | TypestateFactKind::Terminal {
                abstained: true,
                ..
            }
        )
    }

    /// A bound event applies only to a non-abstained state of its subject.
    /// An abstained fact stays at the state where analysis stopped.
    #[doc(hidden)]
    pub fn accepts_bound_event(self, subject: TypestateSubjectId) -> bool {
        match self.0 {
            TypestateFactKind::State {
                subject: fact_subject,
                abstained: false,
                ..
            } => fact_subject == subject,
            TypestateFactKind::Zero
            | TypestateFactKind::State { .. }
            | TypestateFactKind::Violation { .. }
            | TypestateFactKind::NonViolation { .. }
            | TypestateFactKind::Terminal { .. } => false,
        }
    }

    pub const fn violation(self) -> Option<TypestateViolation> {
        match self.0 {
            TypestateFactKind::Violation { violation, .. } => Some(violation),
            TypestateFactKind::Zero
            | TypestateFactKind::State { .. }
            | TypestateFactKind::NonViolation { .. }
            | TypestateFactKind::Terminal { .. } => None,
        }
    }

    /// The event binding a non-violating observation fired on.
    ///
    /// Public for the same reason [`Self::terminal_observation`] is: it is the
    /// only field that separates one `NonViolation` fact from another, and the
    /// only one that separates a `NonViolation` fact from the zero fact, so a
    /// caller canonicalizing observations cannot render a faithful projection
    /// without it.
    pub const fn non_violation_binding(self) -> Option<TypestateEventBindingId> {
        match self.0 {
            TypestateFactKind::NonViolation { event_binding, .. } => Some(event_binding),
            TypestateFactKind::Zero
            | TypestateFactKind::State { .. }
            | TypestateFactKind::Violation { .. }
            | TypestateFactKind::Terminal { .. } => None,
        }
    }

    pub const fn terminal_observation(
        self,
    ) -> Option<(TypestateTerminalBindingId, ProtocolStateId)> {
        match self.0 {
            TypestateFactKind::Terminal {
                terminal_binding,
                state,
                ..
            } => Some((terminal_binding, state)),
            TypestateFactKind::Zero
            | TypestateFactKind::State { .. }
            | TypestateFactKind::Violation { .. }
            | TypestateFactKind::NonViolation { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypestateFlowProblemError {
    ProtocolMismatch,
    ContextSensitiveBindingsUnsupported,
    AnalysisRootMismatch,
    BindingPlanMismatch,
    InvalidEntryFact,
    InvalidFactIdentity,
    InvalidFindingLimits,
    FindingBudgetExceeded,
    FindingCancelled,
    WitnessReconstruction(SummaryWitnessError),
}

impl fmt::Display for TypestateFlowProblemError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProtocolMismatch => {
                formatter.write_str("typestate binding plan was compiled for a different protocol")
            }
            Self::ContextSensitiveBindingsUnsupported => formatter.write_str(
                "the summary typestate client currently accepts only root-context bindings",
            ),
            Self::AnalysisRootMismatch => formatter.write_str(
                "an analysis-root terminal binding belongs to a different root procedure",
            ),
            Self::BindingPlanMismatch => {
                formatter.write_str("typestate result was produced by a different binding plan")
            }
            Self::InvalidEntryFact => formatter
                .write_str("typestate entry facts must be plan-branded state facts with valid IDs"),
            Self::InvalidFactIdentity => {
                formatter.write_str("typestate fact carries an ID from a different binding plan")
            }
            Self::InvalidFindingLimits => {
                formatter.write_str("typestate finding limits are zero or exceed hard limits")
            }
            Self::FindingBudgetExceeded => {
                formatter.write_str("typestate finding post-processing budget was exceeded")
            }
            Self::FindingCancelled => {
                formatter.write_str("typestate finding post-processing was cancelled")
            }
            Self::WitnessReconstruction(error) => {
                write!(
                    formatter,
                    "typestate witness reconstruction failed: {error}"
                )
            }
        }
    }
}

impl std::error::Error for TypestateFlowProblemError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WitnessReconstruction(error) => Some(error),
            Self::ProtocolMismatch
            | Self::ContextSensitiveBindingsUnsupported
            | Self::AnalysisRootMismatch
            | Self::BindingPlanMismatch
            | Self::InvalidEntryFact
            | Self::InvalidFactIdentity
            | Self::InvalidFindingLimits
            | Self::FindingBudgetExceeded
            | Self::FindingCancelled => None,
        }
    }
}

#[derive(Debug)]
pub enum TypestateSolveError {
    Contract(TypestateFlowProblemError),
    Dataflow(SummaryDataflowError),
}

impl fmt::Display for TypestateSolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(error) => error.fmt(formatter),
            Self::Dataflow(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for TypestateSolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Contract(error) => Some(error),
            Self::Dataflow(error) => Some(error),
        }
    }
}

impl From<TypestateFlowProblemError> for TypestateSolveError {
    fn from(error: TypestateFlowProblemError) -> Self {
        Self::Contract(error)
    }
}

impl From<SummaryDataflowError> for TypestateSolveError {
    fn from(error: SummaryDataflowError) -> Self {
        Self::Dataflow(error)
    }
}

/// A demanded typestate observation for a backward solve.
///
/// The fact is interpreted at `point` as an observation on the successor
/// side of the edge. The backward client computes the finite protocol-state
/// preimage rather than pretending that running the forward transfer over
/// reversed edges is sound.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypestateBackwardDemand {
    point: ProgramPointHandle,
    fact: TypestateFact,
}

impl TypestateBackwardDemand {
    pub const fn new(point: ProgramPointHandle, fact: TypestateFact) -> Self {
        Self { point, fact }
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn fact(&self) -> TypestateFact {
        self.fact
    }
}

/// A summary result branded with the exact protocol and binding plan that
/// produced its run-local IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypestateSummaryResult {
    protocol_hash: TypestateProtocolHash,
    binding_plan_hash: TypestateBindingPlanHash,
    bindings_complete: bool,
    bindings_summary_complete: bool,
    execution_complete: bool,
    result_complete: bool,
    result: SummaryDataflowResult<TypestateFact>,
}

impl TypestateSummaryResult {
    pub const fn protocol_hash(&self) -> TypestateProtocolHash {
        self.protocol_hash
    }

    pub const fn binding_plan_hash(&self) -> TypestateBindingPlanHash {
        self.binding_plan_hash
    }

    pub const fn bindings_complete(&self) -> bool {
        self.bindings_complete
    }

    /// Whether binding discovery covered every candidate needed for reuse.
    ///
    /// Unlike [`Self::bindings_complete`], this permits exhaustive modeled
    /// ambiguity because multiplicity and proof remain in the summary facts.
    pub const fn bindings_summary_complete(&self) -> bool {
        self.bindings_summary_complete
    }

    /// Whether every solved fact is free of uncertainty and abstention.
    pub const fn execution_complete(&self) -> bool {
        self.execution_complete
    }

    /// Whether the solver covered its result, or reviewed bindings closed it.
    pub const fn result_complete(&self) -> bool {
        self.result_complete
    }

    pub const fn result(&self) -> &SummaryDataflowResult<TypestateFact> {
        &self.result
    }

    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(self.result.retained_bytes())
    }

    pub fn is_complete(&self) -> bool {
        all_complete(
            self.bindings_complete,
            self.execution_complete,
            self.result_complete,
        )
    }

    /// Whether this solve is safe to project into a reusable protocol artifact.
    ///
    /// Modeled ambiguity, unknown/external calls, escape, and unmatched events
    /// remain sound summary effects. Cancellation, bounded truncation,
    /// incomplete bindings, abstention, and explicit incomplete-analysis facts
    /// do not.
    pub fn is_summary_publication_complete(&self) -> bool {
        self.bindings_summary_complete
            && self.result.caller_conversions().is_empty()
            && self.result_complete
            && self.result.facts().iter().all(|fact| {
                !fact.abstained()
                    && !fact
                        .uncertainty()
                        .contains(TypestateUncertainty::IncompleteAnalysis)
            })
    }
}

fn all_complete(bindings: bool, execution: bool, result: bool) -> bool {
    bindings && execution && result
}

fn observation_site_procedure(site: &TypestateObservationSite) -> &ProcedureHandle {
    site.program_point_handle()
        .expect(
            "TypestateBindingPlan::try_new validates program-point seeds with validate_seed_site",
        )
        .procedure()
}

fn analysis_subjects(
    bindings: &TypestateBindingPlan,
    root: &ProcedureHandle,
    entry_facts: &[TypestateFact],
    result_facts: &[TypestateFact],
) -> BTreeSet<TypestateSubjectId> {
    let mut subjects = bindings
        .initial_seeds()
        .iter()
        .filter(|binding| observation_site_procedure(binding.site()) == root)
        .map(|binding| binding.subject())
        .chain(entry_facts.iter().filter_map(|fact| fact.subject()))
        .chain(result_facts.iter().filter_map(|fact| fact.subject()))
        .collect::<BTreeSet<_>>();
    let mut pending = subjects.iter().copied().collect::<Vec<_>>();
    while let Some(source) = pending.pop() {
        for transfer in bindings.state_transfers_from(source) {
            if subjects.insert(transfer.result) {
                pending.push(transfer.result);
            }
        }
    }
    subjects
}

fn bindings_complete(
    bindings: &TypestateBindingPlan,
    subjects: &BTreeSet<TypestateSubjectId>,
) -> bool {
    bindings_have_quality(bindings, subjects, |quality| quality.is_definitive())
}

fn bindings_summary_complete(
    bindings: &TypestateBindingPlan,
    subjects: &BTreeSet<TypestateSubjectId>,
) -> bool {
    bindings_have_quality(bindings, subjects, |quality| quality.is_complete())
}

fn bindings_have_quality(
    bindings: &TypestateBindingPlan,
    subjects: &BTreeSet<TypestateSubjectId>,
    is_quality: impl Fn(&TypestateBindingQuality) -> bool,
) -> bool {
    bindings
        .subjects()
        .iter()
        .map(|binding| (binding.id(), binding.quality()))
        .chain(
            bindings
                .initial_seeds()
                .iter()
                .map(|binding| (binding.subject(), binding.quality())),
        )
        .chain(
            bindings
                .event_bindings()
                .iter()
                .map(|binding| (binding.subject(), binding.quality())),
        )
        .chain(
            bindings
                .terminal_bindings()
                .iter()
                .map(|binding| (binding.subject(), binding.quality())),
        )
        .filter(|(subject, _)| subjects.contains(subject))
        .all(|(_, quality)| is_quality(quality))
}

impl TypestateSummaryResult {
    /// Brand one solved summary result with the protocol and binding plan
    /// that produced its run-local IDs.
    #[doc(hidden)]
    pub fn new(
        protocol: &CompiledProtocol,
        bindings: &TypestateBindingPlan,
        root: &ProcedureHandle,
        entry_facts: &[TypestateFact],
        result: SummaryDataflowResult<TypestateFact>,
    ) -> Self {
        assert_eq!(protocol.hash(), bindings.protocol_hash());
        assert!(
            entry_facts
                .iter()
                .chain(result.facts())
                .all(|fact| fact.matches_plan(protocol, bindings)),
            "typestate summary result facts must match the protocol and binding plan"
        );
        let subjects = analysis_subjects(bindings, root, entry_facts, result.facts());
        let bindings_complete = bindings_complete(bindings, &subjects);
        let bindings_summary_complete = bindings_summary_complete(bindings, &subjects);
        let execution_complete = result
            .facts()
            .iter()
            .all(|fact| fact.uncertainty().is_empty() && !fact.abstained());
        let result_complete =
            result.is_complete() || reviewed_bindings_close_result_coverage(&result, bindings);
        Self {
            protocol_hash: protocol.hash(),
            binding_plan_hash: bindings.hash(),
            bindings_complete,
            bindings_summary_complete,
            execution_complete,
            result_complete,
            result,
        }
    }
}

#[derive(Debug)]
pub enum TypestateBackwardSolveError {
    Contract(TypestateFlowProblemError),
    Dataflow(BackwardSnapshotDataflowError),
}

impl fmt::Display for TypestateBackwardSolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(error) => error.fmt(formatter),
            Self::Dataflow(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for TypestateBackwardSolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Contract(error) => Some(error),
            Self::Dataflow(error) => Some(error),
        }
    }
}

impl From<TypestateFlowProblemError> for TypestateBackwardSolveError {
    fn from(error: TypestateFlowProblemError) -> Self {
        Self::Contract(error)
    }
}

impl From<BackwardSnapshotDataflowError> for TypestateBackwardSolveError {
    fn from(error: BackwardSnapshotDataflowError) -> Self {
        Self::Dataflow(error)
    }
}

/// The result of one root-scoped typestate backward solve.
#[derive(Debug, Clone)]
pub struct TypestateBackwardResult {
    protocol_hash: TypestateProtocolHash,
    binding_plan_hash: TypestateBindingPlanHash,
    bindings_complete: bool,
    execution_complete: bool,
    result_complete: bool,
    result: BackwardSnapshotDataflowResult<TypestateFact>,
}

impl TypestateBackwardResult {
    /// Brand one backward solve result with the protocol and binding plan that
    /// produced its run-local IDs. Completeness is derived from `result`,
    /// `bindings`, and the demanded subjects, never supplied by the caller.
    #[doc(hidden)]
    pub fn new(
        protocol: &CompiledProtocol,
        bindings: &TypestateBindingPlan,
        demands: &[TypestateBackwardDemand],
        result: BackwardSnapshotDataflowResult<TypestateFact>,
    ) -> Self {
        assert_eq!(protocol.hash(), bindings.protocol_hash());
        assert!(
            demands
                .iter()
                .map(|demand| demand.fact())
                .chain(result.facts().iter().copied())
                .all(|fact| fact.matches_plan(protocol, bindings)),
            "typestate backward result facts must match the protocol and binding plan"
        );
        let analysis_subjects: BTreeSet<TypestateSubjectId> = if demands
            .iter()
            .any(|demand| demand.fact().subject().is_none())
        {
            bindings
                .subjects()
                .iter()
                .map(|subject| subject.id())
                .collect()
        } else {
            demands
                .iter()
                .filter_map(|demand| demand.fact().subject())
                .chain(result.facts().iter().filter_map(|fact| fact.subject()))
                .collect()
        };
        let execution_complete = result
            .facts()
            .iter()
            .all(|fact| fact.uncertainty().is_empty() && !fact.abstained());
        let result_complete = result.is_complete()
            || reviewed_bindings_close_backward_result_coverage(&result, bindings);
        Self {
            protocol_hash: protocol.hash(),
            binding_plan_hash: bindings.hash(),
            bindings_complete: bindings_complete(bindings, &analysis_subjects),
            execution_complete,
            result_complete,
            result,
        }
    }

    pub const fn protocol_hash(&self) -> TypestateProtocolHash {
        self.protocol_hash
    }

    pub const fn binding_plan_hash(&self) -> TypestateBindingPlanHash {
        self.binding_plan_hash
    }

    pub const fn bindings_complete(&self) -> bool {
        self.bindings_complete
    }

    pub const fn execution_complete(&self) -> bool {
        self.execution_complete
    }

    pub const fn result(&self) -> &BackwardSnapshotDataflowResult<TypestateFact> {
        &self.result
    }

    pub fn is_complete(&self) -> bool {
        all_complete(
            self.bindings_complete,
            self.execution_complete,
            self.result_complete,
        )
    }
}

fn reviewed_bindings_close_backward_result_coverage(
    result: &BackwardSnapshotDataflowResult<TypestateFact>,
    bindings: &TypestateBindingPlan,
) -> bool {
    if !result.coverage().input_status().is_complete() || !has_reviewed_coverage_binding(bindings) {
        return false;
    }

    // Backward snapshot nodes include their exact call context. Keep relevance
    // at that granularity: aggregating by program point could let a reviewed
    // binding reached in one context close an unrelated gap in another.
    let snapshot = result.snapshot();
    let mut subjects_by_node = HashMap::<_, HashSet<_>>::default();
    for reached in result.reached() {
        if let Some(subject) = result.fact(reached.fact()).and_then(|fact| fact.subject()) {
            subjects_by_node
                .entry(reached.node())
                .or_default()
                .insert(subject);
        }
    }

    let mut closed_relevant_gap = false;
    for edge_id in result
        .coverage()
        .unproven_edges()
        .iter()
        .chain(result.coverage().partial_edges())
    {
        let Some(edge) = snapshot.edge(*edge_id) else {
            return false;
        };
        // A backward transfer consumes the fact at the original edge target.
        // If an unmodeled boundary has no exact preimage, no fact reaches the
        // source node, but the gap is still relevant to that demanded target.
        let Some(subjects) = subjects_by_node.get(&edge.target) else {
            continue;
        };
        let Some(point) = snapshot.node(edge.source).map(|node| node.point()) else {
            return false;
        };
        closed_relevant_gap = true;
        let context_root = snapshot
            .node(edge.source)
            .is_some_and(|node| node.call_context.is_empty());
        if !call_boundary_closed_for_subjects(
            bindings,
            subjects,
            edge.origin.as_ref(),
            point,
            coverage_arm(edge.kind),
            context_root,
        ) {
            return false;
        }
    }
    for boundary in result.coverage().boundaries() {
        let mut subjects = subjects_by_node
            .get(&boundary.at)
            .cloned()
            .unwrap_or_default();
        for (_, edge) in snapshot.successor_edges(boundary.at) {
            if edge.origin.as_ref() != boundary.origin.as_ref() {
                continue;
            }
            if let Some(target_subjects) = subjects_by_node.get(&edge.target) {
                subjects.extend(target_subjects);
            }
        }
        if subjects.is_empty() {
            continue;
        }
        let Some(point) = snapshot.node(boundary.at).map(|node| node.point()) else {
            return false;
        };
        match &boundary.kind {
            IcfgBoundaryKind::Dispatch(_) => {
                closed_relevant_gap = true;
                if !call_boundary_closed_for_subjects(
                    bindings,
                    &subjects,
                    boundary.origin.as_ref(),
                    point,
                    None,
                    snapshot
                        .node(boundary.at)
                        .is_some_and(|node| node.call_context.is_empty()),
                ) {
                    return false;
                }
            }
            IcfgBoundaryKind::Limit(_) | IcfgBoundaryKind::Continuation { .. } => return false,
        }
    }

    // An incomplete provider envelope alone is not enough evidence to erase a
    // gap. At least one concrete edge or dispatch boundary relevant to this
    // demand must have been discharged by reviewed, subject-specific coverage.
    result.termination().is_fixed_point() && closed_relevant_gap
}

fn fact_matches_plan(
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    fact: TypestateFact,
) -> bool {
    match fact.0 {
        TypestateFactKind::Zero => true,
        TypestateFactKind::State {
            plan,
            subject,
            state,
            ..
        } => {
            plan == bindings.hash()
                && bindings.subject(subject).is_some()
                && protocol.state_key(state).is_some()
        }
        TypestateFactKind::Violation {
            plan,
            subject,
            violation,
            ..
        } => {
            plan == bindings.hash()
                && bindings.subject(subject).is_some()
                && bindings
                    .event_binding(violation.event_binding())
                    .is_some_and(|binding| binding.subject() == subject)
                && protocol.state_key(violation.from()).is_some()
                && protocol.state_key(violation.to()).is_some()
        }
        TypestateFactKind::NonViolation {
            plan,
            subject,
            event_binding,
            ..
        } => {
            plan == bindings.hash()
                && bindings.subject(subject).is_some()
                && bindings
                    .event_binding(event_binding)
                    .is_some_and(|binding| binding.subject() == subject)
        }
        TypestateFactKind::Terminal {
            plan,
            subject,
            terminal_binding,
            state,
            ..
        } => {
            plan == bindings.hash()
                && bindings.subject(subject).is_some()
                && bindings
                    .terminal_binding(terminal_binding)
                    .is_some_and(|binding| binding.subject() == subject)
                && protocol.state_key(state).is_some()
        }
    }
}

#[doc(hidden)]
pub fn reviewed_bindings_close_result_coverage(
    result: &SummaryDataflowResult<TypestateFact>,
    bindings: &TypestateBindingPlan,
) -> bool {
    if !has_reviewed_coverage_binding(bindings) {
        return false;
    }
    let coverage = result.coverage();
    let mut subjects_by_point = HashMap::<_, HashSet<_>>::default();
    for reached in result.reached() {
        if let Some(subject) = result.fact(reached.fact()).and_then(|fact| fact.subject()) {
            subjects_by_point
                .entry(reached.point().clone())
                .or_default()
                .insert(subject);
        }
    }
    result.termination().is_fixed_point()
        && coverage
            .unproven_edges()
            .iter()
            .chain(coverage.partial_edges())
            .all(|edge| {
                subjects_by_point.get(edge.source()).is_none_or(|subjects| {
                    call_boundary_closed_for_subjects(
                        bindings,
                        subjects,
                        edge.origin(),
                        edge.source(),
                        coverage_arm(edge.kind()),
                        true,
                    )
                })
            })
        && coverage.boundaries().iter().all(|boundary| {
            let Some(subjects) = subjects_by_point.get(boundary.at()) else {
                return true;
            };
            match boundary.kind() {
                // A provider envelope without a call origin is procedure-wide
                // metadata, not evidence that this subject crossed an
                // unmodeled operation. Concrete incomplete edges and call
                // boundaries below retain that obligation.
                SummaryBoundaryKind::Semantic(_) if boundary.origin().is_none() => true,
                SummaryBoundaryKind::Semantic(_) | SummaryBoundaryKind::Dispatch(_) => {
                    call_boundary_closed_for_subjects(
                        bindings,
                        subjects,
                        boundary.origin(),
                        boundary.at(),
                        None,
                        true,
                    )
                }
                SummaryBoundaryKind::Limit(_) | SummaryBoundaryKind::Continuation { .. } => false,
            }
        })
}

#[doc(hidden)]
pub fn has_reviewed_coverage_binding(bindings: &TypestateBindingPlan) -> bool {
    bindings
        .initial_seeds()
        .iter()
        .any(BoundTypestateInitialSeed::reviewed_fresh_result)
        || bindings
            .event_bindings()
            .iter()
            .any(|binding| binding.modeled_external_effect().is_some())
        || !bindings.call_noninterference_bindings().is_empty()
}

#[doc(hidden)]
pub fn call_boundary_closed_for_subjects(
    bindings: &TypestateBindingPlan,
    subjects: &HashSet<TypestateSubjectId>,
    origin: Option<&CallSiteHandle>,
    point: &ProgramPointHandle,
    arm: Option<CoverageCandidatePhase>,
    context_root: bool,
) -> bool {
    subjects.iter().copied().all(|subject| {
        (!coverage_refuses_at_arm(bindings, subject, origin, arm, context_root)
            && modeled_effect_binding_at(bindings, subject, origin, point))
            || bindings.call_is_proven_noninterfering(subject, origin, point)
    })
}

#[doc(hidden)]
pub fn coverage_arm(kind: IcfgEdgeKind) -> Option<CoverageCandidatePhase> {
    match kind {
        IcfgEdgeKind::NormalReturn | IcfgEdgeKind::CallToNormalContinuation => {
            Some(CoverageCandidatePhase::AfterNormalReturn)
        }
        IcfgEdgeKind::ExceptionalReturn | IcfgEdgeKind::CallToExceptionalContinuation => {
            Some(CoverageCandidatePhase::AfterExceptionalReturn)
        }
        IcfgEdgeKind::Call | IcfgEdgeKind::Intraprocedural(_) => None,
    }
}

#[doc(hidden)]
pub fn coverage_refuses_at_arm(
    bindings: &TypestateBindingPlan,
    subject: TypestateSubjectId,
    origin: Option<&CallSiteHandle>,
    arm: Option<CoverageCandidatePhase>,
    context_root: bool,
) -> bool {
    let Some(call) = origin else { return false };
    let site = TypestateObservationSite::call_site(call.clone(), TypestateBindingContext::root());
    let refuses = |phase| {
        matches!(
            bindings
                .coverage_decision(subject, &site, phase)
                .map(|decision| decision.kind()),
            Some(CoverageDecisionKind::Refused { .. })
        )
    };
    if !context_root {
        return refuses(CoverageCandidatePhase::AfterNormalReturn)
            || refuses(CoverageCandidatePhase::AfterExceptionalReturn);
    }
    match arm {
        Some(phase) => refuses(phase),
        None => {
            refuses(CoverageCandidatePhase::AfterNormalReturn)
                || refuses(CoverageCandidatePhase::AfterExceptionalReturn)
        }
    }
}

fn modeled_effect_binding_at(
    bindings: &TypestateBindingPlan,
    subject: TypestateSubjectId,
    origin: Option<&CallSiteHandle>,
    point: &ProgramPointHandle,
) -> bool {
    match origin {
        Some(call) => bindings
            .event_bindings_at_call_site_all_contexts(call)
            .any(|binding| {
                binding.subject() == subject && binding.modeled_external_effect().is_some()
            }),
        None => bindings
            .event_bindings_at_call_program_point_all_contexts(point)
            .any(|binding| {
                binding.subject() == subject && binding.modeled_external_effect().is_some()
            }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstUnprovenRelationKind {
    Handoff,
    UnresolvedCall,
    UnprovenConversion,
    Guard,
}

#[cfg(test)]
mod tests {
    use super::{
        TypestateFact, TypestateSummaryResult, TypestateUncertainty, TypestateUncertaintySet,
    };
    use crate::dataflow::budget::{
        SolverBudgetDimension, SolverBudgetExceeded, SolverTermination, SolverWork,
    };
    use crate::dataflow::summary_result::{SummaryCoverage, SummaryDataflowResult, SummaryMetrics};
    use crate::dataflow::witness::{WitnessArena, WitnessRetentionLimits};
    use crate::typestate::binding::{
        BoundTypestateSubjectSpec, TypestateBindingContext, TypestateBindingMultiplicity,
        TypestateBindingPlan, TypestateBindingQuality, TypestateInitialSeedSpec,
        TypestateObjectRole, TypestateObservationSite, TypestateSubjectClassKey,
        TypestateSubjectId, TypestateTerminalBindingSpec,
    };
    use crate::typestate::hash::TypestateBindingPlanHash;
    use crate::typestate::protocol::{ProtocolExpectationKey, ProtocolSpec, ProtocolStateId};
    use brokk_bifrost_analysis::analyzer::semantic::SemanticIrVersionCurrent;
    use brokk_bifrost_analysis::analyzer::{
        reuse_verdict::ReuseVerdict,
        semantic::{
            AbstractObject, AccessPathRoot, AdapterSemanticsVersion, BasicBlock, CandidateCoverage,
            ConfigurationFingerprint, ContentIdentity, DeclarationLocator, DeclarationSegment,
            DeclarationSegmentKind, DependencyFingerprint, Evidence, EvidenceCompleteness,
            EvidenceId, ObjectCardinality, ProcedureHandle, ProcedureId, ProcedureKind,
            ProcedureSemanticsParts, ProgramPoint, ProgramPointId, ProofStatus,
            ScopedSemanticLocator, SemanticArtifact, SemanticArtifactKey, SemanticCapabilities,
            SemanticCapability, SemanticEffect, SemanticEvent, SemanticIrVersion, SemanticLanguage,
            SemanticLocator, SemanticRole, SemanticWork, SourceAnchor, SourceMapping,
            SourceMappingId, SourceMappingKind, SourcePosition, SourceRevision, SourceSpan,
            StableDigest, WorkspaceMountId, WorkspaceRelativePath,
        },
    };
    use std::sync::Arc;

    fn result(
        termination: SolverTermination,
        facts: Vec<TypestateFact>,
    ) -> SummaryDataflowResult<TypestateFact> {
        SummaryDataflowResult::from_parts(
            None,
            facts,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            SummaryCoverage::from_parts(Vec::new(), Vec::new(), Vec::new()),
            termination,
            SolverWork::default(),
            SemanticWork::default(),
            SummaryMetrics::default(),
            WitnessArena::new(WitnessRetentionLimits::disabled()).into_store(),
            false,
            ReuseVerdict::Content,
        )
    }

    fn protocol() -> crate::typestate::protocol::CompiledProtocol {
        ProtocolSpec::from_json(
            br#"{
                "schema_version":1,"states":["ready"],"initial_state":"ready",
                "accepting_states":["ready"],"error_states":[],"events":[],
                "transitions":[],"terminal_expectations":[],
                "semantics":{"analysis_mode":"may","unmatched_event":"preserve_state",
                    "uncertainty":{"ambiguous_dispatch":"preserve_uncertainty",
                        "unknown_call":"preserve_uncertainty","external_call":"preserve_uncertainty",
                        "escape":"preserve_uncertainty","incomplete_analysis":"preserve_uncertainty"}}
            }"#,
        )
        .unwrap()
        .compile()
        .unwrap()
    }

    fn root_procedure() -> ProcedureHandle {
        let mount = WorkspaceMountId::hash_bytes(b"typestate-summary-result-test");
        let path = WorkspaceRelativePath::new("fact.rs").unwrap();
        let language =
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust);
        let span =
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap();
        let anchor = SourceAnchor::new(span, 0);
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "root", anchor, 0).unwrap(),
        ])
        .unwrap();
        let locator = SemanticLocator::new(
            mount,
            path.clone(),
            language,
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        let key = SemanticArtifactKey::new(
            mount,
            path,
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"fn root() {}"),
            },
            AdapterSemanticsVersion::new("test", StableDigest::sha256(b"test-adapter")).unwrap(),
            SemanticIrVersion::current(),
            ConfigurationFingerprint::hash_bytes(b"test-config"),
            DependencyFingerprint::hash_bytes(b"test-dependencies"),
        );
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let mut parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator.clone(),
            ProcedureKind::Function,
            source,
            evidence,
            ProcedureSemanticsParts::may_replace_properties(),
        );
        parts.source_mappings.push(SourceMapping {
            id: source,
            locator,
            kind: SourceMappingKind::Synthetic,
            ast_identity: None,
        });
        parts.evidence_rows.push(Evidence {
            id: evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: vec![source].into_boxed_slice(),
        });
        for (index, effect) in [
            SemanticEffect::Entry,
            SemanticEffect::NormalExit,
            SemanticEffect::ExceptionalExit,
        ]
        .into_iter()
        .enumerate()
        {
            let point = ProgramPointId::new(index as u32);
            let block = brokk_bifrost_analysis::analyzer::semantic::BlockId::new(index as u32);
            parts.points.push(ProgramPoint {
                id: point,
                block,
                events: vec![SemanticEvent::new(effect, source, evidence)].into_boxed_slice(),
                source,
                evidence,
            });
            parts.blocks.push(BasicBlock {
                id: block,
                points: vec![point].into_boxed_slice(),
                source,
                evidence,
            });
        }
        let capabilities = SemanticCapabilities::builder()
            .complete(SemanticCapability::Procedures)
            .complete(SemanticCapability::EntryBoundary)
            .complete(SemanticCapability::NormalExitBoundary)
            .complete(SemanticCapability::ExceptionalExitBoundary)
            .complete(SemanticCapability::BasicBlocks)
            .complete(SemanticCapability::ProgramPoints)
            .build();
        Arc::new(SemanticArtifact::try_new(key, capabilities, vec![parts]).unwrap())
            .procedure_handle(ProcedureId::new(0))
            .unwrap()
    }

    fn bindings_with_quality(
        protocol: &crate::typestate::protocol::CompiledProtocol,
        root: &ProcedureHandle,
        quality: crate::typestate::binding::TypestateBindingQuality,
        include_root_seed: bool,
    ) -> TypestateBindingPlan {
        let locator = ScopedSemanticLocator::new(
            Arc::clone(root.artifact()),
            root.semantics().locator().clone(),
        )
        .unwrap();
        let object = AbstractObject::new(
            AccessPathRoot::External(locator),
            ObjectCardinality::Unknown,
        )
        .unwrap();
        let class = TypestateSubjectClassKey::new("connection").unwrap();
        let subject = BoundTypestateSubjectSpec::new(class, object, quality.clone());
        let key = subject.key().clone();
        let seeds = if include_root_seed {
            vec![TypestateInitialSeedSpec::new(
                key,
                crate::typestate::protocol::ProtocolStateKey::new("ready").unwrap(),
                TypestateObservationSite::program_point(
                    root.point_handle(root.semantics().entry_point()).unwrap(),
                    TypestateBindingContext::root(),
                ),
                TypestateObjectRole::CurrentObject,
                quality,
            )]
        } else {
            Vec::new()
        };
        TypestateBindingPlan::try_new(protocol, vec![subject], seeds, vec![], vec![]).unwrap()
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15556: typestate completion must derive from the solved result"
    )]
    #[test]
    fn interrupted_or_uncertain_results_are_not_complete_or_publishable() {
        let protocol = protocol();
        let root = root_procedure();
        let bindings = bindings_with_quality(
            &protocol,
            &root,
            TypestateBindingQuality::proven_unique(),
            false,
        );
        let exceeded = SolverBudgetExceeded::new(
            SolverBudgetDimension::InternedFacts,
            1,
            2,
            ReuseVerdict::Content,
        );
        let incomplete_results = [
            result(SolverTermination::Cancelled, Vec::new()),
            result(SolverTermination::ExceededBudget(exceeded), Vec::new()),
            result(
                SolverTermination::FixedPoint,
                vec![TypestateFact::summary_state(
                    bindings.hash(),
                    TypestateSubjectId::new(0),
                    ProtocolStateId::new(0),
                    TypestateUncertaintySet::default()
                        .with(TypestateUncertainty::IncompleteAnalysis),
                    false,
                )],
            ),
        ];

        for result in incomplete_results {
            let summary = TypestateSummaryResult::new(&protocol, &bindings, &root, &[], result);
            assert!(!summary.is_complete());
            assert!(!summary.is_summary_publication_complete());
        }

        let unknown_call_summary = TypestateSummaryResult::new(
            &protocol,
            &bindings,
            &root,
            &[],
            result(
                SolverTermination::FixedPoint,
                vec![TypestateFact::summary_state(
                    bindings.hash(),
                    TypestateSubjectId::new(0),
                    ProtocolStateId::new(0),
                    TypestateUncertaintySet::default().with(TypestateUncertainty::UnknownCall),
                    false,
                )],
            ),
        );
        assert!(!unknown_call_summary.is_complete());
        assert!(unknown_call_summary.is_summary_publication_complete());
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15556: typestate summary result must reject facts from another binding plan"
    )]
    #[test]
    #[should_panic(
        expected = "typestate summary result facts must match the protocol and binding plan"
    )]
    fn rejects_facts_from_another_binding_plan() {
        let protocol = protocol();
        let root = root_procedure();
        let bindings =
            TypestateBindingPlan::try_new(&protocol, vec![], vec![], vec![], vec![]).unwrap();
        let foreign_plan = TypestateBindingPlanHash::from_canonical_bytes(b"foreign-binding-plan");
        assert_ne!(foreign_plan, bindings.hash());
        let foreign_result = result(
            SolverTermination::FixedPoint,
            vec![TypestateFact::summary_state(
                foreign_plan,
                TypestateSubjectId::new(0),
                ProtocolStateId::new(0),
                TypestateUncertaintySet::default(),
                false,
            )],
        );
        let _ = TypestateSummaryResult::new(&protocol, &bindings, &root, &[], foreign_result);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15556: terminal facts must use the subject bound to their terminal binding"
    )]
    #[test]
    #[should_panic(
        expected = "typestate summary result facts must match the protocol and binding plan"
    )]
    fn rejects_terminal_fact_for_another_subject() {
        let protocol = ProtocolSpec::from_json(
            br#"{
                "schema_version":1,"states":["ready"],"initial_state":"ready",
                "accepting_states":["ready"],"error_states":[],"events":[],
                "transitions":[],
                "terminal_expectations":[{"id":"done","on":{"type":"analysis_root_exit","kind":"normal"},"expected_states":["ready"]}],
                "semantics":{"analysis_mode":"may","unmatched_event":"preserve_state",
                    "uncertainty":{"ambiguous_dispatch":"preserve_uncertainty",
                        "unknown_call":"preserve_uncertainty","external_call":"preserve_uncertainty",
                        "escape":"preserve_uncertainty","incomplete_analysis":"preserve_uncertainty"}}
            }"#,
        )
        .unwrap()
        .compile()
        .unwrap();
        let root = root_procedure();
        let locator = ScopedSemanticLocator::new(
            Arc::clone(root.artifact()),
            root.semantics().locator().clone(),
        )
        .unwrap();
        let object_a = AbstractObject::new(
            AccessPathRoot::External(locator.clone()),
            ObjectCardinality::Unknown,
        )
        .unwrap();
        let object_b = AbstractObject::new(
            AccessPathRoot::External(locator),
            ObjectCardinality::Unknown,
        )
        .unwrap();
        let quality = TypestateBindingQuality::proven_unique();
        let subject_a = BoundTypestateSubjectSpec::new(
            TypestateSubjectClassKey::new("object-a").unwrap(),
            object_a,
            quality.clone(),
        );
        let subject_b = BoundTypestateSubjectSpec::new(
            TypestateSubjectClassKey::new("object-b").unwrap(),
            object_b,
            quality.clone(),
        );
        let subject_a_key = subject_a.key().clone();
        let subject_b_key = subject_b.key().clone();
        let terminal_site = TypestateObservationSite::program_point(
            root.point_handle(root.semantics().normal_exit_point())
                .unwrap(),
            TypestateBindingContext::root(),
        );
        let bindings = TypestateBindingPlan::try_new(
            &protocol,
            vec![subject_a, subject_b],
            vec![],
            vec![],
            vec![TypestateTerminalBindingSpec::new(
                ProtocolExpectationKey::new("done").unwrap(),
                subject_b_key,
                terminal_site,
                TypestateObjectRole::CurrentObject,
                quality,
            )],
        )
        .unwrap();
        let subject_a_id = bindings.subject_id(&subject_a_key).unwrap();
        let terminal_binding = bindings.terminal_bindings()[0].id();
        let foreign_terminal_fact = result(
            SolverTermination::FixedPoint,
            vec![TypestateFact::summary_terminal(
                bindings.hash(),
                subject_a_id,
                terminal_binding,
                ProtocolStateId::new(0),
                TypestateUncertaintySet::empty(),
                false,
            )],
        );

        let _ =
            TypestateSummaryResult::new(&protocol, &bindings, &root, &[], foreign_terminal_fact);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15556: summary binding completeness derives from root seeds and solved facts"
    )]
    #[test]
    fn derives_binding_completeness_from_root_seeds_and_solved_facts() {
        use crate::typestate::binding::TypestateBindingQuality;

        let protocol = protocol();
        let root = root_procedure();
        let incomplete = TypestateBindingQuality::new(
            ProofStatus::Proven,
            EvidenceCompleteness::Partial("candidate discovery was incomplete".into()),
            TypestateBindingMultiplicity::new(CandidateCoverage::Exhaustive, 1).unwrap(),
        );
        let root_seed_bindings = bindings_with_quality(&protocol, &root, incomplete.clone(), true);
        let root_seed_summary = TypestateSummaryResult::new(
            &protocol,
            &root_seed_bindings,
            &root,
            &[],
            result(SolverTermination::FixedPoint, Vec::new()),
        );
        assert!(!root_seed_summary.bindings_complete());
        assert!(!root_seed_summary.bindings_summary_complete());
        assert!(!root_seed_summary.is_complete());

        let result_fact_bindings = bindings_with_quality(&protocol, &root, incomplete, false);
        let result_fact_summary = TypestateSummaryResult::new(
            &protocol,
            &result_fact_bindings,
            &root,
            &[],
            result(
                SolverTermination::FixedPoint,
                vec![TypestateFact::state(
                    result_fact_bindings.hash(),
                    TypestateSubjectId::new(0),
                    ProtocolStateId::new(0),
                )],
            ),
        );
        assert!(!result_fact_summary.bindings_complete());
        assert!(!result_fact_summary.bindings_summary_complete());
        assert!(!result_fact_summary.is_complete());

        let exhaustive_ambiguity = TypestateBindingQuality::new(
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
            TypestateBindingMultiplicity::new(CandidateCoverage::Exhaustive, 2).unwrap(),
        );
        let ambiguous_bindings =
            bindings_with_quality(&protocol, &root, exhaustive_ambiguity, false);
        let ambiguous_summary = TypestateSummaryResult::new(
            &protocol,
            &ambiguous_bindings,
            &root,
            &[],
            result(
                SolverTermination::FixedPoint,
                vec![TypestateFact::state(
                    ambiguous_bindings.hash(),
                    TypestateSubjectId::new(0),
                    ProtocolStateId::new(0),
                )],
            ),
        );
        assert!(!ambiguous_summary.bindings_complete());
        assert!(ambiguous_summary.bindings_summary_complete());
        assert!(!ambiguous_summary.is_complete());
    }
}
