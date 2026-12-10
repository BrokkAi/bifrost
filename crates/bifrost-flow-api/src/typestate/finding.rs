//! Typestate finding, witness, and limit contracts. Candidate collection and
//! witness reconstruction stay in `brokk-bifrost-flow`.

use super::binding::{TypestateEventBindingId, TypestateSubjectId, TypestateTerminalBindingId};
use super::fact::{FirstUnprovenRelationKind, TypestateFlowProblemError, TypestateUncertaintySet};
use super::protocol::{ProtocolEventId, ProtocolExpectationId, ProtocolStateId};
use crate::dataflow::quality::PathQuality;
use crate::dataflow::witness::{
    SummaryWitness, SummaryWitnessStep as SummaryDataflowWitnessStep, SummaryWitnessStepKind,
    WitnessReconstructionLimits, WitnessReconstructionWork,
};
use brokk_bifrost_analysis::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use brokk_bifrost_analysis::analyzer::semantic::{
    CallSiteHandle, EvidenceCompleteness, ProgramPointHandle, ProofStatus, SemanticLocator,
};

pub const MAX_TYPESTATE_FINDINGS: usize = 4_096;

pub const MAX_TYPESTATE_FINDING_CANDIDATES: usize = 8_192;

pub const MAX_TYPESTATE_FINDING_REACHED_ROWS: usize = 1_000_000;

pub const MAX_TYPESTATE_FINDING_WITNESS_EXPANSIONS: usize = 1_000_000;

pub const MAX_TYPESTATE_FINDING_WITNESS_BYTES: usize = 64 * 1024 * 1024;

pub const MAX_TYPESTATE_WITNESSES_PER_FINDING: usize = 16;

pub const MAX_TYPESTATE_WITNESS_STEPS: usize = 64;

pub const MAX_TYPESTATE_WITNESS_EXPANSIONS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypestateFindingLimits {
    max_reached_rows: usize,
    max_candidates: usize,
    witness_reconstruction: WitnessReconstructionLimits,
    max_witness_expansions: usize,
    max_witness_bytes: usize,
}

impl TypestateFindingLimits {
    #[doc(hidden)]
    pub const fn max_reached_rows(self) -> usize {
        self.max_reached_rows
    }

    #[doc(hidden)]
    pub const fn max_candidates(self) -> usize {
        self.max_candidates
    }

    #[doc(hidden)]
    pub const fn witness_reconstruction(self) -> WitnessReconstructionLimits {
        self.witness_reconstruction
    }

    #[doc(hidden)]
    pub const fn max_witness_expansions(self) -> usize {
        self.max_witness_expansions
    }

    #[doc(hidden)]
    pub const fn max_witness_bytes(self) -> usize {
        self.max_witness_bytes
    }

    pub fn new(
        max_reached_rows: usize,
        max_candidates: usize,
    ) -> Result<Self, TypestateFlowProblemError> {
        Self::with_witness_limits(
            max_reached_rows,
            max_candidates,
            WitnessReconstructionLimits::new(
                MAX_TYPESTATE_WITNESS_STEPS,
                MAX_TYPESTATE_WITNESS_EXPANSIONS,
            )
            .expect("typestate witness limits are positive"),
            MAX_TYPESTATE_FINDING_WITNESS_EXPANSIONS,
            MAX_TYPESTATE_FINDING_WITNESS_BYTES,
        )
    }

    pub fn with_witness_limits(
        max_reached_rows: usize,
        max_candidates: usize,
        witness_reconstruction: WitnessReconstructionLimits,
        max_witness_expansions: usize,
        max_witness_bytes: usize,
    ) -> Result<Self, TypestateFlowProblemError> {
        if max_reached_rows == 0
            || max_reached_rows > MAX_TYPESTATE_FINDING_REACHED_ROWS
            || max_candidates == 0
            || max_candidates > MAX_TYPESTATE_FINDING_CANDIDATES
            || witness_reconstruction.max_steps() > MAX_TYPESTATE_WITNESS_STEPS
            || witness_reconstruction.max_expansions() > MAX_TYPESTATE_WITNESS_EXPANSIONS
            || max_witness_expansions == 0
            || max_witness_expansions > MAX_TYPESTATE_FINDING_WITNESS_EXPANSIONS
            || max_witness_bytes == 0
            || max_witness_bytes > MAX_TYPESTATE_FINDING_WITNESS_BYTES
        {
            return Err(TypestateFlowProblemError::InvalidFindingLimits);
        }
        Ok(Self {
            max_reached_rows,
            max_candidates,
            witness_reconstruction,
            max_witness_expansions,
            max_witness_bytes,
        })
    }
}

impl Default for TypestateFindingLimits {
    fn default() -> Self {
        Self {
            max_reached_rows: MAX_TYPESTATE_FINDING_REACHED_ROWS,
            max_candidates: MAX_TYPESTATE_FINDING_CANDIDATES,
            witness_reconstruction: WitnessReconstructionLimits::new(
                MAX_TYPESTATE_WITNESS_STEPS,
                MAX_TYPESTATE_WITNESS_EXPANSIONS,
            )
            .expect("typestate witness limits are positive"),
            max_witness_expansions: MAX_TYPESTATE_FINDING_WITNESS_EXPANSIONS,
            max_witness_bytes: MAX_TYPESTATE_FINDING_WITNESS_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypestateFindingCertainty {
    May,
    Must,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypestateFindingKind {
    ErrorTransition {
        binding: TypestateEventBindingId,
        event: ProtocolEventId,
        from: ProtocolStateId,
        to: ProtocolStateId,
    },
    TerminalExpectation {
        binding: TypestateTerminalBindingId,
        expectation: ProtocolExpectationId,
        actual_states: Box<[ProtocolStateId]>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TypestateFindingEvidence {
    path_proven: bool,
    path_proven_complete: bool,
    analysis_complete: bool,
    uncertainty: TypestateUncertaintySet,
    abstained: bool,
}

impl TypestateFindingEvidence {
    #[doc(hidden)]
    pub const fn new(
        path_proven: bool,
        path_proven_complete: bool,
        analysis_complete: bool,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) -> Self {
        Self {
            path_proven,
            path_proven_complete,
            analysis_complete,
            uncertainty,
            abstained,
        }
    }

    pub const fn path_proven(self) -> bool {
        self.path_proven
    }

    /// Whether one concrete proven path is also complete.
    ///
    /// Proof and completeness must belong to the same path. In particular, a
    /// proven-partial path beside an unproven-complete path does not satisfy
    /// this predicate.
    pub const fn path_complete(self) -> bool {
        self.path_proven_complete
    }

    pub const fn analysis_complete(self) -> bool {
        self.analysis_complete
    }

    pub const fn proof_complete_for(self, certainty: TypestateFindingCertainty) -> bool {
        match certainty {
            TypestateFindingCertainty::May => {
                self.path_proven_complete || (self.path_proven && self.analysis_complete)
            }
            TypestateFindingCertainty::Must | TypestateFindingCertainty::Inconclusive => {
                self.path_proven_complete && self.analysis_complete
            }
        }
    }

    pub const fn uncertainty(self) -> TypestateUncertaintySet {
        self.uncertainty
    }

    pub const fn abstained(self) -> bool {
        self.abstained
    }

    #[doc(hidden)]
    pub fn merge(&mut self, other: Self) {
        self.path_proven |= other.path_proven;
        self.path_proven_complete |= other.path_proven_complete;
        self.analysis_complete &= other.analysis_complete;
        self.uncertainty = self.uncertainty.union(other.uncertainty);
        self.abstained |= other.abstained;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypestateFinding {
    subject: TypestateSubjectId,
    site: SemanticLocator,
    kind: TypestateFindingKind,
    certainty: TypestateFindingCertainty,
    evidence: TypestateFindingEvidence,
    witnesses: Box<[TypestateFindingWitness]>,
    omitted_witnesses: usize,
    relation_sites: Box<[(FirstUnprovenRelationKind, SemanticLocator)]>,
}

impl TypestateFinding {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        subject: TypestateSubjectId,
        site: SemanticLocator,
        kind: TypestateFindingKind,
        certainty: TypestateFindingCertainty,
        evidence: TypestateFindingEvidence,
        witnesses: Box<[TypestateFindingWitness]>,
        omitted_witnesses: usize,
        relation_sites: Box<[(FirstUnprovenRelationKind, SemanticLocator)]>,
    ) -> Self {
        Self {
            subject,
            site,
            kind,
            certainty,
            evidence,
            witnesses,
            omitted_witnesses,
            relation_sites,
        }
    }

    pub fn relation_sites(&self) -> &[(FirstUnprovenRelationKind, SemanticLocator)] {
        &self.relation_sites
    }

    pub const fn subject(&self) -> TypestateSubjectId {
        self.subject
    }

    pub const fn site(&self) -> &SemanticLocator {
        &self.site
    }

    pub const fn kind(&self) -> &TypestateFindingKind {
        &self.kind
    }

    pub const fn certainty(&self) -> TypestateFindingCertainty {
        self.certainty
    }

    pub const fn evidence(&self) -> TypestateFindingEvidence {
        self.evidence
    }

    pub fn witnesses(&self) -> &[TypestateFindingWitness] {
        &self.witnesses
    }

    pub const fn omitted_witnesses(&self) -> usize {
        self.omitted_witnesses
    }
}

/// The verdict of the witness reconstructions this finding carries: a
/// reconstruction limit that cut a witness is an execution dependence.
impl CarriesReuseVerdict for TypestateFinding {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.witnesses
            .iter()
            .fold(ReuseVerdict::Content, |reuse, witness| {
                reuse.join(witness.witness.reuse_verdict())
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypestateFindingWitness {
    observed_state: Option<ProtocolStateId>,
    witness: TypestateWitness,
}

impl TypestateFindingWitness {
    #[doc(hidden)]
    pub const fn new(observed_state: Option<ProtocolStateId>, witness: TypestateWitness) -> Self {
        Self {
            observed_state,
            witness,
        }
    }

    pub const fn observed_state(&self) -> Option<ProtocolStateId> {
        self.observed_state
    }

    pub const fn witness(&self) -> &TypestateWitness {
        &self.witness
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypestateWitnessStep<'a> {
    step: &'a SummaryDataflowWitnessStep,
}

impl TypestateWitnessStep<'_> {
    pub const fn kind(&self) -> SummaryWitnessStepKind {
        self.step.kind()
    }

    pub const fn source(&self) -> &ProgramPointHandle {
        self.step.source()
    }

    pub const fn target(&self) -> Option<&ProgramPointHandle> {
        self.step.target()
    }

    pub const fn origin(&self) -> Option<&CallSiteHandle> {
        self.step.origin()
    }

    pub const fn proof(&self) -> &ProofStatus {
        self.step.proof()
    }

    pub const fn completeness(&self) -> &EvidenceCompleteness {
        self.step.completeness()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypestateWitness {
    summary: SummaryWitness,
    uncertainty: TypestateUncertaintySet,
    abstained: bool,
}

impl TypestateWitness {
    #[doc(hidden)]
    pub fn from_summary(
        witness: SummaryWitness,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) -> Self {
        Self {
            summary: witness,
            uncertainty,
            abstained,
        }
    }

    pub fn steps(&self) -> impl ExactSizeIterator<Item = TypestateWitnessStep<'_>> + '_ {
        self.summary
            .steps()
            .iter()
            .map(|step| TypestateWitnessStep { step })
    }

    pub const fn summary(&self) -> &SummaryWitness {
        &self.summary
    }

    pub fn step_count(&self) -> usize {
        self.summary.steps().len()
    }

    pub const fn quality(&self) -> PathQuality {
        self.summary.quality()
    }

    pub const fn truncated(&self) -> bool {
        self.summary.truncated()
    }

    pub const fn omitted_steps_lower_bound(&self) -> usize {
        self.summary.omitted_steps_lower_bound()
    }

    pub const fn alternatives_truncated(&self) -> bool {
        self.summary.alternatives_truncated()
    }

    pub const fn retention_truncated(&self) -> bool {
        self.summary.retention_truncated()
    }

    pub const fn retained_bytes(&self) -> usize {
        self.summary.retained_bytes()
    }

    pub const fn work(&self) -> WitnessReconstructionWork {
        self.summary.work()
    }

    pub const fn uncertainty(&self) -> TypestateUncertaintySet {
        self.uncertainty
    }

    pub const fn abstained(&self) -> bool {
        self.abstained
    }
}

impl CarriesReuseVerdict for TypestateWitness {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.summary.reuse_verdict()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypestateFindingReport {
    findings: Box<[TypestateFinding]>,
    omitted: usize,
    analysis_complete: bool,
    work: TypestateFindingWork,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TypestateFindingWork {
    reached_rows: usize,
    candidates: usize,
    witness_expansions: usize,
    witness_bytes: usize,
}

impl TypestateFindingWork {
    #[doc(hidden)]
    pub const fn new(
        reached_rows: usize,
        candidates: usize,
        witness_expansions: usize,
        witness_bytes: usize,
    ) -> Self {
        Self {
            reached_rows,
            candidates,
            witness_expansions,
            witness_bytes,
        }
    }

    pub const fn reached_rows(self) -> usize {
        self.reached_rows
    }

    pub const fn candidates(self) -> usize {
        self.candidates
    }

    pub const fn witness_expansions(self) -> usize {
        self.witness_expansions
    }

    pub const fn witness_bytes(self) -> usize {
        self.witness_bytes
    }
}

impl CarriesReuseVerdict for TypestateFindingReport {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.findings
            .iter()
            .fold(ReuseVerdict::Content, |reuse, finding| {
                reuse.join(finding.reuse_verdict())
            })
    }
}

impl TypestateFindingReport {
    #[doc(hidden)]
    pub fn new(
        findings: Box<[TypestateFinding]>,
        omitted: usize,
        analysis_complete: bool,
        work: TypestateFindingWork,
    ) -> Self {
        Self {
            findings,
            omitted,
            analysis_complete,
            work,
        }
    }

    pub fn findings(&self) -> &[TypestateFinding] {
        &self.findings
    }

    pub const fn omitted(&self) -> usize {
        self.omitted
    }

    pub const fn analysis_complete(&self) -> bool {
        self.analysis_complete
    }

    pub const fn work(&self) -> TypestateFindingWork {
        self.work
    }
}
