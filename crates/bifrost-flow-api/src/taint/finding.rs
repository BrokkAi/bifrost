//! Taint finding contract values: witness truncation causes, attribution
//! work and budgets, collection limits, and collection errors. Findings,
//! reports, and their collection stay in `brokk-bifrost-flow`.

use std::{error::Error, fmt};

use crate::dataflow::witness::{
    SummaryWitnessError, WitnessReconstructionLimits, WitnessTruncationCause,
};

/// Why retained witness evidence for one finding is incomplete.
///
/// The first cause encountered while collecting the finding is retained.
/// Unretained sibling alternatives are not a cause: the retained witness's own
/// steps are complete without them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaintWitnessTruncationCause {
    /// The finding-collection witness, step, expansion, or byte budget refused
    /// a reconstruction or a reconstructed witness.
    CollectionBudget,
    /// The solver did not retain a witness for a reached path quality.
    QualityNotRetained,
    /// A retained witness's own reconstruction is incomplete.
    Reconstruction(WitnessTruncationCause),
}

impl TaintWitnessTruncationCause {
    /// Stable diagnostic label safe for public projection.
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::CollectionBudget => "collection_budget",
            Self::QualityNotRetained => "quality_not_retained",
            Self::Reconstruction(cause) => cause.stable_label(),
        }
    }
}

/// Query-local reconstruction work, including duplicate candidates and witnesses
/// refused by the evidence-retention budget.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TaintAttributionWork {
    pub attempts: usize,
    pub steps: usize,
    pub expansions: usize,
    pub candidate_exhaustions: usize,
    pub run_exhausted: bool,
}

impl TaintAttributionWork {
    /// Work charged since an earlier snapshot of the same query ledger.
    pub fn since(self, earlier: Self) -> Self {
        assert!(
            self.attempts >= earlier.attempts
                && self.steps >= earlier.steps
                && self.expansions >= earlier.expansions
                && self.candidate_exhaustions >= earlier.candidate_exhaustions,
            "attribution snapshots belong to one monotone query ledger"
        );
        Self {
            attempts: self.attempts - earlier.attempts,
            steps: self.steps - earlier.steps,
            expansions: self.expansions - earlier.expansions,
            candidate_exhaustions: self.candidate_exhaustions - earlier.candidate_exhaustions,
            run_exhausted: self.run_exhausted && !earlier.run_exhausted,
        }
    }
}

/// One query's attribution allowance, shared across collections and charged
/// at reconstruction, including when later projection or refinement fails.
#[derive(Debug, Clone)]
pub struct TaintAttributionBudget {
    limits: (usize, usize),
    work: TaintAttributionWork,
}

impl TaintAttributionBudget {
    pub fn new(max_steps: usize, max_expansions: usize) -> Self {
        Self {
            limits: (max_steps, max_expansions),
            work: TaintAttributionWork::default(),
        }
    }

    pub const fn work(&self) -> TaintAttributionWork {
        self.work
    }

    /// Reconstruction steps this query may still spend.
    #[doc(hidden)]
    pub const fn remaining_steps(&self) -> usize {
        self.limits.0.saturating_sub(self.work.steps)
    }

    /// Reconstruction expansions this query may still spend.
    #[doc(hidden)]
    pub const fn remaining_expansions(&self) -> usize {
        self.limits.1.saturating_sub(self.work.expansions)
    }

    /// Record one candidate whose reconstruction failed without a work receipt.
    #[doc(hidden)]
    pub const fn record_candidate_exhaustion(&mut self) {
        self.work.candidate_exhaustions = self.work.candidate_exhaustions.saturating_add(1);
    }

    /// Mark the whole run exhausted when a limit has been reached exactly.
    #[doc(hidden)]
    pub const fn note_run_exhausted_at_limit(&mut self) {
        self.work.run_exhausted |=
            self.work.steps == self.limits.0 || self.work.expansions == self.limits.1;
    }

    #[doc(hidden)]
    pub fn witness_grant(
        &self,
        limits: WitnessReconstructionLimits,
    ) -> Option<WitnessReconstructionLimits> {
        WitnessReconstructionLimits::new(
            limits
                .max_steps()
                .min(self.limits.0.saturating_sub(self.work.steps)),
            limits
                .max_expansions()
                .min(self.limits.1.saturating_sub(self.work.expansions)),
        )
        .ok()
    }

    #[doc(hidden)]
    pub fn charge_witness_walk(&mut self, steps: usize, expansions: usize, exhausted: bool) {
        assert!(
            steps <= self.remaining_steps() && expansions <= self.remaining_expansions(),
            "witness walk cannot exceed remaining attribution budget"
        );
        self.work.attempts = self.work.attempts.saturating_add(1);
        self.work.steps += steps;
        self.work.expansions += expansions;
        self.work.candidate_exhaustions = self
            .work
            .candidate_exhaustions
            .saturating_add(usize::from(exhausted));
        self.work.run_exhausted |=
            self.work.steps == self.limits.0 || self.work.expansions == self.limits.1;
    }

    /// Admit the work of a stored, complete Output unit before the next anchor.
    pub fn replay_fits(&self, work: TaintAttributionWork) -> bool {
        !work.run_exhausted
            && self.work.steps.saturating_add(work.steps) <= self.limits.0
            && self.work.expansions.saturating_add(work.expansions) <= self.limits.1
    }

    pub fn replay(&mut self, work: TaintAttributionWork) {
        assert!(self.replay_fits(work), "stored attribution work must fit");
        self.work.attempts = self.work.attempts.saturating_add(work.attempts);
        self.work.steps += work.steps;
        self.work.expansions += work.expansions;
        self.work.candidate_exhaustions = self
            .work
            .candidate_exhaustions
            .saturating_add(work.candidate_exhaustions);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaintFindingCollectionLimits {
    pub max_findings: usize,
    pub max_witnesses: usize,
    pub max_witness_steps: usize,
    pub max_witness_expansions: usize,
    pub max_retained_witness_bytes: usize,
}

impl TaintFindingCollectionLimits {
    pub fn new(
        max_findings: usize,
        max_witnesses: usize,
        max_witness_steps: usize,
        max_witness_expansions: usize,
        max_retained_witness_bytes: usize,
    ) -> Result<Self, TaintFindingError> {
        if [
            max_findings,
            max_witnesses,
            max_witness_steps,
            max_witness_expansions,
            max_retained_witness_bytes,
        ]
        .contains(&0)
        {
            return Err(TaintFindingError::InvalidCollectionLimits);
        }
        Ok(Self {
            max_findings,
            max_witnesses,
            max_witness_steps,
            max_witness_expansions,
            max_retained_witness_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintFindingError {
    InvalidOriginLimit,
    InvalidCollectionLimits,
    PlanMismatch,
    InvalidResult,
    Witness(SummaryWitnessError),
}

impl fmt::Display for TaintFindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOriginLimit => formatter.write_str("taint origin limit must be positive"),
            Self::InvalidCollectionLimits => {
                formatter.write_str("taint finding collection limits must be positive")
            }
            Self::PlanMismatch => formatter.write_str("taint result belongs to another plan"),
            Self::InvalidResult => formatter.write_str("taint result does not match its plan"),
            Self::Witness(error) => error.fmt(formatter),
        }
    }
}

impl Error for TaintFindingError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Witness(error) => Some(error),
            Self::InvalidOriginLimit
            | Self::InvalidCollectionLimits
            | Self::PlanMismatch
            | Self::InvalidResult => None,
        }
    }
}
