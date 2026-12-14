//! What an impl trait header proves, as two questions.
//!
//! A consumer asks one of two things of a header, and the answer vocabulary
//! cannot be confused: [`RustImplTraitHeader::which_trait`] ("which trait is
//! this?", where a proved external trait is an answer) and
//! [`RustImplTraitHeader::implements`] ("is this impl of the trait I am
//! enumerating?", where another trait, workspace or external, is an exclusion).
//! An unproved header is a typed [`HeaderGap`] in both: structural gaps are
//! deterministic for these bytes and this selected world, operational ones
//! (unavailable, budget, stale) may answer on a rerun.

use crate::graph_support::{RustImplHeaderOpen, RustImplTraitHeader, RustInactiveTrait};
use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
use brokk_bifrost_core::analyzer::query_read_incomplete::{ProofStop, ProviderProofStop};

/// Which trait a header names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WhichTrait<'a> {
    Proved(&'a CodeUnit),
    /// Proved external (or modeled/pack) trait: an answer, never a gap.
    External,
    /// The impl placement is excluded from the selected world.
    Inactive,
    Gap(HeaderGap),
}

/// Whether a header is an impl of one asked trait.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Implements {
    Proved,
    /// Proved to be another trait, workspace or external: no edge, no gap.
    Excluded,
    Gap(HeaderGap),
}

/// Why a trait's spelling census (every name an impl header can write the trait
/// as) could not be completed. Cancellation is `Err(Cancelled)`, never a gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpellingGap {
    /// The alias inventory of a spelling could not be read.
    AliasesUnavailable,
    /// A source the census needed was refused or unavailable.
    SourceRefused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CensusCompleteness {
    Complete,
    Partial(SpellingGap),
}

/// The names a census read. Under `Partial` they are positive evidence only:
/// a consumer reads exactly these names, claims no exclusion for an impl it did
/// not read, and attaches one [`CensusGap`] to its result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpellingSet {
    pub names: Vec<String>,
    pub census: CensusCompleteness,
}

impl SpellingSet {
    pub fn complete(names: Vec<String>) -> Self {
        Self {
            names,
            census: CensusCompleteness::Complete,
        }
    }

    pub fn partial(names: Vec<String>, gap: SpellingGap) -> Self {
        Self {
            names,
            census: CensusCompleteness::Partial(gap),
        }
    }

    /// The one gap a partial census attaches to a result.
    pub fn gap(&self) -> Option<CensusGap> {
        match self.census {
            CensusCompleteness::Complete => None,
            CensusCompleteness::Partial(gap) => Some(CensusGap { gap }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CensusGap {
    pub gap: SpellingGap,
}

/// An unproved header: its cause and whether a rerun may answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderGap {
    pub cause: RustImplHeaderOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderGapClass {
    /// Deterministic for these bytes and this selected world.
    Structural,
    /// Budget, provider or snapshot: a rerun may answer. Cancellation is an
    /// `Err(Cancelled)`, never a gap.
    Operational,
}

impl HeaderGap {
    pub const fn class(self) -> HeaderGapClass {
        self.cause.class()
    }

    /// The typed stop an operational gap records; `None` for a structural one.
    pub const fn proof_stop(self) -> Option<ProofStop> {
        self.cause.proof_stop()
    }
}

impl RustImplHeaderOpen {
    pub const fn class(self) -> HeaderGapClass {
        match self {
            Self::Unavailable | Self::BudgetExceeded | Self::StaleSource => {
                HeaderGapClass::Operational
            }
            Self::Unresolved
            | Self::MultiMounted
            | Self::NoSyntaxSite
            | Self::Incomplete
            | Self::Ambiguous
            | Self::NotWorkspaceTrait => HeaderGapClass::Structural,
        }
    }

    /// The existing typed stop of each operational cause (no new label).
    pub const fn proof_stop(self) -> Option<ProofStop> {
        match self {
            Self::Unavailable => Some(ProofStop::Provider(
                ProviderProofStop::RustHierarchyEvidenceUnavailable,
            )),
            Self::BudgetExceeded => Some(ProofStop::Budget("resolution_receiver_budget_exhausted")),
            Self::StaleSource => Some(ProofStop::Snapshot("snapshot_stale")),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Unresolved => "unresolved",
            Self::MultiMounted => "multi_mounted",
            Self::Unavailable => "unavailable",
            Self::NoSyntaxSite => "no_syntax_site",
            Self::BudgetExceeded => "budget_exceeded",
            Self::StaleSource => "stale_source",
            Self::Incomplete => "incomplete",
            Self::Ambiguous => "ambiguous",
            Self::NotWorkspaceTrait => "not_workspace_trait",
        }
    }

    /// Content for a structural cause, the stop's own cause for an
    /// operational one.
    pub fn execution_cause(self) -> Option<DerivationExecutionCause> {
        self.proof_stop().map(|stop| match stop {
            ProofStop::Provider(_) => DerivationExecutionCause::Provider,
            ProofStop::Budget(_) => DerivationExecutionCause::Budget,
            ProofStop::Snapshot(_) => DerivationExecutionCause::Snapshot,
            ProofStop::Cancelled(_) => DerivationExecutionCause::Cancelled,
            ProofStop::Content(_) => unreachable!("an operational cause is never content"),
        })
    }
}

impl RustImplTraitHeader {
    pub fn which_trait(&self) -> WhichTrait<'_> {
        match self {
            Self::Workspace(unit) => WhichTrait::Proved(unit),
            Self::External => WhichTrait::External,
            Self::ProvedInactive(_) => WhichTrait::Inactive,
            Self::Open(cause) => WhichTrait::Gap(HeaderGap { cause: *cause }),
        }
    }

    /// Resolve the source trait for navigation even when its placement is inactive.
    pub fn navigation_implements(&self, asked: &CodeUnit) -> Implements {
        match self {
            Self::ProvedInactive(RustInactiveTrait::Workspace(unit)) if unit == asked => {
                Implements::Proved
            }
            Self::ProvedInactive(RustInactiveTrait::Workspace(_) | RustInactiveTrait::External) => {
                Implements::Excluded
            }
            Self::ProvedInactive(RustInactiveTrait::Open(cause)) => {
                Implements::Gap(HeaderGap { cause: *cause })
            }
            _ => self.implements(asked),
        }
    }

    pub fn implements(&self, asked: &CodeUnit) -> Implements {
        match self {
            Self::Workspace(unit) if unit == asked => Implements::Proved,
            Self::Workspace(_) | Self::External | Self::ProvedInactive(_) => Implements::Excluded,
            Self::Open(cause) => Implements::Gap(HeaderGap { cause: *cause }),
        }
    }
}
