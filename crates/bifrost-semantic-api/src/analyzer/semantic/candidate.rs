/// Whether a finite candidate set is known to contain every answer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CandidateCoverage {
    /// The provider proved that no candidate exists outside the returned set.
    Exhaustive,
    /// More candidates may exist, independently of the proof on each returned
    /// candidate.
    #[default]
    Open,
    /// The provider reached a finite bound and omitted candidates.
    Truncated,
}

impl CandidateCoverage {
    /// The value domain the `coverage` row fields fed by this type publish
    /// (issue #2515).
    pub const LABELS: &'static [&'static str] = &["exhaustive", "open", "truncated"];

    /// The stable public spelling of this coverage, for row projections that
    /// must report the oracle's own vocabulary instead of a re-derived one.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Exhaustive => "exhaustive",
            Self::Open => "open",
            Self::Truncated => "truncated",
        }
    }

    pub const fn is_exhaustive(self) -> bool {
        matches!(self, Self::Exhaustive)
    }

    pub const fn is_truncated(self) -> bool {
        matches!(self, Self::Truncated)
    }
}
