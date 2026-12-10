use brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustCopyAbsenceReason {
    CensusMissing,
    CensusCorrupt,
    Boundary(u8),
    ModuleUniverseOpen,
    UnresolvedSubject,
    AliasSubject,
    UnpairedImpl,
    MatchingTraitImpl,
    PublicationIncomplete,
}

impl RustCopyAbsenceReason {
    pub const fn label(self) -> &'static str {
        match self {
            Self::CensusMissing => "rust_copy.census_missing",
            Self::CensusCorrupt => "rust_copy.census_corrupt",
            Self::Boundary(0) => "rust_copy.boundary_macro",
            Self::Boundary(1) => "rust_copy.boundary_derive",
            Self::Boundary(2) => "rust_copy.boundary_expanding_attribute",
            Self::Boundary(3) => "rust_copy.boundary_internal_attribute",
            Self::Boundary(4) => "rust_copy.boundary_syntax_error",
            Self::Boundary(_) => "rust_copy.census_corrupt",
            Self::ModuleUniverseOpen => "rust_copy.module_universe_open",
            Self::UnresolvedSubject => "rust_copy.unresolved_subject",
            Self::AliasSubject => "rust_copy.alias_subject",
            Self::UnpairedImpl => "rust_copy.unpaired_impl",
            Self::MatchingTraitImpl => "rust_copy.matching_trait_impl",
            Self::PublicationIncomplete => "rust_copy.publication_incomplete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustCopyAbsence {
    Absent { digest: StableDigest },
    Unknown(RustCopyAbsenceReason),
}

/// One evaluated Copy question and the census rows it visited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustCopyAbsenceRead {
    pub answer: RustCopyAbsence,
    pub rows: usize,
    /// Absence that only the missing Current verdict turned into Unknown.
    /// Measures what the full-unit gate withholds.
    pub negative_withheld_by_currentness: bool,
}
