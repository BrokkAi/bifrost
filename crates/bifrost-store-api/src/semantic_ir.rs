use brokk_bifrost_semantic_api::analyzer::semantic::{
    CallTargetObligation, ContentIdentity, ProcedureSemanticsParts, ResidualConversionSite,
    SemanticBudgetExceeded, SemanticCapability, StableDigest,
};
/// Decoded whole-artifact rows and their recorded peak, or a typed admission refusal.
#[doc(hidden)]
pub type AdmittedSemanticIrRows = std::result::Result<
    (Vec<ProcedureSemanticsParts>, u64, Box<[u32]>),
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
>;

/// What a parse-time lowerer produced for one blob.
#[derive(Debug)]
#[doc(hidden)]
pub enum SemanticIrLoweringOutcome {
    /// The validated procedures. Go predeclared-builtin assumptions travel
    /// inside the parts.
    Complete {
        parts: Vec<ProcedureSemanticsParts>,
    },
    ExceededBudget(SemanticBudgetExceeded),
    Unsupported(SemanticCapability),
    /// Ambiguous, unknown, or cancelled with a partial result.
    Incomplete {
        label: &'static str,
    },
    Error(String),
    Panicked(String),
}

/// A valid head: complete and written under the language's active epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct SemanticIrPublication {
    #[doc(hidden)]
    pub blob_id: i64,
    #[doc(hidden)]
    pub content: ContentIdentity,
    #[doc(hidden)]
    pub source_bytes: usize,
    #[doc(hidden)]
    pub outcome: SemanticIrPublicationOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum SemanticIrPublicationOutcome {
    Complete,
    ExceededBudget(SemanticBudgetExceeded),
    Unsupported(SemanticCapability),
    Incomplete(String),
    Error(String),
    Panicked(String),
}

/// Unfiltered state of an exact stored publication key. A non-Present result
/// is not evidence of absence for a reusable semantic answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum SemanticIrHeadObservation {
    Missing,
    StaleEpoch,
    NotComplete,
    LegacyNoDigest,
    Present {
        blob_id: i64,
        active_epoch: String,
        row_digest: StableDigest,
        content: ContentIdentity,
        source_bytes: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum StoredFootprintRefusal {
    CoverageUnavailable,
    OldContract,
    UnknownCode,
    DuplicateClass,
    MissingClass,
    RefusedCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum StoredFootprintCoverage {
    Admitted {
        call_target_obligations: Vec<CallTargetObligation>,
    },
    /// The stored refusal is a deferrable call-result conversion. The coverage
    /// is still a refusal for every consumer; a consumer that can run the
    /// language's query-time proof may discharge it. The obligations are the
    /// same rows an admitted procedure publishes.
    DeferredCallResultConversion {
        call_target_obligations: Vec<CallTargetObligation>,
        residual_conversions: Vec<ResidualConversionSite>,
    },
    Refused(StoredFootprintRefusal),
}

/// One guarded alternate and its candidate records. Its partial flows are not
/// stored; the query that selects the alternate solves them (#10379).
#[doc(hidden)]
pub struct GuardedProcedure {
    pub parts: ProcedureSemanticsParts,
    pub candidates: Vec<brokk_bifrost_semantic_api::analyzer::semantic::CandidateRecord>,
}

/// The rows a guarded read decoded. A resident base is reused only when it is
/// proven to be the base of the publication the guarded rows belong to.
#[doc(hidden)]
pub enum GuardedBaseRead {
    /// The head's sealed row digest equals the resident base's: its rows are
    /// these rows, so only the guarded rows were decoded.
    Reused(Vec<GuardedProcedure>),
    /// No resident base, or one bound to another publication: the base was
    /// decoded afresh, in the same snapshot as the guarded rows.
    Fresh((Vec<ProcedureSemanticsParts>, Vec<GuardedProcedure>)),
}

use brokk_bifrost_semantic_api::analyzer::semantic::{
    SemanticLanguage, WorkspaceMountId, WorkspaceRelativePath,
};
/// The mount a reader serves the rows under. Stored locators carry no mount
/// or language, and no path when it is the blob's own; the decoder takes
/// them from here.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct SemanticIrMountScope {
    #[doc(hidden)]
    pub mount: WorkspaceMountId,
    #[doc(hidden)]
    pub path: WorkspaceRelativePath,
    #[doc(hidden)]
    pub language: SemanticLanguage,
    #[doc(hidden)]
    pub content: ContentIdentity,
}

/// Locator fields known before the publication's source identity is observed.
#[derive(Clone, Debug)]
pub struct SemanticIrMountFields {
    pub mount: WorkspaceMountId,
    pub path: WorkspaceRelativePath,
    pub language: SemanticLanguage,
}

impl SemanticIrMountFields {
    #[doc(hidden)]
    pub fn with_content(&self, content: ContentIdentity) -> SemanticIrMountScope {
        SemanticIrMountScope {
            mount: self.mount,
            path: self.path.clone(),
            language: self.language,
            content,
        }
    }
}

impl SemanticIrMountScope {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new(
        mount: WorkspaceMountId,
        path: WorkspaceRelativePath,
        language: SemanticLanguage,
        content: ContentIdentity,
    ) -> Self {
        Self {
            mount,
            path,
            language,
            content,
        }
    }
}
