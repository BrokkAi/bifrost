//! Resolved-call closure discovery coverage: the per-call dispatch and binding
//! statuses, the procedure-cap limit, and the reasons a visited procedure was
//! skipped. The discovery walk itself stays in `brokk-bifrost-flow`.

use brokk_bifrost_analysis::analyzer::semantic::{
    CandidateCoverage, DispatchBoundary, DispatchBoundaryKind, DispatchResult, ProcedureHandle,
};

use crate::dataflow::input::SemanticInputStatus;

/// Bounds on one closure discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosureLimits {
    pub max_procedures: usize,
}

/// What the walk learned about one resolved call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteCoverage {
    /// Candidates whose bindings were obtained and whose procedures were
    /// queued for discovery.
    pub entered: Vec<ProcedureHandle>,
    /// The dispatch answer named at least one arm that cannot be entered or
    /// modeled completely. A proven external arm with complete authored
    /// summary evidence remains in `boundaries` but does not set this bit.
    pub has_uncovered_boundary: bool,
    /// The walk stopped before it could process at least one arm of this
    /// call: a truncated dispatch enumeration, an unenumerated workspace
    /// hierarchy, or an entered candidate left unprocessed at the procedure cap.
    /// This records possible omitted procedures, not an operational budget cause.
    pub truncated: bool,
    /// The dispatch answer could not prove workspace override absence for a
    /// syntax-derived external receiver arm. A
    /// complete type-flow receiver hint may refine that exact arm.
    pub complete_receiver_hint_refinable: bool,
    /// Whether dispatch produced a usable answer and the semantic quality of
    /// that answer, or the provider error that prevented one.
    pub dispatch: DispatchStatus,
    /// One status for every in-mount dispatch candidate whose bindings the
    /// walk requested.
    pub bindings: Vec<BindingCoverage>,
}

impl CallSiteCoverage {
    /// The coverage of a call whose dispatch answered, before any candidate
    /// was entered or bound. The walk and the composition both record a
    /// dispatch this way, so their diagnostics read the same facts.
    pub fn from_dispatch(dispatch_status: SemanticInputStatus, dispatch: &DispatchResult) -> Self {
        Self {
            entered: Vec::new(),
            has_uncovered_boundary: dispatch
                .boundaries()
                .iter()
                .any(dispatch_boundary_is_uncovered),
            truncated: dispatch.boundaries().iter().any(|boundary| {
                matches!(
                    boundary.kind,
                    DispatchBoundaryKind::Truncated | DispatchBoundaryKind::HierarchyUnenumerated
                )
            }),
            complete_receiver_hint_refinable: dispatch.complete_receiver_hint_refinable(),
            dispatch: DispatchStatus::Resolved {
                status: dispatch_status,
                coverage: dispatch.coverage(),
            },
            bindings: Vec::new(),
        }
    }

    /// The coverage of a call whose dispatch produced no usable answer.
    pub fn unavailable(dispatch_status: SemanticInputStatus) -> Self {
        Self {
            entered: Vec::new(),
            has_uncovered_boundary: false,
            truncated: false,
            complete_receiver_hint_refinable: false,
            dispatch: DispatchStatus::Unavailable {
                status: dispatch_status,
            },
            bindings: Vec::new(),
        }
    }
}

/// What happened when the walk requested one call site's dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchStatus {
    Resolved {
        status: SemanticInputStatus,
        coverage: CandidateCoverage,
    },
    Unavailable {
        status: SemanticInputStatus,
    },
    ProviderError {
        detail: String,
    },
}

/// What happened when the walk requested one dispatch candidate's bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingCoverage {
    /// The provider returned a semantic outcome. `status` is merged with the
    /// call site's dispatch status because both inputs bound this candidate.
    Answered {
        status: SemanticInputStatus,
    },
    ProviderError {
        detail: String,
    },
}

/// Why a visited procedure did not contribute a relation snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    ProviderError { detail: String },
    RelationsUnavailable { status: SemanticInputStatus },
}

fn dispatch_boundary_is_uncovered(boundary: &DispatchBoundary) -> bool {
    !matches!(
        (&boundary.kind, &boundary.completeness),
        (
            DispatchBoundaryKind::External(Some(_)),
            brokk_bifrost_analysis::analyzer::semantic::EvidenceCompleteness::Complete
        )
    )
}
