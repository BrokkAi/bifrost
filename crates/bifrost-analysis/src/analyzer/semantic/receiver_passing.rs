//! How one method call passes its receiver to every callee it can select.
//!
//! The answer is a query-time fact about a call, derived from the call's
//! dispatch answer and the selected targets' declarations. It is not recorded
//! in the file-local semantic IR: which method `rustc` selects, and with it the
//! autoref and the autoderef steps, depends on the workspace and the active
//! semantic models.
//!
//! A shared receiver is the only answer a consumer may use to rule out an
//! ownership change. A method that declares `&self` cannot move, replace or
//! forget the place it borrows, and its result cannot own that place: every
//! adjustment `rustc` applies for such a method borrows the receiver place
//! shared, and safe code cannot move out of a place through a shared
//! reference. Code inside the callee that is `unsafe` is outside this model,
//! as elsewhere in Bifrost's ownership facts. A mutable or owned receiver
//! describes the declaration only and proves nothing about escape:
//! `Option::take` declares `&mut self` and moves its contents out.

use crate::analyzer::semantic::ProofStatus;
use crate::analyzer::semantic::ir::{CallInvocationMode, CallSiteHandle, EvidenceCompleteness};
use crate::analyzer::semantic::oracle::dispatch::{
    DispatchBoundary, DispatchBoundaryPartialCause, DispatchResult,
};
use crate::analyzer::semantic::oracle::model::DispatchBoundaryKind;

/// The receiver form every selected target declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiverPassingMode {
    /// A shared borrow of the receiver place (`&self`).
    Shared,
    /// A mutable borrow of the receiver place (`&mut self`).
    Mutable,
    /// The receiver is taken by value (`self`).
    Owned,
}

/// The exact modeled declaration selected for receiver-only evidence. This
/// identity is separate from the descriptor used for model-summary binding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReceiverOnlyRecord {
    pub pack_digest: Box<str>,
    pub record_id: Box<str>,
    pub mode: ReceiverPassingMode,
}

/// The receiver form the resolver's one selected member declares (the trait
/// item for a trait call), with the number of `Deref` steps the receiver
/// needed to reach the member's owner. It is call-wide: every implementor of a
/// selected trait item shares the item's receiver form, so the answer does not
/// depend on enumerating implementors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeclaredReceiver {
    pub mode: ReceiverPassingMode,
    /// Implicit `Deref` steps before the member's owner. None of them is
    /// certified: they are workspace or unproven `Deref` implementations.
    pub deref_steps: u8,
}

/// One implicit `Deref` step the call applies before the selected method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DerefStep {
    /// The step's `Deref` implementation is an admitted, complete standard
    /// library summary. A step that is not certified may run user code.
    pub std_certified: bool,
}

/// How the receiver reaches the selected method before the method's own
/// receiver form applies.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReceiverAdjustments {
    /// Implicit `Deref` steps in application order. Built-in reference
    /// dereferences are not steps.
    pub deref_steps: Box<[DerefStep]>,
    /// The selected method's declaring owner is the receiver's own type: no
    /// `Deref` step was needed to reach it.
    pub owner_is_receiver_type: bool,
}

impl ReceiverAdjustments {
    /// The receiver is an instance of the declaring owner.
    pub fn direct() -> Self {
        Self {
            deref_steps: Box::new([]),
            owner_is_receiver_type: true,
        }
    }

    /// Every step is a certified standard-library `Deref`.
    pub fn all_steps_std_certified(&self) -> bool {
        self.deref_steps.iter().all(|step| step.std_certified)
    }
}

/// How one method call passes its receiver to every callee it can select.
///
/// `Passing` states what every selected target declares and the adjustments
/// that reach the target. It is the answer only for a complete dispatch answer
/// (exhaustive coverage, every target proven and complete, nothing open or
/// unadmitted). It never describes what the callee does with the receiver:
/// `Option::take` declares `&mut self` and moves its contents out.
///
/// A callee that declares `&self` cannot move, replace or forget the place it
/// borrows, and its result cannot own that place. Safe code cannot move out of
/// a place through a shared reference, and every adjustment that precedes a
/// shared autoref borrows the place shared. Code inside the callee that is
/// `unsafe` is outside this model, as elsewhere in Bifrost's ownership facts.
///
/// Budget exhaustion and cancellation are not answers: the provider returns a
/// stopped outcome, never `Unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReceiverPassing {
    Passing {
        mode: ReceiverPassingMode,
        adjustments: ReceiverAdjustments,
    },
    /// The answer is not established, for the stated reason. Languages with
    /// no receiver-passing rule answer `Unknown(UnsupportedLanguage)`.
    Unknown(UnknownReceiverPassing),
}

impl ReceiverPassing {
    /// A known answer for a receiver that needs no adjustment.
    pub fn direct(mode: ReceiverPassingMode) -> Self {
        Self::Passing {
            mode,
            adjustments: ReceiverAdjustments::direct(),
        }
    }

    pub fn mode(&self) -> Option<ReceiverPassingMode> {
        match self {
            Self::Passing { mode, .. } => Some(*mode),
            Self::Unknown(_) => None,
        }
    }

    pub fn adjustments(&self) -> Option<&ReceiverAdjustments> {
        match self {
            Self::Passing { adjustments, .. } => Some(adjustments),
            Self::Unknown(_) => None,
        }
    }

    pub fn is_shared(&self) -> bool {
        self.mode() == Some(ReceiverPassingMode::Shared)
    }

    /// Stable spelling for rows and diagnostics.
    pub fn label(&self) -> &'static str {
        match self.mode() {
            Some(ReceiverPassingMode::Shared) => "shared",
            Some(ReceiverPassingMode::Mutable) => "mutable",
            Some(ReceiverPassingMode::Owned) => "owned",
            None => "unknown",
        }
    }

    /// Combine the answers of two selected targets. The first unknown answer
    /// wins; known answers must agree on the mode and on the adjustments.
    pub fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown(reason), _) | (_, Self::Unknown(reason)) => Self::Unknown(reason),
            (left, right) if left == right => left,
            _ => Self::Unknown(UnknownReceiverPassing::MixedTargets),
        }
    }
}

/// Why a call's receiver passing is not established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnknownReceiverPassing {
    /// The dispatch answer is not exhaustive, has an open or unresolved
    /// boundary, an unproven or incomplete target, an open receiver family,
    /// or names no target.
    IncompleteDispatch,
    /// The call reaches a target through a receiver adjustment (a user
    /// `Deref`, or a dereference without an admitted summary) that dispatch
    /// did not admit.
    UnadmittedReceiverAdjustment,
    /// The dispatch answer does not establish that the receiver value is an
    /// instance of the selected method's declaring owner.
    UnprovenReceiverOwner,
    /// A `Deref` step skipped an owner whose callable inventory is not
    /// declared complete, so that owner may declare a method of the same name
    /// that probing would have selected first.
    SkippedOwnerInventoryIncomplete,
    /// No trait-impl census closes the skipped owner's probe stages, so a trait
    /// implemented for the owner may add a method of the same name.
    CensusNotAvailable,
    /// The call is not a method call with an evaluated receiver, such as a
    /// path call (`Vec::len(&v)`).
    NoReceiver,
    /// A selected target does not declare a bare receiver form: a typed self
    /// (`self: Box<Self>`), an absent or unmodeled declaration, or an external
    /// member whose exact record the dispatch answer does not select.
    UndeclaredReceiverMode,
    /// The selected targets declare different known receiver forms or reach
    /// the receiver through different adjustments.
    MixedTargets,
    /// The call's language has no receiver-passing rule.
    UnsupportedLanguage,
    /// The provider does not answer receiver passing.
    UnsupportedProvider,
}

impl UnknownReceiverPassing {
    pub const LABELS: &'static [&'static str] = &[
        "incomplete_dispatch",
        "unadmitted_receiver_adjustment",
        "unproven_receiver_owner",
        "skipped_owner_inventory_incomplete",
        "census_not_available",
        "no_receiver",
        "undeclared_receiver_mode",
        "mixed_targets",
        "unsupported_language",
        "unsupported_provider",
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::IncompleteDispatch => "incomplete_dispatch",
            Self::UnadmittedReceiverAdjustment => "unadmitted_receiver_adjustment",
            Self::UnprovenReceiverOwner => "unproven_receiver_owner",
            Self::SkippedOwnerInventoryIncomplete => "skipped_owner_inventory_incomplete",
            Self::CensusNotAvailable => "census_not_available",
            Self::NoReceiver => "no_receiver",
            Self::UndeclaredReceiverMode => "undeclared_receiver_mode",
            Self::MixedTargets => "mixed_targets",
            Self::UnsupportedLanguage => "unsupported_language",
            Self::UnsupportedProvider => "unsupported_provider",
        }
    }
}

fn unknown(reason: UnknownReceiverPassing) -> ReceiverPassing {
    ReceiverPassing::Unknown(reason)
}

/// The checks that need no dispatch answer: the call's language has a
/// receiver-passing rule, and the call is an ordinary method call with an
/// evaluated receiver. They read only the retained call artifact, so the
/// provider runs them before it resolves dispatch.
pub(crate) fn precheck(
    call: &CallSiteHandle,
) -> Result<&'static dyn crate::analyzer::languages::LanguageSupport, UnknownReceiverPassing> {
    use UnknownReceiverPassing::{IncompleteDispatch, NoReceiver, UnsupportedLanguage};
    let language = call.procedure().artifact().key().language().language();
    let support = crate::analyzer::languages::language_support(language)
        .filter(|support| support.declares_receiver_passing())
        .ok_or(UnsupportedLanguage)?;
    let site = call
        .procedure()
        .semantics()
        .call_site(call.id())
        .ok_or(NoReceiver)?;
    if site.receiver.is_none() {
        return Err(NoReceiver);
    }
    if site.invocation_mode != CallInvocationMode::Ordinary {
        return Err(IncompleteDispatch);
    }
    Ok(support)
}

/// Classify one call from its dispatch answer, after [`precheck`].
///
/// A workspace member is classified by the receiver form the resolver's one
/// selected member declares ([`DispatchResult::declared_receiver`]). That form
/// is call-wide, so a trait item covers every implementor and the answer does
/// not depend on enumerating them. An external member needs a complete
/// dispatch answer: exhaustive coverage, a proven exact selection and no open
/// receiver family. Nothing here acquires a callee artifact.
pub(crate) fn classify_dispatch(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    support: &dyn crate::analyzer::languages::LanguageSupport,
    dispatch: &DispatchResult,
    cancellation: &crate::cancellation::CancellationToken,
) -> ReceiverPassing {
    use UnknownReceiverPassing::{
        IncompleteDispatch, UnadmittedReceiverAdjustment, UndeclaredReceiverMode,
    };
    if let Some(declared) = dispatch.declared_receiver() {
        return ReceiverPassing::Passing {
            mode: declared.mode,
            adjustments: ReceiverAdjustments {
                deref_steps: (0..declared.deref_steps)
                    .map(|_| DerefStep {
                        std_certified: false,
                    })
                    .collect(),
                owner_is_receiver_type: declared.deref_steps == 0,
            },
        };
    }
    if !dispatch.candidates().is_empty() {
        // Workspace targets without a resolver-declared receiver form: a typed
        // self, an unproven selection, or a language that reports none.
        return unknown(UndeclaredReceiverMode);
    }
    if !dispatch.coverage().is_exhaustive()
        || dispatch.receiver_family_open()
        || dispatch.boundaries().is_empty()
        || (dispatch.external_receiver_passing_record().is_some()
            && dispatch.boundaries().len() != 1)
    {
        return unknown(IncompleteDispatch);
    }
    let mut answer: Option<ReceiverPassing> = None;
    for boundary in dispatch.boundaries() {
        if cancellation.is_cancelled() {
            return unknown(IncompleteDispatch);
        }
        let passing = match boundary_target(
            boundary,
            dispatch.external_receiver_passing_record().is_some(),
        ) {
            Ok(target) if target.unadmitted_receiver_deref => unknown(UnadmittedReceiverAdjustment),
            Ok(target) => support.declared_receiver_passing_of_external_member(
                analyzer,
                target,
                dispatch.external_receiver_passing_record(),
                cancellation,
            ),
            Err(reason) => unknown(reason),
        };
        answer = Some(match answer.take() {
            Some(previous) => previous.merge(passing),
            None => passing,
        });
    }
    // `merge` keeps the first unknown reason in boundary order, so the reason
    // is deterministic.
    answer.unwrap_or(unknown(IncompleteDispatch))
}

/// The exact selected external member of one boundary, or why the boundary
/// selects none. Boundary completeness says whether the callee body is
/// available; the typed external-body cause is the only incompleteness that
/// leaves the declaration selected.
fn boundary_target(
    boundary: &DispatchBoundary,
    has_receiver_only_record: bool,
) -> Result<&crate::analyzer::semantic::UnmaterializedExternalTarget, UnknownReceiverPassing> {
    use UnknownReceiverPassing::{IncompleteDispatch, UndeclaredReceiverMode};
    let (DispatchBoundaryKind::External(Some(locator)), Some(target)) =
        (&boundary.kind, boundary.unmaterialized_external_target())
    else {
        return Err(IncompleteDispatch);
    };
    let body_gap_only = matches!(
        (&boundary.completeness, boundary.partial_cause),
        (EvidenceCompleteness::Complete, None)
            | (
                EvidenceCompleteness::Partial(_),
                Some(DispatchBoundaryPartialCause::ExternalBodyUnavailable)
            )
    );
    if boundary.proof != ProofStatus::Proven
        || !body_gap_only
        || boundary.exact_external_target.is_some()
        || locator != target.locator()
    {
        return Err(IncompleteDispatch);
    }
    if !target.has_receiver()
        || !target.has_resolver_owned_call_shape()
        || target.is_target_identity_only()
        || (target.selected_external_descriptor.is_none() && !has_receiver_only_record)
    {
        return Err(UndeclaredReceiverMode);
    }
    Ok(target)
}
