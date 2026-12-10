//! Shared endpoint admission and request budget accounting.

use super::model::{
    BindingNodeId, EndpointSignature, PartialPath, ResolutionCompletion, StackPattern, WitnessStep,
};
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

/// Does this candidate endpoint answer this request's endpoint pattern?
///
/// A partial path is a candidate for a request when its endpoint stack can
/// unify with the request's pattern: the two fixed symbol counts agree, or the
/// shorter of the two is open; and when both carry a fixed symbol, the leading
/// symbols are the same identity. The persisted candidate reader applied
/// exactly this predicate in SQL (endpoint key, the three-way fixed-count rule,
/// and the first-symbol identity), so the preloaded source has to apply it too.
/// Matching on the endpoint node alone admits every outgoing path of that node,
/// which makes the two sources disagree about a request's candidate set and
/// lets a route the request can never take carry its gaps into the answer.
///
/// Scope stacks take no part in this: the persisted predicate does not carry
/// them, and a candidate request whose endpoint has one is rejected before it
/// reaches a source.
/// Whether a stored path endpoint can still unify with a requested one.
///
/// This is the index predicate in front of the full unification its callers
/// run after hydration, so it must reject only what cannot unify, and it
/// should reject everything the stored cells already decide.
/// `unify_symbol_stacks_with_poll` compares the two symbol stacks cell by cell
/// across their shared fixed prefix and rejects a cell whose symbol differs or
/// whose scope stack is present on one side only; alpha renaming rewrites
/// stack variables and leaves both of those alone. The whole shared prefix is
/// therefore decidable here, not only its first cell.
///
/// Only the first cell used to be compared. Every root-terminated path of a
/// Rust blob starts its end stack with that blob's own root import anchor
/// symbol, so one universal-root demand admitted all of them: on the tract
/// reverse frontier, 273 root halves of one caller file were hydrated and
/// alpha-renamed on each root-half source-admission probe to find the single
/// one that unified, and that was 87 percent of a reverse confirmation's
/// scope-step budget.
pub fn endpoint_admits_candidate(
    request: &EndpointSignature,
    candidate: &EndpointSignature,
) -> bool {
    let requested = request.symbols();
    let offered = candidate.symbols();
    let counts_unify = match offered.fixed().len().cmp(&requested.fixed().len()) {
        std::cmp::Ordering::Equal => true,
        std::cmp::Ordering::Greater => requested.tail().is_some(),
        std::cmp::Ordering::Less => offered.tail().is_some(),
    };
    counts_unify
        && requested
            .fixed()
            .iter()
            .zip(offered.fixed())
            .all(|(requested, offered)| {
                requested.symbol() == offered.symbol()
                    && requested.scopes().is_some() == offered.scopes().is_some()
            })
}

/// Candidate reads charge once per request even when no row is offered.
/// Keeping this in the consumer makes cache replay and SQL reads agree.
pub fn charge_candidate_requests(session: Option<&ResolutionSession>, count: usize) -> bool {
    session.is_none_or(|session| session.scope_steps(count))
}

/// Charge an offered pair before deciding whether it can compose.
pub fn admit_candidate_pair(
    session: Option<&ResolutionSession>,
    request: &EndpointSignature,
    candidate: &EndpointSignature,
) -> Option<bool> {
    if !charge_candidate_requests(session, 1) {
        return None;
    }
    let admitted = endpoint_admits_candidate(request, candidate);
    let arm = if request.node() == BindingNodeId::universal_root() {
        super::seam_profile::CandidateAdmissionArm::Root
    } else {
        super::seam_profile::CandidateAdmissionArm::Node
    };
    super::seam_profile::record_candidate_admission(arm, admitted);
    Some(admitted)
}

pub fn identity_path(node: BindingNodeId) -> PartialPath {
    let endpoint = EndpointSignature::new(
        node,
        StackPattern::closed(Vec::new()),
        StackPattern::closed(Vec::new()),
    );
    PartialPath::new(
        endpoint.clone(),
        endpoint,
        Vec::new(),
        [WitnessStep::Node(node)],
        ResolutionCompletion::Complete,
    )
}

pub fn endpoint_is_balanced(endpoint: &EndpointSignature) -> bool {
    endpoint.symbols().fixed().is_empty()
        && endpoint.symbols().tail().is_none()
        && super::endpoint_has_empty_scopes(endpoint)
}
