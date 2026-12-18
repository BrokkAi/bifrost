//! Request-local vocabulary for shared root closure (#5658).
//!
//! No frame, cursor, proof or staged context belongs on a retained selection.
//! Shared discovery, export proof reduction and publication surround the
//! named-route/member adapter, which remains until shared traversal adoption.

use crate::analyzer::resolution::DemandReferenceKey;
use crate::analyzer::resolution::DemandRelationKey;

use super::demand::ClosedRelations;
use super::demand::DemandLanguage;
use super::demand::LanguageClosure;
use super::demand::LanguageContextPreparation;
use super::demand::LanguagePrefixInputs;
use super::demand::LanguageRootDiscovery;

use super::member_access::*;
use super::source_demand::SourceDemandKey;

use super::*;
use crate::analyzer::resolution::ClosedQueryScope;

use crate::analyzer::resolution::BatchCandidateRequest;
use crate::analyzer::resolution::DemandClosureDischarges;
use crate::analyzer::resolution::DemandMemberSelection;
use crate::analyzer::resolution::DemandMemberSelectionOutcome;
use crate::analyzer::resolution::DemandMemberSelectionRequest;
use crate::analyzer::resolution::DemandRootUnavailableReason;
use crate::analyzer::resolution::DemandSelectedOverlayBlueprint;
use crate::analyzer::resolution::EndpointSignature;
use crate::analyzer::resolution::FactResolutionAnswer;
use crate::analyzer::resolution::SelectedContextPathSource;
use crate::analyzer::resolution::StackPattern;
use crate::analyzer::resolution::{LoweredMemberOwnerProperty, LoweredMemberScopeProperty};

#[doc(hidden)]
pub trait PollDemandReads {
    fn visit_member_owners_by_owner(
        &self,
        owners: &[SemanticId],
        visitor: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberOwnerProperty>) -> Result<bool>,
    ) -> Result<crate::analyzer::resolution::DemandOwnerRead>;
    fn visit_member_scopes_by_definition(
        &self,
        definitions: &[SemanticId],
        visitor: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberScopeProperty>) -> Result<bool>,
    ) -> Result<crate::analyzer::resolution::DemandOwnerRead>;
}

pub(super) struct PollDemandReadsCell<'a>(
    pub(super) std::cell::RefCell<&'a mut dyn crate::analyzer::resolution::DemandFactReads>,
);

impl PollDemandReads for PollDemandReadsCell<'_> {
    fn visit_member_owners_by_owner(
        &self,
        owners: &[SemanticId],
        visitor: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberOwnerProperty>) -> Result<bool>,
    ) -> Result<crate::analyzer::resolution::DemandOwnerRead> {
        self.0
            .borrow_mut()
            .visit_member_owners_by_owner(owners, visitor)
    }
    fn visit_member_scopes_by_definition(
        &self,
        definitions: &[SemanticId],
        visitor: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberScopeProperty>) -> Result<bool>,
    ) -> Result<crate::analyzer::resolution::DemandOwnerRead> {
        self.0
            .borrow_mut()
            .visit_member_scopes_by_definition(definitions, visitor)
    }
}

#[doc(hidden)]
pub struct UnusedDemandReads;

impl PollDemandReads for UnusedDemandReads {
    fn visit_member_owners_by_owner(
        &self,
        _: &[SemanticId],
        _: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberOwnerProperty>) -> Result<bool>,
    ) -> Result<crate::analyzer::resolution::DemandOwnerRead> {
        unreachable!("this caller does not read member-owner facts")
    }
    fn visit_member_scopes_by_definition(
        &self,
        _: &[SemanticId],
        _: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberScopeProperty>) -> Result<bool>,
    ) -> Result<crate::analyzer::resolution::DemandOwnerRead> {
        unreachable!("this caller does not read member-scope facts")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl crate::analyzer::resolution::DemandFactReads for UnusedDemandReads {
    fn visit_member_owners_by_owner(
        &mut self,
        _: &[SemanticId],
        _: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberOwnerProperty>) -> Result<bool>,
    ) -> Result<crate::analyzer::resolution::DemandOwnerRead> {
        unreachable!("this test does not read member-owner facts")
    }
    fn visit_member_scopes_by_definition(
        &mut self,
        _: &[SemanticId],
        _: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberScopeProperty>) -> Result<bool>,
    ) -> Result<crate::analyzer::resolution::DemandOwnerRead> {
        unreachable!("this test does not read member-scope facts")
    }
}

pub use crate::analyzer::resolution::seam_profile::CloserWork;
#[cfg(any(test, feature = "test-support"))]
pub use crate::analyzer::resolution::seam_profile::{CLOSER_WORK_KINDS, CLOSER_WORK_LABELS};

pub(super) fn context_publishable_qualifier_completion(
    completion: &ResolutionCompletion,
) -> ResolutionCompletion {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return ResolutionCompletion::Complete;
    };
    let retained = reasons
        .iter()
        .filter(|reason| match reason {
            ResolutionIncompleteReason::OpenBoundary { semantic, .. }
            | ResolutionIncompleteReason::UnsupportedSemantic(semantic)
            | ResolutionIncompleteReason::ReceiverSubclassObligation(semantic)
            | ResolutionIncompleteReason::InconsistentPrecedence(semantic) => {
                !semantic.is_operation_local()
            }
            ResolutionIncompleteReason::CyclicExpansion(path) => {
                path.operation_local_number().is_none() || path.is_context_local()
            }
            // These describe this request's cancellation, cycle, budget, or
            // live mount selection, not the import context's inventory.
            ResolutionIncompleteReason::Cancelled
            | ResolutionIncompleteReason::CyclicPrefixDependency(_)
            | ResolutionIncompleteReason::ProviderPublicationChanged(_)
            | ResolutionIncompleteReason::ReceiverBudgetExhausted(_)
            | ResolutionIncompleteReason::TimeBudgetExceeded(_)
            | ResolutionIncompleteReason::UnmountedFile { .. }
            | ResolutionIncompleteReason::OverlayFrontierUnknown(_)
            | ResolutionIncompleteReason::InactiveCfgTarget(_)
            | ResolutionIncompleteReason::RustUnownedReverseCaller(_)
            | ResolutionIncompleteReason::Unclassified(_) => false,
            ResolutionIncompleteReason::StoredGap { .. } => {
                unreachable!("a stored-gap origin is attached after resolution")
            }
        })
        .copied()
        .collect::<Vec<_>>();
    if retained.is_empty() {
        ResolutionCompletion::Complete
    } else {
        ResolutionCompletion::incomplete(retained)
    }
}

pub use crate::analyzer::resolution::demand_reads::{
    BridgeMaterial, HalfId, Read, RouteAlternativeOwner, RouteLocation, SelectedMemberRouteTarget,
    SelectedMemberTarget,
};

pub(super) fn closer_step(
    session: &ResolutionSession,
    cancellation: &CancellationToken,
    work: CloserWork,
) -> bool {
    let _ = work;
    !cancellation.is_cancelled() && session.scope_step()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct PlacementId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ContextId(pub usize);
pub(super) use crate::analyzer::resolution::EnvironmentId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ProofId(pub usize);

#[doc(hidden)]
pub struct RootFrame {
    pub(super) query_obligations: crate::analyzer::resolution::QueryObligations,
    pub(super) endpoint: EndpointSignature,
    pub(super) relation: DemandRelationKey,
    pub(super) sources: Box<[RootSource]>,
    pub(super) halves: Vec<SelectedRootPathHalf>,
    pub(super) context: Option<ContextId>,
    pub(super) operands: Box<[PrefixOperand]>,
    pub(super) resolved_prefixes: Vec<ResolvedPrefixOperand>,
    pub(super) completion: ResolutionCompletion,
}

impl RootFrame {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new(
        endpoint: EndpointSignature,
        sources: Box<[RootSource]>,
        halves: Vec<SelectedRootPathHalf>,
        context: Option<ContextId>,
        operands: Box<[PrefixOperand]>,
        resolved_prefixes: Vec<ResolvedPrefixOperand>,
        completion: ResolutionCompletion,
    ) -> Self {
        Self {
            query_obligations: crate::analyzer::resolution::QueryObligations::empty(),
            relation: DemandRelationKey::caller(endpoint.clone()),
            endpoint,
            sources,
            halves,
            context,
            operands,
            resolved_prefixes,
            completion,
        }
    }
}

#[doc(hidden)]
pub enum RootSource {
    Positioned { key: SourceDemandKey, half: HalfId },
    Context(ContextId),
}

pub(super) use crate::analyzer::resolution::DemandReferenceKey as PrefixKey;

#[derive(Clone)]
#[doc(hidden)]
pub struct PrefixOperand {
    pub key: PrefixKey,
    pub source_halves: Box<[HalfId]>,
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct PrefixAnswer<'a> {
    pub key: PrefixKey,
    pub answer: &'a FactResolutionAnswer,
}
/// Only one keyed prefix's selected material and unjoined evidence. The answer
/// supplies exact binding targets, binding-projection kinds and typed frontiers.
/// The endpoint identifies the consuming route; no root frame, sibling answer,
/// or member completion is exposed to this hook.
#[doc(hidden)]
pub struct PrefixCompletionInput<'a> {
    pub endpoint: &'a EndpointSignature,
    pub key: PrefixKey,
    pub raw: &'a ResolutionCompletion,
    pub selected: &'a FactResolutionAnswer,
}

/// An owned answer from an admitted operand's source envelope, without a
/// scheduler task. Both incidence and original answer metadata are retained.
#[doc(hidden)]
pub struct ResolvedPrefixOperand {
    pub operand: PrefixOperand,
    pub answer: FactResolutionAnswer,
}
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct PrefixAnswers<'a> {
    pub entries: &'a [PrefixAnswer<'a>],
}

#[doc(hidden)]
pub struct RouteCursor {
    pub half: HalfId,
    pub placement: PlacementId,
    pub location: RouteLocation,
    /// Index into the original route; bridge construction keeps that route intact.
    pub consumed_prefix_segments: usize,
    pub namespace: ResolutionNamespace,
    pub proof: ProofId,
}

/// A route walk carries only its caller's identity, never a root frame.
#[derive(Clone)]
#[doc(hidden)]
pub struct WalkCursor<T> {
    pub tag: T,
    pub location: RouteLocation,
    pub consumed_prefix_segments: usize,
    /// Original-route index at which this start first reads a segment.
    pub start_step: usize,
    pub namespace: ResolutionNamespace,
}

impl<T> WalkCursor<T> {
    pub fn container(tag: T, unit: i64, container: String, consumed: usize) -> Self {
        Self {
            tag,
            location: RouteLocation::Container { unit, container },
            consumed_prefix_segments: consumed,
            start_step: consumed,
            namespace: ResolutionNamespace::Type,
        }
    }
}

impl From<RouteCursor> for WalkCursor<(HalfId, PlacementId, ProofId)> {
    fn from(cursor: RouteCursor) -> Self {
        Self {
            tag: (cursor.half, cursor.placement, cursor.proof),
            start_step: cursor.consumed_prefix_segments,
            consumed_prefix_segments: cursor.consumed_prefix_segments,
            location: cursor.location,
            namespace: cursor.namespace,
        }
    }
}

#[doc(hidden)]
pub struct RouteStarts {
    pub locations: Vec<RouteLocation>,
    /// An anchor rule may consume an absolute head before ordinary traversal.
    pub consumed: usize,
}

/// One rank's evidence is retained even if its authoritative exact set is empty.
#[doc(hidden)]
pub struct RouteEdgeTier {
    pub edges: Vec<RouteLocation>,
    /// Continue the pending lookup in another container without consuming it.
    pub lookup_continuations: Vec<RouteLocation>,
    pub coverage: ResolutionCompletion,
    pub blockers: ResolutionCompletion,
    /// Independent alternatives continue to the next tier even when they bind.
    pub independent: bool,
    pub blocks_fallback: bool,
}
impl Default for RouteEdgeTier {
    fn default() -> Self {
        Self {
            edges: Vec::new(),
            lookup_continuations: Vec::new(),
            coverage: ResolutionCompletion::Complete,
            blockers: ResolutionCompletion::Complete,
            independent: false,
            blocks_fallback: false,
        }
    }
}

/// Permanent frame-free route seam. Each caller supplies its request context
/// through the rules value: demand uses its frame, half, selected contexts and
/// prefix answers; eager traversal uses its requesting module and route.
/// The shared walker never sees a RootFrame and owns step scheduling, tier
/// selection and cursor deduplication. Rules read rows and classify evidence.
#[doc(hidden)]
pub trait RouteRules<T: Clone + Eq + std::hash::Hash> {
    fn member_request(
        &self,
        _: &WalkCursor<T>,
        _: &ResolutionLookupSemanticRecipe,
    ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
        Ok(Read::ready(None))
    }

    fn root_starts(
        &self,
        start: &WalkCursor<T>,
        _completion: &mut ResolutionCompletion,
    ) -> Result<RouteStarts> {
        Ok(RouteStarts {
            locations: vec![start.location.clone()],
            consumed: 0,
        })
    }
    fn route_tier(
        &self,
        cursor: &WalkCursor<T>,
        segment: &ResolutionLookupSemanticRecipe,
        tier: usize,
    ) -> Result<Option<RouteEdgeTier>>;
    fn dead_end(
        &self,
        cursor: &WalkCursor<T>,
        segment: &ResolutionLookupSemanticRecipe,
    ) -> Result<ResolutionCompletion>;
}

impl<T: Clone + Eq + std::hash::Hash, R: RouteRules<T>> RouteRules<T> for &R {
    fn member_request(
        &self,
        cursor: &WalkCursor<T>,
        recipe: &ResolutionLookupSemanticRecipe,
    ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
        (**self).member_request(cursor, recipe)
    }

    fn root_starts(
        &self,
        cursor: &WalkCursor<T>,
        completion: &mut ResolutionCompletion,
    ) -> Result<RouteStarts> {
        (**self).root_starts(cursor, completion)
    }
    fn route_tier(
        &self,
        cursor: &WalkCursor<T>,
        recipe: &ResolutionLookupSemanticRecipe,
        tier: usize,
    ) -> Result<Option<RouteEdgeTier>> {
        (**self).route_tier(cursor, recipe, tier)
    }
    fn dead_end(
        &self,
        cursor: &WalkCursor<T>,
        recipe: &ResolutionLookupSemanticRecipe,
    ) -> Result<ResolutionCompletion> {
        (**self).dead_end(cursor, recipe)
    }
}

/// Owned frontier state. Borrowed route rules are recreated only between polls.
pub(super) struct ResidualRouteState<T> {
    frontier: std::vec::IntoIter<WalkCursor<T>>,
    next: Vec<WalkCursor<T>>,
    reached: Vec<WalkCursor<T>>,
    // Non-consuming lookup continuations can cross several frontier rounds.
    seen: HashSet<(RouteLocation, usize, usize, T, ResolutionNamespace)>,
    awaiting: Option<WalkCursor<T>>,
}
pub(super) enum ResidualRouteProgress<T> {
    Ready(Vec<WalkCursor<T>>),
    Members {
        cursor: WalkCursor<T>,
        request: DemandMemberSelectionRequest,
    },
}
impl<T: Clone + Eq + std::hash::Hash> ResidualRouteState<T> {
    fn new(
        rules: &impl RouteRules<T>,
        start: WalkCursor<T>,
        completion: &mut ResolutionCompletion,
    ) -> Result<Self> {
        let starts = rules.root_starts(&start, completion)?;
        let mut frontier = starts
            .locations
            .into_iter()
            .map(|location| WalkCursor {
                location,
                consumed_prefix_segments: start.consumed_prefix_segments + starts.consumed,
                ..start.clone()
            })
            .collect::<Vec<_>>();
        frontier.sort_by(|left, right| left.location.cmp(&right.location));
        Ok(Self {
            frontier: frontier.into_iter(),
            next: Vec::new(),
            reached: Vec::new(),
            seen: HashSet::default(),
            awaiting: None,
        })
    }
    fn retain_next(&mut self, cursor: WalkCursor<T>) {
        let key = (
            cursor.location.clone(),
            cursor.consumed_prefix_segments,
            cursor.start_step,
            cursor.tag.clone(),
            cursor.namespace,
        );
        if self.seen.insert(key) {
            self.next.push(cursor);
        }
    }
    fn resume(&mut self, targets: impl IntoIterator<Item = WalkCursor<T>>) {
        self.awaiting
            .take()
            .expect("only an outstanding route member read resumes");
        for cursor in targets {
            self.retain_next(cursor);
        }
    }
}

pub(super) fn poll_residual_route<T: Clone + Eq + std::hash::Hash>(
    rules: &impl RouteRules<T>,
    state: &mut ResidualRouteState<T>,
    route: &[ResolutionLookupSemanticRecipe],
    completion: &mut ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Read<ResidualRouteProgress<T>>> {
    assert!(
        state.awaiting.is_none(),
        "consume the member reply before polling the route"
    );
    loop {
        let Some(cursor) = state.frontier.next() else {
            if state.next.is_empty() {
                return Ok(Read::ready(ResidualRouteProgress::Ready(std::mem::take(
                    &mut state.reached,
                ))));
            }
            let mut frontier = std::mem::take(&mut state.next);
            frontier.sort_by(|left, right| left.location.cmp(&right.location));
            state.frontier = frontier.into_iter();
            continue;
        };
        if cancellation.is_cancelled() {
            return Ok(Read::Cancelled(cancelled_completion()));
        }
        let Some(segment) = route.get(cursor.consumed_prefix_segments) else {
            state.reached.push(cursor);
            continue;
        };
        match rules.member_request(&cursor, segment)? {
            Read::Ready {
                value,
                completion: observed,
            } => {
                if observed != ResolutionCompletion::Complete {
                    *completion = completion.combine(&observed);
                }
                if let Some(request) = value {
                    state.awaiting = Some(cursor.clone());
                    return Ok(Read::ready(ResidualRouteProgress::Members {
                        cursor,
                        request,
                    }));
                }
            }
            Read::Cancelled(observed) => return Ok(Read::Cancelled(completion.combine(&observed))),
            Read::Unavailable {
                reason,
                completion: observed,
            } => {
                return Ok(Read::Unavailable {
                    reason,
                    completion: completion.combine(&observed),
                });
            }
        }
        let mut bound = false;
        let mut rank = 0;
        while let Some(tier) = rules.route_tier(&cursor, segment, rank)? {
            *completion = completion.combine(&tier.coverage).combine(&tier.blockers);
            // `completion` is the demand's accumulated ledger, so a Cancelled
            // reason from this tier, or one an earlier read already recorded,
            // stops the walk: a cancelled demand never reads on and never turns
            // a cancelled read into a missing segment.
            if completion.contains_reason(ResolutionIncompleteReason::Cancelled) {
                return Ok(Read::Cancelled(completion.clone()));
            }
            let binding = !tier.edges.is_empty() || !tier.lookup_continuations.is_empty();
            for location in tier.lookup_continuations {
                state.retain_next(WalkCursor {
                    location,
                    ..cursor.clone()
                });
            }
            for location in tier.edges {
                state.retain_next(WalkCursor {
                    location,
                    consumed_prefix_segments: cursor.consumed_prefix_segments + 1,
                    ..cursor.clone()
                });
            }
            bound |= binding;
            if tier.blocks_fallback || (binding && !tier.independent) {
                break;
            }
            rank += 1;
        }
        if !bound {
            *completion = completion.combine(&rules.dead_end(&cursor, segment)?);
            if completion.contains_reason(ResolutionIncompleteReason::Cancelled) {
                return Ok(Read::Cancelled(completion.clone()));
            }
        }
    }
}

pub(super) fn walk_residual_route<T: Clone + Eq + std::hash::Hash>(
    rules: &impl RouteRules<T>,
    start: WalkCursor<T>,
    route: &[ResolutionLookupSemanticRecipe],
    completion: &mut ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Vec<WalkCursor<T>>> {
    let mut state = ResidualRouteState::new(rules, start, completion)?;
    match finish_lookup_route(rules, &mut state, route, completion, cancellation)? {
        Read::Ready { value, .. } => Ok(value),
        // Legacy synchronous callers retain their existing cancellation ledger.
        Read::Cancelled(_) => Ok(Vec::new()),
        Read::Unavailable { .. } => panic!("a suspending route requires the source scheduler"),
    }
}

pub(super) fn walk_lookup_route<T: Clone + Eq + std::hash::Hash>(
    rules: &impl RouteRules<T>,
    start: WalkCursor<T>,
    route: &[ResolutionLookupSemanticRecipe],
    completion: &mut ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Read<Vec<WalkCursor<T>>>> {
    let mut state = ResidualRouteState {
        frontier: vec![start].into_iter(),
        next: Vec::new(),
        reached: Vec::new(),
        seen: HashSet::default(),
        awaiting: None,
    };
    finish_lookup_route(rules, &mut state, route, completion, cancellation)
}

fn finish_lookup_route<T: Clone + Eq + std::hash::Hash>(
    rules: &impl RouteRules<T>,
    state: &mut ResidualRouteState<T>,
    route: &[ResolutionLookupSemanticRecipe],
    completion: &mut ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Read<Vec<WalkCursor<T>>>> {
    match poll_residual_route(rules, state, route, completion, cancellation)? {
        Read::Ready {
            value: ResidualRouteProgress::Ready(reached),
            completion,
        } => Ok(Read::Ready {
            value: reached,
            completion,
        }),
        Read::Ready {
            value: ResidualRouteProgress::Members { .. },
            ..
        } => panic!("a member-capable route requires the source scheduler"),
        // Synchronous callers keep failing closed: either their token is
        // cancelled, or poll_residual_route has already written the Cancelled
        // reason into their completion ledger before returning.
        Read::Cancelled(completion) => Ok(Read::Cancelled(completion)),
        Read::Unavailable { reason, completion } => Ok(Read::Unavailable { reason, completion }),
    }
}

pub(super) fn walk_container_route<T: Clone + Eq + std::hash::Hash>(
    rules: &impl RouteRules<T>,
    start: WalkCursor<T>,
    route: &[ResolutionLookupSemanticRecipe],
    completion: &mut ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Vec<(i64, String)>> {
    Ok(
        walk_residual_route(rules, start, route, completion, cancellation)?
            .into_iter()
            .map(|cursor| match cursor.location {
                RouteLocation::Container { unit, container } => (unit, container),
                RouteLocation::Owner { .. } => unreachable!("module route returns containers"),
            })
            .collect(),
    )
}

#[doc(hidden)]
pub struct LexicalProvider<R, P> {
    pub rank: Option<R>,
    pub evidence: P,
}
#[doc(hidden)]
pub struct LexicalProviderObservation<R, P> {
    pub provider: LexicalProvider<R, P>,
    pub pruned: bool,
}
#[doc(hidden)]
pub struct RankedLexicalTier<R, P> {
    pub rank: R,
    pub tier: RouteEdgeTier,
    pub providers: Vec<LexicalProvider<R, P>>,
}
#[doc(hidden)]
pub struct RankedStart<R> {
    pub location: RouteLocation,
    pub rank: Option<R>,
    pub scope: Option<ResolutionScopeId>,
}
impl<R> From<RouteLocation> for RankedStart<R> {
    fn from(location: RouteLocation) -> Self {
        Self {
            location,
            rank: None,
            scope: None,
        }
    }
}
pub(super) struct LexicalRouteStarts<R = (u32, u32), P = ()> {
    pub starts: Vec<RankedStart<R>>,
    pub scopes: Vec<u32>,
    pub blocks_fallback: bool,
    pub providers: Vec<LexicalProviderObservation<R, P>>,
}

/// The language bounds unread origins; full rank orders candidates only.
/// A blocker without a positive binding never discharges a provider.
#[allow(clippy::too_many_arguments)]
pub(super) fn select_lexical_route_starts<R, P, I>(
    start: ResolutionScopeId,
    parent: impl FnMut(ResolutionScopeId) -> Result<Option<ResolutionScopeId>>,
    mut read: impl FnMut(ResolutionScopeId, u32) -> Result<Read<I>>,
    outer_can_compete: impl FnMut(Option<&R>, u32) -> bool,
    prunes_provider: impl FnMut(&R, &R) -> bool,
    completion: &mut ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Read<LexicalRouteStarts<R, P>>>
where
    R: Clone + Ord,
    I: IntoIterator<Item = Result<RankedLexicalTier<R, P>>>,
{
    let mut cursor = LexicalRouteCursor::new(start);
    match cursor.poll(
        parent,
        |scope, depth| Ok(LexicalCursorRead::Tiers(read(scope, depth)?)),
        outer_can_compete,
        prunes_provider,
        completion,
        cancellation,
    )? {
        Read::Ready {
            value: LexicalCursorProgress::Ready(value),
            completion,
        } => Ok(Read::Ready { value, completion }),
        Read::Ready {
            value: LexicalCursorProgress::Members(_),
            ..
        } => unreachable!("synchronous readers never suspend"),
        Read::Cancelled(completion) => Ok(Read::Cancelled(completion)),
        Read::Unavailable { reason, completion } => Ok(Read::Unavailable { reason, completion }),
    }
}

enum LexicalCursorRead<I> {
    Tiers(Read<I>),
    Members(DemandMemberSelectionRequest),
}
enum LexicalCursorProgress<R, P> {
    Ready(LexicalRouteStarts<R, P>),
    Members(DemandMemberSelectionRequest),
}
struct LexicalRouteCursor<R, P> {
    result: LexicalRouteStarts<R, P>,
    scope: Option<ResolutionScopeId>,
    depth: u32,
    seen: HashSet<ResolutionScopeId>,
    best: Option<R>,
    binding: Option<R>,
    entered: bool,
}
impl<R: Clone + Ord, P> LexicalRouteCursor<R, P> {
    fn new(start: ResolutionScopeId) -> Self {
        Self {
            result: LexicalRouteStarts {
                starts: Vec::new(),
                scopes: Vec::new(),
                blocks_fallback: false,
                providers: Vec::new(),
            },
            scope: Some(start),
            depth: 0,
            seen: HashSet::default(),
            best: None,
            binding: None,
            entered: false,
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn poll<I: IntoIterator<Item = Result<RankedLexicalTier<R, P>>>>(
        &mut self,
        mut parent: impl FnMut(ResolutionScopeId) -> Result<Option<ResolutionScopeId>>,
        mut read: impl FnMut(ResolutionScopeId, u32) -> Result<LexicalCursorRead<I>>,
        mut outer_can_compete: impl FnMut(Option<&R>, u32) -> bool,
        mut prunes_provider: impl FnMut(&R, &R) -> bool,
        completion: &mut ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<Read<LexicalCursorProgress<R, P>>> {
        while let Some(level) = self.scope {
            if cancellation.is_cancelled() {
                return Ok(Read::Cancelled(completion.combine(&cancelled_completion())));
            }
            if !self.entered {
                assert!(
                    self.seen.insert(level),
                    "cyclic lexical lookup parents: {:?}",
                    self.result.scopes
                );
                self.result.scopes.push(level.get());
                self.entered = true;
            }
            let tiers = match read(level, self.depth)? {
                LexicalCursorRead::Members(request) => {
                    return Ok(Read::ready(LexicalCursorProgress::Members(request)));
                }
                LexicalCursorRead::Tiers(read) => match read {
                    Read::Ready {
                        value,
                        completion: read_completion,
                    } => {
                        *completion = completion.combine(&read_completion);
                        value
                    }
                    Read::Cancelled(read_completion) => {
                        return Ok(Read::Cancelled(completion.combine(&read_completion)));
                    }
                    Read::Unavailable {
                        reason,
                        completion: read_completion,
                    } => {
                        return Ok(Read::Unavailable {
                            reason,
                            completion: completion.combine(&read_completion),
                        });
                    }
                },
            };
            for read in tiers {
                let RankedLexicalTier {
                    rank,
                    tier,
                    providers,
                } = read?;
                *completion = completion.combine(&tier.coverage).combine(&tier.blockers);
                let binds = !tier.edges.is_empty();
                if binds
                    && !tier.independent
                    && self
                        .binding
                        .as_ref()
                        .is_none_or(|previous| rank < *previous)
                {
                    self.binding = Some(rank.clone());
                }
                if (binds && !tier.independent) || tier.blocks_fallback {
                    match self.best.as_ref().map(|previous| rank.cmp(previous)) {
                        None | Some(std::cmp::Ordering::Less) => {
                            // Earlier independent alternatives remain possible
                            // even when an outer tier supplies a proven binding.
                            self.result.starts.retain(|start| {
                                start.rank.as_ref().is_some_and(|prior| prior <= &rank)
                            });
                            self.best = Some(rank.clone());
                        }
                        _ => {}
                    }
                    self.result.blocks_fallback = true;
                }
                if tier.independent || self.best.as_ref().is_none_or(|best| rank <= *best) {
                    self.result
                        .starts
                        .extend(tier.edges.into_iter().map(|location| RankedStart {
                            location,
                            rank: Some(rank.clone()),
                            scope: Some(level),
                        }));
                }
                self.result
                    .providers
                    .extend(
                        providers
                            .into_iter()
                            .map(|provider| LexicalProviderObservation {
                                provider,
                                pruned: false,
                            }),
                    );
            }
            let next_depth = self.depth + 1;
            if self.best.is_some() && !outer_can_compete(self.best.as_ref(), next_depth) {
                break;
            }
            self.scope = parent(level)?;
            self.depth = next_depth;
            self.entered = false;
        }
        let binding = self
            .binding
            .take()
            .filter(|binding| self.best.as_ref().is_none_or(|best| binding <= best));
        for observed in &mut self.result.providers {
            if let (Some(binding), Some(provider)) = (&binding, &observed.provider.rank) {
                observed.pruned = prunes_provider(binding, provider);
            }
        }
        Ok(Read::ready(LexicalCursorProgress::Ready(
            std::mem::replace(
                &mut self.result,
                LexicalRouteStarts {
                    starts: Vec::new(),
                    scopes: Vec::new(),
                    blocks_fallback: false,
                    providers: Vec::new(),
                },
            ),
        )))
    }
}

#[derive(Clone, Debug)]
pub(super) enum CandidateTarget {
    Export(SelectedRootPathHalf),
    Member(SelectedMemberTarget),
}

#[doc(hidden)]
pub struct ExportCandidate {
    target: CandidateTarget,
    #[doc(hidden)]
    pub authority: TargetAuthority,
    pub lookup: ResolutionLookupSemanticRecipe,
    pub proof: ProofId,
    pub definition: SemanticId,
    pub admission: crate::analyzer::resolution::BindingCandidateAdmission,
}
impl ExportCandidate {
    pub fn new(
        half: SelectedRootPathHalf,
        lookup: ResolutionLookupSemanticRecipe,
        proof: ProofId,
        definition: SemanticId,
    ) -> Self {
        let SelectedRootPathHalf::Export {
            identity,
            token,
            demand,
            definition: node,
            ..
        } = &half
        else {
            panic!("an export candidate requires canonical export authority: {half:?}");
        };
        let authority = TargetAuthority::Export(ExportAuthority {
            fragment: identity.fragment(),
            token: *token,
            demand: *demand,
            definition: *node,
        });
        Self {
            target: CandidateTarget::Export(half),
            authority,
            lookup,
            proof,
            definition,
            admission: crate::analyzer::resolution::BindingCandidateAdmission::Target,
        }
    }
    pub fn authority(&self) -> TargetAuthority {
        self.authority
    }
}

#[doc(hidden)]
pub enum CandidateDecision {
    Admit,
    Reject,
    Open(ResolutionCompletion),
}

/// The sealed export authority, independent of the installed path that proved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct ExportAuthority {
    pub fragment: BindingFragmentId,
    pub token: SemanticId,
    pub demand: SemanticId,
    pub definition: BindingNodeId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum TargetAuthority {
    Export(ExportAuthority),
    Member {
        fragment: BindingFragmentId,
        token: SemanticId,
        demand: SemanticId,
        definition: BindingNodeId,
    },
}
impl TargetAuthority {
    fn definition(self) -> BindingNodeId {
        match self {
            Self::Export(authority) => authority.definition,
            Self::Member { definition, .. } => definition,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum EvidenceOwner {
    Discovery,
    Source(HalfId),
    Inventory(HalfId),
    Placement(HalfId, PlacementId),
    Candidate(HalfId, TargetAuthority),
    Context(ContextId),
    ExportBranch(HalfId, PlacementId, BindingNodeId),
}
#[doc(hidden)]
pub struct Proof {
    pub owner: EvidenceOwner,
    /// AND dependencies. Proofs are appended after their prerequisites.
    pub required: Box<[ProofId]>,
    pub local: ResolutionCompletion,
}
#[doc(hidden)]
pub struct AuthorityProofs {
    pub owner: EvidenceOwner,
    /// OR alternatives for exactly this authority. Empty never proves absence.
    pub alternatives: Box<[ProofId]>,
}
#[derive(Default)]
#[doc(hidden)]
pub struct ProofFacts {
    pub proofs: Vec<Proof>,
    pub authorities: Vec<AuthorityProofs>,
}

impl ProofFacts {
    pub fn push(
        &mut self,
        owner: EvidenceOwner,
        local: ResolutionCompletion,
        required: Box<[ProofId]>,
    ) -> ProofId {
        let id = ProofId(self.proofs.len());
        assert!(required.iter().all(|prerequisite| prerequisite.0 < id.0));
        self.proofs.push(Proof {
            owner,
            local,
            required,
        });
        id
    }
}

/// The exact selected reader used for the shared scope batch and the half's
/// provenance queries. Reconstructing readers inside a hook would reset its
/// query-local validation and catalog memos.
#[doc(hidden)]
pub trait HalfSource {
    fn semantic_provenance(
        &self,
        semantic: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::analyzer::resolution::SelectedSemanticProvenance>>;
    fn node_is_scope_head_in(
        &self,
        scopes: &crate::analyzer::store::resolution_lexical::NodeSourceScopes,
        node: BindingNodeId,
        fragment: BindingFragmentId,
        scope: ResolutionScopeId,
    ) -> bool;
}
impl HalfSource
    for crate::analyzer::store::resolution_lexical::SelectedResolutionLexicalSource<'_, '_>
{
    fn semantic_provenance(
        &self,
        semantic: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::analyzer::resolution::SelectedSemanticProvenance>> {
        self.semantic_provenance(semantic, cancellation)
    }
    fn node_is_scope_head_in(
        &self,
        scopes: &crate::analyzer::store::resolution_lexical::NodeSourceScopes,
        node: BindingNodeId,
        fragment: BindingFragmentId,
        scope: ResolutionScopeId,
    ) -> bool {
        self.node_is_scope_head_in(scopes, node, fragment, scope)
    }
}

pub(super) type ClosureTag = (HalfId, PlacementId, ProofId);

#[doc(hidden)]
pub struct SourceHalf {
    pub identity: CandidatePathIdentity,
    pub scope: BindingNodeId,
    pub token: SemanticId,
    pub demand_identity: SemanticId,
    pub demand: ResolutionLookupSemanticRecipe,
    pub route: Vec<ResolutionLookupSemanticRecipe>,
    pub walk_route: Vec<ResolutionLookupSemanticRecipe>,
    pub anchor: ResolutionRootImportAnchor,
    pub anchor_semantic: SemanticId,
    pub prefix: Option<SemanticId>,
    pub prefix_scope_head: Option<BindingNodeId>,
    pub is_import: bool,
    pub is_wildcard_precedence: bool,
    pub rust_lexically_shadowable: bool,
}

#[doc(hidden)]
pub struct PlacementFacts<T> {
    pub tag: ClosureTag,
    pub completion: ResolutionCompletion,
    pub targets: Vec<T>,
    pub members: Vec<SelectedRootBridgeDescriptor>,
}

#[doc(hidden)]
pub enum PlacementStart<M, R = (u32, u32)> {
    Route {
        cursor: WalkCursor<ClosureTag>,
        anchor: ResolutionRootImportAnchor,
        rank: Option<R>,
        scope: Option<ResolutionScopeId>,
    },
    Member(M),
    MemberRequest {
        position: MemberRoutePosition,
        cursor: WalkCursor<ClosureTag>,
        request: DemandMemberSelectionRequest,
        anchor: ResolutionRootImportAnchor,
        rank: Option<R>,
        scope: Option<ResolutionScopeId>,
    },
}

/// A language may select a lexical head that is itself a one-step route.
/// The shared closer resolves it before asking for its residual starts.
#[doc(hidden)]
pub struct LexicalStartRequest {
    pub scope: ResolutionScopeId,
    pub lookup: ResolutionLookupSemanticRecipe,
}
#[doc(hidden)]
pub struct LexicalStartTier<R, P> {
    pub ranked: RankedLexicalTier<R, P>,
    pub head: Option<(RouteLocation, ResolutionLookupSemanticRecipe)>,
}
#[doc(hidden)]
pub struct StartSelection<R = (u32, u32), P = ()> {
    pub lexical: Option<LexicalStartRequest>,
    pub locations: Vec<RankedStart<R>>,
    pub scopes: Vec<u32>,
    pub blocks_fallback: bool,
    pub head: Option<ResolutionLookupSemanticRecipe>,
    pub providers: Vec<LexicalProviderObservation<R, P>>,
}
impl<R, P> From<LexicalRouteStarts<R, P>> for StartSelection<R, P> {
    fn from(starts: LexicalRouteStarts<R, P>) -> Self {
        Self {
            lexical: None,
            locations: starts.starts,
            scopes: starts.scopes,
            blocks_fallback: starts.blocks_fallback,
            head: None,
            providers: starts.providers,
        }
    }
}
impl<R, P> StartSelection<R, P> {
    pub fn into_containers(self) -> impl Iterator<Item = (i64, String)> {
        self.locations
            .into_iter()
            .map(|start| match start.location {
                RouteLocation::Container { unit, container } => (unit, container),
                RouteLocation::Owner { .. } => unreachable!("container rule selected an owner"),
            })
    }
}

/// All placements contribute to one source-half boundary decision. Losing
/// alternatives never turn an unasked placement into a negative witness.
#[doc(hidden)]
pub struct HalfObservation {
    pub completion: ResolutionCompletion,
    pub answered_placements: Vec<PlacementId>,
    pub reached: Vec<RouteLocation>,
    pub route_reached_a_target: bool,
}

#[doc(hidden)]
pub struct PlacementObservation {
    pub placement: PlacementId,
    pub completion: ResolutionCompletion,
    pub reached: Box<[RouteLocation]>,
}

#[doc(hidden)]
pub struct HalfBoundary {
    pub completion: ResolutionCompletion,
    pub associations: Vec<ContextAssociation>,
}

/// Provider policies opt into observation storage through an owned accumulator.
/// An empty sink accepts borrowed operands so its callers allocate nothing.
#[doc(hidden)]
pub trait PlacementObservationSink: Default {
    fn record(
        &mut self,
        placement: PlacementId,
        completion: &ResolutionCompletion,
        reached: &[RouteLocation],
    );
    fn finish(self) -> Box<[PlacementObservation]>;
}
#[derive(Default)]
#[doc(hidden)]
pub struct EmptyPlacementObservations;
impl PlacementObservationSink for EmptyPlacementObservations {
    fn record(&mut self, _: PlacementId, _: &ResolutionCompletion, _: &[RouteLocation]) {}
    fn finish(self) -> Box<[PlacementObservation]> {
        Box::new([])
    }
}
#[derive(Default)]
#[doc(hidden)]
pub struct CollectedPlacementObservations(Vec<PlacementObservation>);
impl PlacementObservationSink for CollectedPlacementObservations {
    fn record(
        &mut self,
        placement: PlacementId,
        completion: &ResolutionCompletion,
        reached: &[RouteLocation],
    ) {
        self.0.push(PlacementObservation {
            placement,
            completion: completion.clone(),
            reached: reached.to_vec().into_boxed_slice(),
        });
    }
    fn finish(self) -> Box<[PlacementObservation]> {
        self.0.into_boxed_slice()
    }
}

#[doc(hidden)]
pub struct EmptyHalf;
/// A source half with no available rows and a named, incomplete obligation.
#[doc(hidden)]
pub struct OpenHalf {
    completion: ResolutionCompletion,
}
impl OpenHalf {
    pub fn new(completion: ResolutionCompletion) -> Self {
        assert!(
            completion != ResolutionCompletion::Complete,
            "an open half is incomplete"
        );
        Self { completion }
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }
}

#[doc(hidden)]
pub enum HalfRowsOutcome<H> {
    Rows(H),
    Stopped,
}
impl RouteRules<ClosureTag> for EmptyHalf {
    fn root_starts(
        &self,
        _: &WalkCursor<ClosureTag>,
        _: &mut ResolutionCompletion,
    ) -> Result<RouteStarts> {
        unreachable!()
    }
    fn route_tier(
        &self,
        _: &WalkCursor<ClosureTag>,
        _: &ResolutionLookupSemanticRecipe,
        _: usize,
    ) -> Result<Option<RouteEdgeTier>> {
        unreachable!()
    }
    fn dead_end(
        &self,
        _: &WalkCursor<ClosureTag>,
        _: &ResolutionLookupSemanticRecipe,
    ) -> Result<ResolutionCompletion> {
        unreachable!()
    }
}

/// Row reads and language decisions for one decoded source half. This value
/// lives for this close only. Shared code owns every placement, route and proof
/// loop; a hook cannot publish or register a relation.
#[doc(hidden)]
pub struct ProvenTarget {
    pub target: SelectedMemberTarget,
    pub material: BridgeMaterial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum MemberRoutePosition {
    Segment,
    Terminal,
}

#[doc(hidden)]
pub struct SourceTargetContext<'a, R> {
    pub cursor: &'a WalkCursor<ClosureTag>,
    pub rank: Option<&'a R>,
    pub scope: Option<ResolutionScopeId>,
    pub lookup: &'a ResolutionLookupSemanticRecipe,
}

#[doc(hidden)]
pub struct MemberRouteContext<'a, R> {
    pub namespace: ResolutionNamespace,
    pub lookup: &'a ResolutionLookupSemanticRecipe,
    pub position: MemberRoutePosition,
    pub cursor: &'a WalkCursor<ClosureTag>,
    pub rank: Option<&'a R>,
    pub scope: Option<ResolutionScopeId>,
    pub selection: &'a DemandMemberSelection,
    pub provenance: crate::analyzer::resolution::HierarchyProvenanceView<'a>,
}

#[doc(hidden)]
pub trait HalfRules {
    /// One placement proved the complete lexical lookup selects a language
    /// universe entry (or refused it). Shared publication requires agreement
    /// across all placements and source halves for the same reference.
    fn selected_universe(
        &self,
        _: &Self::Placement,
    ) -> Option<(
        SemanticId,
        Option<crate::analyzer::resolution::UniverseEntry>,
    )> {
        None
    }

    fn member_access(&self) -> Option<&dyn MemberAccessRules<Self::MemberRow>> {
        None
    }
    /// Drain already-read structured snapshots. No SQL, proof loop or provider
    /// coalescing belongs here; the shared closer owns their reduction.
    fn provider_observations(
        &self,
    ) -> Result<Read<Vec<crate::analyzer::resolution::HierarchyProviderObservation>>> {
        Ok(Read::ready(Vec::new()))
    }

    /// After qualifiers finish, a discovered owner can request the separate
    /// terminal demand. A container still reads its ordinary exports.
    fn terminal_member_request(
        &self,
        _: &Self::Placement,
        _: &SourceTargetContext<'_, Self::Rank>,
    ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
        Ok(Read::ready(None))
    }

    type MemberRow;
    /// Read rows for one already-selected owner. The shared closer loops owners.
    fn member_rows(
        &self,
        _: &Self::Placement,
        _: &MemberRouteContext<'_, Self::Rank>,
        _: SemanticId,
    ) -> Result<Read<Vec<Self::MemberRow>>> {
        unreachable!("member requests require row projection")
    }
    /// One row's applicability, access and exact material; no owner/retain loop.
    fn member_target(
        &self,
        _: &Self::Placement,
        _: &MemberRouteContext<'_, Self::Rank>,
        _: &Self::MemberRow,
    ) -> Result<Read<Option<SelectedMemberRouteTarget>>> {
        unreachable!("member rows require target projection")
    }
    type Rank: Clone + Ord;
    type Provider;
    type LexicalTiers: IntoIterator<Item = LexicalStartTier<Self::Rank, Self::Provider>>;
    type Placement;
    type Target: Clone;
    type Member;
    fn prefix_has_targets(&self) -> bool {
        false
    }
    fn language(&self) -> Language {
        unreachable!()
    }
    fn placements(&mut self) -> Vec<Self::Placement> {
        unreachable!()
    }
    /// Gap-only source endpoint evidence, published through the same channel as
    /// provider endpoint evidence. The closer retains ownership of publication.
    fn source_endpoint_completion(
        &self,
        _: &SourceHalf,
        _: &EndpointSignature,
        _: &ReadySelectedResolution<'_, '_>,
    ) -> Option<ResolutionCompletion> {
        None
    }
    /// Read the selected targets of a source import from the same named
    /// context builder used by provider preparation. These are row targets,
    /// not a prepared publication; the closer still owns export proofs,
    /// source-half closure, and registration.
    fn source_import_targets(
        &self,
        _: &Self::Placement,
    ) -> Result<Read<Option<Vec<Self::Target>>>> {
        Ok(Read::ready(None))
    }
    fn initial_completion(&self) -> ResolutionCompletion {
        ResolutionCompletion::Complete
    }
    fn placement(
        &self,
        _: &Self::Placement,
        _: ClosureTag,
    ) -> Option<PlacementFacts<Self::Target>> {
        unreachable!()
    }
    fn root_starts(
        &mut self,
        _: &Self::Placement,
        _: &mut PlacementFacts<Self::Target>,
    ) -> Result<Vec<PlacementStart<Self::Member, Self::Rank>>> {
        unreachable!()
    }
    fn route_rules<'a>(
        &'a self,
        _: &'a Self::Placement,
        _: ResolutionRootImportAnchor,
        _: &'a [ResolutionLookupSemanticRecipe],
    ) -> impl RouteRules<ClosureTag> + 'a {
        EmptyHalf
    }
    fn positioned_route_target(
        &self,
        cursor: &WalkCursor<ClosureTag>,
        rank: Option<&Self::Rank>,
        scope: Option<ResolutionScopeId>,
    ) -> Self::Target {
        self.route_target(cursor.location.clone(), rank, scope)
    }
    fn take_positioned_alternatives(&self) -> Vec<PositionedRouteAlternative> {
        Vec::new()
    }
    fn route_target(
        &self,
        _: RouteLocation,
        _: Option<&Self::Rank>,
        _: Option<ResolutionScopeId>,
    ) -> Self::Target {
        unreachable!()
    }
    fn member_bridges(
        &self,
        _: &Self::Placement,
        _: Self::Member,
        _: &ResolutionCompletion,
    ) -> Result<Vec<SelectedRootBridgeDescriptor>> {
        unreachable!()
    }
    fn prefix_selection(
        &mut self,
        _: &Self::Placement,
        _: &mut PlacementFacts<Self::Target>,
    ) -> Result<Option<StartSelection<Self::Rank, Self::Provider>>> {
        Ok(None)
    }
    fn prefix_starts(
        &mut self,
        _: &Self::Placement,
        _: StartSelection<Self::Rank, Self::Provider>,
        _: &mut PlacementFacts<Self::Target>,
    ) -> Result<Vec<PlacementStart<Self::Member, Self::Rank>>> {
        unreachable!()
    }
    fn import_targets(
        &mut self,
        _: &Self::Placement,
        _: &mut PlacementFacts<Self::Target>,
    ) -> Result<Option<bool>> {
        Ok(Some(true))
    }
    fn canonical_targets(
        &self,
        _: &Self::Placement,
        _: &mut PlacementFacts<Self::Target>,
    ) -> Result<Option<Vec<Self::Target>>> {
        Ok(None)
    }
    fn module_starts(
        &self,
        _: &Self::Placement,
        _: &PlacementFacts<Self::Target>,
    ) -> Vec<PlacementStart<Self::Member, Self::Rank>> {
        Vec::new()
    }
    fn lexical_parent(
        &self,
        _: &Self::Placement,
        _: ResolutionScopeId,
    ) -> Result<Option<ResolutionScopeId>> {
        unreachable!("lexical starts require lookup ancestry")
    }
    fn lexical_tier(
        &self,
        _: &Self::Placement,
        _: ResolutionScopeId,
        _: u32,
        _: &ResolutionLookupSemanticRecipe,
    ) -> Result<Read<Self::LexicalTiers>> {
        unreachable!("lexical starts require binding tiers")
    }
    /// Request inherited members only after this lexical tier misses. The
    /// shared cursor retains the tier until its exact scheduler reply arrives.
    fn lexical_member_request(
        &self,
        _: &Self::Placement,
        _: ResolutionScopeId,
        _: &ResolutionLookupSemanticRecipe,
    ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
        Ok(Read::ready(None))
    }
    fn lexical_member_reply(
        &self,
        _: &Self::Placement,
        _: ResolutionScopeId,
        _: u32,
        _: &ResolutionLookupSemanticRecipe,
        _: SemanticId,
        _: crate::analyzer::resolution::HierarchyProvenanceView<'_>,
    ) -> Result<Read<HalfLexicalMemberTiers<Self>>> {
        unreachable!("only a language requesting lexical members resumes them")
    }
    fn outer_can_compete(&self, _: &Self::Placement, _: Option<&Self::Rank>, _: u32) -> bool {
        false
    }
    fn prunes_provider(&self, _: &Self::Rank, _: &Self::Rank) -> bool {
        false
    }
    fn proven_targets(
        &self,
        _: &Self::Placement,
        _: &Self::Target,
        _: &ResolutionCompletion,
    ) -> Result<Read<Vec<ProvenTarget>>> {
        Ok(Read::ready(Vec::new()))
    }
    fn lexical_selection(
        &self,
        _: &Self::Placement,
        _: &mut PlacementFacts<Self::Target>,
    ) -> Result<Option<StartSelection<Self::Rank, Self::Provider>>> {
        Ok(None)
    }
    fn lexical_starts(
        &self,
        _: StartSelection<Self::Rank, Self::Provider>,
        _: &PlacementFacts<Self::Target>,
    ) -> Vec<PlacementStart<Self::Member, Self::Rank>> {
        unreachable!()
    }
    fn observe_targets(
        &mut self,
        _: &Self::Placement,
        _: &PlacementFacts<Self::Target>,
    ) -> Result<()> {
        Ok(())
    }
    fn select_targets(&self, _: &mut Vec<Self::Target>) -> Result<()> {
        Ok(())
    }
    fn target_location(&self, _: &Self::Target) -> RouteLocation {
        unreachable!()
    }
    fn exports(
        &self,
        _: &Self::Placement,
        _: Self::Target,
        _: &ResolutionCompletion,
    ) -> Result<Option<ExportHydration>> {
        unreachable!()
    }
    fn empty_target(&self, _: &Self::Placement, _: &Self::Target) -> Result<ResolutionCompletion> {
        unreachable!()
    }
    fn empty_placement(
        &mut self,
        _: &Self::Placement,
        _: &PlacementFacts<Self::Target>,
        _: bool,
        _: &mut HalfObservation,
    ) -> Result<()> {
        Ok(())
    }
    fn boundary(&mut self, observation: &HalfObservation) -> Result<Option<HalfBoundary>> {
        Ok(Some(HalfBoundary {
            completion: observation.completion.clone(),
            associations: Vec::new(),
        }))
    }
}
impl HalfRules for EmptyHalf {
    type MemberRow = ();
    type Rank = ();
    type Provider = ();
    type LexicalTiers = std::iter::Empty<LexicalStartTier<(), ()>>;
    type Placement = ();
    type Target = ();
    type Member = ();
}
impl HalfRules for OpenHalf {
    type MemberRow = ();
    type Rank = ();
    type Provider = ();
    type LexicalTiers = std::iter::Empty<LexicalStartTier<(), ()>>;
    type Placement = ();
    type Target = ();
    type Member = ();

    fn initial_completion(&self) -> ResolutionCompletion {
        self.completion.clone()
    }

    fn placements(&mut self) -> Vec<Self::Placement> {
        Vec::new()
    }
}

#[doc(hidden)]
pub struct ClosureFacts<'a> {
    /// Reduced positioned inventories must prove absence before a language can
    /// certify an authoritative empty source route. Positive candidates keep
    /// their own proofs; this is not source-half completion evidence.
    pub positioned_absence_closed: bool,
    pub witness: &'a ClosureWitness,
    pub members: Option<&'a DemandMemberSelection>,
    pub generated: &'a [(CandidatePathIdentity, SourceDemandKey)],
    pub associations: &'a [ContextAssociation],
    pub prefixes: PrefixAnswers<'a>,
    pub halves: &'a [HalfClosureFacts],
    /// Namespace-classified exports, including precedence blockers, after authority grouping.
    pub candidates: &'a [ExportCandidate],
    pub context: Option<ContextId>,
    pub evidence: &'a ProofFacts,
}
#[doc(hidden)]
pub struct MemberReadObservation {
    pub(super) access: Option<MemberAccessEvidence>,
    pub placement: PlacementId,
    pub cursor: WalkCursor<ClosureTag>,
    pub position: MemberRoutePosition,
    pub owners: Box<[SemanticId]>,
    pub completion: ResolutionCompletion,
    pub provenance: crate::analyzer::resolution::HierarchySelectionProvenance,
    pub order: Option<crate::analyzer::resolution::HierarchyOrderOutcomeId>,
}

impl ClosureFacts<'_> {
    pub fn visit_member_reads(
        &self,
        cancelled: &mut dyn FnMut() -> bool,
        visitor: &mut dyn FnMut(&MemberReadObservation) -> Result<()>,
    ) -> Result<bool> {
        for half in self.halves {
            for read in &half.member_reads {
                if cancelled() {
                    return Ok(false);
                }
                visitor(read)?;
            }
        }
        Ok(true)
    }

    /// The generated root continuations this relation publishes, each with the
    /// base authority of its owning route. The continuation keeps reading the
    /// base relation unless a Reference half's prefix resolved to declarations
    /// that `owns_members_outside_base` says hold their members elsewhere; the
    /// continuation is then a closed negative, because a base lookup would
    /// answer for a name the prefix owner does not have. The hook gets the
    /// targets of that one prefix answer.
    pub(super) fn generated_continuations(
        &self,
        halves: &[SelectedRootPathHalf],
        mut owns_members_outside_base: impl FnMut(&[SemanticId]) -> Result<bool>,
    ) -> Result<Box<[GeneratedContinuation]>> {
        self.generated
            .iter()
            .map(|(candidate, source)| {
                let mut suppress = false;
                for half in halves {
                    let SelectedRootPathHalf::Reference {
                        identity,
                        token,
                        demand,
                        prefix_reference: Some(prefix),
                        ..
                    } = half
                    else {
                        continue;
                    };
                    if identity.fragment() != source.fragment
                        || *token != source.token
                        || *demand != source.demand
                    {
                        continue;
                    }
                    for answer in self.prefixes.entries {
                        if answer.key == DemandReferenceKey::caller(*prefix)
                            && owns_members_outside_base(answer.answer.binding().targets())?
                        {
                            suppress = true;
                        }
                    }
                }
                Ok(GeneratedContinuation {
                    candidate: *candidate,
                    source: *source,
                    base: if suppress {
                        BaseEligibility::Exclude
                    } else {
                        BaseEligibility::Retain
                    },
                })
            })
            .collect()
    }
}

#[doc(hidden)]
pub struct HalfClosureFacts {
    pub keeps_complete_terminal: bool,
    pub providers: Box<[crate::analyzer::resolution::HierarchyProviderObservation]>,
    pub member_reads: Box<[MemberReadObservation]>,
    pub placements: Box<[PlacementObservation]>,
    pub completion: ResolutionCompletion,
    pub selected_targets: BTreeSet<SemanticId>,
    pub(crate) selected_external_owners: BTreeSet<
        crate::analyzer::resolution::fact_resolution::demand_scheduler::SelectedExternalOwner,
    >,
    pub prefix_has_targets: bool,
    pub deferred_member_selection: bool,
    pub half: HalfId,
    pub answered_placements: Box<[PlacementId]>,
    pub reached: Box<[RouteLocation]>,
    pub accepted: Box<[TargetAuthority]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum BaseEligibility {
    Retain,
    Exclude,
}
#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum ResultAuthority<'a> {
    Open,
    SelectedTargets(&'a BTreeSet<SemanticId>),
    AuthoritativeEmpty,
}

#[derive(Clone)]
#[doc(hidden)]
pub enum ContextAssociation {
    ExternalTypeImport {
        coverage: crate::analyzer::store::language_support::SelectedExternalRouteCoverage,
        lookup: SemanticId,
        boundary: SemanticId,
        paths: Vec<Vec<String>>,
    },
    PreludeReference {
        reference: SemanticId,
        boundary: SemanticId,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RouteDisposition {
    Publish,
    RetainBase,
    /// Closed and incomplete, without publishing an inventory claim.
    ClosedIncomplete,
}

/// Readiness of a provider-backed root, before any half is closed.
#[doc(hidden)]
pub enum ProviderPreparation<K> {
    Prepared {
        key: K,
        completion: ResolutionCompletion,
        /// Gap-only endpoint coverage consumed by branch coverage in demand.rs,
        /// kept separate from `completion`, which joins closure evidence.
        /// None publishes no endpoint entry; it never falls back to `completion`.
        endpoint_completion: Option<ResolutionCompletion>,
    },
    /// Retain a root's base without publication, including the JVM caller
    /// route with whole_file_import_gaps (jvm_reverse_rows.rs).
    RetainBase {
        completion: ResolutionCompletion,
        /// Gap-only endpoint coverage. None records no entry and never falls
        /// back to the closure completion.
        endpoint_completion: Option<ResolutionCompletion>,
    },
    Rows {
        mount: SelectedResolutionMountOrdinal,
    },
    Unavailable(ResolutionCompletion),
}

/// Truthful provider rows. The language owns production and readiness; the
/// closer owns placement proofs, authority grouping and bridge publication.
#[doc(hidden)]
pub struct ProviderRows {
    /// Explicit keyed admission evidence, separate from closure completion.
    /// Carries this endpoint's open obligations into later retained-base reads,
    /// including an incomplete import or provider with no exported rows.
    pub endpoint_completion: Option<ResolutionCompletion>,
    pub language: Language,
    pub exports: Vec<SelectedRootPathHalf>,
    pub recipe: ResolutionLookupSemanticRecipe,
    pub binding: ResolutionCompletion,
    pub context_completion: ResolutionCompletion,
    pub witness: bool,
    pub completion: ResolutionCompletion,
}

pub(super) struct RouteClosure<K = ()> {
    pub positioned_absence_closed: bool,
    pub query_scope: ClosedQueryScope,
    pub endpoint_completion: Option<ResolutionCompletion>,
    pub disposition: RouteDisposition,
    pub preparation: Option<K>,
    pub halves: Vec<HalfClosureFacts>,
    pub candidates: Vec<ExportCandidate>,
    pub evidence: ProofFacts,
    /// Operation-wide source evidence is never reduced with losing alternatives.
    pub completion: ResolutionCompletion,
    pub bridges: Vec<SelectedRootBridgeDescriptor>,
    pub associations: Vec<ContextAssociation>,
}

#[doc(hidden)]
pub struct ClosurePolicy {
    pub associations: Vec<ContextAssociation>,
    pub completion: ResolutionCompletion,
    pub base: BaseEligibility,
    // One canonical authority, carried by the existing scheduler discharge type.
    query_scope: Option<ClosedQueryScope>,
    discharges: Option<DemandClosureDischarges>,
    pub generated: Box<[GeneratedContinuation]>,
}
/// Shared candidate authority; languages choose ownership of the published route.
pub(super) fn candidate_closure_policy(facts: &ClosureFacts<'_>) -> ClosurePolicy {
    let targets: BTreeSet<_> = facts
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.admission == crate::analyzer::resolution::BindingCandidateAdmission::Target
        })
        .map(|candidate| candidate.definition)
        .collect();
    let discharges = if targets.is_empty() {
        DemandClosureDischarges::default()
    } else {
        DemandClosureDischarges::default().with_selected_targets(targets)
    };
    ClosurePolicy::new(
        ResolutionCompletion::Complete,
        BaseEligibility::Retain,
        discharges,
        Box::new([]),
    )
}

impl ClosurePolicy {
    pub fn new(
        completion: ResolutionCompletion,
        base: BaseEligibility,
        discharges: DemandClosureDischarges,
        generated: Box<[GeneratedContinuation]>,
    ) -> Self {
        assert!(
            !discharges.authoritative_empty_result
                || discharges
                    .selected_targets
                    .as_ref()
                    .is_some_and(BTreeSet::is_empty)
        );
        assert!(
            discharges
                .selected_targets
                .as_ref()
                .is_none_or(|targets| !targets.is_empty() || discharges.authoritative_empty_result)
        );
        Self {
            query_scope: None,
            associations: Vec::new(),
            completion,
            base,
            discharges: (discharges != DemandClosureDischarges::default()).then_some(discharges),
            generated,
        }
    }
    pub(crate) fn with_query_scope(mut self, scope: ClosedQueryScope) -> Self {
        // Terminal facts only promote positioned openings. A scope with neither
        // openings nor obligations must not enroll unrelated language routes in
        // reference refinement merely because their half was closed.
        if scope.positioned_open.is_empty()
            && scope.pending_query_obligations.is_empty()
            && scope.query_obligations.is_empty()
        {
            return self;
        }
        self.query_scope
            .get_or_insert_with(Default::default)
            .merge(scope);
        self
    }
    pub fn authority(&self) -> ResultAuthority<'_> {
        let Some(discharges) = &self.discharges else {
            return ResultAuthority::Open;
        };
        if discharges.authoritative_empty_result {
            ResultAuthority::AuthoritativeEmpty
        } else if let Some(targets) = &discharges.selected_targets {
            ResultAuthority::SelectedTargets(targets)
        } else {
            ResultAuthority::Open
        }
    }
    /// Presence is observable: an empty record still selects scheduler route refinement.
    pub fn preserve_discharge_record(&mut self) {
        self.discharges.get_or_insert_with(Default::default);
    }
    fn into_carriers(self) -> (Option<DemandClosureDischarges>, Option<ClosedQueryScope>) {
        (self.discharges, self.query_scope)
    }
}
#[doc(hidden)]
pub struct GeneratedContinuation {
    pub candidate: CandidatePathIdentity,
    pub source: SourceDemandKey,
    pub base: BaseEligibility,
}

#[allow(clippy::large_enum_variant)] // Source-owned frames stay inline with the provider root.
#[doc(hidden)]
pub enum Admission {
    BaseOwned {
        completion: ResolutionCompletion,
        base: BaseEligibility,
    },
    SourceOwned(RootFrame),
    Unavailable {
        reason: DemandRootUnavailableReason,
        completion: ResolutionCompletion,
    },
}

#[allow(clippy::large_enum_variant)] // Keep source-owned admission frames inline.
#[doc(hidden)]
pub enum EndpointAdmission {
    Ready(ResolutionCompletion),
    Discover,
    Context(Admission),
}
#[doc(hidden)]
pub enum SourceScope {
    Unrestricted,
    /// Follow the source-provenance horizon as new mounts are demanded.
    DemandedMounts,
    Mounts(Box<[SelectedResolutionMountOrdinal]>),
    Cancelled(ResolutionCompletion),
}
/// Language decisions only. No hook owns a worklist, registration or publication.
/// Context derivation stages private data; it does not publish candidate cells.
#[doc(hidden)]
pub trait PublicationCertificate {
    /// Commit request evidence only; no derivation, cancellation or arena writes.
    fn publish(self);
}
impl PublicationCertificate for () {
    fn publish(self) {}
}

#[doc(hidden)]
pub struct PublicationMaterial<C> {
    pub registration: SelectedFactOperationBlueprint,
    pub certificate: Option<C>,
}

#[derive(Default)]
#[doc(hidden)]
pub struct ClosureWitness {
    pub(crate) pending_query_obligations:
        Vec<crate::analyzer::resolution::query_obligations::PendingQueryObligation>,
    pub discharged_provider_reasons: BTreeSet<SemanticId>,
    pub positive_binding_providers: BTreeMap<SemanticId, BTreeSet<SemanticId>>,
}
impl ClosureWitness {
    fn retain_read(
        read: Read<Self>,
        evidence: &mut ResolutionCompletion,
    ) -> std::ops::ControlFlow<LanguageClosure, Self> {
        match read {
            Read::Ready { value, completion } => {
                *evidence = evidence.combine(&completion);
                std::ops::ControlFlow::Continue(value)
            }
            Read::Unavailable { completion, .. } => {
                *evidence = evidence.combine(&completion);
                std::ops::ControlFlow::Break(LanguageClosure::settled(evidence.clone()))
            }
            Read::Cancelled(completion) => {
                *evidence = evidence.combine(&completion);
                std::ops::ControlFlow::Break(LanguageClosure::cancelled(evidence.clone()))
            }
        }
    }
}
#[doc(hidden)]
pub struct PublicationDelta {
    pub relation: DemandSelectedOverlayBlueprint,
    pub paths: Vec<(CandidatePathIdentity, PartialPath)>,
}

pub(super) type HalfLexicalMemberTiers<H> =
    Vec<LexicalStartTier<<H as HalfRules>::Rank, <H as HalfRules>::Provider>>;

type HalfPlacementStarts<H> = Vec<PlacementStart<<H as HalfRules>::Member, <H as HalfRules>::Rank>>;

/// A rule set's qualified-member provider. `DemandRules` is public for
/// test-support callers, but the provider trait is crate-internal, so the
/// provider travels in this handle that only this crate constructs.
#[doc(hidden)]
pub struct QualifiedMembers<'a>(
    pub(crate) &'a mut dyn crate::analyzer::resolution::QualifiedMemberProvider,
);

#[doc(hidden)]
pub trait DemandRules {
    /// Called for every root at lookup and retention; must not record reads, gaps, or perform I/O.
    fn provider_authority(&self) -> Option<[u8; 32]> {
        None
    }

    fn begin_close_attempt(&mut self, _relation: &DemandRelationKey, _epoch: u64) {}
    #[allow(private_interfaces)]
    fn certify_external_owner(
        &self,
        _reference: SemanticId,
        _slot: SemanticId,
        _semantic: SemanticId,
        _kind: Option<crate::analyzer::semantic_model::overlay::SemanticModelSymbolKind>,
        _retained: &dyn super::demand::RetainedFrame,
    ) -> Option<crate::analyzer::resolution::selected_context::ValidatedOwner> {
        None
    }
    fn source_prefix_namespace(
        &self,
        _half: &SelectedRootPathHalf,
    ) -> Result<Option<ResolutionNamespace>> {
        Ok(None)
    }

    fn qualified_members(&mut self) -> Option<QualifiedMembers<'_>> {
        None
    }

    fn reverse_dependencies(
        &mut self,
        _endpoint: &EndpointSignature,
    ) -> Result<Vec<EndpointSignature>> {
        Ok(Vec::new())
    }

    fn close_reverse(&mut self, _endpoint: &EndpointSignature) {}

    type Placement;
    type Target: Clone;
    type Member;
    type Provider;
    type MemberRow;

    type PlacementObservations: PlacementObservationSink;
    type Rank: Clone + Ord;

    fn closure_witness(
        &mut self,
        _frame: &RootFrame,
        _prefixes: &PrefixAnswers<'_>,
        _members: Option<&DemandMemberSelection>,
    ) -> Result<Read<ClosureWitness>> {
        Ok(Read::ready(ClosureWitness::default()))
    }
    fn rust_export_topology(
        &self,
        _source: &SelectedRootPathHalf,
        _export: &SelectedRootPathHalf,
    ) -> Option<crate::analyzer::resolution::model::RustRouteTopology> {
        None
    }
    fn bridge_material(
        &self,
        _frame: &RootFrame,
        _source: &SelectedRootPathHalf,
        _export: &SelectedRootPathHalf,
        _target_demand: &ResolutionLookupSemanticRecipe,
        language: Language,
    ) -> Result<BridgeMaterial> {
        Ok(BridgeMaterial::same_language(language))
    }
    fn publication_delta(
        &mut self,
        _frame: &RootFrame,
        registration: &SelectedFactOperationBlueprint,
        paths: &dyn SelectedContextPathSource,
        cancellation: &CancellationToken,
    ) -> Result<Read<PublicationDelta>> {
        let relation = DemandSelectedOverlayBlueprint::new(registration.context_token());
        Ok(match relation.added_candidate_paths(paths, cancellation)? {
            Some(paths) => Read::ready(PublicationDelta { relation, paths }),
            None => Read::Cancelled(cancelled_completion()),
        })
    }

    type Half<'a>: HalfRules<
            Rank = Self::Rank,
            Placement = Self::Placement,
            Target = Self::Target,
            Member = Self::Member,
            Provider = Self::Provider,
            MemberRow = Self::MemberRow,
        >
    where
        Self: 'a;

    fn half_rows<'a>(
        &'a self,
        _source: &'a SourceHalf,
        _frame: &'a RootFrame,
        _scopes: &'a crate::analyzer::store::resolution_lexical::NodeSourceScopes,
        _lexical: &'a dyn HalfSource,
        _inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],

        _reads: &'a dyn super::demand_closure::PollDemandReads,
    ) -> Result<HalfRowsOutcome<Self::Half<'a>>> {
        unreachable!("source rows require language rules")
    }

    type PreparationKey;
    type Certificate: PublicationCertificate;

    /// Project a validated request-owned blueprint without traversal, SQL
    /// derivation or charging. Missing promised preparation is an invariant
    /// failure. The shared publisher still enumerates its relation before policy.
    fn prepared_publication(
        &self,
        _key: &Self::PreparationKey,
    ) -> Result<SelectedFactOperationBlueprint> {
        unreachable!("a preparation key requires a publication consumer")
    }

    /// Called after the final cancellation boundary. The language returns the
    /// staged relations and evidence; the shared publisher owns arena mutation.
    fn publication(
        &self,
        _key: Option<&Self::PreparationKey>,
        registration: SelectedFactOperationBlueprint,
    ) -> PublicationMaterial<Self::Certificate> {
        PublicationMaterial {
            registration,
            certificate: None,
        }
    }

    /// Observe an existing closure milestone without charging or doing I/O.
    fn note_closure_work(&self, _milestone: &'static str) {}

    /// Commit memo-only language associations at the shared publication point.
    /// This runs after the final cancellation check and cannot fail.
    fn commit_associations(&self, associations: &[ContextAssociation]) {
        assert!(
            associations.is_empty(),
            "language associations require a commit callback"
        );
    }

    fn provider_preparation(
        &mut self,
        _frame: &RootFrame,
        _inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    ) -> Result<Option<ProviderPreparation<Self::PreparationKey>>> {
        Ok(None)
    }

    fn provider_rows(
        &mut self,
        _frame: &RootFrame,
        _half: HalfId,
        _mount: SelectedResolutionMountOrdinal,
        _answers: &PrefixAnswers<'_>,
    ) -> Result<Read<ProviderRows>> {
        unreachable!("provider preparation requires a row reader")
    }

    fn describe_source(
        &mut self,
        endpoint: &EndpointSignature,
        source: Option<SourceDemandKey>,
        halves: Vec<SelectedRootPathHalf>,
        completion: ResolutionCompletion,
    ) -> Result<Read<Admission>> {
        // A source-owned frame positions every half at the source. Provisional
        // path evidence stays with the base evaluator; language rows own
        // closure evidence. A missing source provenance is unavailable.
        Ok(match source {
            Some(source) => Read::ready(Admission::SourceOwned(RootFrame::positioned(
                endpoint, source, halves,
            ))),
            None => Read::Unavailable {
                reason: DemandRootUnavailableReason::MissingSourceProvenance,
                completion,
            },
        })
    }
    fn root_starts<'a>(
        &self,
        rules: &mut Self::Half<'a>,
        owner: &<Self::Half<'a> as HalfRules>::Placement,
        facts: &mut PlacementFacts<<Self::Half<'a> as HalfRules>::Target>,
    ) -> Result<HalfPlacementStarts<Self::Half<'a>>>
    where
        Self: 'a,
    {
        HalfRules::root_starts(rules, owner, facts)
    }

    fn admit_endpoint(
        &mut self,
        endpoint: &EndpointSignature,
        retained_completion: Option<&ResolutionCompletion>,
        _reads: &dyn PollDemandReads,
    ) -> Result<Read<EndpointAdmission>> {
        if let Some(completion) = retained_completion {
            return Ok(Read::ready(EndpointAdmission::Ready(completion.clone())));
        }
        Ok(Read::ready(
            if endpoint.node() != BindingNodeId::universal_root() {
                EndpointAdmission::Ready(ResolutionCompletion::Complete)
            } else {
                EndpointAdmission::Discover
            },
        ))
    }
    fn discovery_scope(&mut self, _endpoint: &EndpointSignature) -> Result<SourceScope> {
        Ok(SourceScope::Unrestricted)
    }
    fn context_identity(&self, frame: &RootFrame) -> Option<ContextId> {
        frame.context
    }
    fn derive_context(
        &mut self,
        _key: ContextId,
        _frame: &RootFrame,
    ) -> Result<Read<Option<SelectedResolutionContextSet>>> {
        Ok(Read::ready(None))
    }
    /// Resolve selected modules' import bindings after qualifier answers settle.
    /// The shared scheduler owns every yielded Reference and its exact reply.
    // External test adapters inherit the default; continuation types stay private.
    #[allow(private_interfaces)]
    fn prepare_module_imports(
        &mut self,
        _frame: &RootFrame,
        _inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
        _provenance: crate::analyzer::resolution::HierarchyProvenanceView<'_>,
        _resume: crate::analyzer::resolution::CloseResume<'_>,
    ) -> Result<crate::analyzer::resolution::CloseProgress<Read<()>>> {
        Ok(crate::analyzer::resolution::CloseProgress::Ready(
            Read::ready(()),
        ))
    }

    fn resolve_prefix_operands(
        &mut self,
        _frame: &mut RootFrame,
        _context: Option<&SelectedResolutionContextSet>,
    ) -> Result<Read<Vec<ResolvedPrefixOperand>>> {
        Ok(Read::ready(Vec::new()))
    }
    /// Existing selection of raw evidence, before language normalization.
    fn raw_prefix_completion(
        &self,
        _endpoint: &EndpointSignature,
        prefix: PrefixAnswer<'_>,
    ) -> ResolutionCompletion {
        prefix.answer.completion().clone()
    }
    /// Retain a subset of this prefix's raw reasons. None means the selected
    /// provenance read was cancelled; errors propagate without publication.
    fn prefix_completion(
        &self,
        prefix: PrefixCompletionInput<'_>,
    ) -> Result<Option<ResolutionCompletion>> {
        Ok(Some(prefix.raw.clone()))
    }
    fn register_publication(
        &mut self,
        _frame: &RootFrame,
        ready: &ReadySelectedResolution<'_, '_>,
        registration: &SelectedFactOperationBlueprint,
        session: &ResolutionSession,
        cancellation: &CancellationToken,
    ) -> Result<ContextRegistrationOutcome> {
        ready.register_context_in_session(registration, cancellation, session)
    }
    fn publication_context(
        &self,
        _frame: &RootFrame,
        ready: &ReadySelectedResolution<'_, '_>,
        inventory: &ResolutionCompletion,
    ) -> Result<SelectedResolutionContextSet> {
        let mounts = SelectedMountTable::new(&ready.inventory);
        empty_contexts_for(
            mounts,
            inventory,
            &selected_mount_lookup(mounts),
            ready.context_identities.clone(),
        )
    }
    fn prefix_operands(&self, frame: &RootFrame, caller: EnvironmentId) -> Vec<PrefixOperand> {
        default_prefix_operands(frame, caller)
    }
    fn prefix_environment(
        &self,
        _frame: &RootFrame,
        _operand: &PrefixOperand,
        _context: Option<&SelectedResolutionContextSet>,
        caller: EnvironmentId,
    ) -> EnvironmentId {
        caller
    }
    fn activation(&self, _frame: &RootFrame, _half: HalfId) -> CandidateDecision {
        CandidateDecision::Admit
    }
    fn admit_candidate(
        &self,
        _frame: &RootFrame,
        _cursor: &RouteCursor,
        _candidate: &ExportCandidate,
    ) -> CandidateDecision {
        CandidateDecision::Admit
    }
    fn closure_policy(
        &self,
        _frame: &RootFrame,
        facts: &ClosureFacts<'_>,
    ) -> Result<Read<ClosurePolicy>> {
        Ok(Read::ready(candidate_closure_policy(facts)))
    }
    fn member_request(
        &self,
        _frame: &RootFrame,
        _answers: &PrefixAnswers<'_>,
    ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
        Ok(Read::ready(None))
    }
    fn selected_member_targets(
        &mut self,
        _frame: &RootFrame,
        _selection: &DemandMemberSelection,
    ) -> Result<Read<Vec<SelectedMemberTarget>>> {
        Ok(Read::ready(Vec::new()))
    }
    fn member_bridge_material(
        &self,
        _frame: &RootFrame,
        _source: &SelectedRootPathHalf,
        _target: &SelectedMemberTarget,
        language: Language,
    ) -> Result<BridgeMaterial> {
        Ok(BridgeMaterial::same_language(language))
    }
}

/// A finite, certified owner relation, distinct from receiver type values.
/// The language has already applied visibility and owner admissibility rules.
pub(super) struct AdmissibleMemberOwners {
    pub definitions: Vec<SemanticId>,
    pub lookup: SemanticId,
}

pub(super) struct ExactMemberSelection {
    pub owner: SemanticId,
    pub scope_head: BindingNodeId,
    pub override_target: Option<(BindingFragmentId, BindingNodeId)>,
}

/// Read exact first-symbol bindings at one scope head, without following parents.
pub(super) fn scope_binding_paths(
    base: &dyn BatchResolutionFragmentSource,
    scope_head: BindingNodeId,
    lookup: SemanticId,
    cancellation: &CancellationToken,
) -> Result<Option<(Vec<PartialPath>, ResolutionCompletion)>> {
    let request = BatchCandidateRequest::new(
        0,
        EndpointSignature::new(
            scope_head,
            StackPattern::closed([lookup]),
            StackPattern::closed([]),
        ),
    );
    let outcome = base.match_forward_candidates(std::slice::from_ref(&request), cancellation)?;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let [branch] = outcome.branch_completions() else {
        panic!(
            "one candidate request has one branch completion: {:?}",
            outcome.branch_completions()
        );
    };
    let completion = outcome.unconditional_completion().combine(branch);
    let candidates = outcome
        .matches()
        .iter()
        .map(|matched| matched.candidate())
        .collect::<Vec<_>>();
    // Candidate bucketing is coarse. Hydration proves the exact first symbol.
    let paths = base
        .hydrate_candidate_paths(&candidates, cancellation)?
        .into_iter()
        .map(|(_, path)| path)
        .filter(|path| {
            path.start().node() == scope_head
                && path
                    .start()
                    .symbols()
                    .fixed()
                    .first()
                    .is_some_and(|symbol| symbol.symbol() == lookup)
        })
        .collect();
    Ok(Some((paths, completion)))
}

/// Select an exact declaration within the supplied owners, without following
/// outward lexical paths or inventing hierarchy edges. Only a unique declaring
/// owner admits continuation. A unique override takes precedence over its
/// declaration; zero or multiple overrides retain that declaration's scope.
/// The language supplies impl-match facts only after the owner is selected.
pub(super) fn select_unique_exact_member(
    typed: &impl SelectedTypedFactSource,
    base: &impl BatchResolutionFragmentSource,
    mut owners: AdmissibleMemberOwners,
    cancellation: &CancellationToken,
    overrides: impl FnOnce(SemanticId) -> Result<Vec<(BindingFragmentId, BindingNodeId)>>,
) -> Result<Option<ExactMemberSelection>> {
    owners.definitions.sort_unstable();
    owners.definitions.dedup();
    let mut scopes = Vec::new();
    let mut collect = |rows: &[SelectedTypedRow<LoweredMemberScopeProperty>]| {
        for row in rows {
            scopes.push((row.row().definition(), row.row().scope_head()));
        }
        Ok(!cancellation.is_cancelled())
    };
    let outcome = typed.visit_member_scope_pages_for_definitions(
        TypedFactRequest::new(&owners.definitions),
        cancellation,
        &mut FactPageVisitor::new(&mut collect),
    )?;
    if outcome.is_cancelled() {
        return Ok(None);
    }
    scopes.sort_unstable();
    scopes.dedup();
    let mut binding = Vec::new();
    for (definition, scope_head) in scopes {
        // The helper's hydration proves the exact first symbol, so a different
        // member cannot introduce owner ambiguity.
        let Some((paths, _completion)) =
            scope_binding_paths(base, scope_head, owners.lookup, cancellation)?
        else {
            return Ok(None);
        };
        if !paths.is_empty() {
            binding.push((definition, scope_head));
        }
    }
    let [(owner, scope_head)] = binding.as_slice() else {
        return Ok(None);
    };
    let mut targets = overrides(*owner)?;
    targets.sort_unstable();
    targets.dedup();
    let override_target = match targets.as_slice() {
        [target] => Some(*target),
        _ => None,
    };
    Ok(Some(ExactMemberSelection {
        owner: *owner,
        scope_head: *scope_head,
        override_target,
    }))
}

#[doc = " The operation's one admitted caller environment. Distinct environments"]
#[doc = " require environment-bearing scheduler keys before their first adoption."]
pub(super) use crate::analyzer::resolution::CALLER_ENVIRONMENT;

#[doc(hidden)]
pub struct SharedDemand<'a, 'store, 'input, R: DemandRules> {
    pub source_closures: HashMap<EndpointSignature, SourceCloseSlot<R>>,
    pub rules: R,
    pub arena: &'a RefCell<ClosedRelations>,
    pub paths: &'a dyn SelectedContextPathSource,
    pub ready: &'a ReadySelectedResolution<'store, 'input>,
    pub projection_memo: Option<&'a super::file_context::ContextBlueprintMemo>,
    pub base: &'a dyn BatchResolutionFragmentSource,
    pub session: &'a ResolutionSession,
    pub cancellation: &'a CancellationToken,
    pub completion: &'a ResolutionCompletion,
}
// Shared forward scheduling over a language's rules and already assembled
// source. Callers retain their source extras and blueprint-session policy.
impl SelectedResolutionOperation<'_, '_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn with_shared_forward_operation<R: DemandRules, T>(
        &self,
        rules: R,
        arena: &RefCell<ClosedRelations>,
        paths: &dyn SelectedContextPathSource,
        source: &dyn BatchResolutionFragmentSource,
        blueprint: &SelectedFactOperationBlueprint,
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        finalizer: &dyn crate::analyzer::resolution::fact_resolution::LexicalAnswerFinalizer,
        projection_memo: Option<&super::file_context::ContextBlueprintMemo>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        artifacts: Option<&mut crate::analyzer::resolution::ForwardCandidateArtifactCache>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> Result<T> {
        self.with_shared_forward_provider(
            rules,
            arena,
            paths,
            lexical,
            projection_memo,
            cancellation,
            session,
            |provider| {
                if let Some(artifacts) = artifacts {
                    blueprint.with_demand_operation_using_artifacts(
                        source,
                        paths,
                        lexical,
                        typed,
                        finalizer,
                        provider,
                        cancellation,
                        session,
                        artifacts,
                        run,
                    )
                } else {
                    blueprint.with_demand_operation(
                        source,
                        paths,
                        lexical,
                        typed,
                        finalizer,
                        provider,
                        cancellation,
                        session,
                        run,
                    )
                }
            },
        )
    }
    /// Construct the same demand provider for explicit point consumers and
    /// operations which attach it for shared reference-seed batching.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn with_shared_forward_provider<R: DemandRules, T>(
        &self,
        rules: R,
        arena: &RefCell<ClosedRelations>,
        paths: &dyn SelectedContextPathSource,
        lexical: &dyn BatchResolutionFragmentSource,
        projection_memo: Option<&super::file_context::ContextBlueprintMemo>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        run: impl FnOnce(super::demand::DemandProvider<SharedDemand<'_, '_, '_, R>>) -> Result<T>,
    ) -> Result<T> {
        run(super::demand::DemandProvider::new(SharedDemand {
            source_closures: HashMap::default(),
            rules,
            arena,
            paths,
            ready: &self.ready,
            projection_memo,
            base: lexical,
            session,
            cancellation,
            completion: &ResolutionCompletion::Complete,
        }))
    }
}

impl<R> DemandLanguage for SharedDemand<'_, '_, '_, R>
where
    R: DemandRules,
{
    fn provider_authority(&self) -> Option<[u8; 32]> {
        self.rules.provider_authority()
    }

    fn root_frame<'a>(&self, question: &'a Self::RootQuestion) -> Option<&'a RootFrame> {
        Some(question)
    }
    fn certify_external_owner(
        &self,
        reference: SemanticId,
        slot: SemanticId,
        semantic: SemanticId,
        kind: Option<crate::analyzer::semantic_model::overlay::SemanticModelSymbolKind>,
        retained: &dyn super::demand::RetainedFrame,
    ) -> Option<crate::analyzer::resolution::selected_context::ValidatedOwner> {
        self.rules
            .certify_external_owner(reference, slot, semantic, kind, retained)
    }
    fn begin_close_attempt(&mut self, relation: &DemandRelationKey, epoch: u64) {
        self.rules.begin_close_attempt(relation, epoch);
    }
    fn finalize_closure(
        &mut self,
        endpoint: &EndpointSignature,
        closure: LanguageClosure,
    ) -> Result<LanguageClosure> {
        settle_root(self, endpoint, closure)
    }
    fn root_has_receipt(&self, endpoint: &EndpointSignature) -> bool {
        let arena = self.arena.borrow();
        let key = DemandRelationKey::caller(endpoint.clone());
        arena.base_ready.contains(&key) || arena.endpoints.contains_key(&key)
    }
    fn qualified_members(
        &mut self,
    ) -> Option<&mut dyn crate::analyzer::resolution::QualifiedMemberProvider> {
        self.rules.qualified_members().map(|members| members.0)
    }

    fn cancel_close_root(&mut self, endpoint: &EndpointSignature) {
        self.source_closures.remove(endpoint);
    }
    fn poll_close_root(
        &mut self,
        endpoint: &EndpointSignature,
        frame: &RootFrame,
        context: Option<&Self::ContextData>,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
        initial_members: Option<&DemandMemberSelection>,
        member_completion: &ResolutionCompletion,
        provenance: crate::analyzer::resolution::HierarchyProvenanceView<'_>,
        resume: crate::analyzer::resolution::CloseResume<'_>,

        _reads: &mut dyn crate::analyzer::resolution::DemandFactReads,
    ) -> Result<crate::analyzer::resolution::CloseProgress<LanguageClosure>> {
        use crate::analyzer::resolution::{CloseProgress, CloseResume};
        if let Some(selection) = initial_members {
            assert!(matches!(resume, CloseResume::Start));
            return Ok(CloseProgress::Ready(self.close_selected_members(
                endpoint, frame, context, inputs, selection, _reads,
            )?));
        }
        // Module import preparation can itself request a reference, after the
        // positioned qualifier answers but before any namespace route is read.
        let resume = if !self.source_closures.contains_key(endpoint) {
            match self
                .rules
                .prepare_module_imports(frame, inputs, provenance, resume)?
            {
                CloseProgress::Ready(Read::Ready { .. }) => CloseResume::Start,
                CloseProgress::Ready(Read::Unavailable { completion, .. }) => {
                    return Ok(CloseProgress::Ready(LanguageClosure::settled(completion)));
                }
                CloseProgress::Ready(Read::Cancelled(completion)) => {
                    return Ok(CloseProgress::Cancelled(completion));
                }
                CloseProgress::Reference {
                    continuation,
                    key,
                    completion,
                } => {
                    return Ok(CloseProgress::Reference {
                        continuation,
                        key,
                        completion,
                    });
                }
                CloseProgress::Cancelled(completion) => {
                    return Ok(CloseProgress::Cancelled(completion));
                }
                CloseProgress::Members { .. } => {
                    unreachable!("module imports request reference answers")
                }
            }
        } else {
            resume
        };
        let mut slot = self.source_closures.remove(endpoint);
        if slot.is_none() {
            assert!(
                matches!(resume, CloseResume::Start),
                "a consumed or dropped source token cannot resume"
            );
            let evidence = frame
                .prefix_evidence_with(inputs, |prefix| {
                    self.rules.raw_prefix_completion(&frame.endpoint, prefix)
                })
                .combine(member_completion);
            if self.cancellation.is_cancelled() || !self.session.scope_step() {
                return Ok(CloseProgress::Ready(LanguageClosure::cancelled(
                    evidence.combine(&cancelled_completion()),
                )));
            }
        }
        // A failed call drops its removed slot. No outstanding token or prepared
        // publication can survive an error and be resumed by a copied token.
        let reads = PollDemandReadsCell(std::cell::RefCell::new(_reads));
        let progress = poll_root(
            self,
            endpoint,
            frame,
            inputs,
            member_completion,
            &mut slot,
            Some(provenance),
            resume,
            &reads,
        )?;
        if matches!(
            progress,
            CloseProgress::Members { .. } | CloseProgress::Reference { .. }
        ) {
            assert!(
                self.source_closures
                    .insert(endpoint.clone(), slot.expect("a yield owns its cursor"))
                    .is_none()
            );
        }
        match progress {
            CloseProgress::Ready(closure) => Ok(CloseProgress::Ready(closure)),
            other => Ok(other),
        }
    }

    type RootQuestion = RootFrame;
    type ContextKey = ContextId;
    type ContextData = Option<SelectedResolutionContextSet>;
    fn discover_root(
        &mut self,
        endpoint: &EndpointSignature,
        reads: &dyn PollDemandReads,
    ) -> Result<LanguageRootDiscovery<RootFrame>> {
        discover_root(self, endpoint, reads)
    }
    fn bind_relation(&self, frame: &mut RootFrame, relation: &DemandRelationKey) {
        assert_eq!(frame.endpoint, relation.endpoint);
        frame.relation = relation.clone();
    }
    fn context_key(&self, frame: &RootFrame) -> Option<ContextId> {
        self.rules.context_identity(frame)
    }
    fn prepare_context(
        &mut self,
        key: &ContextId,
        frame: &RootFrame,
    ) -> Result<LanguageContextPreparation<Self::ContextData>> {
        Ok(match self.rules.derive_context(*key, frame)? {
            Read::Ready { value, completion } => LanguageContextPreparation::Ready {
                data: value,
                completion,
            },
            Read::Unavailable { completion, .. } => {
                LanguageContextPreparation::Unavailable(completion)
            }
            Read::Cancelled(completion) => LanguageContextPreparation::Cancelled(completion),
        })
    }
    fn prefix_inputs(
        &mut self,
        frame: &mut RootFrame,
        context: Option<&Self::ContextData>,
    ) -> Result<LanguagePrefixInputs> {
        prefix_inputs(&mut self.rules, frame, context.and_then(Option::as_ref))
    }
    fn member_selection(
        &mut self,
        frame: &RootFrame,
        _context: Option<&Self::ContextData>,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    ) -> Result<DemandMemberSelectionOutcome> {
        let answers = prefix_answers(frame, inputs);
        Ok(
            match self
                .rules
                .member_request(frame, &PrefixAnswers { entries: &answers })?
            {
                Read::Ready { value, completion } => DemandMemberSelectionOutcome::Ready {
                    request: value,
                    completion,
                },
                Read::Unavailable { completion, .. } => {
                    DemandMemberSelectionOutcome::Unavailable(completion)
                }
                Read::Cancelled(completion) => DemandMemberSelectionOutcome::Cancelled(completion),
            },
        )
    }
    fn close_selected_members(
        &mut self,
        endpoint: &EndpointSignature,
        frame: &RootFrame,
        _context: Option<&Self::ContextData>,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
        selection: &DemandMemberSelection,

        _reads: &mut dyn crate::analyzer::resolution::DemandFactReads,
    ) -> Result<LanguageClosure> {
        let evidence = frame
            .prefix_evidence_with(inputs, |prefix| {
                self.rules.raw_prefix_completion(&frame.endpoint, prefix)
            })
            .combine(&selection.completion);
        if self.cancellation.is_cancelled() || !self.session.scope_step() {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&cancelled_completion()),
            ));
        }
        let Some(evidence) =
            frame.normalized_prefix_evidence(inputs, &self.rules, &selection.completion)?
        else {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&cancelled_completion()),
            ));
        };
        // Incomplete member inventory cannot certify a closed empty endpoint.
        if selection.completion != ResolutionCompletion::Complete {
            return Ok(LanguageClosure::settled(evidence));
        }
        let rows = match close_member_rows(self, frame, selection)? {
            Read::Ready { value, completion } => (value, evidence.combine(&completion)),
            Read::Unavailable { completion, .. } => {
                return Ok(LanguageClosure::settled(evidence.combine(&completion)));
            }
            Read::Cancelled(completion) => {
                return Ok(LanguageClosure::cancelled(evidence.combine(&completion)));
            }
        };
        let closure = publish_closure(
            self,
            endpoint,
            frame,
            inputs,
            rows.0,
            rows.1,
            Some(selection),
        )?;
        Ok(closure)
    }
    fn close_root(
        &mut self,
        endpoint: &EndpointSignature,
        frame: &RootFrame,
        context: Option<&Self::ContextData>,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],

        _reads: &mut dyn crate::analyzer::resolution::DemandFactReads,
    ) -> Result<LanguageClosure> {
        self.close_root_with_member_completion(
            endpoint,
            frame,
            context,
            inputs,
            &ResolutionCompletion::Complete,
            _reads,
        )
    }
    fn close_root_with_member_completion(
        &mut self,
        endpoint: &EndpointSignature,
        frame: &RootFrame,
        _context: Option<&Self::ContextData>,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
        member_completion: &ResolutionCompletion,

        _reads: &mut dyn crate::analyzer::resolution::DemandFactReads,
    ) -> Result<LanguageClosure> {
        let evidence = frame
            .prefix_evidence_with(inputs, |prefix| {
                self.rules.raw_prefix_completion(&frame.endpoint, prefix)
            })
            .combine(member_completion);
        if self.cancellation.is_cancelled() || !self.session.scope_step() {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
            ));
        }
        let reads = PollDemandReadsCell(std::cell::RefCell::new(_reads));
        let closure = close_root(self, endpoint, frame, inputs, member_completion, &reads)?;
        Ok(closure)
    }
    fn finish_closure(
        &mut self,
        endpoint: &DemandRelationKey,
        frame: &RootFrame,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
        closure: &mut LanguageClosure,
    ) {
        let mut scope = frame.query_obligations.clone();
        for (_, answer) in inputs {
            scope.union(&answer.query_obligations);
        }
        for prefix in &frame.resolved_prefixes {
            scope.union(&prefix.answer.query_obligations);
        }
        if !scope.is_empty() {
            closure
                .query_scope
                .get_or_insert_with(Default::default)
                .query_obligations
                .union(&scope);
        }
        if !matches!(
            closure.outcome,
            crate::analyzer::resolution::RootClosure::Cancelled(_)
        ) && let Some(registration) = self.arena.borrow_mut().registrations.get_mut(endpoint)
        {
            registration.query_carrier = closure.query_scope.clone();
        }
    }
    fn retained_query_scope(&self, endpoint: &DemandRelationKey) -> Option<ClosedQueryScope> {
        self.arena
            .borrow()
            .registered_endpoint(&endpoint.endpoint)?
            .query_carrier
            .clone()
    }
    fn reverse_dependencies(
        &mut self,
        endpoint: &EndpointSignature,
    ) -> Result<Vec<EndpointSignature>> {
        DemandRules::reverse_dependencies(&mut self.rules, endpoint)
    }
    fn close_reverse(&mut self, endpoint: &EndpointSignature) {
        DemandRules::close_reverse(&mut self.rules, endpoint);
    }
}

impl RootFrame {
    pub(super) fn positioned(
        endpoint: &EndpointSignature,
        source: SourceDemandKey,
        halves: Vec<SelectedRootPathHalf>,
    ) -> Self {
        Self {
            query_obligations: crate::analyzer::resolution::QueryObligations::empty(),
            endpoint: endpoint.clone(),
            relation: DemandRelationKey::caller(endpoint.clone()),
            sources: (0..halves.len())
                .map(|index| RootSource::Positioned {
                    key: source,
                    half: HalfId(index),
                })
                .collect(),
            halves,
            context: None,
            operands: Box::new([]),
            resolved_prefixes: Vec::new(),
            completion: ResolutionCompletion::Complete,
        }
    }
    pub(super) fn prefix_evidence(
        &self,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    ) -> ResolutionCompletion {
        self.prefix_evidence_with(inputs, |prefix| prefix.answer.completion().clone())
    }
    fn prefix_evidence_with(
        &self,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
        mut completion: impl FnMut(PrefixAnswer<'_>) -> ResolutionCompletion,
    ) -> ResolutionCompletion {
        assert_eq!(
            self.operands.len(),
            inputs.len(),
            "prefix operands form an exact answer bijection"
        );
        let mut seen = HashSet::default();
        let mut evidence = self.completion.clone();
        for &(key, answer) in inputs {
            assert!(seen.insert(key), "duplicate prefix answer {key:?}");
            assert!(
                self.operands.iter().any(|operand| operand.key == key),
                "unexpected prefix answer {key:?}"
            );
            evidence = evidence.combine(&completion(PrefixAnswer { key, answer }));
        }
        for resolved in &self.resolved_prefixes {
            evidence = evidence.combine(&completion(PrefixAnswer {
                key: resolved.operand.key,
                answer: &resolved.answer,
            }));
        }
        evidence
    }
    fn normalized_prefix_evidence<R: DemandRules>(
        &self,
        inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
        rules: &R,
        member_completion: &ResolutionCompletion,
    ) -> Result<Option<ResolutionCompletion>> {
        let mut stop = None;
        let evidence = self.prefix_evidence_with(inputs, |prefix| {
            let raw = rules.raw_prefix_completion(&self.endpoint, prefix);
            // After a cancelled/failed read retain all remaining raw evidence,
            // but never run another language normalization or selected read.
            if stop.is_some() { return raw; }
            match rules.prefix_completion(PrefixCompletionInput { endpoint: &self.endpoint, key: prefix.key, raw: &raw, selected: prefix.answer }) {
                Ok(Some(retained)) => {
                    if retained != raw && let ResolutionCompletion::Incomplete(reasons) = &retained {
                        assert!(reasons.iter().all(|reason| raw.contains_reason(*reason)),
                            "prefix normalization cannot mint reasons: reference={:?} raw={raw:?} retained={retained:?}", prefix.key);
                    }
                    retained
                }
                Ok(None) => { stop = Some(Ok(())); raw }
                Err(error) => { stop = Some(Err(error)); raw }
            }
        });
        match stop {
            None => Ok(Some(evidence.combine(member_completion))),
            Some(result) => {
                result?;
                Ok(None)
            }
        }
    }
}

pub(super) fn discover_root<R: DemandRules>(
    shared: &mut SharedDemand<'_, '_, '_, R>,
    endpoint: &EndpointSignature,
    reads: &dyn PollDemandReads,
) -> Result<LanguageRootDiscovery<RootFrame>> {
    let stopped = || {
        shared
            .completion
            .combine(&crate::analyzer::resolution::cancelled_completion())
    };
    if shared.cancellation.is_cancelled() || !shared.session.scope_step() {
        return Ok(LanguageRootDiscovery::Cancelled(stopped()));
    }
    let retained_completion = shared
        .arena
        .borrow()
        .registered_endpoint(endpoint)
        .map(|registered| registered.completion.clone());
    let (mut admission_completion, context) =
        match shared
            .rules
            .admit_endpoint(endpoint, retained_completion.as_ref(), reads)?
        {
            Read::Ready {
                value: EndpointAdmission::Ready(completion),
                completion: admission,
            } => {
                return Ok(LanguageRootDiscovery::AlreadyReady {
                    completion: completion.combine(&admission),
                });
            }
            Read::Ready {
                value: EndpointAdmission::Discover,
                completion,
            } => (completion, None),
            Read::Ready {
                value: EndpointAdmission::Context(source),
                completion,
            } => (completion, Some(source)),
            // Admission already classified this endpoint; do not add the source
            // reader's later cancellation checkpoint to an early admission return.
            Read::Unavailable { reason, completion } => {
                return Ok(LanguageRootDiscovery::Unavailable { reason, completion });
            }
            Read::Cancelled(completion) => return Ok(LanguageRootDiscovery::Cancelled(completion)),
        };
    // The reader applies the language horizon before intersecting this
    // admission scope. Unrestricted never widens a proved horizon.
    let result = if let Some(context) = context {
        Read::ready(context)
    } else {
        let mounts = match shared.rules.discovery_scope(endpoint)? {
            SourceScope::Unrestricted | SourceScope::DemandedMounts => None,
            SourceScope::Mounts(mounts) => Some(mounts.into_vec()),
            SourceScope::Cancelled(completion) => {
                return Ok(LanguageRootDiscovery::Cancelled(completion));
            }
        };
        match super::source_demand::root_source_set(
            shared.ready,
            shared.base,
            endpoint,
            mounts.as_deref(),
            shared.session,
            shared.cancellation,
        )? {
            Read::Ready {
                value: Some(source),
                completion,
            } => {
                // Retained incomplete imports supply route starts, not a proof
                // of activation. Keep their obligations on the endpoint, where
                // provider ranking cannot erase them or discharge other reasons.
                for half in &source.halves {
                    if matches!(half.half, SelectedRootPathHalf::Import { .. })
                        && half.completion != ResolutionCompletion::Complete
                    {
                        admission_completion = admission_completion.combine(&half.completion);
                    }
                }
                shared.rules.describe_source(
                    endpoint,
                    Some(source.key),
                    source.halves.into_iter().map(|half| half.half).collect(),
                    completion,
                )?
            }
            Read::Ready {
                value: None,
                completion,
            } => shared.rules.describe_source(
                endpoint,
                None,
                Vec::new(),
                shared.completion.combine(&completion),
            )?,
            Read::Unavailable { reason, completion } => Read::Unavailable { reason, completion },
            Read::Cancelled(completion) => Read::Cancelled(completion),
        }
    };
    let unavailable = |reason, completion: &ResolutionCompletion| {
        if shared.cancellation.is_cancelled() || !shared.session.observe_cancellation() {
            LanguageRootDiscovery::Cancelled(stopped())
        } else {
            LanguageRootDiscovery::Unavailable {
                reason,
                completion: completion.combine(&admission_completion),
            }
        }
    };
    Ok(match result {
        Read::Ready {
            value: Admission::SourceOwned(mut frame),
            completion,
        } => {
            frame.completion = frame
                .completion
                .combine(&admission_completion)
                .combine(&completion);
            LanguageRootDiscovery::Ready {
                completion: frame.completion.clone(),
                question: frame,
            }
        }
        Read::Ready {
            value: Admission::BaseOwned { completion, base },
            completion: read_completion,
        } => {
            // Base readiness certifies the universal base relation. Positioned
            // endpoints keep its existing readiness; source admission alone must
            // not manufacture a new per-endpoint marker.
            let key = DemandRelationKey::caller(endpoint.clone());
            let mut arena = shared.arena.borrow_mut();
            match base {
                BaseEligibility::Retain => {
                    if endpoint.node() == BindingNodeId::universal_root() {
                        arena.base_ready.insert(key);
                    }
                }
                BaseEligibility::Exclude => {
                    arena.excluded_base.insert(key);
                }
            }
            LanguageRootDiscovery::AlreadyReady {
                completion: completion
                    .combine(&admission_completion)
                    .combine(&read_completion),
            }
        }
        Read::Ready {
            value: Admission::Unavailable { reason, completion },
            completion: read_completion,
        } => unavailable(reason, &completion.combine(&read_completion)),
        Read::Unavailable { reason, completion } => unavailable(reason, &completion),
        Read::Cancelled(completion) => {
            LanguageRootDiscovery::Cancelled(completion.combine(&admission_completion))
        }
    })
}

pub(super) fn default_prefix_operands(
    frame: &RootFrame,
    caller: EnvironmentId,
) -> Vec<PrefixOperand> {
    frame
        .halves
        .iter()
        .enumerate()
        .filter_map(|(index, half)| {
            let SelectedRootPathHalf::Reference {
                prefix_reference: Some(reference),
                ..
            } = half
            else {
                return None;
            };
            Some(PrefixOperand {
                key: PrefixKey {
                    reference: *reference,
                    environment: caller,
                },
                source_halves: Box::new([HalfId(index)]),
            })
        })
        .collect()
}

pub(super) fn prefix_inputs<R: DemandRules>(
    rules: &mut R,
    frame: &mut RootFrame,
    context: Option<&SelectedResolutionContextSet>,
) -> Result<LanguagePrefixInputs> {
    let (resolved, prefix_completion) = match rules.resolve_prefix_operands(frame, context)? {
        Read::Ready { value, completion } => {
            frame.completion = frame.completion.combine(&completion);
            (value, completion)
        }
        Read::Unavailable { completion, .. } | Read::Cancelled(completion) => {
            return Ok(LanguagePrefixInputs {
                references: Vec::new(),
                completion,
            });
        }
    };
    let mut resolved_keys = HashSet::default();
    for answer in &resolved {
        assert!(
            resolved_keys.insert(answer.operand.key),
            "one owned answer per operand"
        );
        assert!(!answer.operand.source_halves.is_empty());
        assert!(
            answer
                .operand
                .source_halves
                .iter()
                .all(|half| half.0 < frame.halves.len())
        );
    }
    frame.resolved_prefixes = resolved;
    let mut operands: Vec<PrefixOperand> = Vec::new();
    let mut keys = HashMap::default();
    for mut operand in rules.prefix_operands(frame, CALLER_ENVIRONMENT) {
        operand.key.environment =
            rules.prefix_environment(frame, &operand, context, CALLER_ENVIRONMENT);
        if let Some(&index) = keys.get(&operand.key) {
            let existing: &mut PrefixOperand = &mut operands[index];
            let mut incidence = existing.source_halves.to_vec();
            incidence.extend(operand.source_halves.iter().copied());
            incidence.sort_unstable_by_key(|half| half.0);
            incidence.dedup();
            existing.source_halves = incidence.into_boxed_slice();
        } else {
            keys.insert(operand.key, operands.len());
            operands.push(operand);
        }
    }
    assert!(
        frame.resolved_prefixes.iter().all(|resolved| operands
            .iter()
            .any(|operand| operand.key == resolved.operand.key)),
        "owned answers name actual prefix operands"
    );
    operands.retain(|operand| {
        let Some(resolved) = frame
            .resolved_prefixes
            .iter()
            .find(|resolved| resolved.operand.key == operand.key)
        else {
            return true;
        };
        assert_eq!(
            resolved.operand.source_halves, operand.source_halves,
            "owned answers preserve aggregate half incidence"
        );
        false
    });
    operands.sort_unstable_by_key(|operand| operand.key.reference);
    let references = operands
        .iter()
        .map(|operand| {
            // Remote dependency tasks require environment-bearing scheduler keys.
            assert!(
                operand.key.environment == CALLER_ENVIRONMENT,
                "prefix reference {:?} has environment {:?}, scheduler caller environment {:?}",
                operand.key.reference,
                operand.key.environment,
                CALLER_ENVIRONMENT
            );
            operand.key
        })
        .collect();
    frame.operands = operands.into_boxed_slice();
    Ok(LanguagePrefixInputs {
        references,
        // Forward only the hook's new evidence: discovery already supplied
        // the plan's prior evidence. Closure reads its frame independently.
        completion: prefix_completion,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn lexical_cursor_wait_does_not_restart_inner_scopes_and_honors_cancellation() {
        type Tiers = Vec<Result<RankedLexicalTier<u32, ()>>>;
        let cancellation = CancellationToken::new();
        let mut completion = ResolutionCompletion::Complete;
        let mut cursor = LexicalRouteCursor::<u32, ()>::new(ResolutionScopeId::new(0));
        let mut visited = Vec::new();
        let first = cursor
            .poll(
                |scope| Ok((scope.get() == 0).then(|| ResolutionScopeId::new(1))),
                |scope, _| {
                    visited.push(scope.get());
                    Ok(if scope.get() == 0 {
                        LexicalCursorRead::Tiers(Read::ready(Vec::<
                            Result<RankedLexicalTier<u32, ()>>,
                        >::new()))
                    } else {
                        LexicalCursorRead::Members(DemandMemberSelectionRequest::for_go_type(
                            crate::analyzer::resolution::ResolutionTypeRef::new(
                                SemanticId::for_test("lexical-parent"),
                                0,
                            ),
                            SemanticId::for_test("nested-type"),
                            false,
                        ))
                    })
                },
                |_, _| false,
                |_, _| false,
                &mut completion,
                &cancellation,
            )
            .unwrap();
        assert!(matches!(
            first,
            Read::Ready {
                value: LexicalCursorProgress::Members(_),
                ..
            }
        ));
        assert_eq!(visited, [0, 1]);
        let second = cursor
            .poll(
                |_| panic!("a resumed binding must stop before an outer namespace"),
                |scope, _| {
                    visited.push(scope.get());
                    Ok(LexicalCursorRead::Tiers(Read::ready(vec![Ok(
                        RankedLexicalTier {
                            rank: 1,
                            tier: RouteEdgeTier {
                                blocks_fallback: true,
                                ..Default::default()
                            },
                            providers: Vec::new(),
                        },
                    )])))
                },
                |_, _| false,
                |_, _| false,
                &mut completion,
                &cancellation,
            )
            .unwrap();
        let Read::Ready {
            value: LexicalCursorProgress::Ready(answer),
            ..
        } = second
        else {
            panic!("resumed lexical tier must finish");
        };
        assert_eq!(visited, [0, 1, 1]);
        assert_eq!(answer.scopes, [0, 1]);
        assert!(answer.blocks_fallback);
        cancellation.cancel();
        let mut cursor = LexicalRouteCursor::<u32, ()>::new(ResolutionScopeId::new(0));
        let stopped = cursor
            .poll(
                |_| panic!("cancelled cursor must not read parents"),
                |_, _| -> Result<LexicalCursorRead<Tiers>> {
                    panic!("cancelled cursor must not read tiers")
                },
                |_, _| false,
                |_, _| false,
                &mut completion,
                &cancellation,
            )
            .unwrap();
        assert!(matches!(stopped, Read::Cancelled(_)));
    }
    use super::*;

    use crate::analyzer::resolution::PartialPathId;
    use crate::analyzer::resolution::StackPattern;

    #[test]
    fn provider_frame_only_positioned_opening_survives_query_scope_guard() {
        let owner = RouteAlternativeOwner::ProviderFrame(DemandRelationKey::caller(
            EndpointSignature::new(
                BindingNodeId::universal_root(),
                StackPattern::closed([SemanticId::for_test("frame-only-lookup")]),
                StackPattern::closed(Vec::<BindingNodeId>::new()),
            ),
        ));
        let reason = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
            "frame-only-opening",
        ));
        let mut completion = ResolutionCompletion::Complete;
        let mut scope = ClosedQueryScope::default();
        let mut absence_closed = true;
        reduce_positioned_alternatives(
            vec![PositionedRouteAlternative {
                position: RouteAlternativePosition {
                    owner: owner.clone(),
                    consumed_prefix_segments: 0,
                    start_step: 0,
                    namespace: ResolutionNamespace::Type,
                    qualifier: RouteLocation::Container {
                        unit: 0,
                        container: "java.io".to_owned(),
                    },
                    name: "File".to_owned(),
                },
                tier: 0,
                outcome: PositionedRouteOutcome::OpenEmpty(RouteOpenOutcome {
                    reducible: false,
                    reason,
                    pending: None,
                }),
            }],
            &mut completion,
            &mut scope,
            &mut absence_closed,
            false,
        );
        let (_, retained) = ClosurePolicy::new(
            completion,
            BaseEligibility::Retain,
            DemandClosureDischarges::default(),
            Box::new([]),
        )
        .with_query_scope(scope)
        .into_carriers();
        assert_eq!(retained.unwrap().positioned_open, vec![(owner, reason)]);
    }

    #[test]
    fn positioned_package_partial_and_proven_empty_respect_precedence() {
        let position = RouteAlternativePosition {
            owner: RouteAlternativeOwner::Half(HalfId(0)),
            consumed_prefix_segments: 2,
            start_step: 0,
            namespace: ResolutionNamespace::Type,
            qualifier: RouteLocation::Container {
                unit: 0,
                container: "library".to_owned(),
            },
            name: "Owner".to_owned(),
        };
        let reason = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
            "jvm-package-provider-partial",
        ));
        // Missing unit metadata is not discharged by any provider support.
        for reducible in [true, false] {
            for support in [None, Some(0), Some(1), Some(2)] {
                let mut alternatives = vec![PositionedRouteAlternative {
                    position: position.clone(),
                    tier: 1,
                    outcome: PositionedRouteOutcome::OpenEmpty(RouteOpenOutcome {
                        reducible,
                        reason,
                        pending: None,
                    }),
                }];
                if let Some(tier) = support {
                    alternatives.push(PositionedRouteAlternative {
                        position: position.clone(),
                        tier,
                        outcome: PositionedRouteOutcome::Supported(PositiveRouteSupport::Exports {
                            complete: true,
                        }),
                    });
                }
                let mut completion = ResolutionCompletion::Complete;
                let mut scope = ClosedQueryScope::default();
                let mut absence = true;
                reduce_positioned_alternatives(
                    alternatives,
                    &mut completion,
                    &mut scope,
                    &mut absence,
                    false,
                );
                let reduced = reducible && support.is_some_and(|tier| tier <= 1);
                assert_eq!(
                    completion == ResolutionCompletion::Complete,
                    reduced,
                    "support tier {support:?}"
                );
                assert_eq!(absence, reduced, "support tier {support:?}");
                if !reduced {
                    assert!(
                        completion.contains_reason(reason),
                        "a lower-tier target must never strip Partial: {completion:?}"
                    );
                }
                assert!(scope.pending_query_obligations.is_empty());
            }
        }
        let mut completion = ResolutionCompletion::Complete;
        let mut scope = ClosedQueryScope::default();
        let mut absence = true;
        reduce_positioned_alternatives(
            vec![PositionedRouteAlternative {
                position: position.clone(),
                tier: 1,
                outcome: PositionedRouteOutcome::Closed,
            }],
            &mut completion,
            &mut scope,
            &mut absence,
            false,
        );
        assert_eq!(completion, ResolutionCompletion::Complete);
        assert!(absence);
        assert!(scope.pending_query_obligations.is_empty());

        // A complete terminal from another package keeps the target, but
        // cannot reduce this mounted package's Partial inventory.
        let mut other_package = position.clone();
        other_package.qualifier = RouteLocation::Container {
            unit: 0,
            container: "com.acme".to_owned(),
        };
        let mut completion = ResolutionCompletion::Complete;
        let mut scope = ClosedQueryScope::default();
        let mut absence = true;
        reduce_positioned_alternatives(
            vec![
                PositionedRouteAlternative {
                    position,
                    tier: 1,
                    outcome: PositionedRouteOutcome::OpenEmpty(RouteOpenOutcome {
                        reducible: true,
                        reason,
                        pending: None,
                    }),
                },
                PositionedRouteAlternative {
                    position: other_package,
                    tier: 1,
                    outcome: PositionedRouteOutcome::Supported(PositiveRouteSupport::Exports {
                        complete: true,
                    }),
                },
            ],
            &mut completion,
            &mut scope,
            &mut absence,
            true,
        );
        assert!(completion.contains_reason(reason));
        assert!(!absence);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: shared route traversal lost canonical frontier order"
    )]
    fn residual_frontiers_preserve_canonical_visit_order_and_cutoff_witness() {
        use std::cell::RefCell;

        struct Rows<'a> {
            visits: &'a RefCell<Vec<String>>,
            cancellation: &'a CancellationToken,
            stop_after: usize,
        }
        impl RouteRules<()> for Rows<'_> {
            fn route_tier(
                &self,
                cursor: &WalkCursor<()>,
                _: &ResolutionLookupSemanticRecipe,
                rank: usize,
            ) -> Result<Option<RouteEdgeTier>> {
                if rank != 0 {
                    return Ok(None);
                }
                let RouteLocation::Container { unit, container } = &cursor.location else {
                    unreachable!()
                };
                self.visits.borrow_mut().push(container.clone());
                if self.visits.borrow().len() == self.stop_after {
                    self.cancellation.cancel();
                }
                Ok(Some(RouteEdgeTier {
                    edges: if container == "root" {
                        vec!["z", "a", "m"]
                            .into_iter()
                            .map(|container| RouteLocation::Container {
                                unit: *unit,
                                container: container.into(),
                            })
                            .collect()
                    } else {
                        vec![RouteLocation::Container {
                            unit: *unit,
                            container: "leaf".into(),
                        }]
                    },
                    ..RouteEdgeTier::default()
                }))
            }
            fn dead_end(
                &self,
                _: &WalkCursor<()>,
                _: &ResolutionLookupSemanticRecipe,
            ) -> Result<ResolutionCompletion> {
                unreachable!()
            }
        }
        let route = ["head", "tail"].map(|name| {
            ResolutionLookupSemanticRecipe::new(Language::Rust, ResolutionNamespace::Type, name)
        });
        for stop_after in [usize::MAX, 2] {
            let cancellation = CancellationToken::new();
            let visits = RefCell::new(Vec::new());
            let result = walk_residual_route(
                &Rows {
                    visits: &visits,
                    cancellation: &cancellation,
                    stop_after,
                },
                WalkCursor::container((), 1, "root".into(), 0),
                &route,
                &mut ResolutionCompletion::Complete,
                &cancellation,
            )
            .unwrap();
            let visits = visits.into_inner();
            if stop_after == usize::MAX {
                assert_eq!(visits, ["root", "a", "m", "z"]);
                assert_eq!(result.len(), 1);
            } else {
                assert_eq!(visits, ["root", "a"]);
                assert!(result.is_empty());
            }
            assert_eq!(
                visits[1], "a",
                "the first witness must use canonical location order"
            );
        }
        struct CancelledCoverage;
        impl RouteRules<()> for CancelledCoverage {
            fn route_tier(
                &self,
                _: &WalkCursor<()>,
                _: &ResolutionLookupSemanticRecipe,
                _: usize,
            ) -> Result<Option<RouteEdgeTier>> {
                Ok(Some(RouteEdgeTier {
                    coverage: cancelled_completion(),
                    blocks_fallback: true,
                    ..Default::default()
                }))
            }
            fn dead_end(
                &self,
                _: &WalkCursor<()>,
                _: &ResolutionLookupSemanticRecipe,
            ) -> Result<ResolutionCompletion> {
                panic!("cancelled coverage cannot become a missing member")
            }
        }
        // A reader can cancel before its shared token is changed (for example,
        // session budget exhaustion). Its explicit coverage is still cancellation.
        let cancellation = CancellationToken::new();
        let mut completion = ResolutionCompletion::Complete;
        let mut state = ResidualRouteState::new(
            &CancelledCoverage,
            WalkCursor::container((), 1, "root".into(), 0),
            &mut completion,
        )
        .unwrap();
        assert!(matches!(
            poll_residual_route(
                &CancelledCoverage,
                &mut state,
                &route,
                &mut completion,
                &cancellation
            )
            .unwrap(),
            Read::Cancelled(_)
        ));
        assert!(!cancellation.is_cancelled());
    }

    struct PrefixRules;
    impl DemandRules for PrefixRules {
        type Placement = ();
        type Target = ();
        type Member = ();
        type Provider = ();
        type MemberRow = ();
        type PlacementObservations = CollectedPlacementObservations;
        type Rank = ();
        type Half<'a>
            = EmptyHalf
        where
            Self: 'a;
        type PreparationKey = ();
        type Certificate = ();
        fn describe_source(
            &mut self,
            _: &EndpointSignature,
            _: Option<SourceDemandKey>,
            _: Vec<SelectedRootPathHalf>,
            _: ResolutionCompletion,
        ) -> Result<Read<Admission>> {
            unreachable!("this test starts after source discovery")
        }

        fn prefix_operands(&self, frame: &RootFrame, caller: EnvironmentId) -> Vec<PrefixOperand> {
            super::super::rust_prefix::rust_prefix_operands(frame, caller)
        }
    }

    struct NormalizedPrefix(fn(PrefixCompletionInput<'_>) -> ResolutionCompletion);
    impl DemandRules for NormalizedPrefix {
        type Placement = ();
        type Target = ();
        type Member = ();
        type Provider = ();
        type MemberRow = ();
        type PlacementObservations = CollectedPlacementObservations;
        type Rank = ();
        type Half<'a>
            = EmptyHalf
        where
            Self: 'a;
        type PreparationKey = ();
        type Certificate = ();
        fn describe_source(
            &mut self,
            _: &EndpointSignature,
            _: Option<SourceDemandKey>,
            _: Vec<SelectedRootPathHalf>,
            _: ResolutionCompletion,
        ) -> Result<Read<Admission>> {
            unreachable!("this test starts after source discovery")
        }

        fn prefix_operands(&self, frame: &RootFrame, caller: EnvironmentId) -> Vec<PrefixOperand> {
            super::super::rust_prefix::rust_prefix_operands(frame, caller)
        }
        fn prefix_completion(
            &self,
            prefix: PrefixCompletionInput<'_>,
        ) -> Result<Option<ResolutionCompletion>> {
            Ok(Some((self.0)(prefix)))
        }
    }

    fn prefix_reason(label: &str) -> ResolutionIncompleteReason {
        ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(label))
    }
    fn completion_fixture() -> (RootFrame, FactResolutionAnswer) {
        use crate::analyzer::resolution::FactReferenceSiteMetadata;
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionSiteId, ResolutionSiteKind,
        };
        let answer = |label| {
            FactResolutionAnswer::from_selected_summary_binding(
                FactReferenceSiteMetadata::new(
                    ResolutionSiteId::new(1),
                    ResolutionNamespace::Type,
                    ResolutionSiteKind::TypeReference,
                    0,
                    1,
                    false,
                    Some(None),
                    None,
                ),
                vec![SemanticId::for_test("selected-prefix-type")],
                ResolutionCompletion::incomplete([prefix_reason(label)]),
            )
        };
        let mut frame = frame();
        frame.completion =
            ResolutionCompletion::incomplete([prefix_reason("unrelated-root-reference")]);
        frame.operands = vec![PrefixOperand {
            key: PrefixKey::caller(SemanticId::for_test("first-prefix")),
            source_halves: Box::new([HalfId(0)]),
        }]
        .into_boxed_slice();
        frame.resolved_prefixes = vec![ResolvedPrefixOperand {
            operand: PrefixOperand {
                key: PrefixKey::caller(SemanticId::for_test("second-prefix")),
                source_halves: Box::new([HalfId(2)]),
            },
            answer: answer("second-prefix-reason"),
        }];
        (frame, answer("first-prefix-reason"))
    }
    fn retire_first_prefix(prefix: PrefixCompletionInput<'_>) -> ResolutionCompletion {
        assert_eq!(
            prefix.selected.binding().targets(),
            &[SemanticId::for_test("selected-prefix-type")]
        );
        assert_eq!(
            prefix.selected.site_metadata().unwrap().namespace(),
            ResolutionNamespace::Type
        );
        if prefix.key.reference == SemanticId::for_test("first-prefix") {
            assert_eq!(
                prefix.raw,
                &ResolutionCompletion::incomplete([prefix_reason("first-prefix-reason")])
            );
            ResolutionCompletion::Complete
        } else {
            prefix.raw.clone()
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: prefix normalization must preserve default completion and selected-answer replay"
    )]
    fn shared_closer_prefix_completion_default_preserves_raw_evidence() {
        let (frame, answer) = completion_fixture();
        let inputs = [(frame.operands[0].key, &answer)];
        let member = ResolutionCompletion::incomplete([prefix_reason("member-reason")]);
        let before = frame.prefix_evidence(&inputs).combine(&member);
        assert_eq!(
            frame
                .normalized_prefix_evidence(&inputs, &PrefixRules, &member)
                .unwrap(),
            Some(before)
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: resolved prefix normalization must not remove other references' evidence"
    )]
    fn shared_closer_prefix_completion_isolates_reference_reasons() {
        let (frame, answer) = completion_fixture();
        let inputs = [(frame.operands[0].key, &answer)];
        let retained = frame
            .normalized_prefix_evidence(
                &inputs,
                &NormalizedPrefix(retire_first_prefix),
                &ResolutionCompletion::Complete,
            )
            .unwrap()
            .unwrap();
        assert!(!retained.contains_reason(prefix_reason("first-prefix-reason")));
        assert!(retained.contains_reason(prefix_reason("second-prefix-reason")));
        assert!(retained.contains_reason(prefix_reason("unrelated-root-reference")));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: member completion must join after prefix-specific retirement"
    )]
    fn shared_closer_prefix_completion_joins_member_evidence_after_hook() {
        let (frame, answer) = completion_fixture();
        let inputs = [(frame.operands[0].key, &answer)];
        let member = ResolutionCompletion::incomplete([
            prefix_reason("first-prefix-reason"),
            prefix_reason("member-reason"),
        ]);
        let retained = frame
            .normalized_prefix_evidence(&inputs, &NormalizedPrefix(retire_first_prefix), &member)
            .unwrap()
            .unwrap();
        assert!(retained.contains_reason(prefix_reason("first-prefix-reason")));
        assert!(retained.contains_reason(prefix_reason("member-reason")));
        assert!(retained.contains_reason(prefix_reason("unrelated-root-reference")));
    }
    #[test]
    #[should_panic(expected = "prefix normalization cannot mint reasons")]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: prefix hooks cannot import another reference's reason into their evidence"
    )]
    fn shared_closer_prefix_completion_rejects_foreign_reason() {
        let (frame, answer) = completion_fixture();
        let inputs = [(frame.operands[0].key, &answer)];
        assert!(
            frame
                .normalized_prefix_evidence(
                    &inputs,
                    &NormalizedPrefix(|_| {
                        ResolutionCompletion::incomplete([prefix_reason(
                            "unrelated-root-reference",
                        )])
                    }),
                    &ResolutionCompletion::Complete,
                )
                .unwrap()
                .is_some()
        );
    }

    fn frame() -> RootFrame {
        let fragment = BindingFragmentId::at_ordinal(1);
        let source = SourceDemandKey {
            fragment,
            token: SemanticId::for_test("token"),
            demand: SemanticId::for_test("demand"),
        };
        let half = |number, prefix| SelectedRootPathHalf::Reference {
            source_origin: Default::default(),
            identity: CandidatePathIdentity::new(fragment, PartialPathId::context_local(number)),
            source_reference: BindingNodeId::for_test("reference"),
            source_scope_head: BindingNodeId::for_test("source-scope"),
            lexical_scope_head: Some(BindingNodeId::for_test("lexical-scope")),
            prefix_reference: Some(SemanticId::for_test(prefix)),
            owner_continued: false,
            rust_lexically_shadowable: Some(true),
            route: Box::new([]),
            anchor: ResolutionRootImportAnchor::Lexical,
            anchor_semantic: SemanticId::for_test("anchor"),
            token: source.token,
            demand: source.demand,
        };
        RootFrame::positioned(
            &EndpointSignature::new(
                BindingNodeId::universal_root(),
                StackPattern::closed([]),
                StackPattern::closed([]),
            ),
            source,
            vec![
                half(1, "first-prefix"),
                half(2, "first-prefix"),
                half(3, "second-prefix"),
            ],
        )
    }

    #[test]
    fn shared_prefix_frame_keeps_all_halves_and_multiple_prefix_incidence() {
        let mut frame = frame();
        let inputs = prefix_inputs(&mut PrefixRules, &mut frame, None).unwrap();
        assert_eq!(frame.halves.len(), 3);
        assert_eq!(inputs.references.len(), 2);
        let operand = frame
            .operands
            .iter()
            .find(|operand| operand.key.reference == SemanticId::for_test("first-prefix"))
            .unwrap();
        assert_eq!(&*operand.source_halves, &[HalfId(0), HalfId(1)]);
        let operand = frame
            .operands
            .iter()
            .find(|operand| operand.key.reference == SemanticId::for_test("second-prefix"))
            .unwrap();
        assert_eq!(&*operand.source_halves, &[HalfId(2)]);
    }

    #[test]
    #[should_panic(expected = "scheduler caller environment EnvironmentId(0)")]
    fn shared_prefix_frame_rejects_a_second_scheduler_environment() {
        struct ForeignEnvironment;
        impl DemandRules for ForeignEnvironment {
            type Placement = ();
            type Target = ();
            type Member = ();
            type Provider = ();
            type MemberRow = ();
            type PlacementObservations = CollectedPlacementObservations;
            type Rank = ();
            type Half<'a>
                = EmptyHalf
            where
                Self: 'a;
            type PreparationKey = ();
            type Certificate = ();
            fn describe_source(
                &mut self,
                _: &EndpointSignature,
                _: Option<SourceDemandKey>,
                _: Vec<SelectedRootPathHalf>,
                _: ResolutionCompletion,
            ) -> Result<Read<Admission>> {
                unreachable!()
            }

            fn prefix_environment(
                &self,
                _: &RootFrame,
                _: &PrefixOperand,
                _: Option<&SelectedResolutionContextSet>,
                _: EnvironmentId,
            ) -> EnvironmentId {
                EnvironmentId(1)
            }
        }
        prefix_inputs(&mut ForeignEnvironment, &mut frame(), None).unwrap();
    }
}

/// Distinct canonical-export and proven-member authorities to their proofs.
/// Each map belongs to exactly one source half. Pending inventory is separate.
pub(super) type TargetProofGroups = BTreeMap<
    TargetAuthority,
    (
        CandidateTarget,
        ResolutionLookupSemanticRecipe,
        ResolutionCompletion,
    ),
>;

pub(super) fn retain_export_proof(
    groups: &mut TargetProofGroups,
    mut export: SelectedRootPathHalf,
    lookup: ResolutionLookupSemanticRecipe,
    evidence: ResolutionCompletion,
) {
    let SelectedRootPathHalf::Export {
        identity,
        token,
        demand,
        definition,
        incomplete_reasons,
    } = &mut export
    else {
        unreachable!("only sealed exports have export authority");
    };
    // Export and installed-path evidence are AND dependencies of this proof.
    // Normalize them before reducing alternatives, so the first candidate's
    // incomplete export cannot contaminate a later complete proof.
    let evidence = if incomplete_reasons.is_empty() {
        evidence
    } else {
        evidence.combine(&ResolutionCompletion::incomplete(
            incomplete_reasons.iter().copied(),
        ))
    };
    *incomplete_reasons = Box::new([]);
    let key = TargetAuthority::Export(ExportAuthority {
        fragment: identity.fragment(),
        token: *token,
        demand: *demand,
        definition: *definition,
    });
    match groups.entry(key) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert((CandidateTarget::Export(export), lookup, evidence));
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            let previous = &mut entry.get_mut().2;
            *previous = if *previous == ResolutionCompletion::Complete
                || evidence == ResolutionCompletion::Complete
            {
                ResolutionCompletion::Complete
            } else {
                previous.combine(&evidence)
            };
        }
    }
}

pub(super) fn export_recipe(
    ready: &ReadySelectedResolution<'_, '_>,
    fragment: BindingFragmentId,
    semantic: SemanticId,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<Option<ResolutionLookupSemanticRecipe>> {
    let request = SelectedLookupRecipeRequest { fragment, semantic };
    let SelectedLookupRecipeReadOutcome::Ready(rows) = ready
        .lexical_source()
        .lookup_semantic_recipes(&[request], cancellation, Some(session))?
    else {
        return Ok(None);
    };
    rows.into_vec()
        .pop()
        .flatten()
        .map(Some)
        .ok_or_else(|| StoreError::corrupt("sealed demand has no lookup recipe"))
}

pub(super) type HydratedExport = (
    SelectedRootPathHalf,
    ResolutionLookupSemanticRecipe,
    ResolutionCompletion,
);

#[doc(hidden)]
pub struct ExportHydration {
    pub exports: Vec<HydratedExport>,
    pub blockers: Vec<HydratedExport>,
    pub unstaged: ResolutionCompletion,
    pub coverage: ExportCoverage,
}

#[doc(hidden)]
pub struct ExportCoverage {
    pub unconditional: ResolutionCompletion,
    pub branches: Vec<(BindingNodeId, ResolutionCompletion)>,
}
impl Default for ExportCoverage {
    fn default() -> Self {
        Self {
            unconditional: ResolutionCompletion::Complete,
            branches: Vec::new(),
        }
    }
}
impl ExportCoverage {
    fn retain(
        &mut self,
        definition: BindingNodeId,
        outcome: &crate::analyzer::resolution::BatchCandidateCompletionOutcome,
    ) -> bool {
        self.unconditional = self
            .unconditional
            .combine(outcome.unconditional_completion());
        let [branch] = outcome.branch_completions() else {
            unreachable!("one definition request has exactly one coverage branch");
        };
        self.branches.push((definition, branch.clone()));
        !self
            .unconditional
            .contains_reason(ResolutionIncompleteReason::Cancelled)
    }
}

/// Hydration consumes the requested namespace, not a canonical lookup recipe.
/// Broad spelling demands may span Type and Value; each returned recipe still
/// has the one effective namespace enforced by its constructor.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn hydrate_exports(
    session: &ResolutionSession,
    ready: &ReadySelectedResolution<'_, '_>,
    base: &dyn BatchResolutionFragmentSource,
    cancellation: &CancellationToken,
    definitions: Vec<BindingNodeId>,
    namespace: ResolutionNamespace,
    completion: &ResolutionCompletion,
    unstaged: ResolutionCompletion,
) -> Result<Option<ExportHydration>> {
    use crate::analyzer::resolution::{BatchCandidateRequest, StackPattern};
    let mut bridges = Vec::new();
    let mut path_completions = Vec::new();
    let mut cancelled = false;
    let mut coverage = ExportCoverage::default();
    for node in definitions {
        if !closer_step(session, cancellation, CloserWork::Definition) {
            return Ok(None);
        }
        let endpoint =
            EndpointSignature::new(node, StackPattern::closed([]), StackPattern::closed([]));
        let anchors = ready.lexical_source();
        let outcome = base.visit_reverse_candidate_match_pages(
            &[BatchCandidateRequest::new(0, endpoint)],
            cancellation,
            &mut |page| {
                let ids = page.iter().map(|row| row.candidate()).collect::<Vec<_>>();
                for (id, path) in base.hydrate_candidate_paths(&ids, cancellation)? {
                    if !closer_step(session, cancellation, CloserWork::HydratedPath) {
                        cancelled = true;
                        return Ok(false);
                    }
                    let Some(
                        export_half @ SelectedRootPathHalf::Export {
                            demand: export_demand,
                            ..
                        },
                    ) = classify_selected_root_path_half(&anchors, id, &path, cancellation)?
                    else {
                        continue;
                    };
                    let Some(target_demand) =
                        export_recipe(ready, id.fragment(), export_demand, cancellation, session)?
                    else {
                        cancelled = true;
                        return Ok(false);
                    };
                    path_completions.push(path.completion().clone());
                    bridges.push((export_half, target_demand, completion.clone()));
                }
                Ok(!cancellation.is_cancelled())
            },
        )?;
        if !coverage.retain(node, &outcome) || cancelled || !session.observe_cancellation() {
            return Ok(None);
        }
    }

    // Close export and installed-path evidence, preserving source coverage under
    // its own inventory/branch owners rather than absorbing it into each row.
    let mut completions = Vec::with_capacity(bridges.len() * 2);
    for ((half, _, _), path) in bridges.iter().zip(path_completions) {
        if !closer_step(session, cancellation, CloserWork::CompletionPacking) {
            return Ok(None);
        }
        let SelectedRootPathHalf::Export {
            incomplete_reasons, ..
        } = half
        else {
            unreachable!("export query collects export halves");
        };
        completions.push(if incomplete_reasons.is_empty() {
            ResolutionCompletion::Complete
        } else {
            ResolutionCompletion::incomplete(incomplete_reasons.iter().copied())
        });
        completions.push(path);
    }
    let Some(closed) = ready
        .lexical_source()
        .close_completions(&completions, cancellation)?
    else {
        return Ok(None);
    };
    let mut closed = closed.into_iter();
    let mut exports = Vec::new();
    let mut blockers = Vec::new();
    for (mut half, lookup, mut evidence) in bridges {
        if !closer_step(session, cancellation, CloserWork::CompletionRewrite) {
            return Ok(None);
        }
        let SelectedRootPathHalf::Export {
            incomplete_reasons, ..
        } = &mut half
        else {
            unreachable!("export query collects export halves");
        };
        *incomplete_reasons = match closed.next().expect("export completion") {
            ResolutionCompletion::Complete => Box::new([]),
            ResolutionCompletion::Incomplete(reasons) => reasons.iter().copied().collect(),
        };
        evidence = evidence.combine(&closed.next().expect("path completion"));
        match crate::analyzer::resolution::classify_binding_namespace(namespace, lookup.namespace())
        {
            crate::analyzer::resolution::BindingCandidateAdmission::Target => {
                exports.push((half, lookup, evidence))
            }
            crate::analyzer::resolution::BindingCandidateAdmission::WrongNamespaceBlocker => {
                blockers.push((half, lookup, evidence))
            }
        }
    }
    assert!(closed.next().is_none());
    Ok(Some(ExportHydration {
        exports,
        blockers,
        unstaged,
        coverage,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn export_bridges<R: DemandRules>(
    session: &ResolutionSession,
    cancellation: &CancellationToken,
    ready: &ReadySelectedResolution<'_, '_>,
    language: Language,
    rules: &R,
    frame: &RootFrame,
    half: &SelectedRootPathHalf,
    route: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
    authorities: &TargetProofGroups,
) -> Result<Option<Vec<SelectedRootBridgeDescriptor>>> {
    let mut descriptors = Vec::with_capacity(authorities.len());
    for (target, target_demand, evidence) in authorities.values() {
        let CandidateTarget::Export(export_half) = target else {
            // Direct proven targets already use the common member constructor.
            continue;
        };
        if !closer_step(session, cancellation, CloserWork::Bridge) {
            return Ok(None);
        }
        let material = rules.bridge_material(frame, half, export_half, target_demand, language)?;
        let mut descriptor = canonical_export_bridge(
            ready,
            half,
            route,
            demand,
            export_half,
            target_demand,
            evidence,
            &material,
        );
        descriptor.rust_route_topology = rules.rust_export_topology(half, export_half);
        descriptors.push(descriptor);
    }
    Ok(Some(descriptors))
}

#[allow(clippy::too_many_arguments)]
fn bridge_from_material(
    half: &SelectedRootPathHalf,
    route: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
    target_fragment: BindingFragmentId,
    target_token: SemanticId,
    target_demand: &ResolutionLookupSemanticRecipe,
    evidence: &ResolutionCompletion,
    material: &BridgeMaterial,
) -> SelectedRootBridgeDescriptor {
    let (identity, token, anchor, anchor_semantic, prefix) = match half {
        SelectedRootPathHalf::Import {
            identity,
            token,
            anchor,
            anchor_semantic,
            ..
        } => (*identity, *token, *anchor, *anchor_semantic, None),
        SelectedRootPathHalf::Reference {
            identity,
            token,
            anchor,
            anchor_semantic,
            prefix_reference,
            ..
        } => (
            *identity,
            *token,
            *anchor,
            *anchor_semantic,
            *prefix_reference,
        ),
        SelectedRootPathHalf::Export { .. } => unreachable!("bridges start at source halves"),
    };
    let descriptor = if let Some(cross_language_evidence) = material.cross_language_evidence {
        SelectedRootBridgeDescriptor::from_selected_path_tokens_with_jvm_evidence(
            identity.fragment(),
            material.source_language,
            token,
            anchor,
            anchor_semantic,
            target_fragment,
            material.target_language,
            target_token,
            prefix,
            route.to_vec(),
            demand.clone(),
            target_demand.clone(),
            cross_language_evidence,
            evidence.clone(),
        )
    } else {
        SelectedRootBridgeDescriptor::from_selected_route_tokens(
            identity.fragment(),
            material.source_language,
            token,
            anchor,
            anchor_semantic,
            target_fragment,
            material.target_language,
            target_token,
            prefix,
            route.to_vec(),
            demand.clone(),
            target_demand.clone(),
            evidence.clone(),
        )
    };
    descriptor
        .with_precedence(material.precedence)
        .with_candidate_origin_rank(material.candidate_origin_rank)
        .with_callable_import_token(material.callable_import)
}

#[allow(clippy::too_many_arguments)]
fn canonical_export_bridge(
    ready: &ReadySelectedResolution<'_, '_>,
    half: &SelectedRootPathHalf,
    route: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
    export: &SelectedRootPathHalf,
    lookup: &ResolutionLookupSemanticRecipe,
    evidence: &ResolutionCompletion,
    material: &BridgeMaterial,
) -> SelectedRootBridgeDescriptor {
    let SelectedRootPathHalf::Export {
        identity,
        token,
        definition,
        ..
    } = export
    else {
        panic!("canonical export construction requires export identity: {export:?}");
    };
    assert!(
        material
            .target_definition
            .is_none_or(|target| target == *definition)
    );
    bridge_from_material(
        half,
        route,
        demand,
        identity.fragment(),
        *token,
        lookup,
        evidence,
        material,
    )
    .with_selected_export(&ready.shared_names(), export)
}

fn proven_member_bridge(
    ready: &ReadySelectedResolution<'_, '_>,
    half: &SelectedRootPathHalf,
    route: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
    member: &SelectedMemberTarget,
    material: &BridgeMaterial,
) -> SelectedRootBridgeDescriptor {
    if ready
        .context_identities
        .model_member_identity(member.token)
        .is_some()
    {
        // Model coordinates belong to this operation, not to a mounted file.
        assert_eq!(member.definition.ordinal(), None);
        assert_eq!(member.token.ordinal(), None);
    } else {
        assert_eq!(member.definition.ordinal(), Some(member.fragment.ordinal()));
        assert_eq!(member.token.ordinal(), Some(member.fragment.ordinal()));
    }
    assert!(
        material
            .target_definition
            .is_none_or(|target| target == member.definition)
    );
    let bridge = bridge_from_material(
        half,
        route,
        demand,
        member.fragment,
        member.token,
        &member.lookup,
        &member.completion,
        material,
    );
    if ready
        .context_identities
        .model_member_identity(member.token)
        .is_some()
    {
        bridge.with_selected_model_member_definition(member.definition)
    } else {
        bridge.with_selected_member_definition(member.definition)
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn close_half_candidates(
    session: &ResolutionSession,
    cancellation: &CancellationToken,
    base: &dyn BatchResolutionFragmentSource,
    half: HalfId,
    descriptors: &[SelectedRootBridgeDescriptor],
    authorities: &TargetProofGroups,
    blockers: &TargetProofGroups,
    alternatives: &mut HashMap<TargetAuthority, Vec<ProofId>>,
    proofs: &mut ProofFacts,
) -> Result<Option<(Vec<ExportCandidate>, BTreeSet<SemanticId>)>> {
    let mut candidates = Vec::new();
    let mut selected_targets = BTreeSet::new();
    let mut nodes = Vec::new();
    for node in descriptors
        .iter()
        .filter_map(|bridge| bridge.target_definition())
        .chain(authorities.keys().map(|authority| authority.definition()))
        .chain(blockers.keys().map(|authority| authority.definition()))
    {
        if !closer_step(session, cancellation, CloserWork::CandidateNode) {
            return Ok(None);
        }
        nodes.push(node);
    }
    nodes.sort_unstable();
    nodes.dedup();
    let mut semantics = HashMap::default();
    for batch in nodes.chunks(crate::analyzer::resolution::MAX_SOURCE_ROWS_PER_BATCH) {
        if !closer_step(session, cancellation, CloserWork::CandidateClassification) {
            return Ok(None);
        }
        for classified in base.classify_endpoint_nodes(batch, cancellation)? {
            if !closer_step(session, cancellation, CloserWork::ClassifiedDefinition) {
                return Ok(None);
            }
            if let Some(semantic) = classified.definition() {
                semantics.insert(classified.node(), semantic);
            }
        }
    }
    if cancellation.is_cancelled() || !session.observe_cancellation() {
        return Ok(None);
    }
    for bridge in descriptors {
        if !closer_step(session, cancellation, CloserWork::BridgeTarget) {
            return Ok(None);
        }
        if let Some(node) = bridge.target_definition() {
            selected_targets.insert(
                *semantics
                    .get(&node)
                    .expect("selected bridge target has definition authority"),
            );
        }
    }
    for (groups, admission) in [
        (
            authorities,
            crate::analyzer::resolution::BindingCandidateAdmission::Target,
        ),
        (
            blockers,
            crate::analyzer::resolution::BindingCandidateAdmission::WrongNamespaceBlocker,
        ),
    ] {
        for (authority, (export, lookup, completion)) in groups {
            if !closer_step(session, cancellation, CloserWork::CandidateAuthority) {
                return Ok(None);
            }
            let owner = EvidenceOwner::Candidate(half, *authority);
            let proof = proofs.push(owner.clone(), completion.clone(), Box::new([]));
            let original = alternatives
                .remove(authority)
                .unwrap_or_else(|| vec![proof]);
            proofs.authorities.push(AuthorityProofs {
                owner,
                alternatives: original.into_boxed_slice(),
            });
            let semantic = *semantics
                .get(&authority.definition())
                .expect("sealed export has definition authority");
            if admission == crate::analyzer::resolution::BindingCandidateAdmission::Target {
                selected_targets.insert(semantic);
            }
            let mut candidate = match export {
                CandidateTarget::Export(export) => {
                    ExportCandidate::new(export.clone(), lookup.clone(), proof, semantic)
                }
                CandidateTarget::Member(member) => ExportCandidate {
                    target: CandidateTarget::Member(member.clone()),
                    authority: *authority,
                    lookup: lookup.clone(),
                    proof,
                    definition: semantic,
                    admission: crate::analyzer::resolution::BindingCandidateAdmission::Target,
                },
            };
            candidate.admission = admission;
            candidates.push(candidate);
        }
    }
    assert!(alternatives.is_empty());
    Ok(Some((candidates, selected_targets)))
}

#[doc(hidden)]
pub struct ClosedEndpointRegistration {
    pub(crate) blueprint: SelectedFactOperationBlueprint,
    pub(crate) completion: ResolutionCompletion,
    // Query scope is arena-owned; closure proof receipts remain provider-local.
    pub(crate) query_carrier: Option<ClosedQueryScope>,
}

#[derive(Default)]
#[doc(hidden)]
pub struct ContinuationRelations {
    #[doc(hidden)]
    pub endings: HashMap<(SemanticId, SemanticId), Vec<CandidatePathIdentity>>,
    #[doc(hidden)]
    pub suppressed: HashSet<CandidatePathIdentity>,
}
impl ClosedRelations {
    /// A generated ROOT continuation may terminate at a selected universe
    /// binding only after its owning source relation published the lexical proof.
    /// The source key distinguishes different halves of the same relation.
    pub(crate) fn selected_universe_continuation_completion(
        &self,
        endpoint: &EndpointSignature,
    ) -> Option<ResolutionCompletion> {
        let [demand, token] = endpoint.symbols().fixed() else {
            return None;
        };
        if endpoint.symbols().tail().is_some()
            || demand.scopes().is_some()
            || token.scopes().is_some()
            || !endpoint.scopes().fixed().is_empty()
            || endpoint.scopes().tail().is_some()
        {
            return None;
        }
        let mut completion: Option<ResolutionCompletion> = None;
        for (owner, source, entry) in self.selected_universe.values() {
            if source.demand == demand.symbol()
                && source.token == token.symbol()
                && entry.is_some()
                && self.endpoints.contains_key(owner)
            {
                // A possible intrinsic discharges the missing authored path,
                // but cannot discharge its owner's namespace uncertainty.
                let owner_completion = self
                    .endpoint_completions
                    .get(owner)
                    .cloned()
                    .unwrap_or(ResolutionCompletion::Complete);
                completion = Some(match completion {
                    Some(previous) => previous.combine(&owner_completion),
                    None => owner_completion,
                });
            }
        }
        completion
    }

    /// Admits a generated ROOT continuation through the authority its owning
    /// closed relation published: that relation's completion, and whether the
    /// endpoint may read the base relation. Rust, C# and Python use this admission
    /// instead of source discovery, which has no authored anchor for a generated
    /// terminal.
    ///
    /// A matching endpoint is always the universal root: publication indexes only
    /// universal-root endings, and concatenation rejects unequal nodes. Rust also
    /// returns early for positioned nodes before checking generated admission.
    pub(crate) fn generated_base_admission(
        &self,
        endpoint: &EndpointSignature,
        session: &ResolutionSession,
    ) -> Option<Admission> {
        let (completion, use_base) = self.generated_base_completion(endpoint, session)?;
        Some(Admission::BaseOwned {
            completion,
            base: if use_base {
                BaseEligibility::Retain
            } else {
                BaseEligibility::Exclude
            },
        })
    }

    fn generated_base_completion(
        &self,
        endpoint: &EndpointSignature,
        session: &ResolutionSession,
    ) -> Option<(ResolutionCompletion, bool)> {
        let fixed = endpoint.symbols().fixed();
        let key = (fixed.first()?.symbol(), fixed.get(1)?.symbol());
        let mut completion: Option<ResolutionCompletion> = None;
        let mut use_base = None;
        for id in self.continuations.endings.get(&key)? {
            let path = &self.paths[id];
            if endpoint
                .can_concatenate_with_poll(path.end(), &mut || !session.scope_step())?
                .is_ok()
            {
                let candidate_uses_base = !self.continuations.suppressed.contains(id);
                assert!(
                    use_base.is_none_or(|previous| previous == candidate_uses_base),
                    "one generated endpoint cannot mix base and closed-empty authority"
                );
                use_base = Some(candidate_uses_base);
                completion = Some(completion.map_or_else(
                    || path.completion().clone(),
                    |previous| previous.combine(path.completion()),
                ));
            }
        }
        completion.map(|completion| (completion, use_base.unwrap()))
    }
}

fn source_recipe(
    shared: &SharedDemand<'_, '_, '_, impl DemandRules>,
    fragment: BindingFragmentId,
    semantic: SemanticId,
) -> Result<Option<ResolutionLookupSemanticRecipe>> {
    let request = SelectedLookupRecipeRequest { fragment, semantic };
    let SelectedLookupRecipeReadOutcome::Ready(rows) = shared
        .ready
        .lexical_source()
        .lookup_semantic_recipes(&[request], shared.cancellation, None)?
    else {
        return Ok(None);
    };
    rows.into_vec()
        .pop()
        .flatten()
        .map(Some)
        .ok_or_else(|| StoreError::corrupt("sealed demand has no lookup recipe"))
}

fn decode_source_half(
    shared: &SharedDemand<'_, '_, '_, impl DemandRules>,
    half: &SelectedRootPathHalf,
) -> Result<Option<SourceHalf>> {
    let (
        identity,
        scope,
        token,
        demand_id,
        route_ids,
        anchor,
        anchor_semantic,
        prefix,
        prefix_scope_head,
    ) = match half {
        SelectedRootPathHalf::Import {
            identity,
            source_scope_head,
            token,
            demand,
            route,
            anchor,
            anchor_semantic,
            ..
        } => (
            *identity,
            *source_scope_head,
            *token,
            *demand,
            route,
            *anchor,
            *anchor_semantic,
            None,
            None,
        ),
        SelectedRootPathHalf::Reference {
            identity,
            source_scope_head,
            token,
            demand,
            route,
            anchor,
            anchor_semantic,
            prefix_reference,
            lexical_scope_head,
            ..
        } => (
            *identity,
            *source_scope_head,
            *token,
            *demand,
            route,
            *anchor,
            *anchor_semantic,
            *prefix_reference,
            *lexical_scope_head,
        ),
        _ => unreachable!("one source endpoint plan contains only source halves"),
    };
    let Some(demand) = source_recipe(shared, identity.fragment(), demand_id)? else {
        return Ok(None);
    };
    let Some(route) = route_ids
        .iter()
        .map(|id| source_recipe(shared, identity.fragment(), *id))
        .collect::<Result<Option<Vec<_>>>>()?
    else {
        return Ok(None);
    };
    let mut walk_route = route.clone();
    if let Some(namespace) = shared.rules.source_prefix_namespace(half)? {
        for prefix in &mut walk_route {
            *prefix = ResolutionLookupSemanticRecipe::new_in_domain(
                prefix.identity_domain(),
                namespace,
                prefix.spelling(),
            );
        }
    }
    Ok(Some(SourceHalf {
        walk_route,
        identity,
        scope,
        token,
        demand_identity: demand_id,
        demand,
        route,
        anchor,
        anchor_semantic,
        prefix,
        prefix_scope_head,
        is_import: matches!(half, SelectedRootPathHalf::Import { .. }),
        rust_lexically_shadowable: match half {
            SelectedRootPathHalf::Reference {
                rust_lexically_shadowable,
                ..
            } => rust_lexically_shadowable.unwrap_or(true),
            _ => true,
        },
        is_wildcard_precedence: matches!(
            half,
            SelectedRootPathHalf::Import { precedence, .. }
                if precedence
                    .first()
                    .is_some_and(|step| step.tier == brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier::WildcardImport)
        ),
    }))
}

fn close_start_selection<H: HalfRules>(
    rules: &H,
    owner: &H::Placement,
    facts: &mut PlacementFacts<H::Target>,
    state: &mut Option<Box<StartSelectionState<H::Rank, H::Provider>>>,
    cancellation: &CancellationToken,
) -> Result<Read<StartSelectionProgress<H::Rank, H::Provider>>> {
    let retained = state
        .as_mut()
        .expect("selected lexical starts retain their cursor");
    if let Some(request) = &retained.request {
        let tag = facts.tag;
        let lookup = &request.lookup;
        let pending = &mut retained.pending;
        let mut hook_completion = ResolutionCompletion::Complete;
        let selected = retained
            .cursor
            .as_mut()
            .expect("lexical request has a cursor")
            .poll(
                |scope| rules.lexical_parent(owner, scope),
                |scope, depth| {
                    if cancellation.is_cancelled() {
                        return Ok(LexicalCursorRead::Tiers(Read::Cancelled(
                            cancelled_completion(),
                        )));
                    }
                    let (tiers, completion) = if let Some(mut pending) = pending.take() {
                        assert_eq!((pending.scope, pending.depth), (scope, depth));
                        pending.tiers.extend(
                            pending
                                .reply
                                .take()
                                .expect("resume supplies the exact lexical member reply"),
                        );
                        (pending.tiers, ResolutionCompletion::Complete)
                    } else {
                        let (tiers, completion) = match rules
                            .lexical_tier(owner, scope, depth, lookup)?
                        {
                            Read::Ready { value, completion } => {
                                (value.into_iter().collect::<Vec<_>>(), completion)
                            }
                            Read::Cancelled(completion) => {
                                return Ok(LexicalCursorRead::Tiers(Read::Cancelled(completion)));
                            }
                            Read::Unavailable { reason, completion } => {
                                return Ok(LexicalCursorRead::Tiers(Read::Unavailable {
                                    reason,
                                    completion,
                                }));
                            }
                        };
                        if tiers.iter().all(|tier| {
                            tier.ranked.tier.edges.is_empty() && !tier.ranked.tier.blocks_fallback
                        }) {
                            match rules.lexical_member_request(owner, scope, lookup)? {
                                Read::Ready {
                                    value: Some(request),
                                    completion: inherited,
                                } => {
                                    hook_completion =
                                        hook_completion.combine(&completion).combine(&inherited);
                                    let [owner] = request.values.as_slice() else {
                                        panic!("a lexical member tier names one enclosing owner");
                                    };
                                    assert!(
                                        !tiers.is_empty(),
                                        "a lexical member request attaches to a concrete tier"
                                    );
                                    *pending = Some(PendingLexicalTier {
                                        owner: owner.ty().identity(),
                                        scope,
                                        depth,
                                        tiers,
                                        reply: None,
                                    });
                                    return Ok(LexicalCursorRead::Members(request));
                                }
                                Read::Ready {
                                    completion: inherited,
                                    ..
                                } => {
                                    hook_completion = hook_completion.combine(&inherited);
                                }
                                Read::Cancelled(completion) => {
                                    return Ok(LexicalCursorRead::Tiers(Read::Cancelled(
                                        completion,
                                    )));
                                }
                                Read::Unavailable { reason, completion } => {
                                    return Ok(LexicalCursorRead::Tiers(Read::Unavailable {
                                        reason,
                                        completion,
                                    }));
                                }
                            }
                        }
                        (tiers, completion)
                    };
                    let mut value = Vec::with_capacity(tiers.len());
                    for mut read in tiers {
                        if let Some((location, head)) = read.head {
                            let route = [head];
                            let cursor = WalkCursor {
                                tag,
                                location,
                                consumed_prefix_segments: 0,
                                start_step: 0,
                                namespace: route[0].namespace(),
                            };
                            let mut coverage = ResolutionCompletion::Complete;
                            read.ranked.tier.edges.extend(
                                walk_residual_route(
                                    &rules.route_rules(
                                        owner,
                                        ResolutionRootImportAnchor::Lexical,
                                        &route,
                                    ),
                                    cursor,
                                    &route,
                                    &mut coverage,
                                    cancellation,
                                )?
                                .into_iter()
                                .map(|cursor| cursor.location),
                            );
                            read.ranked.tier.coverage =
                                read.ranked.tier.coverage.combine(&coverage);
                        }
                        value.push(Ok(read.ranked));
                    }
                    Ok(LexicalCursorRead::Tiers(Read::Ready { value, completion }))
                },
                |best, depth| rules.outer_can_compete(owner, best, depth),
                |binding, provider| rules.prunes_provider(binding, provider),
                &mut facts.completion,
                cancellation,
            )?;
        facts.completion = facts.completion.combine(&hook_completion);
        retained.selection = match selected {
            Read::Ready {
                value: LexicalCursorProgress::Ready(value),
                completion,
            } => {
                facts.completion = facts.completion.combine(&completion);
                value.into()
            }
            Read::Ready {
                value: LexicalCursorProgress::Members(request),
                completion,
            } => {
                return Ok(Read::Ready {
                    value: StartSelectionProgress::Members(request),
                    completion,
                });
            }
            Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
            Read::Unavailable { reason, completion } => {
                return Ok(Read::Unavailable { reason, completion });
            }
        };
    }
    let mut selection = state
        .take()
        .expect("completed selection is consumed once")
        .selection;
    if let Some(head) = selection.head.take() {
        let route = [head];
        let mut locations = Vec::new();
        for start in selection.locations {
            let cursor = WalkCursor {
                tag: facts.tag,
                location: start.location,
                consumed_prefix_segments: 0,
                start_step: 0,
                namespace: route[0].namespace(),
            };
            locations.extend(
                walk_residual_route(
                    &rules.route_rules(owner, ResolutionRootImportAnchor::Lexical, &route),
                    cursor,
                    &route,
                    &mut facts.completion,
                    cancellation,
                )?
                .into_iter()
                .map(|cursor| RankedStart {
                    location: cursor.location,
                    rank: start.rank.clone(),
                    scope: start.scope,
                }),
            );
        }
        selection.locations = locations;
    }
    Ok(Read::ready(StartSelectionProgress::Ready(selection)))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn deadend_bridge(
    fragment: BindingFragmentId,
    language: Language,
    token: SemanticId,
    anchor: ResolutionRootImportAnchor,
    anchor_semantic: SemanticId,
    prefix: Option<SemanticId>,
    route: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
    completion: ResolutionCompletion,
) -> SelectedRootBridgeDescriptor {
    SelectedRootBridgeDescriptor::from_selected_route_tokens(
        fragment,
        language,
        token,
        anchor,
        anchor_semantic,
        fragment,
        language,
        token,
        prefix,
        route.to_vec(),
        demand.clone(),
        demand.clone(),
        completion,
    )
}

struct SourceAccumulator {
    positioned_absence_closed: bool,
    query_scope: ClosedQueryScope,
    endpoint_completion: Option<ResolutionCompletion>,
    descriptors: Vec<SelectedRootBridgeDescriptor>,
    associations: Vec<ContextAssociation>,
    half_facts: Vec<HalfClosureFacts>,
    candidates: Vec<ExportCandidate>,
    proofs: ProofFacts,
    unconditional: ResolutionCompletion,
    hook_completion: ResolutionCompletion,
    cancellation_evidence: ResolutionCompletion,
}
impl Default for SourceAccumulator {
    fn default() -> Self {
        Self {
            positioned_absence_closed: true,
            query_scope: ClosedQueryScope::default(),
            endpoint_completion: None,
            descriptors: Vec::new(),
            associations: Vec::new(),
            half_facts: Vec::new(),
            candidates: Vec::new(),
            proofs: ProofFacts::default(),
            unconditional: ResolutionCompletion::Complete,
            hook_completion: ResolutionCompletion::Complete,
            cancellation_evidence: ResolutionCompletion::Complete,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct RouteAlternativePosition {
    pub owner: RouteAlternativeOwner,
    pub consumed_prefix_segments: usize,
    pub start_step: usize,
    pub namespace: ResolutionNamespace,
    pub qualifier: RouteLocation,
    pub name: String,
}

#[derive(Clone)]
#[doc(hidden)]
pub(crate) enum PositionedRouteOutcome {
    Supported(PositiveRouteSupport),
    Closed,
    OpenEmpty(RouteOpenOutcome),
}

/// Positive package classifications are support markers, not candidate proofs.
#[derive(Clone)]
#[doc(hidden)]
pub(crate) enum PositiveRouteSupport {
    Exports {
        complete: bool,
    },
    ExternalOwner {
        complete: bool,
        authority: OwnerAuthority,
        certificate: Option<
            crate::analyzer::resolution::fact_resolution::demand_scheduler::SelectedExternalOwner,
        >,
    },
    Intrinsic,
}

#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub enum OwnerAuthority {
    LanguageRoot,
    Declaration,
}

#[derive(Clone)]
#[doc(hidden)]
pub struct RouteOpenOutcome {
    pub reducible: bool,
    pub reason: ResolutionIncompleteReason,
    pub(crate) pending:
        Option<crate::analyzer::resolution::query_obligations::PendingQueryObligation>,
}

#[derive(Clone)]
#[doc(hidden)]
pub struct PositionedRouteAlternative {
    pub position: RouteAlternativePosition,
    pub tier: usize,
    pub(crate) outcome: PositionedRouteOutcome,
}

// #7869: an unacquired provider is an obligation when this route keeps a
// complete terminal referent. Keep this predicate together for #8500's target
// shape unification; a prefix owner alone never supplies terminal support.
pub(in crate::analyzer) struct HalfTerminalEvidence<'a> {
    authorities: &'a TargetProofGroups,
    member_bridges: &'a [SelectedRootBridgeDescriptor],
    export_bridges: &'a [SelectedRootBridgeDescriptor],
    alternatives: &'a [PositionedRouteAlternative],
    terminal_index: usize,
    terminal: &'a ResolutionLookupSemanticRecipe,
}

pub(in crate::analyzer) fn route_keeps_complete_terminal(
    half: Option<HalfTerminalEvidence<'_>>,
    frame: Option<FrameTerminalEvidence<'_>>,
    selected: Option<(
        &crate::analyzer::resolution::ResolutionAnswer,
        &[ResolutionIncompleteReason],
    )>,
) -> bool {
    // #7869: typed/member selection can prove the terminal after half closure.
    // #8500 replaces this arm when all owners become binding targets.
    selected.is_some_and(|(answer, own)| {
        crate::analyzer::resolution::demand_reads::selected_answer_keeps_complete_terminal(
            answer, own,
        )
    }) || frame.is_some_and(|frame| {
        frame.alternatives.iter().any(|alternative| {
            alternative.position.owner == *frame.owner
                && alternative.position.consumed_prefix_segments == 0
                && alternative.position.namespace == frame.namespace
                && alternative.position.name == frame.name
                && matches!(
                    &alternative.outcome,
                    PositionedRouteOutcome::Supported(
                        PositiveRouteSupport::Intrinsic
                            | PositiveRouteSupport::Exports { complete: true }
                            | PositiveRouteSupport::ExternalOwner { complete: true, .. }
                    )
                )
        })
    }) || half.is_some_and(|half| {
        let HalfTerminalEvidence {
            authorities,
            member_bridges,
            export_bridges,
            alternatives,
            terminal_index,
            terminal,
        } = half;
        authorities
            .values()
            .any(|(_, _, evidence)| *evidence == ResolutionCompletion::Complete)
            || member_bridges
                .iter()
                .chain(export_bridges)
                .any(|bridge| *bridge.completion() == ResolutionCompletion::Complete)
            || alternatives.iter().any(|alternative| {
                alternative.position.consumed_prefix_segments == terminal_index
                    && alternative.position.namespace == terminal.namespace()
                    && alternative.position.name == terminal.spelling()
                    && matches!(
                        &alternative.outcome,
                        PositionedRouteOutcome::Supported(
                            PositiveRouteSupport::Intrinsic
                                | PositiveRouteSupport::Exports { complete: true }
                                | PositiveRouteSupport::ExternalOwner { complete: true, .. }
                        )
                    )
            })
    })
}

pub(in crate::analyzer) struct FrameTerminalEvidence<'a> {
    pub owner: &'a RouteAlternativeOwner,
    pub alternatives: &'a [PositionedRouteAlternative],
    pub namespace: ResolutionNamespace,
    pub name: &'a str,
}

pub(in crate::analyzer) fn reduce_positioned_alternatives(
    alternatives: Vec<PositionedRouteAlternative>,
    completion: &mut ResolutionCompletion,
    scope: &mut ClosedQueryScope,
    absence_closed: &mut bool,
    keeps_terminal: bool,
) {
    let mut supported: HashMap<RouteAlternativePosition, usize> = HashMap::default();
    for alternative in &alternatives {
        if matches!(&alternative.outcome, PositionedRouteOutcome::Supported(_)) {
            supported
                .entry(alternative.position.clone())
                .and_modify(|tier| *tier = (*tier).min(alternative.tier))
                .or_insert(alternative.tier);
        }
    }
    for alternative in alternatives {
        if matches!(
            &alternative.outcome,
            PositionedRouteOutcome::Supported(PositiveRouteSupport::Intrinsic)
        ) {
            // A language-owned intrinsic answers on another route. It supplies
            // no source candidate and cannot prove this source route empty.
            *absence_closed = false;
        }
        if let PositionedRouteOutcome::OpenEmpty(RouteOpenOutcome {
            reason,
            pending,
            reducible,
        }) = alternative.outcome
        {
            // Acquisition assumptions are not competing alternatives. Only
            // partial mounted inventories can lose to equal/higher support.
            if reducible
                && pending.is_none()
                && supported
                    .get(&alternative.position)
                    .is_some_and(|tier| *tier <= alternative.tier)
            {
                continue;
            }
            *absence_closed = false;
            let opening = (alternative.position.owner.clone(), reason);
            if !scope.positioned_open.contains(&opening) {
                scope.positioned_open.push(opening);
            }
            if pending.is_none() || !keeps_terminal {
                *completion = completion.combine(&ResolutionCompletion::incomplete([reason]));
            }
            if let Some(pending) = pending
                && !scope.pending_query_obligations.contains(&pending)
            {
                scope.pending_query_obligations.push(pending);
            }
        }
    }
}

struct HalfAccumulator {
    providers: crate::analyzer::resolution::ProviderObservationStore,
    member_reads: Vec<MemberReadObservation>,
    observation: HalfObservation,
    placement_observations: Vec<PlacementObservation>,
    alternatives: HashMap<TargetAuthority, Vec<ProofId>>,
    positioned_alternatives: Vec<PositionedRouteAlternative>,
    blockers: TargetProofGroups,
    authorities: TargetProofGroups,
    member_bridges: Vec<SelectedRootBridgeDescriptor>,
    prefix_has_targets: bool,
    descriptor_start: usize,
    route_proof: ProofId,
}
struct SourceHalfState<R: DemandRules> {
    source: SourceHalf,
    initialized: bool,
    placements: std::iter::Enumerate<std::vec::IntoIter<R::Placement>>,
    active: Option<SourcePlacementState<R>>,
    accum: HalfAccumulator,
}
#[derive(Clone, Copy)]
enum PlacementPhase {
    Root,
    Prefix,
    Import,
    Module,
    Lexical,
    Finish,
}
struct ActiveSourceRoute<R> {
    reached: Option<std::vec::IntoIter<WalkCursor<ClosureTag>>>,
    member_position: Option<MemberRoutePosition>,
    route: ResidualRouteState<ClosureTag>,
    anchor: ResolutionRootImportAnchor,
    rank: Option<R>,
    scope: Option<ResolutionScopeId>,
}
struct PendingLexicalTier<R, P> {
    owner: SemanticId,
    scope: ResolutionScopeId,
    depth: u32,
    tiers: Vec<LexicalStartTier<R, P>>,
    reply: Option<Vec<LexicalStartTier<R, P>>>,
}
struct StartSelectionState<R, P> {
    selection: StartSelection<R, P>,
    request: Option<LexicalStartRequest>,
    cursor: Option<LexicalRouteCursor<R, P>>,
    pending: Option<PendingLexicalTier<R, P>>,
}
impl<R: Clone + Ord, P> StartSelectionState<R, P> {
    fn new(mut selection: StartSelection<R, P>) -> Self {
        let request = selection.lexical.take();
        let cursor = request
            .as_ref()
            .map(|request| LexicalRouteCursor::new(request.scope));
        Self {
            selection,
            request,
            cursor,
            pending: None,
        }
    }
}
enum StartSelectionProgress<R, P> {
    Ready(StartSelection<R, P>),
    Members(DemandMemberSelectionRequest),
}
struct SourcePlacementState<R: DemandRules> {
    owner: R::Placement,
    facts: PlacementFacts<R::Target>,
    phase: PlacementPhase,
    starts: std::collections::VecDeque<PlacementStart<R::Member, R::Rank>>,
    route: Option<ActiveSourceRoute<R::Rank>>,
    canonical: Option<Vec<R::Target>>,
    proven: Vec<(SelectedMemberTarget, ProofId, BridgeMaterial)>,
    // Only opted-in access allocates row state; default source frames stay small.
    access: Option<Box<MemberAccessState<R::MemberRow>>>,
    lexical: Option<Box<StartSelectionState<R::Rank, R::Provider>>>,
}
pub(crate) struct SourceCloseState<R: DemandRules> {
    scopes: Option<crate::analyzer::store::resolution_lexical::NodeSourceScopes>,
    half_index: usize,
    half: Option<SourceHalfState<R>>,
    accum: SourceAccumulator,
}
impl<R: DemandRules> Default for SourceCloseState<R> {
    fn default() -> Self {
        Self {
            scopes: None,
            half_index: 0,
            half: None,
            accum: SourceAccumulator::default(),
        }
    }
}

fn drain_source_providers<R: DemandRules>(
    shared: &SharedDemand<'_, '_, '_, R>,
    rules: &R::Half<'_>,
    accum: &mut SourceAccumulator,
    half: &mut HalfAccumulator,
) -> Result<Read<()>> {
    retain_member_providers(
        rules.provider_observations()?,
        &mut half.providers,
        &mut accum.hook_completion,
        &mut accum.cancellation_evidence,
        shared.session,
        shared.cancellation,
    )
}

fn poll_source_starts<R: DemandRules>(
    rules: &R::Half<'_>,
    active: &mut SourcePlacementState<R>,
    qualifiers: &[ResolutionLookupSemanticRecipe],
    demand: &ResolutionLookupSemanticRecipe,
    cancellation: &CancellationToken,
) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
    loop {
        if let Some(route) = &mut active.route {
            if let Some(reached) = &mut route.reached {
                let Some(cursor) = reached.next() else {
                    active.route = None;
                    continue;
                };
                let context = SourceTargetContext {
                    cursor: &cursor,
                    rank: route.rank.as_ref(),
                    scope: route.scope,
                    lookup: demand,
                };
                match rules.terminal_member_request(&active.owner, &context)? {
                    Read::Ready { value, completion } => {
                        if completion != ResolutionCompletion::Complete {
                            active.facts.completion = active.facts.completion.combine(&completion);
                        }
                        if let Some(request) = value {
                            route.route.awaiting = Some(cursor);
                            route.member_position = Some(MemberRoutePosition::Terminal);
                            return Ok(Read::ready(Some(request)));
                        }
                        active.facts.targets.push(rules.positioned_route_target(
                            &cursor,
                            route.rank.as_ref(),
                            route.scope,
                        ));
                    }
                    Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
                    Read::Unavailable { reason, completion } => {
                        return Ok(Read::Unavailable { reason, completion });
                    }
                }
                continue;
            }
            let route_rules = rules.route_rules(&active.owner, route.anchor, qualifiers);
            match poll_residual_route(
                &route_rules,
                &mut route.route,
                qualifiers,
                &mut active.facts.completion,
                cancellation,
            )? {
                Read::Ready {
                    value: ResidualRouteProgress::Ready(reached),
                    ..
                } => {
                    route.reached = Some(reached.into_iter());
                }
                Read::Ready {
                    value: ResidualRouteProgress::Members { request, .. },
                    ..
                } => {
                    route.member_position = Some(MemberRoutePosition::Segment);
                    return Ok(Read::ready(Some(request)));
                }
                Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
                Read::Unavailable { reason, completion } => {
                    return Ok(Read::Unavailable { reason, completion });
                }
            }
            continue;
        }
        let Some(start) = active.starts.pop_front() else {
            return Ok(Read::ready(None));
        };
        match start {
            PlacementStart::Route {
                cursor,
                anchor,
                rank,
                scope,
            } => {
                let route_rules = rules.route_rules(&active.owner, anchor, qualifiers);
                let route =
                    ResidualRouteState::new(&route_rules, cursor, &mut active.facts.completion)?;
                active.route = Some(ActiveSourceRoute {
                    reached: None,
                    member_position: None,
                    route,
                    anchor,
                    rank,
                    scope,
                });
            }
            PlacementStart::Member(member) => active.facts.members.extend(rules.member_bridges(
                &active.owner,
                member,
                &active.facts.completion,
            )?),
            PlacementStart::MemberRequest {
                position,
                cursor,
                request,
                anchor,
                rank,
                scope,
            } => {
                assert!(
                    match position {
                        MemberRoutePosition::Segment =>
                            cursor.consumed_prefix_segments < qualifiers.len(),
                        MemberRoutePosition::Terminal =>
                            cursor.consumed_prefix_segments == qualifiers.len(),
                    },
                    "a member start names an actual source lookup position"
                );
                let route = ResidualRouteState {
                    frontier: Vec::new().into_iter(),
                    next: Vec::new(),
                    reached: Vec::new(),
                    seen: HashSet::default(),
                    awaiting: Some(cursor),
                };
                active.route = Some(ActiveSourceRoute {
                    reached: (position == MemberRoutePosition::Terminal)
                        .then(|| Vec::new().into_iter()),
                    member_position: Some(position),
                    route,
                    anchor,
                    rank,
                    scope,
                });
                return Ok(Read::ready(Some(request)));
            }
        }
    }
}

/// Read and project the selected owner's rows without another owner walk.
fn read_member_targets<H: HalfRules>(
    rules: &H,
    placement: &H::Placement,
    context: &MemberRouteContext<'_, H::Rank>,
    owner: SemanticId,
    session: &ResolutionSession,
    cancellation: &CancellationToken,
) -> Result<Read<Vec<SelectedMemberRouteTarget>>> {
    if cancellation.is_cancelled() {
        return Ok(Read::Cancelled(cancelled_completion()));
    }
    let (rows, mut completion) = match rules.member_rows(placement, context, owner)? {
        Read::Ready { value, completion } => (value, completion),
        Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
        Read::Unavailable { reason, completion } => {
            return Ok(Read::Unavailable { reason, completion });
        }
    };
    let mut targets = Vec::new();
    for row in rows {
        if !closer_step(session, cancellation, CloserWork::CandidateClassification) {
            return Ok(Read::Cancelled(completion.combine(&cancelled_completion())));
        }
        match rules.member_target(placement, context, &row)? {
            Read::Ready {
                value,
                completion: read,
            } => {
                completion = completion.combine(&read);
                targets.extend(value);
            }
            Read::Cancelled(read) => return Ok(Read::Cancelled(completion.combine(&read))),
            Read::Unavailable {
                reason,
                completion: read,
            } => {
                return Ok(Read::Unavailable {
                    reason,
                    completion: completion.combine(&read),
                });
            }
        }
    }
    Ok(Read::Ready {
        value: targets,
        completion,
    })
}

fn retain_source_member_targets<R: DemandRules>(
    shared: &SharedDemand<'_, '_, '_, R>,
    proven: &mut Vec<(SelectedMemberTarget, ProofId, BridgeMaterial)>,
    route: &mut ResidualRouteState<ClosureTag>,
    cursor: &WalkCursor<ClosureTag>,
    position: MemberRoutePosition,
    targets: Vec<SelectedMemberRouteTarget>,
    accum: &mut SourceAccumulator,
) {
    for target in targets {
        let consumed = cursor.consumed_prefix_segments + 1;
        if position == MemberRoutePosition::Terminal {
            proven.push((target.target, cursor.tag.2, target.material));
        } else {
            let member = &target.target;
            let authority = TargetAuthority::Member {
                fragment: member.fragment,
                token: member.token,
                demand: member.lookup.semantic(&shared.ready.shared_names()),
                definition: member.definition,
            };
            let proof = accum.proofs.push(
                EvidenceOwner::Candidate(cursor.tag.0, authority),
                member.completion.clone(),
                Box::new([cursor.tag.2]),
            );
            route.retain_next(WalkCursor {
                location: target.location,
                consumed_prefix_segments: consumed,
                namespace: target.namespace,
                tag: (cursor.tag.0, cursor.tag.1, proof),
                ..(*cursor).clone()
            });
        }
    }
}

enum SourceMemberReply<'a> {
    Members(&'a DemandMemberSelection),
    Reference {
        key: DemandReferenceKey,
        answer: &'a FactResolutionAnswer,
    },
}

#[allow(clippy::too_many_arguments)]
fn resume_access_members<R: DemandRules>(
    shared: &SharedDemand<'_, '_, '_, R>,
    rules: &R::Half<'_>,
    active: &mut SourcePlacementState<R>,
    reply: SourceMemberReply<'_>,
    provenance: crate::analyzer::resolution::HierarchyProvenanceView<'_>,
    source: &SourceHalf,
    accum: &mut SourceAccumulator,
    half_accum: &mut HalfAccumulator,
) -> Result<Read<Option<AccessPrerequisiteRequest>>> {
    let mut state = if let Some(mut state) = active.access.take() {
        match reply {
            SourceMemberReply::Members(reply) => state.rows.resume_members(reply),
            SourceMemberReply::Reference { key, answer } => match state.rows.resume_reference(
                key,
                answer,
                shared.session,
                shared.cancellation,
            )? {
                Read::Ready { .. } => {}
                Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
                Read::Unavailable { reason, completion } => {
                    return Ok(Read::Unavailable { reason, completion });
                }
            },
        }
        state
    } else {
        let SourceMemberReply::Members(reply) = reply else {
            panic!("access starts from an owner selection");
        };
        Box::new(MemberAccessState::new(reply))
    };
    let route = active
        .route
        .as_mut()
        .expect("access has an active member route");
    let cursor = route
        .route
        .awaiting
        .as_ref()
        .expect("access retains the original member cursor");
    let position = route
        .member_position
        .expect("access retains member position");
    let lookup = match position {
        MemberRoutePosition::Segment => &source.route[cursor.consumed_prefix_segments],
        MemberRoutePosition::Terminal => &source.demand,
    };
    let context = MemberRouteContext {
        namespace: lookup.namespace(),
        lookup,
        position,
        cursor,
        rank: route.rank.as_ref(),
        scope: route.scope,
        selection: &state.selection,
        provenance,
    };
    let policy = rules.member_access().expect("access phase is opted in");
    let site = MemberAccessSite {
        session: shared.session,
        selection: &state.selection,
        provenance,
        input_completion: &active.facts.completion,
        reference: source.token,
        lookup: lookup.semantic(&shared.ready.shared_names()),
        step: cursor.consumed_prefix_segments,
        namespace: lookup.namespace(),
    };
    let result = match poll_member_access(
        &mut state.rows,
        &site,
        policy,
        &mut half_accum.providers,
        &mut accum.hook_completion,
        &mut accum.cancellation_evidence,
        shared.cancellation,
        |owner| rules.member_rows(&active.owner, &context, owner),
        |row| rules.member_target(&active.owner, &context, row),
        || rules.provider_observations(),
    )? {
        Read::Ready {
            value: MemberAccessProgress::Awaiting(request),
            completion,
        } => {
            active.access = Some(state);
            return Ok(Read::Ready {
                value: Some(request),
                completion,
            });
        }
        Read::Ready {
            value: MemberAccessProgress::Ready(result),
            ..
        } => result,
        Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
        Read::Unavailable { reason, completion } => {
            return Ok(Read::Unavailable { reason, completion });
        }
    };
    active.facts.completion = active.facts.completion.combine(&result.completion);
    accum.hook_completion = accum.hook_completion.combine(&result.completion);
    let cursor = route
        .route
        .awaiting
        .take()
        .expect("commit one access continuation");
    route
        .member_position
        .take()
        .expect("commit member position");
    retain_source_member_targets(
        shared,
        &mut active.proven,
        &mut route.route,
        &cursor,
        position,
        result.targets,
        accum,
    );
    half_accum.member_reads.push(MemberReadObservation {
        access: Some(result.evidence),
        placement: active.facts.tag.1,
        cursor,
        position,
        owners: state.selection.owners.into_boxed_slice(),
        completion: state.selection.completion,
        provenance: state.selection.provenance,
        order: state.selection.order,
    });
    Ok(Read::ready(None))
}

// A reply joins the existing source, route and evidence accumulators in place.
#[allow(clippy::too_many_arguments)]
fn resume_source_members<R: DemandRules>(
    shared: &SharedDemand<'_, '_, '_, R>,
    rules: &R::Half<'_>,
    active: &mut SourcePlacementState<R>,
    selection: SourceMemberReply<'_>,
    provenance: crate::analyzer::resolution::HierarchyProvenanceView<'_>,
    source: &SourceHalf,
    accum: &mut SourceAccumulator,
    half_accum: &mut HalfAccumulator,
) -> Result<Read<Option<AccessPrerequisiteRequest>>> {
    if rules.member_access().is_some() {
        return resume_access_members(
            shared, rules, active, selection, provenance, source, accum, half_accum,
        );
    }
    let SourceMemberReply::Members(selection) = selection else {
        panic!("reference replies require member access rules");
    };
    let route = active
        .route
        .as_mut()
        .expect("a member reply has a suspended source route");
    let cursor = route
        .route
        .awaiting
        .take()
        .expect("consume a member continuation exactly once");
    let position = route
        .member_position
        .take()
        .expect("the consumed reply has an exact lookup position");
    let lookup = match position {
        MemberRoutePosition::Segment => &source.route[cursor.consumed_prefix_segments],
        MemberRoutePosition::Terminal => &source.demand,
    };
    if selection.completion != ResolutionCompletion::Complete {
        active.facts.completion = active.facts.completion.combine(&selection.completion);
        accum.hook_completion = accum.hook_completion.combine(&selection.completion);
    }
    // Applicability, projection and retention loops stay here. Hooks read one
    // owner's rows and decide one row; they cannot walk owners or hierarchy.
    let context = MemberRouteContext {
        namespace: lookup.namespace(),
        lookup,
        position,
        cursor: &cursor,
        rank: route.rank.as_ref(),
        scope: route.scope,
        selection,
        provenance,
    };
    let mut observed_owners = Vec::with_capacity(selection.owners.len());
    for &owner in &selection.owners {
        observed_owners.push(owner);
        let targets = match read_member_targets(
            rules,
            &active.owner,
            &context,
            owner,
            shared.session,
            shared.cancellation,
        )? {
            Read::Ready { value, completion } => {
                active.facts.completion = active.facts.completion.combine(&completion);
                accum.hook_completion = accum.hook_completion.combine(&completion);
                value
            }
            Read::Cancelled(completion) => {
                return Ok(Read::Cancelled(accum.hook_completion.combine(&completion)));
            }
            Read::Unavailable { reason, completion } => {
                return Ok(Read::Unavailable {
                    reason,
                    completion: accum.hook_completion.combine(&completion),
                });
            }
        };
        retain_source_member_targets(
            shared,
            &mut active.proven,
            &mut route.route,
            &cursor,
            position,
            targets,
            accum,
        );
    }
    half_accum.member_reads.push(MemberReadObservation {
        access: None,
        placement: active.facts.tag.1,
        cursor,
        position,
        owners: observed_owners.into_boxed_slice(),
        completion: selection.completion.clone(),
        provenance: selection.provenance,
        order: selection.order,
    });
    Ok(Read::ready(None))
}

#[track_caller]
fn assert_half_hook_completion(completion: &ResolutionCompletion) {
    assert!(
        !completion.contains_reason(ResolutionIncompleteReason::Cancelled),
        "a half hook returned Ready with operation cancellation; cancellation must be Read::Cancelled"
    );
}

#[allow(clippy::too_many_arguments)]
fn finish_source_placement<'a, R: DemandRules + 'a>(
    shared: &SharedDemand<'_, '_, '_, R>,
    plan: &RootFrame,
    half: &SelectedRootPathHalf,
    half_id: HalfId,
    source: &SourceHalf,
    rules: &mut R::Half<'a>,
    active: &mut SourcePlacementState<R>,
    accum: &mut SourceAccumulator,
    half_accum: &mut HalfAccumulator,
) -> Result<Read<()>> {
    let owner = &active.owner;
    let facts = &mut active.facts;
    let placement = facts.tag.1;
    let SourceAccumulator {
        hook_completion,
        unconditional,
        proofs,
        ..
    } = accum;
    let HalfAccumulator {
        observation,
        authorities,
        blockers,
        alternatives,
        member_bridges,
        placement_observations,
        ..
    } = half_accum;
    if let Some((reference, entry)) = rules.selected_universe(owner) {
        let source_key = SourceDemandKey {
            fragment: source.identity.fragment(),
            demand: source.demand.semantic(&shared.ready.shared_names()),
            token: source.token,
        };
        let owner = DemandRelationKey::caller(plan.endpoint.clone());
        let mut arena = shared.arena.borrow_mut();
        arena
            .selected_universe
            .entry(reference)
            .and_modify(|(previous_owner, previous_source, previous)| {
                if *previous_owner != owner {
                    *previous_owner = owner.clone();
                    *previous_source = source_key;
                    *previous = entry;
                } else if *previous != entry || *previous_source != source_key {
                    *previous = None;
                }
            })
            .or_insert((owner, source_key, entry));
    }
    rules.observe_targets(owner, facts)?;
    if let Some(canonical) = active.canonical.take() {
        facts.targets = canonical;
    }
    rules.select_targets(&mut facts.targets)?;
    observation.route_reached_a_target |= !facts.targets.is_empty();
    let before = authorities.len();
    observation.route_reached_a_target |= !active.proven.is_empty();
    for (member, parent, material) in active.proven.drain(..) {
        if !retain_proven_target(
            shared,
            half,
            source,
            half_id,
            &member,
            Box::new([parent]),
            proofs,
            authorities,
            alternatives,
            member_bridges,
            || Ok(material),
        )? {
            return Ok(Read::Cancelled(
                hook_completion.combine(&cancelled_completion()),
            ));
        }
    }
    let reached_start = observation.reached.len();
    for target in std::mem::take(&mut facts.targets) {
        observation.reached.push(rules.target_location(&target));
        let (proven, completion) = match rules.proven_targets(owner, &target, &facts.completion)? {
            Read::Ready { value, completion } => {
                *hook_completion = hook_completion.combine(&completion);
                (value, completion)
            }
            Read::Unavailable { reason, completion } => {
                return Ok(Read::Unavailable {
                    reason,
                    completion: hook_completion.combine(&completion),
                });
            }
            Read::Cancelled(completion) => {
                return Ok(Read::Cancelled(hook_completion.combine(&completion)));
            }
        };
        assert_half_hook_completion(&completion);
        observation.completion = observation.completion.combine(&completion);
        for ProvenTarget {
            target: member,
            material,
        } in proven
        {
            let placement_proof = proofs.push(
                EvidenceOwner::Placement(half_id, placement),
                facts.completion.clone(),
                Box::new([]),
            );
            if !retain_proven_target(
                shared,
                half,
                source,
                half_id,
                &member,
                Box::new([placement_proof]),
                proofs,
                authorities,
                alternatives,
                member_bridges,
                || Ok(material),
            )? {
                return Ok(Read::Cancelled(
                    hook_completion.combine(&cancelled_completion()),
                ));
            }
        }
        let Some(ExportHydration {
            exports,
            blockers: blocked,
            unstaged,
            coverage,
        }) = rules.exports(owner, target.clone(), &facts.completion)?
        else {
            return Ok(Read::Cancelled(
                hook_completion.combine(&cancelled_completion()),
            ));
        };
        *unconditional = unconditional.combine(&coverage.unconditional);
        proofs.push(
            EvidenceOwner::Inventory(half_id),
            coverage.unconditional,
            Box::new([]),
        );
        for (definition, branch) in coverage.branches {
            if !closer_step(
                shared.session,
                shared.cancellation,
                CloserWork::CoverageBranch,
            ) {
                return Ok(Read::Cancelled(
                    hook_completion.combine(&cancelled_completion()),
                ));
            }
            assert_half_hook_completion(&branch);
            observation.completion = observation.completion.combine(&branch);
            proofs.push(
                EvidenceOwner::ExportBranch(half_id, placement, definition),
                branch,
                Box::new([]),
            );
        }
        for (half, lookup, completion) in blocked {
            if !closer_step(
                shared.session,
                shared.cancellation,
                CloserWork::BlockedExport,
            ) {
                return Ok(Read::Cancelled(
                    hook_completion.combine(&cancelled_completion()),
                ));
            }
            retain_export_proof(blockers, half, lookup, completion);
        }
        assert_half_hook_completion(&unstaged);
        observation.completion = observation.completion.combine(&unstaged);
        if exports.is_empty() {
            let completion = rules.empty_target(owner, &target)?;
            assert_half_hook_completion(&completion);
            observation.completion = observation
                .completion
                .combine(&completion)
                .combine(&unstaged);
        }
        for (export, target_demand, evidence) in exports {
            if !closer_step(shared.session, shared.cancellation, CloserWork::ExportProof) {
                return Ok(Read::Cancelled(
                    hook_completion.combine(&cancelled_completion()),
                ));
            }
            let SelectedRootPathHalf::Export {
                identity,
                token,
                demand,
                definition,
                incomplete_reasons,
            } = &export
            else {
                unreachable!()
            };
            let authority = TargetAuthority::Export(ExportAuthority {
                fragment: identity.fragment(),
                token: *token,
                demand: *demand,
                definition: *definition,
            });
            let local = if incomplete_reasons.is_empty() {
                evidence.clone()
            } else {
                evidence.combine(&ResolutionCompletion::incomplete(
                    incomplete_reasons.iter().copied(),
                ))
            };
            let placement_proof = proofs.push(
                EvidenceOwner::Placement(half_id, placement),
                facts.completion.clone(),
                Box::new([]),
            );
            let proof = proofs.push(
                EvidenceOwner::Candidate(half_id, authority),
                local,
                Box::new([placement_proof]),
            );
            alternatives.entry(authority).or_default().push(proof);
            retain_export_proof(authorities, export, target_demand, evidence);
        }
    }
    observation.answered_placements.push(placement);
    placement_observations.push(PlacementObservation {
        placement,
        completion: facts.completion.clone(),
        reached: observation.reached[reached_start..]
            .to_vec()
            .into_boxed_slice(),
    });
    if authorities.len() == before {
        rules.empty_placement(
            owner,
            facts,
            observation.reached.len() > reached_start,
            observation,
        )?;
    }
    member_bridges.append(&mut facts.members);

    Ok(Read::ready(()))
}

#[allow(clippy::too_many_arguments)]
fn finish_source_half<'a, R: DemandRules + 'a>(
    shared: &SharedDemand<'_, '_, '_, R>,
    plan: &RootFrame,
    half: &SelectedRootPathHalf,
    half_id: HalfId,
    source: &SourceHalf,
    rules: &mut R::Half<'a>,
    accum: &mut SourceAccumulator,
    mut half_accum: HalfAccumulator,
) -> Result<Read<()>> {
    half_accum
        .positioned_alternatives
        .extend(rules.take_positioned_alternatives());
    let SourceAccumulator {
        positioned_absence_closed,
        query_scope,
        endpoint_completion: _,
        descriptors,
        associations,
        half_facts,
        candidates,
        proofs,
        hook_completion,
        ..
    } = accum;
    let HalfAccumulator {
        providers,
        member_reads,
        mut observation,
        placement_observations,
        mut alternatives,
        positioned_alternatives,
        blockers,
        authorities,
        mut member_bridges,
        prefix_has_targets,
        descriptor_start,
        route_proof,
    } = half_accum;
    let Some(export_bridges) = export_bridges(
        shared.session,
        shared.cancellation,
        shared.ready,
        rules.language(),
        &shared.rules,
        plan,
        half,
        &source.route,
        &source.demand,
        &authorities,
    )?
    else {
        return Ok(Read::Cancelled(
            hook_completion.combine(&cancelled_completion()),
        ));
    };
    let keeps_terminal = route_keeps_complete_terminal(
        Some(HalfTerminalEvidence {
            authorities: &authorities,
            member_bridges: &member_bridges,
            export_bridges: &export_bridges,
            alternatives: &positioned_alternatives,
            terminal_index: source.route.len(),
            terminal: &source.demand,
        }),
        None,
        None,
    );
    let terminal_support = positioned_alternatives.iter().filter(|alternative| {
        alternative.position.consumed_prefix_segments == source.route.len()
            && alternative.position.namespace == source.demand.namespace()
            && alternative.position.name == source.demand.spelling()
    });
    let mut terminal_proof =
        crate::analyzer::resolution::fact_resolution::demand_scheduler::TerminalProof {
            support: keeps_terminal,
            ..Default::default()
        };
    let mut selected_external_owners = BTreeSet::new();
    for alternative in terminal_support {
        if keeps_terminal
            && let PositionedRouteOutcome::Supported(PositiveRouteSupport::ExternalOwner {
                complete: true,
                certificate: Some(certificate),
                ..
            }) = &alternative.outcome
        {
            selected_external_owners.insert(certificate.clone());
        }
        match &alternative.outcome {
            PositionedRouteOutcome::Supported(PositiveRouteSupport::Intrinsic)
            | PositionedRouteOutcome::Supported(PositiveRouteSupport::ExternalOwner {
                complete: true,
                authority: OwnerAuthority::LanguageRoot,
                ..
            }) => terminal_proof.language = true,
            _ => {}
        }
    }
    descriptors.extend(export_bridges);
    let published_member_bridge = !member_bridges.is_empty();
    descriptors.append(&mut member_bridges);
    let mut positioned_completion = ResolutionCompletion::Complete;
    reduce_positioned_alternatives(
        positioned_alternatives,
        &mut positioned_completion,
        query_scope,
        positioned_absence_closed,
        keeps_terminal,
    );
    if authorities.is_empty() && !published_member_bridge {
        let Some(boundary) = rules.boundary(&observation)? else {
            return Ok(Read::Cancelled(
                hook_completion.combine(&cancelled_completion()),
            ));
        };
        assert_half_hook_completion(&boundary.completion);
        observation.completion = boundary.completion;
        associations.extend(boundary.associations);
        if observation.completion != ResolutionCompletion::Complete {
            descriptors.push(deadend_bridge(
                source.identity.fragment(),
                rules.language(),
                source.token,
                source.anchor,
                source.anchor_semantic,
                source.prefix,
                &source.route,
                &source.demand,
                observation.completion.clone(),
            ));
        }
    }
    let accepted = authorities.keys().copied().collect();
    let Some((half_candidates, selected_targets)) = close_half_candidates(
        shared.session,
        shared.cancellation,
        shared.base,
        half_id,
        &descriptors[descriptor_start..],
        &authorities,
        &blockers,
        &mut alternatives,
        proofs,
    )?
    else {
        return Ok(Read::Cancelled(
            hook_completion.combine(&cancelled_completion()),
        ));
    };
    query_scope
        .terminal_referents
        .insert(RouteAlternativeOwner::Half(half_id), terminal_proof);
    candidates.extend(half_candidates);
    assert!(alternatives.is_empty());
    proofs.proofs[route_proof.0].local = observation.completion.clone();
    let Some(providers) = providers.finish(&mut || {
        !closer_step(
            shared.session,
            shared.cancellation,
            CloserWork::CompletionPacking,
        )
    }) else {
        return Ok(Read::Cancelled(
            hook_completion.combine(&cancelled_completion()),
        ));
    };
    let deferred_member_selection = !member_reads.is_empty();
    half_facts.push(HalfClosureFacts {
        keeps_complete_terminal: keeps_terminal,
        providers,
        member_reads: member_reads.into_boxed_slice(),
        half: half_id,
        answered_placements: observation.answered_placements.into_boxed_slice(),
        reached: observation.reached.into_boxed_slice(),
        placements: placement_observations.into_boxed_slice(),
        accepted,
        completion: observation.completion,
        selected_targets,
        selected_external_owners,
        prefix_has_targets,
        deferred_member_selection,
    });

    Ok(Read::ready(()))
}

fn poll_source_rows<R: DemandRules>(
    shared: &SharedDemand<'_, '_, '_, R>,
    plan: &RootFrame,
    inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    state: &mut SourceCloseState<R>,
    selection: Option<SourceMemberReply<'_>>,
    provenance: Option<crate::analyzer::resolution::HierarchyProvenanceView<'_>>,

    reads: &dyn PollDemandReads,
) -> Result<Read<SourceRowsProgress<R::PreparationKey>>> {
    let lexical = shared.ready.lexical_source();
    if state.scopes.is_none() {
        let Some(scopes) = lexical.node_scope_ordinals(
            plan.halves
                .iter()
                .filter_map(|half| match half {
                    SelectedRootPathHalf::Import {
                        source_scope_head, ..
                    }
                    | SelectedRootPathHalf::Reference {
                        source_scope_head, ..
                    } => Some(*source_scope_head),
                    SelectedRootPathHalf::Export { .. } => None,
                })
                .chain(plan.halves.iter().filter_map(|half| match half {
                    SelectedRootPathHalf::Reference {
                        lexical_scope_head: Some(head),
                        ..
                    } => Some(*head),
                    _ => None,
                })),
            shared.cancellation,
        )?
        else {
            return Ok(Read::Cancelled(
                state.accum.hook_completion.combine(&cancelled_completion()),
            ));
        };
        state.scopes = Some(scopes);
    }
    let mut selection = selection;
    while state.half_index < plan.halves.len() {
        let half_id = HalfId(state.half_index);
        let half = &plan.halves[state.half_index];
        let mut current = if let Some(current) = state.half.take() {
            current
        } else {
            let route_proof = state.accum.proofs.push(
                EvidenceOwner::Source(half_id),
                ResolutionCompletion::Complete,
                Box::new([]),
            );
            let Some(source) = decode_source_half(shared, half)? else {
                return Ok(Read::Cancelled(
                    state.accum.hook_completion.combine(&cancelled_completion()),
                ));
            };
            SourceHalfState {
                source,
                initialized: false,
                placements: Vec::new().into_iter().enumerate(),
                active: None,
                accum: HalfAccumulator {
                    providers: Default::default(),
                    member_reads: Vec::new(),
                    observation: HalfObservation {
                        completion: ResolutionCompletion::Complete,
                        answered_placements: Vec::new(),
                        reached: Vec::new(),
                        route_reached_a_target: false,
                    },
                    placement_observations: Vec::new(),
                    alternatives: HashMap::default(),
                    positioned_alternatives: Vec::new(),
                    blockers: TargetProofGroups::default(),
                    authorities: TargetProofGroups::default(),
                    member_bridges: Vec::new(),
                    prefix_has_targets: false,
                    descriptor_start: state.accum.descriptors.len(),
                    route_proof,
                },
            }
        };
        let mut rules = match shared.rules.half_rows(
            &current.source,
            plan,
            state
                .scopes
                .as_ref()
                .expect("source scopes are initialized"),
            &lexical,
            inputs,
            reads,
        )? {
            HalfRowsOutcome::Rows(rules) => rules,
            HalfRowsOutcome::Stopped => {
                return Ok(Read::Cancelled(
                    state.accum.hook_completion.combine(&cancelled_completion()),
                ));
            }
        };
        if !current.initialized {
            let completion = rules.initial_completion();
            assert_half_hook_completion(&completion);
            current.accum.observation.completion = completion;
            current.accum.prefix_has_targets = rules.prefix_has_targets();
            current.placements = rules.placements().into_iter().enumerate();
            current.initialized = true;
        }
        loop {
            let mut active = if let Some(active) = current.active.take() {
                active
            } else {
                let Some((index, owner)) = current.placements.next() else {
                    break;
                };
                let Some(facts) = rules.placement(
                    &owner,
                    (half_id, PlacementId(index), current.accum.route_proof),
                ) else {
                    continue;
                };
                SourcePlacementState {
                    owner,
                    facts,
                    phase: PlacementPhase::Root,
                    starts: std::collections::VecDeque::new(),
                    route: None,
                    canonical: None,
                    proven: Vec::new(),
                    access: None,
                    lexical: None,
                }
            };
            if let Some(reply) = selection.take() {
                let view =
                    provenance.expect("member projection has its request-local evidence view");
                if let Some(lexical) = &mut active.lexical {
                    let pending = lexical
                        .pending
                        .as_mut()
                        .expect("lexical reply has an outstanding tier");
                    let SourceMemberReply::Members(reply) = reply else {
                        panic!("lexical inheritance requests members");
                    };
                    let lookup = &lexical
                        .request
                        .as_ref()
                        .expect("lexical member request retains its lookup")
                        .lookup;
                    let mut tiers = Vec::new();
                    // Selection carries operation-owned hierarchy reasons. Keep
                    // those in query evidence rather than published source rows.
                    let mut completion = ResolutionCompletion::Complete;
                    for &owner in &reply.owners {
                        if shared.cancellation.is_cancelled() {
                            return Ok(Read::Cancelled(
                                completion.combine(&cancelled_completion()),
                            ));
                        }
                        match rules.lexical_member_reply(
                            &active.owner,
                            pending.scope,
                            pending.depth,
                            lookup,
                            owner,
                            view,
                        )? {
                            Read::Ready {
                                value,
                                completion: read,
                            } => {
                                completion = completion.combine(&read);
                                tiers.extend(value);
                            }
                            Read::Cancelled(read) => {
                                return Ok(Read::Cancelled(completion.combine(&read)));
                            }
                            Read::Unavailable {
                                reason,
                                completion: read,
                            } => {
                                return Ok(Read::Unavailable {
                                    reason,
                                    completion: completion.combine(&read),
                                });
                            }
                        }
                    }
                    let selection_completion = reply.completion.combine(&completion);
                    state.accum.hook_completion =
                        state.accum.hook_completion.combine(&selection_completion);
                    let published_completion =
                        context_publishable_qualifier_completion(&reply.completion)
                            .combine(&completion);
                    active.facts.completion =
                        active.facts.completion.combine(&published_completion);
                    let attached = pending
                        .tiers
                        .first_mut()
                        .expect("a lexical request has its own ranked tier");
                    attached.ranked.tier.coverage =
                        attached.ranked.tier.coverage.combine(&published_completion);
                    // An open inherited simple-name tier cannot exclude outer
                    // lexical candidates. Its full evidence remains above.
                    if selection_completion != ResolutionCompletion::Complete {
                        for tier in &mut tiers {
                            tier.ranked.tier.independent = true;
                        }
                    }
                    assert!(
                        pending.reply.replace(tiers).is_none(),
                        "one lexical reply is consumed once"
                    );
                    current.accum.member_reads.push(MemberReadObservation {
                        access: None,
                        placement: active.facts.tag.1,
                        cursor: WalkCursor {
                            tag: active.facts.tag,
                            location: RouteLocation::Owner {
                                definition: pending.owner,
                                scope: None,
                            },
                            consumed_prefix_segments: 0,
                            start_step: 0,
                            namespace: lookup.namespace(),
                        },
                        position: if current.source.route.is_empty() {
                            MemberRoutePosition::Terminal
                        } else {
                            MemberRoutePosition::Segment
                        },
                        owners: reply.owners.clone().into_boxed_slice(),
                        completion: selection_completion,
                        provenance: reply.provenance,
                        order: reply.order,
                    });
                } else {
                    match resume_source_members(
                        shared,
                        &rules,
                        &mut active,
                        reply,
                        view,
                        &current.source,
                        &mut state.accum,
                        &mut current.accum,
                    )? {
                        Read::Ready {
                            value: Some(request),
                            completion,
                        } => {
                            current.active = Some(active);
                            drop(rules);
                            state.half = Some(current);
                            return Ok(Read::Ready {
                                value: SourceRowsProgress::Break(request),
                                completion,
                            });
                        }
                        Read::Ready { value: None, .. } => {}
                        Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
                        Read::Unavailable { reason, completion } => {
                            return Ok(Read::Unavailable { reason, completion });
                        }
                    }
                }
            }
            loop {
                match drain_source_providers(shared, &rules, &mut state.accum, &mut current.accum)?
                {
                    Read::Ready { .. } => {}
                    Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
                    Read::Unavailable { reason, completion } => {
                        return Ok(Read::Unavailable { reason, completion });
                    }
                }
                match poll_source_starts(
                    &rules,
                    &mut active,
                    &current.source.walk_route,
                    &current.source.demand,
                    shared.cancellation,
                )? {
                    Read::Ready {
                        value: Some(request),
                        ..
                    } => {
                        let completion = state
                            .accum
                            .hook_completion
                            .combine(&state.accum.cancellation_evidence)
                            .combine(&state.accum.unconditional)
                            .combine(&current.accum.observation.completion)
                            .combine(&active.facts.completion);
                        current.active = Some(active);
                        drop(rules);
                        state.half = Some(current);
                        return Ok(Read::Ready {
                            value: SourceRowsProgress::Break(AccessPrerequisiteRequest::Members(
                                request,
                            )),
                            completion,
                        });
                    }
                    Read::Ready { value: None, .. } => {}
                    Read::Cancelled(completion) => {
                        return Ok(Read::Cancelled(
                            state.accum.hook_completion.combine(&completion),
                        ));
                    }
                    Read::Unavailable { reason, completion } => {
                        return Ok(Read::Unavailable {
                            reason,
                            completion: state.accum.hook_completion.combine(&completion),
                        });
                    }
                }
                match active.phase {
                    PlacementPhase::Root => {
                        let targets = match rules.source_import_targets(&active.owner)? {
                            Read::Ready { value, completion } => {
                                state.accum.hook_completion =
                                    state.accum.hook_completion.combine(&completion);
                                active.facts.completion =
                                    active.facts.completion.combine(&completion);
                                value
                            }
                            Read::Cancelled(completion) => {
                                return Ok(Read::Cancelled(
                                    state.accum.hook_completion.combine(&completion),
                                ));
                            }
                            Read::Unavailable { reason, completion } => {
                                return Ok(Read::Unavailable {
                                    reason,
                                    completion: state.accum.hook_completion.combine(&completion),
                                });
                            }
                        };
                        if let Some(targets) = targets {
                            active.facts.targets.extend(targets);
                            active.phase = PlacementPhase::Finish;
                            continue;
                        }
                        active.starts = shared
                            .rules
                            .root_starts(&mut rules, &active.owner, &mut active.facts)?
                            .into();
                        active.phase = PlacementPhase::Prefix;
                    }
                    PlacementPhase::Prefix => {
                        if active.lexical.is_none() {
                            active.lexical = rules
                                .prefix_selection(&active.owner, &mut active.facts)?
                                .map(|selection| Box::new(StartSelectionState::new(selection)));
                        }
                        if active.lexical.is_some() {
                            let selected = close_start_selection(
                                &rules,
                                &active.owner,
                                &mut active.facts,
                                &mut active.lexical,
                                shared.cancellation,
                            )?;
                            let selected = match selected {
                                Read::Ready {
                                    value: StartSelectionProgress::Members(request),
                                    completion,
                                } => {
                                    current.active = Some(active);
                                    drop(rules);
                                    state.half = Some(current);
                                    return Ok(Read::Ready {
                                        value: SourceRowsProgress::Break(
                                            AccessPrerequisiteRequest::Members(request),
                                        ),
                                        completion,
                                    });
                                }
                                Read::Ready {
                                    value: StartSelectionProgress::Ready(value),
                                    completion,
                                } => {
                                    state.accum.hook_completion =
                                        state.accum.hook_completion.combine(&completion);
                                    value
                                }
                                Read::Cancelled(completion) => {
                                    return Ok(Read::Cancelled(
                                        state.accum.hook_completion.combine(&completion),
                                    ));
                                }
                                Read::Unavailable { reason, completion } => {
                                    return Ok(Read::Unavailable {
                                        reason,
                                        completion: state
                                            .accum
                                            .hook_completion
                                            .combine(&completion),
                                    });
                                }
                            };
                            active.starts = rules
                                .prefix_starts(&active.owner, selected, &mut active.facts)?
                                .into();
                        }
                        active.phase = PlacementPhase::Import;
                    }
                    PlacementPhase::Import => {
                        match rules.import_targets(&active.owner, &mut active.facts)? {
                            Some(true) => {}
                            Some(false) => break,
                            None => {
                                return Ok(Read::Cancelled(
                                    state.accum.hook_completion.combine(&cancelled_completion()),
                                ));
                            }
                        }
                        active.canonical =
                            rules.canonical_targets(&active.owner, &mut active.facts)?;
                        active.phase = PlacementPhase::Module;
                    }
                    PlacementPhase::Module => {
                        active.starts = rules.module_starts(&active.owner, &active.facts).into();
                        active.phase = PlacementPhase::Lexical;
                    }
                    PlacementPhase::Lexical => {
                        if active.lexical.is_none() {
                            active.lexical = rules
                                .lexical_selection(&active.owner, &mut active.facts)?
                                .map(|selection| Box::new(StartSelectionState::new(selection)));
                            // Selection inputs can stop on cancellation, such as
                            // a module initialization walk; report it here.
                            if shared.cancellation.is_cancelled() {
                                return Ok(Read::Cancelled(
                                    state.accum.hook_completion.combine(&cancelled_completion()),
                                ));
                            }
                        }
                        if active.lexical.is_some() {
                            let selected = close_start_selection(
                                &rules,
                                &active.owner,
                                &mut active.facts,
                                &mut active.lexical,
                                shared.cancellation,
                            )?;
                            let selected = match selected {
                                Read::Ready {
                                    value: StartSelectionProgress::Members(request),
                                    completion,
                                } => {
                                    current.active = Some(active);
                                    drop(rules);
                                    state.half = Some(current);
                                    return Ok(Read::Ready {
                                        value: SourceRowsProgress::Break(
                                            AccessPrerequisiteRequest::Members(request),
                                        ),
                                        completion,
                                    });
                                }
                                Read::Ready {
                                    value: StartSelectionProgress::Ready(value),
                                    completion,
                                } => {
                                    state.accum.hook_completion =
                                        state.accum.hook_completion.combine(&completion);
                                    value
                                }
                                Read::Cancelled(completion) => {
                                    return Ok(Read::Cancelled(
                                        state.accum.hook_completion.combine(&completion),
                                    ));
                                }
                                Read::Unavailable { reason, completion } => {
                                    return Ok(Read::Unavailable {
                                        reason,
                                        completion: state
                                            .accum
                                            .hook_completion
                                            .combine(&completion),
                                    });
                                }
                            };
                            active.starts = rules.lexical_starts(selected, &active.facts).into();
                        }
                        active.phase = PlacementPhase::Finish;
                    }
                    PlacementPhase::Finish => {
                        match finish_source_placement(
                            shared,
                            plan,
                            half,
                            half_id,
                            &current.source,
                            &mut rules,
                            &mut active,
                            &mut state.accum,
                            &mut current.accum,
                        )? {
                            Read::Ready { .. } => {}
                            Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
                            Read::Unavailable { reason, completion } => {
                                return Ok(Read::Unavailable { reason, completion });
                            }
                        }
                        break;
                    }
                }
            }
        }
        match drain_source_providers(shared, &rules, &mut state.accum, &mut current.accum)? {
            Read::Ready { .. } => {}
            Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
            Read::Unavailable { reason, completion } => {
                return Ok(Read::Unavailable { reason, completion });
            }
        }
        match finish_source_half(
            shared,
            plan,
            half,
            half_id,
            &current.source,
            &mut rules,
            &mut state.accum,
            current.accum,
        )? {
            Read::Ready { .. } => {}
            Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
            Read::Unavailable { reason, completion } => {
                return Ok(Read::Unavailable { reason, completion });
            }
        }
        if let Some(completion) =
            rules.source_endpoint_completion(&current.source, &plan.endpoint, shared.ready)
        {
            state.accum.endpoint_completion = Some(match state.accum.endpoint_completion.take() {
                Some(previous) => previous.combine(&completion),
                None => completion,
            });
        }
        state.half_index += 1;
    }
    let SourceAccumulator {
        positioned_absence_closed,
        query_scope,
        endpoint_completion,
        descriptors,
        associations,
        half_facts,
        candidates,
        proofs,
        unconditional,
        hook_completion,
        cancellation_evidence: _,
    } = std::mem::take(&mut state.accum);
    Ok(Read::Ready {
        value: SourceRowsProgress::Continue(RouteClosure {
            positioned_absence_closed,
            query_scope,
            endpoint_completion,
            disposition: RouteDisposition::Publish,
            preparation: None,
            bridges: descriptors,
            associations,
            halves: half_facts,
            candidates,
            evidence: proofs,
            completion: unconditional,
        }),
        completion: hook_completion,
    })
}

// Yield a scheduler request without boxing the synchronous Rust/Go closure.
type SourceRowsProgress<K> = std::ops::ControlFlow<AccessPrerequisiteRequest, RouteClosure<K>>;

pub(super) fn close_provider_rows<R: DemandRules>(
    shared: &mut SharedDemand<'_, '_, '_, R>,
    frame: &RootFrame,
    inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    preparation: ProviderPreparation<R::PreparationKey>,
) -> Result<Option<RouteClosure<R::PreparationKey>>> {
    let mut route = RouteClosure {
        positioned_absence_closed: true,
        query_scope: ClosedQueryScope::default(),
        endpoint_completion: None,
        disposition: RouteDisposition::Publish,
        preparation: None,
        halves: Vec::new(),
        candidates: Vec::new(),
        evidence: ProofFacts::default(),
        completion: ResolutionCompletion::Complete,
        bridges: Vec::new(),
        associations: Vec::new(),
    };
    let mount = match preparation {
        ProviderPreparation::Prepared {
            key,
            completion,
            endpoint_completion,
        } => {
            assert!(frame.halves.is_empty());
            route.preparation = Some(key);
            route.completion = completion;
            route.endpoint_completion = endpoint_completion;
            return Ok(Some(route));
        }
        ProviderPreparation::RetainBase {
            completion,
            endpoint_completion,
        } => {
            route.disposition = RouteDisposition::RetainBase;
            route.completion = completion;
            route.endpoint_completion = endpoint_completion;
            return Ok(Some(route));
        }
        ProviderPreparation::Unavailable(completion) => {
            route.disposition = RouteDisposition::ClosedIncomplete;
            route.completion = completion;
            return Ok(Some(route));
        }
        ProviderPreparation::Rows { mount } => mount,
    };
    let entries: Vec<_> = inputs
        .iter()
        .map(|(key, answer)| PrefixAnswer { key: *key, answer })
        .collect();
    let answers = PrefixAnswers { entries: &entries };
    for (index, half) in frame.halves.iter().enumerate() {
        let half_id = HalfId(index);
        let ProviderRows {
            endpoint_completion,
            language,
            exports,
            recipe,
            binding,
            context_completion,
            witness,
            completion,
        } = match shared
            .rules
            .provider_rows(frame, half_id, mount, &answers)?
        {
            Read::Ready { value, .. } => value,
            Read::Cancelled(_) => return Ok(None),
            Read::Unavailable { completion, .. } => {
                route.disposition = RouteDisposition::ClosedIncomplete;
                route.completion = completion;
                return Ok(Some(route));
            }
        };
        if let Some(completion) = endpoint_completion {
            route.endpoint_completion = Some(match route.endpoint_completion.take() {
                Some(previous) => previous.combine(&completion),
                None => completion,
            });
        }
        let mut placement_observations = R::PlacementObservations::default();
        let mut authorities = TargetProofGroups::default();
        let mut alternatives = HashMap::<_, Vec<_>>::default();
        for (placement, export) in exports.into_iter().enumerate() {
            placement_observations.record(PlacementId(placement), &completion, &[]);
            let proof = route.evidence.push(
                EvidenceOwner::Placement(half_id, PlacementId(placement)),
                completion.clone(),
                Box::new([]),
            );
            let SelectedRootPathHalf::Export {
                identity,
                token,
                demand,
                definition,
                ..
            } = &export
            else {
                unreachable!("export-only reader")
            };
            let authority = TargetAuthority::Export(ExportAuthority {
                fragment: identity.fragment(),
                token: *token,
                demand: *demand,
                definition: *definition,
            });
            alternatives.entry(authority).or_default().push(proof);
            retain_export_proof(&mut authorities, export, recipe.clone(), completion.clone());
        }
        let Some(bridges) = export_bridges(
            shared.session,
            shared.cancellation,
            shared.ready,
            language,
            &shared.rules,
            frame,
            half,
            &[],
            &recipe,
            &authorities,
        )?
        else {
            return Ok(None);
        };
        let accepted = authorities.keys().copied().collect();
        let Some((candidates, targets)) = close_half_candidates(
            shared.session,
            shared.cancellation,
            shared.base,
            half_id,
            &bridges,
            &authorities,
            &TargetProofGroups::default(),
            &mut alternatives,
            &mut route.evidence,
        )?
        else {
            return Ok(None);
        };
        route.evidence.push(
            EvidenceOwner::Source(half_id),
            binding.clone(),
            Box::new([]),
        );
        if !bridges.is_empty() {
            let owner = frame
                .context
                .map(EvidenceOwner::Context)
                .unwrap_or(EvidenceOwner::Inventory(half_id));
            let proof = route
                .evidence
                .push(owner.clone(), context_completion, Box::new([]));
            route.evidence.authorities.push(AuthorityProofs {
                owner,
                alternatives: Box::new([proof]),
            });
        }
        route.halves.push(HalfClosureFacts {
            keeps_complete_terminal: false,
            providers: Box::new([]),
            member_reads: Box::new([]),
            placements: placement_observations.finish(),
            completion: completion.clone(),
            selected_targets: targets,
            selected_external_owners: BTreeSet::new(),
            prefix_has_targets: witness,
            deferred_member_selection: false,
            half: half_id,
            answered_placements: Box::new([]),
            reached: Box::new([]),
            accepted,
        });
        route.completion = route.completion.combine(&completion);
        route.candidates.extend(candidates);
        route.bridges.extend(bridges);
    }
    if route.bridges.is_empty() {
        route.disposition = RouteDisposition::RetainBase;
    }
    Ok(Some(route))
}

fn prefix_answers<'a>(
    frame: &'a RootFrame,
    inputs: &[(DemandReferenceKey, &'a FactResolutionAnswer)],
) -> Vec<PrefixAnswer<'a>> {
    inputs
        .iter()
        .map(|(key, answer)| PrefixAnswer { key: *key, answer })
        .chain(frame.resolved_prefixes.iter().map(|resolved| PrefixAnswer {
            key: resolved.operand.key,
            answer: &resolved.answer,
        }))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn retain_proven_target<R: DemandRules>(
    shared: &SharedDemand<'_, '_, '_, R>,
    half: &SelectedRootPathHalf,
    source: &SourceHalf,
    half_id: HalfId,
    member: &SelectedMemberTarget,
    parents: Box<[ProofId]>,
    proofs: &mut ProofFacts,
    authorities: &mut TargetProofGroups,
    alternatives: &mut HashMap<TargetAuthority, Vec<ProofId>>,
    bridges: &mut Vec<SelectedRootBridgeDescriptor>,
    material: impl FnOnce() -> Result<BridgeMaterial>,
) -> Result<bool> {
    if !closer_step(shared.session, shared.cancellation, CloserWork::ExportProof) {
        return Ok(false);
    }
    let authority = TargetAuthority::Member {
        fragment: member.fragment,
        token: member.token,
        demand: member.lookup.semantic(&shared.ready.shared_names()),
        definition: member.definition,
    };
    let proof = proofs.push(
        EvidenceOwner::Candidate(half_id, authority),
        member.completion.clone(),
        parents,
    );
    alternatives.entry(authority).or_default().push(proof);
    match authorities.entry(authority) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert((
                CandidateTarget::Member(member.clone()),
                member.lookup.clone(),
                member.completion.clone(),
            ));
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            let previous = &mut entry.get_mut().2;
            *previous = if *previous == ResolutionCompletion::Complete
                || member.completion == ResolutionCompletion::Complete
            {
                ResolutionCompletion::Complete
            } else {
                previous.combine(&member.completion)
            };
        }
    }
    if !closer_step(shared.session, shared.cancellation, CloserWork::Bridge) {
        return Ok(false);
    }
    let material = material()?;
    bridges.push(proven_member_bridge(
        shared.ready,
        half,
        &source.route,
        &source.demand,
        member,
        &material,
    ));
    Ok(true)
}

fn close_member_rows<R: DemandRules>(
    shared: &mut SharedDemand<'_, '_, '_, R>,
    frame: &RootFrame,
    selection: &DemandMemberSelection,
) -> Result<Read<RouteClosure<R::PreparationKey>>> {
    let (members, completion) = match shared.rules.selected_member_targets(frame, selection)? {
        Read::Ready { value, completion } => (value, completion),
        Read::Unavailable { reason, completion } => {
            return Ok(Read::Unavailable { reason, completion });
        }
        Read::Cancelled(completion) => return Ok(Read::Cancelled(completion)),
    };
    let mut route = RouteClosure {
        positioned_absence_closed: true,
        query_scope: ClosedQueryScope::default(),
        endpoint_completion: None,
        disposition: RouteDisposition::Publish,
        preparation: None,
        halves: Vec::new(),
        candidates: Vec::new(),
        evidence: ProofFacts::default(),
        completion: selection.completion.combine(&completion),
        bridges: Vec::new(),
        associations: Vec::new(),
    };
    for (index, half) in frame.halves.iter().enumerate() {
        let Some(source) = decode_source_half(shared, half)? else {
            return Ok(Read::Cancelled(cancelled_completion()));
        };
        let half_id = HalfId(index);
        let language = shared
            .ready
            .inventory
            .mount_record_for_fragment(source.identity.fragment())?
            .expect("member source is mounted")
            .semantic_language();
        let mut authorities = TargetProofGroups::default();
        let mut alternatives = HashMap::default();
        let mut bridges = Vec::new();
        for member in &members {
            let authority = TargetAuthority::Member {
                fragment: member.fragment,
                token: member.token,
                demand: member.lookup.semantic(&shared.ready.shared_names()),
                definition: member.definition,
            };
            assert!(
                !authorities.contains_key(&authority),
                "one proven member target per authority"
            );
            if !retain_proven_target(
                shared,
                half,
                &source,
                half_id,
                member,
                Box::new([]),
                &mut route.evidence,
                &mut authorities,
                &mut alternatives,
                &mut bridges,
                || {
                    shared
                        .rules
                        .member_bridge_material(frame, half, member, language)
                },
            )? {
                return Ok(Read::Cancelled(cancelled_completion()));
            }
        }
        let accepted = authorities.keys().copied().collect();
        let Some((candidates, targets)) = close_half_candidates(
            shared.session,
            shared.cancellation,
            shared.base,
            half_id,
            &bridges,
            &authorities,
            &TargetProofGroups::default(),
            &mut alternatives,
            &mut route.evidence,
        )?
        else {
            return Ok(Read::Cancelled(cancelled_completion()));
        };
        route.candidates.extend(candidates);
        route.bridges.extend(bridges);
        route.halves.push(HalfClosureFacts {
            keeps_complete_terminal: false,
            providers: Box::new([]),
            member_reads: Box::new([]),
            placements: Box::new([]),
            completion: route.completion.clone(),
            selected_targets: targets,
            selected_external_owners: BTreeSet::new(),
            prefix_has_targets: !selection.owners.is_empty(),
            deferred_member_selection: true,
            half: half_id,
            answered_placements: Box::new([]),
            reached: Box::new([]),
            accepted,
        });
    }
    Ok(Read::ready(route))
}

#[doc(hidden)]
pub struct SourceCloseSlot<R: DemandRules> {
    state: SourceCloseState<R>,
    evidence: ResolutionCompletion,
    outstanding: Option<crate::analyzer::resolution::CloseContinuationId>,
}

#[allow(clippy::too_many_arguments)]
fn poll_suspended_source<R: DemandRules>(
    shared: &mut SharedDemand<'_, '_, '_, R>,
    endpoint: &EndpointSignature,
    plan: &RootFrame,
    inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    slot: &mut Option<SourceCloseSlot<R>>,
    selection: Option<SourceMemberReply<'_>>,
    provenance: Option<crate::analyzer::resolution::HierarchyProvenanceView<'_>>,

    reads: &dyn PollDemandReads,
) -> Result<crate::analyzer::resolution::CloseProgress<LanguageClosure>> {
    use crate::analyzer::resolution::{CloseContinuationId, CloseProgress};
    let retained = slot.as_mut().expect("source polling owns its row state");
    let progress = poll_source_rows(
        shared,
        plan,
        inputs,
        &mut retained.state,
        selection,
        provenance,
        reads,
    )?;
    match progress {
        Read::Ready {
            value: SourceRowsProgress::Break(request),
            completion,
        } => {
            let continuation =
                CloseContinuationId::issue(provenance.expect("a member request has a scheduler"));
            assert!(
                retained.outstanding.replace(continuation).is_none(),
                "one source reply is outstanding"
            );
            let completion = retained.evidence.combine(&completion);
            Ok(match request {
                AccessPrerequisiteRequest::Members(request) => CloseProgress::Members {
                    continuation,
                    request,
                    completion,
                },
                AccessPrerequisiteRequest::Reference(key) => CloseProgress::Reference {
                    continuation,
                    key,
                    completion,
                },
            })
        }
        Read::Ready {
            value: SourceRowsProgress::Continue(rows),
            completion,
        } => {
            let retained = slot
                .take()
                .expect("the completed source cursor is removed once");
            Ok(CloseProgress::Ready(publish_closure(
                shared,
                endpoint,
                plan,
                inputs,
                rows,
                retained.evidence.combine(&completion),
                None,
            )?))
        }
        Read::Cancelled(completion) => {
            let retained = slot.take().expect("a stopped source cursor is invalidated");
            Ok(CloseProgress::Ready(LanguageClosure::cancelled(
                retained.evidence.combine(&completion),
            )))
        }
        Read::Unavailable { completion, .. } => {
            let retained = slot.take().expect("a stopped source cursor is invalidated");
            Ok(CloseProgress::Ready(LanguageClosure::settled(
                retained.evidence.combine(&completion),
            )))
        }
    }
}

#[doc(hidden)]
pub fn close_root<R: DemandRules>(
    shared: &mut SharedDemand<'_, '_, '_, R>,
    endpoint: &EndpointSignature,
    plan: &RootFrame,
    inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    member_completion: &ResolutionCompletion,

    reads: &dyn PollDemandReads,
) -> Result<LanguageClosure> {
    use crate::analyzer::resolution::{CloseProgress, CloseResume};
    let mut slot = None;
    match poll_root(
        shared,
        endpoint,
        plan,
        inputs,
        member_completion,
        &mut slot,
        None,
        CloseResume::Start,
        reads,
    )? {
        CloseProgress::Ready(closure) => Ok(closure),
        CloseProgress::Members { .. } | CloseProgress::Reference { .. } => {
            panic!("suspended source closure requires a scheduler")
        }
        CloseProgress::Cancelled(completion) => Ok(LanguageClosure::cancelled(completion)),
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_root<R: DemandRules>(
    shared: &mut SharedDemand<'_, '_, '_, R>,
    endpoint: &EndpointSignature,
    plan: &RootFrame,
    inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    member_completion: &ResolutionCompletion,
    slot: &mut Option<SourceCloseSlot<R>>,
    provenance: Option<crate::analyzer::resolution::HierarchyProvenanceView<'_>>,
    resume: crate::analyzer::resolution::CloseResume<'_>,

    reads: &dyn PollDemandReads,
) -> Result<crate::analyzer::resolution::CloseProgress<LanguageClosure>> {
    use crate::analyzer::resolution::{CloseProgress, CloseResume};
    if let Some(retained) = slot {
        let (continuation, reply) = match resume {
            CloseResume::Members {
                continuation,
                selection,
            } => (continuation, SourceMemberReply::Members(selection)),
            CloseResume::Reference {
                continuation,
                key,
                answer,
            } => (continuation, SourceMemberReply::Reference { key, answer }),
            CloseResume::Start => panic!("an outstanding source closure requires its exact reply"),
        };
        continuation.assert_current(provenance.expect("a resume has a scheduler evidence view"));
        assert_eq!(
            retained.outstanding.take(),
            Some(continuation),
            "consume the exact outstanding continuation before resuming"
        );
        return poll_suspended_source(
            shared,
            endpoint,
            plan,
            inputs,
            slot,
            Some(reply),
            provenance,
            reads,
        );
    }
    assert!(matches!(resume, CloseResume::Start));
    if let Some(retained) = shared.arena.borrow().registered_endpoint(endpoint) {
        return Ok(CloseProgress::Ready(LanguageClosure {
            outcome: crate::analyzer::resolution::RootClosure::Published(
                retained.completion.clone(),
            ),
            query_scope: retained.query_carrier.clone(),
            discharges: None,
        }));
    }
    let Some(evidence) =
        plan.normalized_prefix_evidence(inputs, &shared.rules, member_completion)?
    else {
        return Ok(CloseProgress::Ready(LanguageClosure::cancelled(
            plan.prefix_evidence_with(inputs, |prefix| {
                shared.rules.raw_prefix_completion(&plan.endpoint, prefix)
            })
            .combine(member_completion)
            .combine(&cancelled_completion()),
        )));
    };
    let closed_rows = match shared.rules.provider_preparation(plan, inputs)? {
        Some(preparation) => close_provider_rows(shared, plan, inputs, preparation)?,
        None => {
            *slot = Some(SourceCloseSlot {
                state: SourceCloseState::default(),
                evidence,
                outstanding: None,
            });
            return poll_suspended_source(
                shared, endpoint, plan, inputs, slot, None, provenance, reads,
            );
        }
    };
    let Some(rows) = closed_rows else {
        return Ok(CloseProgress::Ready(LanguageClosure::cancelled(
            evidence.combine(&cancelled_completion()),
        )));
    };
    publish_closure(shared, endpoint, plan, inputs, rows, evidence, None).map(CloseProgress::Ready)
}

/// Publish an exhausted root through the same context/overlay machinery as
/// successful roots. No language certificate or provisional candidates survive.
fn settle_root<R: DemandRules>(
    shared: &mut SharedDemand<'_, '_, '_, R>,
    endpoint: &EndpointSignature,
    closure: LanguageClosure,
) -> Result<LanguageClosure> {
    use crate::analyzer::resolution::RootClosure;
    let RootClosure::Settled(_) = &closure.outcome else {
        return Ok(closure);
    };
    let completion = closure.outcome.completion();
    if shared.cancellation.is_cancelled()
        || !shared.session.observe_cancellation()
        || completion.contains_reason(ResolutionIncompleteReason::Cancelled)
    {
        return Ok(LanguageClosure::cancelled(
            completion.combine(&cancelled_completion()),
        ));
    }
    let mounts = SelectedMountTable::new(&shared.ready.inventory);
    let contexts = empty_contexts_for(
        mounts,
        completion,
        &selected_mount_lookup(mounts),
        shared.ready.context_identities.clone(),
    )?;
    let SelectedResolutionContextValidationOutcome::Ready(contexts) = contexts
        .validate_exact_mounts_in_session(
            mounts.mount_count(),
            &selected_mount_lookup(mounts),
            shared.cancellation,
            shared.session,
        )?
    else {
        return Ok(LanguageClosure::cancelled(
            completion.combine(&cancelled_completion()),
        ));
    };
    let Some(registration) = shared.ready.publish_prepared_context(
        contexts,
        shared.cancellation,
        shared.session,
        shared.projection_memo,
        |registration| {
            shared.ready.register_context_in_session(
                registration,
                shared.cancellation,
                shared.session,
            )
        },
    )?
    else {
        return Ok(LanguageClosure::cancelled(
            completion.combine(&cancelled_completion()),
        ));
    };
    let relation = DemandSelectedOverlayBlueprint::new(registration.context_token());
    let Some(paths) = relation.added_candidate_paths(shared.paths, shared.cancellation)? else {
        return Ok(LanguageClosure::cancelled(
            completion.combine(&cancelled_completion()),
        ));
    };
    assert!(paths.is_empty(), "settled roots publish no candidate paths");
    // Publication is atomic after the last cancellation/budget checkpoint.
    if shared.cancellation.is_cancelled() || !shared.session.observe_cancellation() {
        return Ok(LanguageClosure::cancelled(
            completion.combine(&cancelled_completion()),
        ));
    }
    let key = DemandRelationKey::caller(endpoint.clone());
    let mut arena = shared.arena.borrow_mut();
    arena.publish_without_base(key.clone(), relation, paths, completion.clone());
    assert!(
        arena
            .registrations
            .insert(
                key,
                ClosedEndpointRegistration {
                    blueprint: registration,
                    completion: completion.clone(),
                    query_carrier: None,
                }
            )
            .is_none()
    );
    Ok(closure)
}

pub(super) fn publish_closure<R: DemandRules>(
    shared: &mut SharedDemand<'_, '_, '_, R>,
    endpoint: &EndpointSignature,
    plan: &RootFrame,
    inputs: &[(DemandReferenceKey, &FactResolutionAnswer)],
    rows: RouteClosure<R::PreparationKey>,
    mut evidence: ResolutionCompletion,
    members: Option<&DemandMemberSelection>,
) -> Result<LanguageClosure> {
    let RouteClosure {
        positioned_absence_closed,
        query_scope: positioned_scope,
        endpoint_completion,
        disposition,
        preparation,
        bridges: descriptors,
        associations,
        halves,
        candidates,
        evidence: proofs,
        completion: route_completion,
    } = rows;
    evidence = evidence.combine(&route_completion);
    if disposition == RouteDisposition::ClosedIncomplete {
        return Ok(LanguageClosure::settled(evidence));
    }
    if disposition != RouteDisposition::Publish {
        assert!(descriptors.is_empty() && preparation.is_none());
        let answers = prefix_answers(plan, inputs);
        let retained_witness =
            shared
                .rules
                .closure_witness(plan, &PrefixAnswers { entries: &answers }, members)?;
        let witness = match ClosureWitness::retain_read(retained_witness, &mut evidence) {
            std::ops::ControlFlow::Continue(witness) => witness,
            std::ops::ControlFlow::Break(closure) => return Ok(closure),
        };
        let facts = ClosureFacts {
            positioned_absence_closed,
            witness: &witness,
            members,
            generated: &[],
            associations: &associations,
            prefixes: PrefixAnswers { entries: &answers },
            halves: &halves,
            candidates: &candidates,
            context: plan.context,
            evidence: &proofs,
        };
        let policy = match shared.rules.closure_policy(plan, &facts)? {
            Read::Ready { value, completion } => {
                evidence = evidence.combine(&completion).combine(&value.completion);
                value
            }
            Read::Unavailable { completion, .. } => {
                return Ok(LanguageClosure::settled(evidence.combine(&completion)));
            }
            Read::Cancelled(completion) => {
                return Ok(LanguageClosure::cancelled(evidence.combine(&completion)));
            }
        };
        if shared.cancellation.is_cancelled() || !shared.session.observe_cancellation() {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&cancelled_completion()),
            ));
        }
        assert!(disposition == RouteDisposition::RetainBase);
        assert!(policy.base == BaseEligibility::Retain);
        shared
            .arena
            .borrow_mut()
            .base_ready
            .insert(DemandRelationKey::caller(endpoint.clone()));
        if let Some(completion) = endpoint_completion {
            assert!(
                shared
                    .arena
                    .borrow_mut()
                    .endpoint_completions
                    .insert(DemandRelationKey::caller(endpoint.clone()), completion)
                    .is_none()
            );
        }
        let (discharges, query_scope) = policy.with_query_scope(positioned_scope).into_carriers();
        return Ok(LanguageClosure {
            outcome: crate::analyzer::resolution::RootClosure::Published(evidence),
            query_scope,
            discharges,
        });
    }
    let mount_table = SelectedMountTable::new(&shared.ready.inventory);
    for descriptor in &descriptors {
        if !closer_step(
            shared.session,
            shared.cancellation,
            CloserWork::DescriptorEvidence,
        ) {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
            ));
        }
        evidence = evidence.combine(descriptor.completion());
    }
    shared
        .rules
        .note_closure_work("demand_close_prefix_bridges");
    let registration = if let Some(key) = preparation.as_ref() {
        // The language already validated and compiled these request-owned
        // relations. Reconstructing them here would duplicate preparation work.
        assert!(descriptors.is_empty());
        assert!(plan.halves.is_empty());
        shared.rules.prepared_publication(key)?
    } else {
        // Register with the existing selected owner, including exact local
        // anchor keys. Build the readable overlay and retained registration
        // once; subsequent requests reuse the closed endpoint relation.
        // Crate gap evidence is issued by this endpoint's row reader. Register
        // those identities with the context, just as the crate point reader
        // does; they have no persisted fragment-local semantic coordinate.
        let mut inventory_completion = shared.completion.combine(&route_completion);
        let mut owned_reasons = BTreeSet::new();
        for completion in std::iter::once(&route_completion)
            .chain(descriptors.iter().map(|descriptor| descriptor.completion()))
        {
            if !closer_step(
                shared.session,
                shared.cancellation,
                CloserWork::InventoryDescriptor,
            ) {
                return Ok(LanguageClosure::cancelled(
                    evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
                ));
            }
            if let ResolutionCompletion::Incomplete(reasons) = completion {
                for reason in reasons.iter() {
                    if !closer_step(
                        shared.session,
                        shared.cancellation,
                        CloserWork::InventoryReason,
                    ) {
                        return Ok(LanguageClosure::cancelled(
                            evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
                        ));
                    }
                    if let ResolutionIncompleteReason::UnsupportedSemantic(semantic) = reason
                        && !shared
                            .ready
                            .inventory
                            .mount_rebaser()
                            .borrow()
                            .issued_semantic(*semantic)
                    {
                        owned_reasons.insert(*semantic);
                        inventory_completion = inventory_completion
                            .combine(&ResolutionCompletion::incomplete([*reason]));
                    }
                }
            }
        }
        let selected_mount_of = selected_mount_lookup(mount_table);
        let mut contexts =
            shared
                .rules
                .publication_context(plan, shared.ready, &inventory_completion)?;
        for reason in owned_reasons {
            // #8534: a route or descriptor can publish context inventory
            // reasons only. Request-local support reads stay in the closure's
            // operation evidence, where they cannot enter this registry.
            let key = crate::analyzer::resolution::ResolutionIdentityDigestKey::from(reason);
            #[cfg(any(test, feature = "test-support"))]
            let fixture_owned =
                crate::analyzer::resolution::fact_lowering::fixture_names::identity_content_digest(
                    key,
                )
                .is_some();
            #[cfg(not(any(test, feature = "test-support")))]
            let fixture_owned = false;
            debug_assert!(
                key.context_number()
                    .and_then(|number| shared.ready.context_identities.content_digest(number))
                    .is_some()
                    || fixture_owned,
                "published inventory reason must have context-owned canonical content: {reason:?}"
            );
            if !closer_step(
                shared.session,
                shared.cancellation,
                CloserWork::ContextInventoryReason,
            ) {
                return Ok(LanguageClosure::cancelled(
                    evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
                ));
            }
            contexts = contexts.with_context_owned_inventory_reason(reason);
        }
        let contexts = contexts.extend_root_bridges(
            descriptors,
            shared.cancellation,
            Some(shared.session),
            &selected_mount_of,
        )?;
        let Some(contexts) = contexts else {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
            ));
        };
        let SelectedResolutionContextValidationOutcome::Ready(contexts) = contexts
            .validate_exact_mounts_in_session(
                mount_table.mount_count(),
                &selected_mount_lookup(mount_table),
                shared.cancellation,
                shared.session,
            )?
        else {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
            ));
        };
        let Some(registration) = shared.ready.publish_prepared_context(
            contexts,
            shared.cancellation,
            shared.session,
            shared.projection_memo,
            |registration| {
                shared.rules.register_publication(
                    plan,
                    shared.ready,
                    registration,
                    shared.session,
                    shared.cancellation,
                )
            },
        )?
        else {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
            ));
        };
        registration
    };
    shared
        .rules
        .note_closure_work("demand_close_register_context");
    let publication_token = registration.context_token();
    let PublicationDelta { relation, paths } = match shared.rules.publication_delta(
        plan,
        &registration,
        shared.paths,
        shared.cancellation,
    )? {
        Read::Ready { value, completion } => {
            evidence = evidence.combine(&completion);
            value
        }
        Read::Unavailable { completion, .. } => {
            return Ok(LanguageClosure::settled(evidence.combine(&completion)));
        }
        Read::Cancelled(completion) => {
            return Ok(LanguageClosure::cancelled(evidence.combine(&completion)));
        }
    };
    if shared.cancellation.is_cancelled() || !shared.session.scope_step() {
        return Ok(LanguageClosure::cancelled(
            evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
        ));
    }
    let generated = if preparation.is_some() {
        // Prepared context-only publication has no continuation endings.
        // Its blueprint already contains every import-binding extension.
        Some(Vec::new())
    } else {
        generated_base_endings(
            &paths,
            &plan.halves,
            Some((shared.session, shared.cancellation)),
        )
    };
    let Some(generated) = generated else {
        return Ok(LanguageClosure::cancelled(
            evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
        ));
    };
    for _ in inputs {
        if !closer_step(
            shared.session,
            shared.cancellation,
            CloserWork::PrefixAnswer,
        ) {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
            ));
        }
    }
    let answers = prefix_answers(plan, inputs);
    let witness =
        shared
            .rules
            .closure_witness(plan, &PrefixAnswers { entries: &answers }, members)?;
    let witness = match ClosureWitness::retain_read(witness, &mut evidence) {
        std::ops::ControlFlow::Continue(witness) => witness,
        std::ops::ControlFlow::Break(closure) => return Ok(closure),
    };
    let facts = ClosureFacts {
        positioned_absence_closed,
        witness: &witness,
        members,
        generated: &generated,
        associations: &associations,
        prefixes: PrefixAnswers { entries: &answers },
        halves: &halves,
        candidates: &candidates,
        context: plan.context,
        evidence: &proofs,
    };
    let (policy, policy_evidence) = match shared.rules.closure_policy(plan, &facts)? {
        Read::Ready { value, completion } => (value, completion),
        Read::Unavailable { completion, .. } => {
            return Ok(LanguageClosure::settled(evidence.combine(&completion)));
        }
        Read::Cancelled(completion) => {
            return Ok(LanguageClosure::cancelled(evidence.combine(&completion)));
        }
    };
    evidence = evidence
        .combine(&policy.completion)
        .combine(&policy_evidence);
    // Account for bookkeeping before entering the non-interruptible commit.
    for _ in &policy.generated {
        if !closer_step(
            shared.session,
            shared.cancellation,
            CloserWork::ContinuationPublication,
        ) {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
            ));
        }
    }
    for _ in &policy.associations {
        if !closer_step(
            shared.session,
            shared.cancellation,
            CloserWork::AssociationPublication,
        ) {
            return Ok(LanguageClosure::cancelled(
                evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
            ));
        }
    }
    // The last cooperative boundary precedes every arena mutation. Publication
    // is atomic with respect to cancellation: never stop halfway through it.
    if shared.cancellation.is_cancelled()
        || !shared.session.observe_cancellation()
        || evidence.contains_reason(ResolutionIncompleteReason::Cancelled)
    {
        return Ok(LanguageClosure::cancelled(
            evidence.combine(&crate::analyzer::resolution::cancelled_completion()),
        ));
    }
    let PublicationMaterial {
        registration,
        certificate,
    } = shared.rules.publication(preparation.as_ref(), registration);
    assert_eq!(registration.context_token(), publication_token);
    {
        let mut arena = shared.arena.borrow_mut();
        assert!(!evidence.contains_reason(ResolutionIncompleteReason::Cancelled));
        if let Some(certificate) = certificate {
            certificate.publish();
        }
        arena.publish(DemandRelationKey::caller(endpoint.clone()), relation, paths);
        if let Some(completion) = endpoint_completion {
            assert!(
                arena
                    .endpoint_completions
                    .insert(DemandRelationKey::caller(endpoint.clone()), completion)
                    .is_none()
            );
        }
        assert!(
            arena
                .registrations
                .insert(
                    DemandRelationKey::caller(endpoint.clone()),
                    ClosedEndpointRegistration {
                        blueprint: registration,
                        completion: evidence.clone(),
                        query_carrier: None,
                    }
                )
                .is_none(),
            "one endpoint closes once per retained selection"
        );
        for continuation in &policy.generated {
            let id = continuation.candidate;
            if continuation.base == BaseEligibility::Exclude {
                arena.continuations.suppressed.insert(id);
            }
            let fixed = arena.paths[&id].end().symbols().fixed();
            let key = (fixed[0].symbol(), fixed[1].symbol());
            let bucket = arena.continuations.endings.entry(key).or_default();
            if !bucket.contains(&id) {
                bucket.push(id);
            }
        }
        if policy.base == BaseEligibility::Exclude {
            arena
                .excluded_base
                .insert(DemandRelationKey::caller(endpoint.clone()));
        }
        shared.rules.commit_associations(&policy.associations);
    }
    shared.rules.note_closure_work("demand_close_published");
    let (discharges, query_scope) = policy.with_query_scope(positioned_scope).into_carriers();
    Ok(LanguageClosure {
        outcome: crate::analyzer::resolution::RootClosure::Published(evidence),
        query_scope,
        discharges,
    })
}

pub(super) fn generated_base_endings(
    paths: &[(
        CandidatePathIdentity,
        crate::analyzer::resolution::PartialPath,
    )],
    halves: &[SelectedRootPathHalf],
    observation: Option<(&ResolutionSession, &CancellationToken)>,
) -> Option<Vec<(CandidatePathIdentity, SourceDemandKey)>> {
    let mut generated = Vec::new();
    for (id, path) in paths {
        if observation.is_some_and(|(session, cancellation)| {
            !closer_step(session, cancellation, CloserWork::GeneratedPath)
        }) {
            return None;
        }
        let mut matches = false;
        let candidate = (|| {
            if path.end().node() != BindingNodeId::universal_root() {
                return None;
            }
            // A root terminal the overlay compiler issued for one of this
            // relation's own source halves. Three conditions identify it,
            // and they are conditions rather than assertions because an
            // added path can also end at the universal root as an ordinary
            // bridge continuation: the canonical two-cell (demand, token)
            // terminal shape, a token that belongs to a sealed source half,
            // and a token that is not an Export half's, because no selected
            // bridge starts with this terminal lookup and token.
            //
            // The path's completion is deliberately not one of them. An
            // unresolved route says `UnsupportedSemantic(token)` and a route
            // whose prefix resolved exactly to a module-owned non-module
            // declaration is a complete negative continuation, and both are
            // root terminals of this relation. Whether the endpoint may then
            // read the base relation or is a closed empty is decided by
            // `generated_base_suppressed` from the prefix answers, which is
            // the only place that knows whether authority was established.
            let fixed = path.end().symbols().fixed();
            let [demand, token] = fixed else {
                return None;
            };
            let source = SourceDemandKey {
                fragment: id.fragment(),
                demand: demand.symbol(),
                token: token.symbol(),
            };
            for half in halves {
                if observation.is_some_and(|(session, cancellation)| {
                    !closer_step(session, cancellation, CloserWork::GeneratedHalf)
                }) {
                    return None;
                }
                matches = match half {
                    SelectedRootPathHalf::Import {
                        identity,
                        token,
                        demand,
                        ..
                    }
                    | SelectedRootPathHalf::Reference {
                        identity,
                        token,
                        demand,
                        ..
                    } => {
                        identity.fragment() == source.fragment
                            && *token == source.token
                            && *demand == source.demand
                    }
                    SelectedRootPathHalf::Export { .. } => false,
                };
                if matches {
                    break;
                }
            }
            matches.then_some((*id, source))
        })();
        if observation.is_some_and(|(session, cancellation)| {
            cancellation.is_cancelled() || !session.observe_cancellation()
        }) {
            return None;
        }
        if let Some(candidate) = candidate {
            generated.push(candidate);
        }
    }
    Some(generated)
}

pub(super) enum ExportDeclaration {
    SelectedSite {
        semantic: SemanticId,
        node: BindingNodeId,
    },
    GeneratedRange {
        mount: SelectedResolutionMountOrdinal,
        start: usize,
        end: usize,
    },
}

/// Resolve certified declaration authorities before reading canonical exports.
/// The iterator is lazy: language metadata reads retain their original order
/// relative to selected definition and generated-capsule reads.
pub(super) fn export_definitions<T>(
    session: &ResolutionSession,
    ready: &ReadySelectedResolution<'_, '_>,
    base: &dyn BatchResolutionFragmentSource,
    cancellation: &CancellationToken,
    declarations: impl IntoIterator<Item = Result<(ExportDeclaration, T)>>,
    mut missing: impl FnMut(T) -> Result<ResolutionCompletion>,
) -> Result<Option<(Vec<BindingNodeId>, ResolutionCompletion)>> {
    let mut definitions = Vec::new();
    let mut inventory = ResolutionCompletion::Complete;
    for declaration in declarations {
        if !closer_step(session, cancellation, CloserWork::Declaration) {
            return Ok(None);
        }
        let (declaration, provenance) = declaration?;
        match declaration {
            ExportDeclaration::SelectedSite { semantic, node } => {
                if let Some(actual) = base.lookup_definition_node(semantic, cancellation)? {
                    assert_eq!(actual, node);
                    definitions.push(actual);
                } else {
                    inventory = inventory.combine(&missing(provenance)?);
                }
            }
            ExportDeclaration::GeneratedRange { mount, start, end } => {
                let Some(staged) = ready.lexical_source().stage_definitions_at_range(
                    mount,
                    start,
                    end,
                    cancellation,
                )?
                else {
                    return Ok(None);
                };
                if staged.is_empty() {
                    inventory = inventory.combine(&missing(provenance)?);
                }
                definitions.extend(staged.into_iter().map(|(_, node)| node));
            }
        }
    }
    Ok(Some((definitions, inventory)))
}

#[cfg(test)]
mod export_proof_tests {
    use super::*;

    use crate::analyzer::resolution::PartialPathId;

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#5658: first export evidence survived a later complete placement proof")]
    fn complete_placement_reduces_only_its_half_and_export_authority() {
        let fragment = BindingFragmentId::at_ordinal(1);
        let lookup = ResolutionLookupSemanticRecipe::new(
            Language::Rust,
            ResolutionNamespace::Type,
            "Chosen",
        );
        let gap = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
            "owned-export-gap",
        ));
        let other_gap = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
            "other-placement-gap",
        ));
        let export = |definition, reasons: Box<[_]>| SelectedRootPathHalf::Export {
            identity: CandidatePathIdentity::new(fragment, PartialPathId::context_local(1)),
            token: SemanticId::for_test("export-token"),
            demand: SemanticId::for_test("export-demand"),
            definition: BindingNodeId::for_test(definition),
            incomplete_reasons: reasons,
        };
        let mut first_half = TargetProofGroups::default();
        let mut second_half = TargetProofGroups::default();
        retain_export_proof(
            &mut first_half,
            export("chosen", Box::new([gap])),
            lookup.clone(),
            ResolutionCompletion::Complete,
        );
        retain_export_proof(
            &mut second_half,
            export("chosen", Box::new([gap])),
            lookup.clone(),
            ResolutionCompletion::Complete,
        );
        retain_export_proof(
            &mut first_half,
            export("chosen", Box::new([])),
            lookup.clone(),
            ResolutionCompletion::Complete,
        );
        retain_export_proof(
            &mut first_half,
            export("chosen", Box::new([])),
            lookup.clone(),
            ResolutionCompletion::incomplete([other_gap]),
        );
        retain_export_proof(
            &mut first_half,
            export("other", Box::new([other_gap])),
            lookup,
            ResolutionCompletion::incomplete([gap]),
        );
        assert_eq!(first_half.len(), 2);
        for (authority, (half, _, completion)) in &first_half {
            let CandidateTarget::Export(SelectedRootPathHalf::Export {
                incomplete_reasons, ..
            }) = half
            else {
                unreachable!();
            };
            assert!(incomplete_reasons.is_empty());
            if authority.definition() == BindingNodeId::for_test("chosen") {
                assert_eq!(*completion, ResolutionCompletion::Complete);
            } else {
                assert_eq!(
                    *completion,
                    ResolutionCompletion::incomplete([gap, other_gap])
                );
            }
        }
        assert_eq!(
            second_half.values().next().unwrap().2,
            ResolutionCompletion::incomplete([gap])
        );
    }
}

#[cfg(test)]
mod continuation_contract_tests {
    use super::*;

    struct Rows;
    fn request(lookup: ResolutionNamespace) -> DemandMemberSelectionRequest {
        DemandMemberSelectionRequest {
            policy: &crate::analyzer::resolution::DEFAULT_HIERARCHY_POLICY,
            order: None,
            reference: SemanticId::for_test("continuation-reference"),
            values: Vec::new(),
            lookup: SemanticId::for_test("continuation-lookup"),
            namespace: lookup,
            language: Language::Rust,
        }
    }
    impl<T: Clone + Eq + std::hash::Hash> RouteRules<T> for Rows {
        fn route_tier(
            &self,
            cursor: &WalkCursor<T>,
            _: &ResolutionLookupSemanticRecipe,
            tier: usize,
        ) -> Result<Option<RouteEdgeTier>> {
            if tier != 0 {
                return Ok(None);
            }
            Ok(Some(RouteEdgeTier {
                edges: if cursor.consumed_prefix_segments == 0 {
                    vec![
                        RouteLocation::Container {
                            unit: 1,
                            container: "package-peer".into(),
                        },
                        RouteLocation::Owner {
                            definition: SemanticId::for_test("continuation-owner"),
                            scope: None,
                        },
                    ]
                } else {
                    vec![RouteLocation::Container {
                        unit: 1,
                        container: "package-result".into(),
                    }]
                },
                ..RouteEdgeTier::default()
            }))
        }
        fn dead_end(
            &self,
            _: &WalkCursor<T>,
            _: &ResolutionLookupSemanticRecipe,
        ) -> Result<ResolutionCompletion> {
            unreachable!()
        }
    }
    struct SegmentRows;
    impl RouteRules<()> for SegmentRows {
        fn route_tier(
            &self,
            cursor: &WalkCursor<()>,
            recipe: &ResolutionLookupSemanticRecipe,
            tier: usize,
        ) -> Result<Option<RouteEdgeTier>> {
            Rows.route_tier(cursor, recipe, tier)
        }
        fn dead_end(
            &self,
            _: &WalkCursor<()>,
            _: &ResolutionLookupSemanticRecipe,
        ) -> Result<ResolutionCompletion> {
            unreachable!()
        }
        fn member_request(
            &self,
            cursor: &WalkCursor<()>,
            _: &ResolutionLookupSemanticRecipe,
        ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
            Ok(Read::ready(
                matches!(cursor.location, RouteLocation::Owner { .. })
                    .then(|| request(ResolutionNamespace::Type)),
            ))
        }
    }
    #[test]
    fn shared_closer_residual_member_wait_preserves_package_peers() {
        let route = ["package", "nested"].map(|name| {
            ResolutionLookupSemanticRecipe::new(Language::Rust, ResolutionNamespace::Type, name)
        });
        let mut completion = ResolutionCompletion::Complete;
        let cancellation = CancellationToken::new();
        let mut state = ResidualRouteState::new(
            &SegmentRows,
            WalkCursor::container((), 1, String::new(), 0),
            &mut completion,
        )
        .unwrap();
        let Read::Ready {
            value: ResidualRouteProgress::Members { cursor, .. },
            ..
        } = poll_residual_route(
            &SegmentRows,
            &mut state,
            &route,
            &mut completion,
            &cancellation,
        )
        .unwrap()
        else {
            panic!("a discovered owner suspends before its next member segment");
        };
        assert_eq!(state.next.len(), 1);
        state.resume([WalkCursor {
            consumed_prefix_segments: 2,
            ..cursor
        }]);
        let Read::Ready {
            value: ResidualRouteProgress::Ready(reached),
            ..
        } = poll_residual_route(
            &SegmentRows,
            &mut state,
            &route,
            &mut completion,
            &cancellation,
        )
        .unwrap()
        else {
            panic!("the exact member reply resumes the existing frontier");
        };
        assert_eq!(reached.len(), 2);
        assert!(
            reached
                .iter()
                .any(|cursor| matches!(cursor.location, RouteLocation::Container { .. }))
        );
        assert!(
            reached
                .iter()
                .any(|cursor| matches!(cursor.location, RouteLocation::Owner { .. }))
        );
    }

    struct Rules;
    impl DemandRules for Rules {
        type Placement = ();
        type Target = RouteLocation;
        type Member = ();
        type Provider = ();
        type MemberRow = ();
        type PlacementObservations = EmptyPlacementObservations;
        type Rank = ();
        type Half<'a>
            = Rows
        where
            Self: 'a;
        type PreparationKey = ();
        type Certificate = ();
        fn describe_source(
            &mut self,
            _: &EndpointSignature,
            _: Option<SourceDemandKey>,
            _: Vec<SelectedRootPathHalf>,
            _: ResolutionCompletion,
        ) -> Result<Read<Admission>> {
            unreachable!()
        }
    }
    impl HalfRules for Rows {
        type Rank = ();
        type Provider = ();
        type LexicalTiers = std::iter::Empty<LexicalStartTier<(), ()>>;
        type Placement = ();
        type Target = RouteLocation;
        type Member = ();
        type MemberRow = ();
        fn route_rules<'a>(
            &'a self,
            _: &'a (),
            _: ResolutionRootImportAnchor,
            _: &'a [ResolutionLookupSemanticRecipe],
        ) -> impl RouteRules<ClosureTag> + 'a {
            Rows
        }
        fn route_target(
            &self,
            location: RouteLocation,
            _: Option<&()>,
            _: Option<ResolutionScopeId>,
        ) -> RouteLocation {
            location
        }
        fn terminal_member_request(
            &self,
            _: &(),
            target: &SourceTargetContext<'_, ()>,
        ) -> Result<Read<Option<DemandMemberSelectionRequest>>> {
            Ok(Read::ready(
                matches!(target.cursor.location, RouteLocation::Owner { .. })
                    .then(|| request(target.lookup.namespace())),
            ))
        }
    }
    #[test]
    fn shared_closer_terminal_member_wait_is_separate_from_qualifiers() {
        let cancellation = CancellationToken::new();
        let qualifiers = [ResolutionLookupSemanticRecipe::new(
            Language::Rust,
            ResolutionNamespace::Package,
            "package",
        )];
        let demand = ResolutionLookupSemanticRecipe::new(
            Language::Rust,
            ResolutionNamespace::Value,
            "member",
        );
        let cursor =
            WalkCursor::container((HalfId(0), PlacementId(0), ProofId(0)), 1, String::new(), 0);
        let mut active = SourcePlacementState::<Rules> {
            owner: (),
            facts: PlacementFacts {
                tag: cursor.tag,
                completion: ResolutionCompletion::Complete,
                targets: Vec::new(),
                members: Vec::new(),
            },
            phase: PlacementPhase::Finish,
            starts: [PlacementStart::Route {
                cursor,
                anchor: ResolutionRootImportAnchor::Lexical,
                rank: None,
                scope: None,
            }]
            .into(),
            route: None,
            canonical: None,
            proven: Vec::new(),
            access: None,
            lexical: None,
        };
        let Read::Ready {
            value: Some(request),
            ..
        } = poll_source_starts(&Rows, &mut active, &qualifiers, &demand, &cancellation).unwrap()
        else {
            panic!("terminal owner demand requires a scheduler request");
        };
        assert_eq!(request.namespace, ResolutionNamespace::Value);
        let pending = active.route.as_mut().unwrap();
        assert_eq!(
            pending.member_position.take(),
            Some(MemberRoutePosition::Terminal)
        );
        assert_eq!(
            pending
                .route
                .awaiting
                .take()
                .unwrap()
                .consumed_prefix_segments,
            qualifiers.len()
        );
        // A complete empty member reply consumes the suspension. It must not
        // erase the independent package branch already returned by the walk.
        assert!(matches!(
            poll_source_starts(&Rows, &mut active, &qualifiers, &demand, &cancellation).unwrap(),
            Read::Ready { value: None, .. }
        ));
        assert_eq!(active.facts.targets.len(), 1);
        assert!(matches!(
            active.facts.targets[0],
            RouteLocation::Container { .. }
        ));
    }
}
