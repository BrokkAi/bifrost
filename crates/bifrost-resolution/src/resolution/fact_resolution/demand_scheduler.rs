//! Operation-owned demand execution shared by forward and reverse consumers.
//!
//! Discovery and materialization run only between evaluator polls. An exact
//! endpoint becomes readable once, after all of its positioned prefix tasks
//! finish. Cyclic selected-root dependencies remain incomplete.

use super::completed_roots::RootMemoKey;
use super::*;
use crate::resolution::QualifiedMemberRegistration;

pub use brokk_bifrost_resolution_api::resolution::demand_identity::*;

#[doc(hidden)]
pub enum DemandOwnerRead {
    Exhausted {
        completion: ResolutionCompletion,
        inventory: super::super::TypedFactInventoryEvidence,
    },
    Stopped {
        completion: ResolutionCompletion,
        inventory: super::super::TypedFactInventoryEvidence,
    },
    Cancelled(ResolutionCompletion),
}

#[doc(hidden)]
pub trait DemandFactReads {
    fn visit_member_owners_by_owner(
        &mut self,
        owners: &[SemanticId],
        visitor: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberOwnerProperty>) -> StoreResult<bool>,
    ) -> StoreResult<DemandOwnerRead>;
    fn visit_member_scopes_by_definition(
        &mut self,
        definitions: &[SemanticId],
        visitor: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberScopeProperty>) -> StoreResult<bool>,
    ) -> StoreResult<DemandOwnerRead>;
}

impl DemandFactReads for FactReadSession<'_> {
    fn visit_member_owners_by_owner(
        &mut self,
        owners: &[SemanticId],
        visitor: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberOwnerProperty>) -> StoreResult<bool>,
    ) -> StoreResult<DemandOwnerRead> {
        #[cfg(any(test, feature = "test-support"))]
        if self.owner_hook_reads.is_some() {
            let hit = owners.iter().all(|owner| {
                self.cache
                    .member_owners_by_owner
                    .by_request
                    .contains_key(owner)
            });
            if let Some(reads) = &mut self.owner_hook_reads {
                reads.push((owners.to_vec(), hit));
            }
        }
        let read = self.member_owners_for_owners(owners)?;
        self.visit_demand_rows(read, visitor)
    }
    fn visit_member_scopes_by_definition(
        &mut self,
        definitions: &[SemanticId],
        visitor: &mut dyn FnMut(&SelectedTypedRow<LoweredMemberScopeProperty>) -> StoreResult<bool>,
    ) -> StoreResult<DemandOwnerRead> {
        #[cfg(any(test, feature = "test-support"))]
        if self.scope_hook_reads.is_some() {
            let hit = definitions.iter().all(|owner| {
                self.cache
                    .member_scopes_by_definition
                    .by_request
                    .contains_key(owner)
            });
            if let Some(reads) = &mut self.scope_hook_reads {
                reads.push((definitions.to_vec(), hit));
            }
        }
        let read = self.member_scopes_for_definitions(definitions)?;
        self.visit_demand_rows(read, visitor)
    }
}

impl FactReadSession<'_> {
    /// Visit one keyed session read for a demand hook. Rows stay inside the
    /// session; the visitor sees each borrowed row and cannot retain it past
    /// a cache reset. Cancellation outranks a visitor stop.
    fn visit_demand_rows<R: SessionInternedFactRow>(
        &self,
        read: SessionFactRead<R>,
        visitor: &mut dyn FnMut(&R) -> StoreResult<bool>,
    ) -> StoreResult<DemandOwnerRead> {
        match read {
            SessionFactRead::Cancelled(completion) => Ok(DemandOwnerRead::Cancelled(completion)),
            SessionFactRead::Exhausted {
                rows,
                evidence,
                inventory_evidence,
            } => {
                for row in rows {
                    if self.cancellation.is_cancelled() {
                        return Ok(DemandOwnerRead::Cancelled(evidence));
                    }
                    if !visitor(row.get(self))? {
                        return Ok(DemandOwnerRead::Stopped {
                            completion: evidence,
                            inventory: inventory_evidence,
                        });
                    }
                }
                if self.cancellation.is_cancelled() {
                    return Ok(DemandOwnerRead::Cancelled(evidence));
                }
                Ok(DemandOwnerRead::Exhausted {
                    completion: evidence,
                    inventory: inventory_evidence,
                })
            }
        }
    }
}

pub(super) struct Resources<'resources, 'source> {
    pub(super) session: &'resources mut FactReadSession<'source>,
    pub(super) hierarchy: &'resources mut HierarchyOperationArena,
    pub(super) completed_roots: Option<(&'resources SelectedDemandState, u64, [u8; 32])>,
    pub(super) forward_candidate_artifacts: &'resources mut ForwardCandidateArtifactCache,
    pub(super) candidate_paths: &'resources mut CandidatePathStore,
}

impl Resources<'_, '_> {
    fn include_hierarchy_cancellation_evidence(
        &mut self,
        target: &mut CancellationEvidenceLedger,
        work: &mut usize,
    ) {
        super::include_hierarchy_cancellation(self.hierarchy, self.session, target, work);
    }
}

/// A relation can select the declaring owners of a member after its receiver
/// references finish. Exact projected values also permit type-projection owners;
/// this capability is independent of the syntax that requested the relation.
#[derive(Debug)]
#[doc(hidden)]
pub struct MemberSelectionRequest {
    pub policy: &'static dyn HierarchyPolicy,
    pub order: Option<HierarchyOrderRequest>,
    pub reference: SemanticId,
    pub values: Vec<ResolutionSlotValue>,
    pub lookup: SemanticId,
    pub namespace: ResolutionNamespace,
    pub language: Language,
}

impl MemberSelectionRequest {
    /// Static Go membership uses the supplied value category, never syntax's
    /// implicit addressability. The lookup is already a callable identity.
    pub fn for_go_type(
        receiver: ResolutionTypeRef,
        lookup: SemanticId,
        receiver_addressable: bool,
    ) -> Self {
        Self {
            policy: &DEFAULT_HIERARCHY_POLICY,
            order: None,
            reference: receiver.identity(),
            values: vec![ResolutionSlotValue::runtime(receiver, receiver_addressable)],
            lookup,
            namespace: ResolutionNamespace::Callable,
            language: Language::Go,
        }
    }
}

/// A class's declared bases and ordered ancestry, requested without a member.
/// The walk reads supertype edges only: no candidate inventory is read for any
/// owner, and no direct definition can stop it.
#[derive(Debug)]
#[doc(hidden)]
pub struct HierarchyDemandRequest {
    pub policy: &'static dyn HierarchyPolicy,
    /// With no order, the request reads only the root's own base edges: no
    /// base is expanded and nothing is linearized.
    pub order: Option<HierarchyOrderRequest>,
    pub root: SemanticId,
    /// Identity of the walk's shape. It names no member and no inventory is
    /// read for it; it only keeps this walk's summaries apart from member walks.
    pub shape: SemanticId,
    pub language: Language,
}

/// One qualified member group from evaluated slots, without a lexical ROOT.
#[derive(Clone, Debug)]
pub struct QualifiedMemberInput {
    pub reference: ReferenceKey,
    pub route_ordinal: usize,
    pub precedence: u32,
    pub fragment: BindingFragmentId,
    pub source_lookup: SemanticId,
    pub lookup: SemanticId,
    pub namespace: ResolutionNamespace,
    pub values: Vec<ResolutionSlotValue>,
    pub completion: ResolutionCompletion,
    pub registration: QualifiedMemberRegistration,
}

/// Request-local identity; unlike reference keys it is never an answer memo key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QualifiedMemberId(CloseContinuationId);
impl QualifiedMemberId {
    fn issue(view: HierarchyProvenanceView<'_>) -> Self {
        Self(CloseContinuationId::issue(view))
    }
    pub fn assert_current(self, view: HierarchyProvenanceView<'_>) {
        self.0.assert_current(view);
    }
}

/// A real call-result projection and its completed selected callee binding.
#[derive(Clone, Debug)]
pub struct TypedConstructionInput {
    pub reference: ReferenceKey,
    pub output: SemanticId,
    pub language: Language,
    pub binding: ResolutionAnswer,
}

/// Query-local construction evidence; independent of the callee binding.
#[derive(Clone, Debug)]
pub struct TypedConstructionResult {
    pub value: Option<ResolutionSlotValue>,
    pub completion: ResolutionCompletion,
}

enum TypedPrerequisiteInput {
    Member(QualifiedMemberInput),
    Construction(TypedConstructionInput),
}
impl TypedPrerequisiteInput {
    fn reference(&self) -> ReferenceKey {
        match self {
            Self::Member(input) => input.reference,
            Self::Construction(input) => input.reference,
        }
    }
    fn member(&self) -> &QualifiedMemberInput {
        let Self::Member(input) = self else {
            panic!("member preparation owns a member input")
        };
        input
    }
}

/// An optional provider view owns prepared language data and shared row slots.
/// Default languages need no associated context/row types or allocations.
pub trait QualifiedMemberProvider {
    /// Register a recipe constructed by this operation rather than read from a fragment.
    fn register_query_lookup(&mut self, _lookup: SemanticId, _spelling: &str) -> bool {
        false
    }

    fn poll_construction(
        &mut self,
        _input: &TypedConstructionInput,
        _provenance: HierarchyProvenanceView<'_>,
        _resume: CloseResume<'_>,

        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<CloseProgress<TypedConstructionResult>> {
        Ok(CloseProgress::Ready(TypedConstructionResult {
            value: None,
            completion: ResolutionCompletion::Complete,
        }))
    }

    fn prepare_qualified_member(
        &mut self,
        id: QualifiedMemberId,
        input: &QualifiedMemberInput,
        provenance: HierarchyProvenanceView<'_>,
        resume: CloseResume<'_>,

        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<CloseProgress<MemberSelectionOutcome>>;
    fn poll_qualified_member(
        &mut self,
        id: QualifiedMemberId,
        selection: &MemberSelection,
        provenance: HierarchyProvenanceView<'_>,
        resume: CloseResume<'_>,

        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<
        CloseProgress<
            crate::resolution::demand_reads::Read<
                crate::resolution::member_access::MemberAccessResult,
            >,
        >,
    >;
    fn cancel_qualified_member(&mut self, id: QualifiedMemberId);
}

/// One outstanding source closure suspension, scoped to its relation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CloseContinuationId {
    identity: hierarchy_provenance::HierarchyRequestIdentity,
    serial: u64,
}
impl CloseContinuationId {
    pub fn issue(view: HierarchyProvenanceView<'_>) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            identity: view.identity(),
            serial: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        }
    }
    pub fn assert_current(self, view: HierarchyProvenanceView<'_>) {
        view.assert_identity(self.identity);
    }
}

pub enum CloseResume<'a> {
    Start,
    Reference {
        continuation: CloseContinuationId,
        key: ReferenceKey,
        answer: &'a FactResolutionAnswer,
    },
    Members {
        continuation: CloseContinuationId,
        selection: &'a MemberSelection,
    },
}

/// Terminal state of one demanded root. Settled roots have an empty,
/// incomplete relation; they never authorize absence or stop sibling roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootClosure {
    Published(ResolutionCompletion),
    Settled(SettledRoot),
    Cancelled(ResolutionCompletion),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledRoot(ResolutionCompletion);
impl RootClosure {
    pub fn settled(completion: ResolutionCompletion) -> Self {
        assert!(
            matches!(&completion, ResolutionCompletion::Incomplete(reasons) if !reasons.is_empty()),
            "a settled root carries an explicit incomplete reason: {completion:?}"
        );
        Self::Settled(SettledRoot(completion))
    }
    pub fn completion(&self) -> &ResolutionCompletion {
        match self {
            Self::Published(completion) | Self::Cancelled(completion) => completion,
            Self::Settled(root) => &root.0,
        }
    }
    pub fn combine(self, evidence: &ResolutionCompletion) -> Self {
        match self {
            Self::Published(completion) => Self::Published(completion.combine(evidence)),
            Self::Settled(root) => Self::settled(root.0.combine(evidence)),
            Self::Cancelled(completion) => Self::Cancelled(completion.combine(evidence)),
        }
    }
}

pub enum CloseProgress<T> {
    Ready(T),
    Reference {
        continuation: CloseContinuationId,
        key: ReferenceKey,
        completion: ResolutionCompletion,
    },
    Members {
        continuation: CloseContinuationId,
        request: MemberSelectionRequest,
        completion: ResolutionCompletion,
    },
    Cancelled(ResolutionCompletion),
}

impl<T> CloseProgress<T> {
    pub fn map<U>(self, convert: impl FnOnce(T) -> U) -> CloseProgress<U> {
        match self {
            Self::Ready(value) => CloseProgress::Ready(convert(value)),
            Self::Reference {
                continuation,
                key,
                completion,
            } => CloseProgress::Reference {
                continuation,
                key,
                completion,
            },
            Self::Members {
                continuation,
                request,
                completion,
            } => CloseProgress::Members {
                continuation,
                request,
                completion,
            },
            Self::Cancelled(completion) => CloseProgress::Cancelled(completion),
        }
    }
}

enum TypedPrerequisiteAnswer {
    Member(
        crate::resolution::demand_reads::Read<crate::resolution::member_access::MemberAccessResult>,
    ),
    Construction(TypedConstructionResult),
}

/// Readiness of the member request is separate from its semantic coverage.
#[derive(Debug)]
pub enum MemberSelectionOutcome {
    QualifierIsNamespace,
    AdmittedBinding(SemanticId),
    OwnDictionary(Vec<SemanticId>),
    Ready {
        request: Option<MemberSelectionRequest>,
        completion: ResolutionCompletion,
    },
    Unavailable(ResolutionCompletion),
    Cancelled(ResolutionCompletion),
}

#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct MemberSelection {
    /// Only these exact own dictionaries were demanded; no MRO closure is asserted.
    pub own_dictionary: bool,
    pub(super) query_obligations: super::super::QueryObligations,
    pub order: Option<HierarchyOrderOutcomeId>,
    pub provenance: HierarchySelectionProvenance,
    pub owners: Vec<SemanticId>,
    pub completion: ResolutionCompletion,
    /// Negative provider proofs from this selection's exact hierarchy requests.
    pub discharged_provider_reasons: BTreeSet<SemanticId>,
}

pub struct MemberQueryResult {
    pub access: crate::resolution::member_access::MemberAccessResult,
    pub order: Option<HierarchyOrderOutcomeId>,
}

struct MemberSelectionFrame<'source> {
    /// A direct-bases request: the root's edge node, read without a closure.
    direct: Option<(SemanticId, DemandHierarchyEdgeFrame)>,
    order: Option<HierarchyOrderState>,
    provenance: HierarchyProvenanceId,
    evaluation: Option<FactEvaluationState<'source>>,
    groups: BTreeMap<HierarchyLookupShape, Vec<HierarchyRoot>>,
    active: Option<DemandHierarchyOwnerFrame>,
    owners: BTreeSet<SemanticId>,
    completion: ResolutionCompletion,
    discharged_provider_reasons: BTreeSet<SemanticId>,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static PYTHON_CONSTRUCTOR_ORDER_TEST: std::cell::Cell<Option<SemanticId>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
pub fn with_python_constructor_order_test<T>(root: SemanticId, run: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            PYTHON_CONSTRUCTOR_ORDER_TEST.set(None);
        }
    }
    PYTHON_CONSTRUCTOR_ORDER_TEST.with(|slot| {
        assert!(slot.replace(Some(root)).is_none());
    });
    let _reset = Reset;
    run()
}

#[cfg(any(test, feature = "test-support"))]
pub fn is_python_constructor_order_test_root(root: SemanticId) -> bool {
    PYTHON_CONSTRUCTOR_ORDER_TEST.get() == Some(root)
}

enum MemberSelectionPoll {
    Continue,
    AwaitingDependencies(Vec<EndpointSignature>),
    AwaitingHierarchyReferences(Vec<SemanticId>),
    Ready(MemberSelection),
    Cancelled,
}

impl<'source> MemberSelectionFrame<'source> {
    fn new(
        operation: &mut Resources<'_, 'source>,
        request: MemberSelectionRequest,
    ) -> Option<Self> {
        assert!(
            matches!(
                request.namespace,
                ResolutionNamespace::Type
                    | ResolutionNamespace::Value
                    | ResolutionNamespace::Callable
            ),
            "a member selection requests a member namespace"
        );
        let mut evaluation = FactEvaluation::new_with_forward_artifacts(
            operation.session,
            operation.hierarchy,
            operation.forward_candidate_artifacts,
            operation.candidate_paths,
            request.reference,
        );
        evaluation.hierarchy_policy = evaluation.hierarchy.register_policy(request.policy);
        evaluation.selected_route_language = request.language;
        let namespace = if request.namespace == ResolutionNamespace::Callable
            && super::super::fact_source::language_callables_occupy_value_namespace(
                request.language,
            ) {
            ResolutionNamespace::Value
        } else {
            request.namespace
        };
        #[allow(unused_mut)]
        let mut order = request.order.map(|request| {
            HierarchyOrderState::new(request, HierarchyProvenanceView::new(evaluation.hierarchy))
        });
        let mut groups = BTreeMap::<HierarchyLookupShape, Vec<HierarchyRoot>>::new();
        for value in request.values {
            if evaluation.poll_cancelled() {
                return None;
            }
            let mut shape = HierarchyLookupShape::new(
                request.lookup,
                namespace,
                QualifierCategory::of(value),
                i64::from(value.ty().indirection()),
            );
            shape.policy = evaluation.hierarchy_policy;
            if namespace == ResolutionNamespace::Value {
                shape.namespace_aliases =
                    super::super::fact_source::language_value_member_aliases(request.language);
            }
            if request.namespace == ResolutionNamespace::Callable
                && language_uses_qualified_callable_hierarchy_replay(request.language)
            {
                shape = shape.with_callable_overload_set();
            }
            groups.entry(shape).or_default().push(HierarchyRoot {
                owner_path_prefix: None,
                owner: value.ty().identity(),
                value,
                route_ordinal: 0,
            });
        }
        #[cfg(any(test, feature = "test-support"))]
        if request.language == Language::Python
            && let Some(root) = PYTHON_CONSTRUCTOR_ORDER_TEST.get()
            && groups
                .values()
                .flatten()
                .any(|candidate| candidate.owner == root)
        {
            let provenance = HierarchyProvenanceId::default();
            let base = evaluation.hierarchy.order.owner(
                SemanticId::for_test("8704-constructor-base"),
                Vec::new(),
                provenance,
                false,
            );
            let expression = evaluation.hierarchy.order.owner(
                root,
                vec![HierarchyOrderedBase {
                    expression: base,
                    reference: root,
                    kind: None,
                    ordinal: 0,
                }],
                provenance,
                false,
            );
            order
                .as_mut()
                .expect("constructor requests C3")
                .root(expression, root);
            groups.clear();
        }
        Some(Self {
            direct: None,
            order,
            evaluation: Some(evaluation.into_checkpoint_state()),
            provenance: HierarchyProvenanceId::default(),
            groups,
            active: None,
            owners: BTreeSet::new(),
            completion: ResolutionCompletion::Complete,
            discharged_provider_reasons: BTreeSet::new(),
        })
    }

    fn for_hierarchy(
        operation: &mut Resources<'_, 'source>,
        request: HierarchyDemandRequest,
    ) -> Option<Self> {
        let mut evaluation = FactEvaluation::new_with_forward_artifacts(
            operation.session,
            operation.hierarchy,
            operation.forward_candidate_artifacts,
            operation.candidate_paths,
            request.root,
        );
        evaluation.hierarchy_policy = evaluation.hierarchy.register_policy(request.policy);
        evaluation.selected_route_language = request.language;
        if evaluation.poll_cancelled() {
            return None;
        }
        let Some(order_request) = request.order else {
            let edges = DemandHierarchyEdgeFrame::new(&mut evaluation, &[request.root])?;
            return Some(Self {
                direct: Some((request.root, edges)),
                order: None,
                evaluation: Some(evaluation.into_checkpoint_state()),
                provenance: HierarchyProvenanceId::default(),
                groups: BTreeMap::new(),
                active: None,
                owners: BTreeSet::new(),
                completion: ResolutionCompletion::Complete,
                discharged_provider_reasons: BTreeSet::new(),
            });
        };
        let order = HierarchyOrderState::new(
            order_request,
            HierarchyProvenanceView::new(evaluation.hierarchy),
        );
        let value = ResolutionSlotValue::type_object(ResolutionTypeRef::new(request.root, 0));
        let mut shape = HierarchyLookupShape::new(
            request.shape,
            ResolutionNamespace::Value,
            QualifierCategory::of(value),
            0,
        )
        .hierarchy_only();
        shape.policy = evaluation.hierarchy_policy;
        let groups = BTreeMap::from([(
            shape,
            vec![HierarchyRoot {
                owner_path_prefix: None,
                owner: request.root,
                value,
                route_ordinal: 0,
            }],
        )]);
        Some(Self {
            direct: None,
            order: Some(order),
            evaluation: Some(evaluation.into_checkpoint_state()),
            provenance: HierarchyProvenanceId::default(),
            groups,
            active: None,
            owners: BTreeSet::new(),
            completion: ResolutionCompletion::Complete,
            discharged_provider_reasons: BTreeSet::new(),
        })
    }

    fn for_guard(
        operation: &mut Resources<'_, 'source>,
        request: HierarchyDemandRequest,
        rule: crate::resolution::BasePreservationRule,
    ) -> Option<Self> {
        let owner = request.root;
        let mut frame = Self::for_hierarchy(operation, request)?;
        frame.direct = Some((owner, DemandHierarchyEdgeFrame::for_guard(owner, rule)));
        Some(frame)
    }

    fn poll(
        &mut self,
        operation: &mut Resources<'_, 'source>,
        readiness: &mut impl FnMut(
            &[OwnedBatchCandidateRequest<'_>],
        ) -> StoreResult<DemandForwardReadiness>,
    ) -> StoreResult<MemberSelectionPoll> {
        let state = self
            .evaluation
            .take()
            .expect("member phase is between polls");
        let mut evaluation = FactEvaluation::new_with_forward_artifacts(
            operation.session,
            operation.hierarchy,
            operation.forward_candidate_artifacts,
            operation.candidate_paths,
            state.root,
        );
        evaluation.replace_with_checkpoint_state(state)?;
        let result = self.poll_selection(&mut evaluation, readiness);
        self.evaluation = Some(evaluation.into_checkpoint_state());
        result
    }

    fn poll_selection(
        &mut self,
        evaluation: &mut FactEvaluation<'_, 'source>,
        readiness: &mut impl FnMut(
            &[OwnedBatchCandidateRequest<'_>],
        ) -> StoreResult<DemandForwardReadiness>,
    ) -> StoreResult<MemberSelectionPoll> {
        if evaluation.poll_cancelled() {
            return Ok(MemberSelectionPoll::Cancelled);
        }
        if let Some((root, edges)) = &mut self.direct {
            let root = *root;
            let polled = edges.poll(evaluation, readiness)?;
            let endpoints =
                matches!(polled, DemandHierarchyLocalPoll::AwaitingDependencies).then(|| {
                    edges
                        .pending_requests()
                        .iter()
                        .map(|request| request.endpoint().clone())
                        .collect::<Vec<_>>()
                });
            return Ok(match polled {
                DemandHierarchyLocalPoll::Continue => MemberSelectionPoll::Continue,
                DemandHierarchyLocalPoll::AwaitingDependencies => {
                    let endpoints = endpoints.expect("endpoints read while suspended");
                    assert!(
                        !endpoints.is_empty(),
                        "a suspended direct-bases phase retains its requests"
                    );
                    MemberSelectionPoll::AwaitingDependencies(endpoints)
                }
                DemandHierarchyLocalPoll::AwaitingHierarchyReferences(references) => {
                    MemberSelectionPoll::AwaitingHierarchyReferences(references)
                }
                DemandHierarchyLocalPoll::Ready(false) => MemberSelectionPoll::Cancelled,
                DemandHierarchyLocalPoll::Ready(true) => {
                    self.direct = None;
                    self.owners.insert(root);
                    MemberSelectionPoll::Ready(MemberSelection {
                        own_dictionary: false,
                        query_obligations: evaluation.query_obligations.published(),
                        order: None,
                        provenance: HierarchyProvenanceView::new(evaluation.hierarchy)
                            .selection(self.provenance),
                        owners: std::mem::take(&mut self.owners).into_iter().collect(),
                        completion: std::mem::replace(
                            &mut self.completion,
                            ResolutionCompletion::Complete,
                        ),
                        discharged_provider_reasons: std::mem::take(
                            &mut self.discharged_provider_reasons,
                        ),
                    })
                }
            });
        }
        if let Some(active) = &mut self.active {
            match active.poll(evaluation, readiness)? {
                DemandHierarchySelectionPoll::Continue => return Ok(MemberSelectionPoll::Continue),
                DemandHierarchySelectionPoll::AwaitingDependencies => {
                    let requests = active.inherited.as_ref().map_or_else(
                        || active.local.pending_requests(),
                        DemandInheritedHierarchyFrame::pending_requests,
                    );
                    assert!(
                        !requests.is_empty(),
                        "a suspended member phase retains its requests"
                    );
                    return Ok(MemberSelectionPoll::AwaitingDependencies(
                        requests
                            .iter()
                            .map(|request| request.endpoint().clone())
                            .collect(),
                    ));
                }
                DemandHierarchySelectionPoll::AwaitingHierarchyReferences(references) => {
                    return Ok(MemberSelectionPoll::AwaitingHierarchyReferences(references));
                }
                DemandHierarchySelectionPoll::Ready(None) => {
                    return Ok(MemberSelectionPoll::Cancelled);
                }
                DemandHierarchySelectionPoll::Ready(Some(selected)) => {
                    let HierarchySelectionState::Ready(selected) =
                        evaluation.materialize_hierarchy_candidate_expressions(selected)?
                    else {
                        return Ok(MemberSelectionPoll::Cancelled);
                    };
                    if let Some(order) = &mut self.order {
                        for &(expression, owner) in &selected.order {
                            order.root(expression, owner);
                        }
                    }
                    self.provenance = evaluation
                        .hierarchy
                        .provenance
                        .join(self.provenance, selected.provenance);
                    self.owners
                        .extend(selected.owners.iter().map(|owner| owner.owner));
                    let cancellation = evaluation.cancellation;
                    let work = &mut evaluation.work;
                    let Some(completion) = evaluation.hierarchy.evidence.flatten(
                        &selected.evidence,
                        u32::MAX,
                        &mut || poll_cancelled(cancellation, work),
                    ) else {
                        return Ok(MemberSelectionPoll::Cancelled);
                    };
                    self.completion = self.completion.combine(&completion);
                    self.active = None;
                }
            }
        }
        if let Some((shape, roots)) = self.groups.pop_first() {
            let Some(prepared) = evaluation.prepare_hierarchy_roots(shape, &roots) else {
                return Ok(MemberSelectionPoll::Cancelled);
            };
            let Some(local) =
                DemandHierarchyLocalFrame::new(evaluation, &prepared.root_keys, evaluation.root)
            else {
                return Ok(MemberSelectionPoll::Cancelled);
            };
            self.active = Some(DemandHierarchyOwnerFrame {
                precedence: 0,
                shape,
                roots: Some(prepared),
                local,
                inherited: None,
            });
            return Ok(MemberSelectionPoll::Continue);
        }
        let order = if let Some(order) = &mut self.order {
            let cancellation = evaluation.cancellation;
            let work = &mut evaluation.work;
            let limit = evaluation.session.resolution_session.map_or(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::DEFAULT_RECEIVER_MAX_HIERARCHY_ORDER_STEPS,
                ResolutionSession::hierarchy_order_limit,
            );
            #[cfg(any(test, feature = "test-support"))]
            let limit = if PYTHON_CONSTRUCTOR_ORDER_TEST.get().is_some() {
                1
            } else {
                limit
            };
            let session = &*evaluation.session;
            let view = HierarchyProvenanceView::new(evaluation.hierarchy);
            let mut steps = 0;
            let outcome = order.poll(
                &evaluation.hierarchy.order,
                view,
                evaluation.root,
                limit,
                &mut || {
                    if poll_cancelled(cancellation, work)
                        || !session.charge_hierarchy_order_steps(1)
                    {
                        return false;
                    }
                    steps += 1;
                    super::super::seam_profile::record_hierarchy_order_step();
                    true
                },
                &mut || cancellation.is_cancelled() || session.resolution_stopped(),
            );
            evaluation.hierarchy.order_work += steps;
            let outcome = outcome?;
            let Some(outcome) = outcome else {
                return Ok(MemberSelectionPoll::Cancelled);
            };
            Some(HierarchyOrderOutcomeId::retain(
                evaluation.hierarchy,
                outcome,
            ))
        } else {
            None
        };
        Ok(MemberSelectionPoll::Ready(MemberSelection {
            own_dictionary: false,
            // Member-selection polling never begins a new evaluation round; dependency waits resume this same ledger.
            query_obligations: evaluation.query_obligations.published(),
            order,
            provenance: HierarchyProvenanceView::new(evaluation.hierarchy)
                .selection(self.provenance),
            owners: std::mem::take(&mut self.owners).into_iter().collect(),
            completion: std::mem::replace(&mut self.completion, ResolutionCompletion::Complete),
            discharged_provider_reasons: std::mem::take(&mut self.discharged_provider_reasons),
        }))
    }

    fn cancel(mut self, operation: &mut Resources<'_, 'source>) {
        let mut state = self
            .evaluation
            .take()
            .expect("member phase is between polls");
        let mut evaluation =
            FactEvaluation::new(operation.session, operation.hierarchy, state.root)
                .with_candidate_paths(operation.candidate_paths);
        evaluation.swap_checkpoint_state(&mut state);
        if let Some((_, edges)) = self.direct.take() {
            edges.cancel(&mut evaluation);
        }
        if let Some(active) = self.active.take()
            && let Some(inherited) = active.inherited
        {
            inherited.cancel(&mut evaluation);
        }
    }

    fn abandon(mut self, operation: &mut Resources<'_, 'source>) {
        let mut state = self
            .evaluation
            .take()
            .expect("member phase is between polls");
        let mut evaluation =
            FactEvaluation::new(operation.session, operation.hierarchy, state.root)
                .with_candidate_paths(operation.candidate_paths);
        evaluation.swap_checkpoint_state(&mut state);
        if let Some((_, edges)) = self.direct.take() {
            edges.abandon(&mut evaluation);
        }
        if let Some(active) = self.active.take()
            && let Some(inherited) = active.inherited
        {
            inherited.abandon(&mut evaluation);
        }
    }
}

#[derive(Debug)]
pub struct RootPlan {
    pub prefixes: Vec<ReferenceKey>,
    pub completion: ResolutionCompletion,
}

/// Query evidence is independent of provider proof authority. In particular,
/// presence here never authorizes retiring an ordinary lookup reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedQueryScope {
    pub positioned_open: Vec<(
        crate::resolution::demand_reads::RouteAlternativeOwner,
        ResolutionIncompleteReason,
    )>,
    pub terminal_referents:
        BTreeMap<crate::resolution::demand_reads::RouteAlternativeOwner, TerminalProof>,
    pub query_obligations: super::super::QueryObligations,
    pub pending_query_obligations: Vec<super::super::query_obligations::PendingQueryObligation>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TerminalProof {
    pub support: bool,
    pub language: bool,
}
impl Default for ClosedQueryScope {
    fn default() -> Self {
        Self {
            query_obligations: super::super::QueryObligations::empty(),
            pending_query_obligations: Vec::new(),
            positioned_open: Vec::new(),
            terminal_referents: BTreeMap::new(),
        }
    }
}
impl ClosedQueryScope {
    /// Prefix discharge is not consumption of this endpoint's selected answer.
    /// Keep legacy scope evidence while retaining positioned evidence at its owner.
    pub fn without_positioned(&self) -> Self {
        let mut scope = self.clone();
        let reasons = self
            .positioned_open
            .iter()
            .filter_map(|(_, reason)| match reason {
                ResolutionIncompleteReason::OpenBoundary { semantic, .. }
                | ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                | ResolutionIncompleteReason::ReceiverSubclassObligation(semantic) => {
                    Some(*semantic)
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        scope
            .pending_query_obligations
            .retain(|pending| !reasons.contains(&pending.reason));
        scope.positioned_open.clear();
        scope.terminal_referents.clear();
        scope
    }

    pub fn record_query_obligations(&self, into: &mut super::super::QueryObligations) {
        into.union(&self.query_obligations);
    }
    pub fn merge(&mut self, other: Self) {
        self.query_obligations.union(&other.query_obligations);
        for (owner, proof) in other.terminal_referents {
            let entry = self.terminal_referents.entry(owner).or_default();
            entry.support |= proof.support;
            entry.language |= proof.language;
        }
        for opening in other.positioned_open {
            if !self.positioned_open.contains(&opening) {
                self.positioned_open.push(opening);
            }
        }
        for pending in other.pending_query_obligations {
            if !self.pending_query_obligations.contains(&pending) {
                self.pending_query_obligations.push(pending);
            }
        }
    }
}

pub use crate::resolution::selected_context::{
    ExternalNominalAuthority, SelectedExternalOwner, SelectedExternalOwnerSelection,
    jvm_external_nominal_authority,
};

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct ClosureDischarges {
    pub reasons: BTreeSet<SemanticId>,
    /// Exact providers closed by stronger binding precedence or a complete
    /// name inventory that excludes this spelling. Negative inventory proof
    /// applies even when no positive target survives.
    pub discharged_provider_reasons: BTreeSet<SemanticId>,
    /// These providers lose only if this exact certified target survives alone.
    /// Before selection they remain open, including on an empty answer.
    pub positive_binding_providers: BTreeMap<SemanticId, BTreeSet<SemanticId>>,
    /// The selected prefix provider has evidence to retire operation-local
    /// hierarchy placeholders after the closed route binds a target.
    pub operation_local_placeholders: bool,
    /// A closed selected route's exact terminal targets, including an empty
    /// set when the provider exhausted the route and proved no target exists.
    pub selected_targets: Option<BTreeSet<SemanticId>>,
    /// Nominal owners certified by the same selected alternatives as targets.
    pub selected_external_owners: BTreeSet<SelectedExternalOwner>,
    /// The selected route may remove the listed gaps on its own empty answer.
    pub authoritative_empty_result: bool,
    /// A type-prefix proof also closes each exact prefix reference's gap.
    /// One route can certify several references: the named and wildcard
    /// selectors of one Scala import clause publish distinct references for
    /// the same qualifier occurrence (#23633).
    pub prefixes: BTreeMap<SemanticId, PrefixDischarges>,
}

/// What a closed route's type-prefix proof retires on one prefix reference.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct PrefixDischarges {
    pub reasons: BTreeSet<SemanticId>,
    pub operation_local_placeholders: bool,
}

impl Default for ClosureDischarges {
    fn default() -> Self {
        Self::exact([])
    }
}

impl ClosureDischarges {
    pub fn exact(reasons: impl IntoIterator<Item = SemanticId>) -> Self {
        Self {
            reasons: reasons.into_iter().collect(),
            discharged_provider_reasons: BTreeSet::new(),
            positive_binding_providers: BTreeMap::new(),
            operation_local_placeholders: false,
            selected_targets: None,
            selected_external_owners: BTreeSet::new(),
            authoritative_empty_result: false,
            prefixes: BTreeMap::new(),
        }
    }

    pub fn with_operation_local_placeholders(
        reasons: impl IntoIterator<Item = SemanticId>,
    ) -> Self {
        Self {
            reasons: reasons.into_iter().collect(),
            discharged_provider_reasons: BTreeSet::new(),
            positive_binding_providers: BTreeMap::new(),
            operation_local_placeholders: true,
            selected_targets: None,
            selected_external_owners: BTreeSet::new(),
            authoritative_empty_result: false,
            prefixes: BTreeMap::new(),
        }
    }

    pub fn with_discharged_provider_reasons(
        mut self,
        reasons: impl IntoIterator<Item = SemanticId>,
    ) -> Self {
        self.discharged_provider_reasons.extend(reasons);
        self
    }

    pub fn with_selected_targets(mut self, targets: impl IntoIterator<Item = SemanticId>) -> Self {
        let targets = targets.into_iter().collect::<BTreeSet<_>>();
        if let Some(selected) = &mut self.selected_targets {
            selected.extend(targets);
        } else {
            self.selected_targets = Some(targets);
        }
        self
    }

    pub fn with_selected_external_owner(mut self, certificate: SelectedExternalOwner) -> Self {
        self.selected_external_owners.insert(certificate);
        self
    }

    pub fn with_authoritative_empty_result(mut self) -> Self {
        self.selected_targets = Some(BTreeSet::new());
        self.authoritative_empty_result = true;
        self
    }

    pub fn for_prefix(
        mut self,
        reference: SemanticId,
        reasons: impl IntoIterator<Item = SemanticId>,
        operation_local_placeholders: bool,
    ) -> Self {
        let prefix = self.prefixes.entry(reference).or_default();
        prefix.reasons.extend(reasons);
        prefix.operation_local_placeholders |= operation_local_placeholders;
        self
    }

    /// The exact discharges each certified prefix reference receives.
    pub fn prefixes_only(&self) -> impl Iterator<Item = (SemanticId, Self)> + '_ {
        self.prefixes.iter().map(|(reference, prefix)| {
            (
                *reference,
                Self {
                    reasons: prefix.reasons.clone(),
                    operation_local_placeholders: prefix.operation_local_placeholders,
                    ..Self::default()
                },
            )
        })
    }

    pub fn without_prefix(self) -> Self {
        Self {
            prefixes: BTreeMap::new(),
            ..self
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.reasons.extend(other.reasons);
        self.discharged_provider_reasons
            .extend(other.discharged_provider_reasons);
        for (target, reasons) in other.positive_binding_providers {
            self.positive_binding_providers
                .entry(target)
                .or_default()
                .extend(reasons);
        }
        self.operation_local_placeholders |= other.operation_local_placeholders;
        if let Some(targets) = other.selected_targets {
            self.selected_targets
                .get_or_insert_with(BTreeSet::new)
                .extend(targets);
        }
        self.selected_external_owners
            .extend(other.selected_external_owners);
        self.authoritative_empty_result |= other.authoritative_empty_result;
        for (reference, prefix) in other.prefixes {
            let merged = self.prefixes.entry(reference).or_default();
            merged.reasons.extend(prefix.reasons);
            merged.operation_local_placeholders |= prefix.operation_local_placeholders;
        }
    }
}

pub use crate::resolution::hierarchy_dto::RootUnavailableReason;

/// Discovery readiness is separate from semantic coverage. Incomplete
/// preparation cannot authorize an empty candidate relation; a ready plan can
/// still carry genuine incomplete coverage from its exhausted source reads.
#[derive(Debug)]
pub enum RootDiscovery {
    /// This exact endpoint is already served by the immutable base source.
    /// No selected relation may be installed over it by this scheduler.
    /// Its coverage must also be carried by ordinary source candidate reads.
    AlreadyReady {
        completion: ResolutionCompletion,
    },
    Ready(RootPlan),
    Unavailable {
        reason: RootUnavailableReason,
        completion: ResolutionCompletion,
    },
    Cancelled(ResolutionCompletion),
}

/// Scheduler code is generic over `P: RootProvider + ?Sized`, which cannot
/// unsize to `&dyn RootProvider`; this hands signature certification a shared
/// view of the same provider.
pub trait AsDynRootProvider {
    fn as_dyn_root_provider(&self) -> &dyn RootProvider;
}

impl<P: RootProvider> AsDynRootProvider for P {
    fn as_dyn_root_provider(&self) -> &dyn RootProvider {
        self
    }
}

pub trait RootProvider: AsDynRootProvider {
    /// Stable authority for this provider, if its inputs are attested.
    /// Called for every root at lookup and retention; must not record reads, gaps, or perform I/O.
    fn provider_authority(&self) -> Option<[u8; 32]> {
        None
    }

    /// Certifies an external Go type leaf of a compared signature against the
    /// selected owner this provider's current close attempt recorded.
    fn certify_external_owner(
        &self,
        _reference: SemanticId,
        _slot: SemanticId,
        _semantic: SemanticId,
        _kind: Option<
            brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::SemanticModelSymbolKind,
        >,
    ) -> Option<crate::resolution::selected_context::ValidatedOwner> {
        None
    }
    fn order_cost(&self, _endpoint: &RelationKey) -> usize {
        0
    }

    fn record_order_cost(&mut self, _endpoint: &RelationKey, _cost: usize) {}

    fn qualified_members(&mut self) -> Option<&mut dyn QualifiedMemberProvider> {
        None
    }

    fn cancel_close(&mut self, _endpoint: &RelationKey) {}

    /// Resume source closure without running a hierarchy walk in a provider.
    /// The default preserves the original close call and work for old readers.
    #[allow(clippy::too_many_arguments)]
    fn poll_close(
        &mut self,
        endpoint: &RelationKey,
        inputs: &[(ReferenceKey, &FactResolutionAnswer)],
        initial_members: Option<&MemberSelection>,
        member_completion: &ResolutionCompletion,
        _provenance: HierarchyProvenanceView<'_>,
        resume: CloseResume<'_>,

        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<CloseProgress<RootClosure>> {
        assert!(
            matches!(resume, CloseResume::Start),
            "only a suspended provider resumes"
        );
        let completion = if let Some(selection) = initial_members {
            self.close_selected_members(endpoint, inputs, selection, _reads)?
        } else {
            self.close_with_member_completion(endpoint, inputs, member_completion, _reads)?
        };
        Ok(CloseProgress::Ready(completion))
    }

    fn reverse_dependencies(&mut self, _endpoint: &RelationKey) -> StoreResult<Vec<RelationKey>> {
        Ok(Vec::new())
    }

    fn close_reverse(&mut self, _endpoint: &RelationKey) {}

    /// Discover the exhaustive plan for this full endpoint under the enclosing
    /// operation's fixed selection. No evaluator may run inside this call.
    fn discover(
        &mut self,
        endpoint: &RelationKey,
        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<RootDiscovery>;

    /// Whether this provider can prepare keyed root reads for all pending
    /// endpoints in a scheduler round. Providers that do not opt in retain the
    /// original interleaved discover-and-admit order.
    fn supports_batched_discoveries(&self) -> bool {
        false
    }

    /// Discover a set of independent pending endpoints. Providers with a
    /// keyed batch source can prepare the reads together; the default keeps
    /// existing providers scalar.
    fn discover_many(
        &mut self,
        endpoints: &[RelationKey],
        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<Vec<RootDiscovery>> {
        endpoints
            .iter()
            .map(|endpoint| self.discover(endpoint, _reads))
            .collect()
    }

    /// Install one immutable relation from complete root-specific evaluations.
    /// This is not permission to mutate previously closed endpoint relations.
    /// The installed lexical relation must carry its plan and materialization
    /// coverage so successful answers observe it through ordinary candidates.
    /// Returned completion is also retained for cancellation, not globally
    /// attached to unrelated successful roots by this scheduler.
    fn close(
        &mut self,
        endpoint: &RelationKey,
        inputs: &[(ReferenceKey, &FactResolutionAnswer)],

        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<RootClosure>;

    /// Request structural member-owner selection after positioned receivers
    /// finish. The scheduler owns its hierarchy and source dependencies. This
    /// capability can serve imports or projection owners; no request preserves
    /// the provider's ordinary close behavior.
    fn member_selection(
        &mut self,
        _endpoint: &RelationKey,
        _inputs: &[(ReferenceKey, &FactResolutionAnswer)],

        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<MemberSelectionOutcome> {
        Ok(MemberSelectionOutcome::Ready {
            request: None,
            completion: ResolutionCompletion::Complete,
        })
    }

    /// Retain member-reader evidence before a publishing provider memoizes closure.
    fn close_with_member_completion(
        &mut self,
        endpoint: &RelationKey,
        inputs: &[(ReferenceKey, &FactResolutionAnswer)],
        member_completion: &ResolutionCompletion,

        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<RootClosure> {
        Ok(self
            .close(endpoint, inputs, _reads)?
            .combine(member_completion))
    }

    /// Install the relation after its requested member selection has completed.
    fn close_selected_members(
        &mut self,
        _endpoint: &RelationKey,
        _inputs: &[(ReferenceKey, &FactResolutionAnswer)],
        _selection: &MemberSelection,

        _reads: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<RootClosure> {
        unreachable!("a provider requesting member selection installs its result")
    }

    /// Borrow only provider proofs, without cloning unrelated closure metadata.
    fn discharged_provider_reasons(
        &self,
        _endpoint: &RelationKey,
    ) -> Option<&BTreeSet<SemanticId>> {
        None
    }

    /// Preserve the requesting relation's member proofs for scalar preparation
    /// and subsequent reads of this already-closed endpoint in the same request.
    fn retain_member_provider_reasons(
        &mut self,
        _endpoint: &RelationKey,
        _reasons: &BTreeSet<SemanticId>,
    ) {
        unreachable!("a provider with member proofs retains them")
    }

    /// Closed query evidence, independent of provider proof authority.
    fn resolved_query_scope(&self, _endpoint: &RelationKey) -> Option<ClosedQueryScope> {
        None
    }

    /// The placeholder reasons a closed relation proved dead for the lookup it
    /// continued. `Some` says the closure answered the boundary question its
    /// endpoint asked with its own positive witness: the requesting reference's
    /// selected route reasons and the listed placeholder reasons no longer
    /// describe an open branch. It can also allow operation-local placeholders
    /// to retire once that route binds selected targets. `None` says the closure
    /// decided nothing beyond its candidate paths.
    fn resolved_closure_discharges(&self, _endpoint: &RelationKey) -> Option<ClosureDischarges> {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// The finite task/relation dependency graph closed a cycle: every
    /// discovery returned, every runnable task drained, and the roots below
    /// still wait on relations that wait on them.
    ///
    /// No cyclic relation is published. `completion` names unanswered roots
    /// with `CyclicPrefixDependency`; `root_answers` retains independent results
    /// and per-root incomplete evidence for production consumers.
    CyclicPrefixDependency {
        pending_roots: Vec<SemanticId>,
        pending_endpoints: Vec<EndpointSignature>,
        completion: ResolutionCompletion,
        root_answers: Vec<FactResolutionAnswer>,
    },
}

// `Ready` is the common outcome of every scheduled root, so boxing its answer
// would add one allocation per resolved reference on the hot path to satisfy
// the size-difference lint; the other variants are rare terminal states.
#[allow(clippy::large_enum_variant)]
pub enum Outcome {
    Ready(FactResolutionAnswer),
    Cancelled(ResolutionCompletion),
    /// No unavailable relation is published. Completion retains the scheduler's
    /// diagnostic evidence; `root_answers` retains the input's own evidence.
    Unavailable {
        endpoint: EndpointSignature,
        reason: RootUnavailableReason,
        completion: ResolutionCompletion,
        root_seed_completions: Vec<(SemanticId, ResolutionCompletion)>,
        root_answers: Vec<FactResolutionAnswer>,
    },
    Unsupported(Unsupported),
}

/// What one root of a resolved batch got back.
pub struct RootResolution {
    pub answer: FactResolutionAnswer,
    /// The metrics of this root's own frames. The frames of the prefix tasks
    /// belong to the batch that admitted them, not to whichever root reached
    /// them first, so they are reported separately.
    pub metrics: ResolutionBatchMetrics,
}

/// The batch counterpart of [`Outcome`].
///
/// Cancellation stops the whole operation. Unavailable endpoints and cycles
/// retain one answer per input after all independent work has finished; the raw
/// failure variant also keeps the scheduler's diagnostic evidence.
pub enum BatchOutcome {
    /// One resolution per input root, in input order.
    Ready(Vec<RootResolution>),
    Cancelled(ResolutionCompletion),
    Unavailable {
        endpoint: EndpointSignature,
        reason: RootUnavailableReason,
        completion: ResolutionCompletion,
        root_seed_completions: Vec<(SemanticId, ResolutionCompletion)>,
        root_answers: Vec<FactResolutionAnswer>,
    },
    Unsupported(Unsupported),
}

struct Task<'a> {
    root: ReferenceKey,
    memo_key: Option<RootMemoKey>,
    memo_key_attempted: bool,
    memo_prefix_ready: bool,
    frame: Option<DemandFactEvaluationTask<'a>>,
    answer: Option<FactResolutionAnswer>,
    /// This task's own frame metrics, mirrored after every poll of it.
    metrics: ResolutionBatchMetrics,
    waiting: usize,
    /// The relations this task registered a wait on while `waiting` is
    /// nonzero. The wait-cycle walk follows these; a relation that closed
    /// while other waits are outstanding stays here and is skipped there.
    waits_on: Vec<usize>,
    /// The demanded references this task owns in `Scheduler::claims`: the
    /// ones its live lexical frame is evaluating, bounded by that frame.
    claims: Vec<ReferenceKey>,
    /// The demanded reference this task is waiting for another task to finish.
    claim_wait: Option<ReferenceKey>,
    dependents: Vec<usize>,
    /// Full qualified supertype tasks this task awaits. Query lifetime only.
    hierarchy_waits: Vec<usize>,
    /// Tasks waiting for this root's completed qualified type binding.
    hierarchy_dependents: Vec<usize>,
    hierarchy_answer_needed: bool,
}

/// One demanded reference a live task of this scheduler is evaluating now.
///
/// The operation's memo answers a second task only once the first has finished
/// the reference, so two tasks that reach it before either finishes both miss
/// and both pay for every read behind it. `waiters` are the tasks that stopped
/// instead. `bypass` names the tasks that may not stop, because waiting would
/// close a cycle in the wait graph; those evaluate the reference themselves,
/// which is what every task did before this claim existed.
struct DemandedReferenceOwner {
    owner: usize,
    waiters: Vec<usize>,
    bypass: HashSet<usize>,
}

struct Relation<'source> {
    endpoint: RelationKey,
    /// Logical order steps paid by the first consumer and replayed by later consumers.
    order_cost: usize,
    child_relations: HashSet<usize>,
    dependencies: Vec<usize>,
    pending: usize,
    waiters: Vec<usize>,
    closed: bool,
    member_selection: Option<Box<MemberSelectionFrame<'source>>>,
    selected_members: Option<MemberSelection>,
    continuation_members: Option<MemberSelection>,
    close_continuation: Option<CloseContinuationId>,
    close_reference: Option<(ReferenceKey, usize)>,
    member_requested: bool,
    prefix_charged: bool,
    member_completion: ResolutionCompletion,
    completion: Option<RootClosure>,
    /// Initial positioned receivers remain distinct from ancestor tasks.
    prefix_count: usize,
    /// Relations whose candidate reads this member phase awaits.
    waits_on: Vec<usize>,
    /// Other member phases waiting for this relation to close.
    relation_waiters: Vec<usize>,
    // Unplaceable endpoints stay in the wait graph, without becoming readable.
    // Their dependents stop, while unrelated tasks continue in this batch.
    unavailable: Option<(RootUnavailableReason, ResolutionCompletion)>,
}

/// Task-side state for one registered qualified group. Language rows stay in
/// the provider; this state owns only scheduler frames and exact reply keys.
struct QualifiedMemberWait<'source> {
    id: QualifiedMemberId,
    input: TypedPrerequisiteInput,
    member_selection: Option<Box<MemberSelectionFrame<'source>>>,
    selection: Option<MemberSelection>,
    continuation_members: Option<MemberSelection>,
    close_continuation: Option<CloseContinuationId>,
    close_reference: Option<(ReferenceKey, usize)>,
    completion: ResolutionCompletion,
    phase: QualifiedMemberPhase,
}

#[derive(Clone, Copy)]
enum QualifiedMemberPhase {
    Constructing,
    Preparing,
    Selecting,
    Access,
}

#[derive(Clone, Copy)]
enum RelationAdmission {
    Ready(usize),
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Runnable {
    Task(usize),
    Relation(usize),
}

/// Each task and relation is admitted once. Waiting does not poll a task or
/// repeat its already charged reads. The queue contains only runnable tasks;
/// relation discovery is synchronous and exhausted before it enters the arena.
struct Scheduler<'a> {
    close_waiters: HashSet<RelationKey>,
    access_reference_answers: HashMap<MemberConsumerId, Box<FactResolutionAnswer>>,
    tasks: Vec<Task<'a>>,
    task_ids: HashMap<ReferenceKey, usize>,
    runnable: VecDeque<Runnable>,
    relations: Vec<Relation<'a>>,
    relation_ids: HashMap<RelationKey, usize>,
    replayed_relations: HashSet<(MemberConsumerId, usize)>,
    #[cfg(test)]
    warm_replay_charges: Vec<(MemberConsumerId, usize, usize)>,
    #[cfg(test)]
    pending_replay_charges: Vec<(MemberConsumerId, usize, usize)>,
    qualified_members: HashMap<usize, QualifiedMemberWait<'a>>,
    // A standalone member query uses the same parked member consumer as typed
    // expressions, but returns its access result without evaluating a lexical root.
    member_query: Option<usize>,
    member_query_order: Option<HierarchyOrderOutcomeId>,
    member_query_result: Option<
        crate::resolution::demand_reads::Read<crate::resolution::member_access::MemberAccessResult>,
    >,
    typed_references: HashMap<usize, (SemanticId, usize)>,
    qualified_dependents: HashMap<usize, Vec<usize>>,
    /// The demanded references this scheduler's live tasks are evaluating.
    /// Bounded by the tasks, and dropped with the scheduler.
    claims: HashMap<ReferenceKey, DemandedReferenceOwner>,
    /// Placeholder reasons each closed relation retired for the lookups it
    /// continued, handed to a waiting task before its next poll.
    query_scopes: HashMap<RelationKey, ClosedQueryScope>,
    closure_discharges: HashMap<RelationKey, ClosureDischarges>,
    evidence: CancellationEvidenceLedger,
    work: usize,
    completed_prefix: usize,
}

impl<'a> Scheduler<'a> {
    fn charge_relation_replay(
        &mut self,
        consumer: MemberConsumerId,
        relation: usize,
        session: Option<&ResolutionSession>,
    ) -> bool {
        if self.replayed_relations.contains(&(consumer, relation)) {
            return true;
        }
        if session.is_some_and(|session| {
            !session.hierarchy_order_steps(self.relations[relation].order_cost)
        }) {
            return false;
        }
        #[cfg(test)]
        self.pending_replay_charges
            .push((consumer, relation, self.relations[relation].order_cost));
        self.replayed_relations.insert((consumer, relation));
        true
    }

    fn unavailable(
        mut self,
        operation: &mut Resources<'_, 'a>,
        endpoint: EndpointSignature,
        reason: RootUnavailableReason,
        root_seed_completions: Vec<(SemanticId, ResolutionCompletion)>,
    ) -> SchedulerOutcome<'a> {
        let cancellation = operation.session.cancellation;
        for task in &self.tasks {
            if !operation.session.charge_scope_steps(1) {
                return SchedulerOutcome::Terminal(self.cancelled(operation));
            }
            let Some(frame) = &task.frame else {
                // Completed answers are already in the scheduler ledger.
                continue;
            };
            let state = frame.evaluation.as_ref().expect("task is between polls");
            state.cancellation_reasons.include_retained_evidence(
                &mut self.evidence,
                cancellation,
                &mut self.work,
            );
            if state.cancellation_observed {
                return SchedulerOutcome::Terminal(self.cancelled(operation));
            }
        }
        for relation in &self.relations {
            if let Some(frame) = &relation.member_selection {
                frame
                    .evaluation
                    .as_ref()
                    .expect("member phase is between polls")
                    .cancellation_reasons
                    .include_retained_evidence(&mut self.evidence, cancellation, &mut self.work);
                self.evidence
                    .include(&frame.completion, cancellation, &mut self.work);
            }
            if let Some(selected) = &relation.selected_members {
                self.evidence
                    .include(&selected.completion, cancellation, &mut self.work);
            }
        }
        operation.include_hierarchy_cancellation_evidence(&mut self.evidence, &mut self.work);
        if cancellation.is_cancelled()
            || operation.session.resolution_stopped()
            || self.evidence.cancellation_observed()
        {
            return SchedulerOutcome::Terminal(self.cancelled(operation));
        }
        // Do not finalize live batches or cancel frames merely to manufacture
        // a terminal union. Their not-yet-ledgered operands stay unfinished.
        // If actual cancellation arrives during this observational finish,
        // restore the retained union before the full cancellation drain.
        let (completion, cancelled) =
            std::mem::take(&mut self.evidence).finish(false, cancellation, &mut self.work);
        if cancelled || cancellation.is_cancelled() || operation.session.resolution_stopped() {
            self.evidence
                .include(&completion, cancellation, &mut self.work);
            return SchedulerOutcome::Terminal(self.cancelled(operation));
        }
        let outcome = BatchOutcome::Unavailable {
            endpoint,
            reason,
            completion,
            root_seed_completions,
            root_answers: Vec::new(),
        };
        SchedulerOutcome::Incomplete(Box::new(self), outcome)
    }

    /// The dependency component belongs to one query; no solved index survives it.
    fn blocked_task_component(
        &self,
        id: usize,
        cancellation: &CancellationToken,
    ) -> (
        HashSet<Runnable>,
        ResolutionCompletion,
        Vec<SemanticId>,
        bool,
    ) {
        let mut stack = vec![Runnable::Task(id)];
        let mut seen = HashSet::default();
        let mut reasons = Vec::new();
        let mut pending = Vec::new();
        let mut unavailable = false;
        while let Some(node) = stack.pop() {
            if cancellation.is_cancelled() {
                return (seen, incomplete_cancelled(), pending, true);
            }
            if !seen.insert(node) {
                continue;
            }
            match node {
                Runnable::Task(id) => {
                    let task = &self.tasks[id];
                    if task.answer.is_some() {
                        continue;
                    }
                    pending.push(task.root.reference);
                    if let Some(wait) = self.qualified_members.get(&id) {
                        reasons.push(&wait.completion);
                        if let Some(frame) = &wait.member_selection {
                            reasons.push(&frame.completion);
                        }
                    }
                    stack.extend(task.waits_on.iter().copied().map(Runnable::Relation));
                    stack.extend(task.hierarchy_waits.iter().copied().map(Runnable::Task));
                    if let Some(reference) = task.claim_wait {
                        let claim = self
                            .claims
                            .get(&reference)
                            .expect("a blocked claim retains its owner");
                        stack.push(Runnable::Task(claim.owner));
                    }
                }
                Runnable::Relation(id) => {
                    let relation = &self.relations[id];
                    if relation.closed {
                        continue;
                    }
                    reasons.push(&relation.member_completion);
                    if let Some(frame) = &relation.member_selection {
                        reasons.push(&frame.completion);
                        pending.push(
                            frame
                                .evaluation
                                .as_ref()
                                .expect("member phase is between polls")
                                .root,
                        );
                    }
                    if let Some((_, completion)) = &relation.unavailable {
                        unavailable = true;
                        reasons.push(completion);
                    }
                    stack.extend(relation.dependencies.iter().copied().map(Runnable::Task));
                    stack.extend(relation.waits_on.iter().copied().map(Runnable::Relation));
                }
            }
        }
        let reasons = ResolutionCompletion::combine_all_with_poll(reasons, &mut || {
            cancellation.is_cancelled()
        })
        .unwrap_or_else(incomplete_cancelled);
        (seen, reasons, pending, unavailable)
    }

    fn component_query_obligations(
        &self,
        nodes: &HashSet<Runnable>,
        cancellation: &CancellationToken,
    ) -> super::super::QueryObligations {
        let mut scope = super::super::QueryObligations::empty();
        for node in nodes {
            if cancellation.is_cancelled() {
                break;
            }
            match *node {
                Runnable::Task(id) => {
                    let task = &self.tasks[id];
                    if let Some(answer) = &task.answer {
                        scope.union(&answer.query_obligations);
                    }
                    if let Some(state) = task
                        .frame
                        .as_ref()
                        .and_then(|frame| frame.evaluation.as_ref())
                    {
                        scope.union(&state.query_obligations.published());
                        if state.lexical_answers.contains_key(&task.root.reference) {
                            scope.union(
                                &state
                                    .query_obligations
                                    .scope(QueryNode::Lexical(task.root.reference)),
                            );
                        }
                    }
                }
                Runnable::Relation(id) => {
                    if let Some(closed) = self.query_scopes.get(&self.relations[id].endpoint) {
                        closed.record_query_obligations(&mut scope);
                    }
                }
            }
        }
        scope
    }

    /// A typed reference edge must itself close a cycle. Merely reaching an
    /// unrelated prefix cycle does not turn that cycle into a typed one.
    fn has_typed_reference_cycle(
        &self,
        nodes: &HashSet<Runnable>,
        cancellation: &CancellationToken,
    ) -> bool {
        // Both callers discard assembled evidence when cancellation is observed.
        nodes
            .iter()
            .take_while(|_| !cancellation.is_cancelled())
            .any(|node| {
                let Runnable::Task(id) = *node else {
                    return false;
                };
                let dependency = self
                    .qualified_members
                    .get(&id)
                    .and_then(|wait| wait.close_reference.map(|(_, dependency)| dependency))
                    .or_else(|| {
                        self.typed_references
                            .get(&id)
                            .map(|&(_, dependency)| dependency)
                    });
                dependency.is_some_and(|dependency| {
                    demanded_reference_wait_closes_a_cycle(self, id, dependency, cancellation)
                        == Some(true)
                })
            })
    }

    /// Only an access row receives this local terminal reply. The blocked task,
    /// prefix waits and relation publication retain their existing state.
    fn resume_drained_access_references(
        &mut self,
        operation: &Resources<'_, 'a>,
    ) -> StoreResult<bool> {
        let cancellation = operation.session.cancellation;
        if cancellation.is_cancelled() || operation.session.resolution_stopped() {
            return Ok(false);
        }
        let mut waits = self
            .relations
            .iter()
            .enumerate()
            .filter_map(|(id, relation)| {
                relation
                    .close_reference
                    .filter(|(_, target)| self.tasks[*target].answer.is_none())
                    .map(|(_, target)| (MemberConsumerId::Relation(id), target))
            })
            .chain(self.qualified_members.iter().filter_map(|(&id, wait)| {
                matches!(wait.phase, QualifiedMemberPhase::Access)
                    .then_some(wait.close_reference)
                    .flatten()
                    .filter(|(_, target)| self.tasks[*target].answer.is_none())
                    .map(|(_, target)| (MemberConsumerId::QualifiedTask(id), target))
            }))
            .collect::<Vec<_>>();
        waits.sort_unstable();
        // Compute all component evidence before detaching any access edge.
        let replies = waits
            .into_iter()
            .map(|(consumer, target)| {
                let (nodes, mut completion, pending, unavailable) =
                    self.blocked_task_component(target, cancellation);
                let initial = completion;
                let mut operands = vec![&initial];
                for node in &nodes {
                    if let Runnable::Task(id) = *node
                        && let Some(frame) = &self.tasks[id].frame
                    {
                        if let Some(state) = &frame.evaluation {
                            if let Some(seed) = &state.root_seed {
                                operands.push(seed.completion());
                            }
                            for gap in state
                                .forced_reference_gaps
                                .values()
                                .chain(state.forced_slot_gaps.values())
                            {
                                operands.push(gap);
                            }
                        }
                        for answer in frame.answers.values() {
                            operands.push(answer.completion());
                        }
                        for state in frame.states.values() {
                            operands.push(state.completion());
                        }
                    }
                }
                completion = ResolutionCompletion::combine_all_with_poll(operands, &mut || {
                    cancellation.is_cancelled()
                })
                .unwrap_or_else(incomplete_cancelled);
                if !unavailable && self.has_typed_reference_cycle(&nodes, cancellation) {
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        typed_fixed_point_cycle_reason(
                            operation.session,
                            operation.hierarchy,
                            self.tasks[target].root.reference,
                            false,
                        )?,
                    ]));
                }
                let consumer_node = match consumer {
                    MemberConsumerId::Relation(id) => Runnable::Relation(id),
                    MemberConsumerId::QualifiedTask(id) => Runnable::Task(id),
                };
                if nodes.contains(&consumer_node) || !unavailable {
                    completion = completion.combine(&ResolutionCompletion::incomplete(
                        pending
                            .into_iter()
                            .map(ResolutionIncompleteReason::CyclicPrefixDependency),
                    ));
                }
                if completion == ResolutionCompletion::Complete {
                    completion = unavailable_reference_completion(
                        &completion,
                        self.tasks[target].root.reference,
                        &[],
                    );
                }
                assert_ne!(
                    completion,
                    ResolutionCompletion::Complete,
                    "a drained access prerequisite is never a completeness proof"
                );
                let metadata = self.tasks[target]
                    .frame
                    .as_ref()
                    .and_then(|frame| frame.evaluation.as_ref())
                    .and_then(|state| {
                        state.root_site_metadata.or_else(|| {
                            state
                                .root_seed
                                .as_ref()
                                .and_then(ReferenceSeed::site_metadata)
                        })
                    });
                Ok((
                    consumer,
                    target,
                    Box::new({
                        let mut answer =
                            incomplete_fact_resolution_answer(metadata, completion, cancellation);
                        answer.query_obligations =
                            self.component_query_obligations(&nodes, cancellation);
                        answer
                    }),
                ))
            })
            .collect::<StoreResult<Vec<_>>>()?;
        if cancellation.is_cancelled() || operation.session.resolution_stopped() {
            return Ok(false);
        }
        let resumed = !replies.is_empty();
        for (consumer, target, reply) in replies {
            assert!(
                self.access_reference_answers
                    .insert(consumer, reply)
                    .is_none(),
                "one terminal reply per held access wait"
            );
            match consumer {
                MemberConsumerId::Relation(id) => {
                    self.tasks[target].dependents.retain(|&waiter| waiter != id);
                    assert!(self.relations[id].pending > 0);
                    self.relations[id].pending -= 1;
                }
                MemberConsumerId::QualifiedTask(id) => {
                    self.qualified_dependents
                        .get_mut(&target)
                        .expect("registered access dependency")
                        .retain(|&waiter| waiter != id);
                    assert!(self.tasks[id].waiting > 0);
                    self.tasks[id].waiting -= 1;
                }
            }
            if consumer.pending(self) == 0 {
                consumer.enqueue(self);
            }
        }
        Ok(resumed)
    }

    /// Finalize only input roots left blocked after all runnable work drained.
    /// Walk each task's recorded waits, so a failed endpoint contributes evidence
    /// only to its dependency component. This state lives for this batch only.
    fn finish_incomplete_roots(
        &mut self,
        operation: &mut Resources<'_, 'a>,
        root_task_count: usize,
        provider: Option<&dyn RootProvider>,
    ) -> StoreResult<()> {
        if let Some(provider) = provider {
            self.retain_completed_roots(operation, provider);
        }
        let completions = self.tasks[..root_task_count]
            .iter()
            .enumerate()
            .map(|(id, task)| {
                if task.answer.is_some() {
                    return Ok(None);
                }
                let (nodes, mut reasons, pending, unavailable) =
                    self.blocked_task_component(id, operation.session.cancellation);
                let scope =
                    self.component_query_obligations(&nodes, operation.session.cancellation);
                if let Some(state) = task
                    .frame
                    .as_ref()
                    .and_then(|frame| frame.evaluation.as_ref())
                {
                    reasons = ResolutionCompletion::combine_all_with_poll(
                        std::iter::once(&reasons).chain(state.forced_reference_gaps.values()),
                        &mut || operation.session.cancellation.is_cancelled(),
                    )
                    .unwrap_or_else(incomplete_cancelled);
                }
                let completion = if unavailable {
                    let seed_completion = task
                        .frame
                        .as_ref()
                        .and_then(|frame| frame.evaluation.as_ref())
                        .and_then(|state| state.root_seed.as_ref())
                        .map_or(ResolutionCompletion::Complete, |seed| {
                            seed.completion().clone()
                        });
                    unavailable_reference_completion(
                        &reasons,
                        task.root.reference,
                        &[(task.root.reference, seed_completion)],
                    )
                } else {
                    reasons.combine(&ResolutionCompletion::incomplete(
                        pending
                            .into_iter()
                            .map(ResolutionIncompleteReason::CyclicPrefixDependency),
                    ))
                };
                Ok(Some((completion, scope)))
            })
            .collect::<StoreResult<Vec<_>>>()?;
        for (task, completion) in self.tasks[..root_task_count].iter_mut().zip(completions) {
            let Some((completion, scope)) = completion else {
                continue;
            };
            let state = task
                .frame
                .as_ref()
                .expect("a blocked task retains its frame")
                .evaluation
                .as_ref()
                .expect("task is between polls");
            let metadata = state.root_site_metadata.or_else(|| {
                state
                    .root_seed
                    .as_ref()
                    .and_then(ReferenceSeed::site_metadata)
            });
            let completion = state.root_seed.as_ref().map_or(completion.clone(), |seed| {
                completion.combine(seed.completion())
            });
            let mut answer = incomplete_fact_resolution_answer(
                metadata,
                completion,
                operation.session.cancellation,
            );
            answer.query_obligations = scope;
            // The fallback narrows retained evaluator state rather than reading a full carrier.
            if let Some(binding) = state.lexical_answers.get(&task.root.reference) {
                answer.binding = ResolutionAnswer::new(
                    binding.targets().to_vec(),
                    binding.witnesses().to_vec(),
                    binding.completion().combine(answer.binding.completion()),
                );
                answer.completion = answer.completion.combine(binding.completion());
                if metadata.is_some_and(FactReferenceSiteMetadata::is_callable_reference) {
                    // Lexical targets are retained evidence, but the blocked
                    // evaluation has not certified target-local receiver
                    // admission. Keep those channels explicitly unresolved.
                    answer.callable_receiver_dispositions = binding
                        .targets()
                        .iter()
                        .map(|&target| {
                            FactCallableReceiverTargetDisposition::new(
                                target,
                                FactCallableReceiverDisposition::unresolved(
                                    FactReferenceReceiverGap::UnresolvedReceiver,
                                ),
                            )
                        })
                        .collect();
                }
            }
            task.answer = Some(answer);
            task.frame = None;
        }
        Ok(())
    }

    /// Admit one task per distinct root, at most once per scheduler.
    ///
    /// `seed` is the root's source seed when the caller already read it, which
    /// is how a batch reads all of its roots' seeds in one statement set. A
    /// task admitted without one, which is every prefix task discovered inside
    /// the loop, is seeded by the round that first polls it, or reads its own
    /// seed in its first lexical frame when it is the only task that round
    /// admitted.
    fn admit(
        &mut self,
        operation: &mut Resources<'_, 'a>,
        root: ReferenceKey,
        seed: Option<ReferenceSeed>,
    ) -> Option<usize> {
        if let Some(&id) = self.task_ids.get(&root) {
            return Some(id);
        }
        if !operation.session.charge_scope_steps(1) {
            return None;
        }
        let mut evaluation = FactEvaluation::new_with_forward_artifacts(
            operation.session,
            operation.hierarchy,
            operation.forward_candidate_artifacts,
            operation.candidate_paths,
            root.reference,
        );
        if let Some(seed) = seed {
            evaluation.install_batched_root_seed(seed);
        }
        let state = evaluation.into_checkpoint_state();
        let id = self.tasks.len();
        self.tasks.push(Task {
            root,
            memo_key: None,
            memo_key_attempted: false,
            memo_prefix_ready: false,
            frame: Some(DemandFactEvaluationTask::new(state)),
            answer: None,
            metrics: ResolutionBatchMetrics::default(),
            waiting: 0,
            waits_on: Vec::new(),
            claims: Vec::new(),
            claim_wait: None,
            dependents: Vec::new(),
            hierarchy_waits: Vec::new(),
            hierarchy_dependents: Vec::new(),
            hierarchy_answer_needed: false,
        });
        assert!(self.task_ids.insert(root, id).is_none());
        self.runnable.push_back(Runnable::Task(id));
        Some(id)
    }

    /// Install a discovered endpoint once; both reference tasks and relation
    /// member phases use the same prefix admission and completion ledger.
    fn install_relation(
        &mut self,
        operation: &mut Resources<'_, 'a>,
        endpoint: RelationKey,
        discovery: RootDiscovery,
    ) -> RelationAdmission {
        let completion = match &discovery {
            RootDiscovery::Ready(plan) => &plan.completion,
            RootDiscovery::AlreadyReady { completion }
            | RootDiscovery::Unavailable { completion, .. }
            | RootDiscovery::Cancelled(completion) => completion,
        };
        self.evidence
            .include(completion, operation.session.cancellation, &mut self.work);
        if operation.session.cancellation.is_cancelled()
            || operation.session.resolution_stopped()
            || self.evidence.cancellation_observed()
        {
            return RelationAdmission::Cancelled;
        }
        let initial_completion = completion.clone();
        let mut unavailable = None;
        let (prefixes, closed) = match discovery {
            RootDiscovery::AlreadyReady { .. } => (Vec::new(), true),
            RootDiscovery::Ready(plan) => (plan.prefixes, false),
            RootDiscovery::Unavailable { reason, completion } => {
                unavailable = Some((reason, completion));
                (Vec::new(), false)
            }
            RootDiscovery::Cancelled(_) => return RelationAdmission::Cancelled,
        };
        let mut dependencies = Vec::new();
        let mut seen = HashSet::default();
        for prefix in prefixes {
            if !operation.session.charge_scope_steps(1) {
                return RelationAdmission::Cancelled;
            }
            let Some(dependency) = self.admit(operation, prefix, None) else {
                return RelationAdmission::Cancelled;
            };
            if seen.insert(dependency) {
                dependencies.push(dependency);
            }
        }
        let id = self.relations.len();
        assert!(self.relation_ids.insert(endpoint.clone(), id).is_none());
        let mut pending = 0;
        for &dependency in &dependencies {
            if self.tasks[dependency].answer.is_none() {
                self.tasks[dependency].dependents.push(id);
                pending += 1;
            }
        }
        self.relations.push(Relation {
            endpoint,
            order_cost: 0,
            child_relations: HashSet::default(),
            prefix_count: dependencies.len(),
            dependencies,
            pending,
            waiters: Vec::new(),
            closed,
            member_selection: None,
            selected_members: None,
            continuation_members: None,
            close_continuation: None,
            close_reference: None,
            member_requested: false,
            prefix_charged: false,
            member_completion: ResolutionCompletion::Complete,
            completion: closed.then_some(RootClosure::Published(initial_completion)),
            waits_on: Vec::new(),
            relation_waiters: Vec::new(),
            unavailable,
        });
        if !closed && pending == 0 && self.relations[id].unavailable.is_none() {
            self.runnable.push_back(Runnable::Relation(id));
        }
        RelationAdmission::Ready(id)
    }

    /// Replay query scope and closure discharges for a relation closed by this
    /// scheduler or by a provider before this scheduler existed, so the two
    /// paths cannot drift (#8290).
    fn replay_provider_closure(
        &mut self,
        endpoint: &RelationKey,
        provider: &(impl RootProvider + ?Sized),
    ) {
        if let Some(scope) = provider.resolved_query_scope(endpoint) {
            self.query_scopes
                .entry(endpoint.clone())
                .or_default()
                .merge(scope);
        }
        if let Some(discharges) = provider.resolved_closure_discharges(endpoint) {
            self.closure_discharges
                .entry(endpoint.clone())
                .or_default()
                .merge(discharges);
        }
    }

    /// A provider's closed relation can predate this scheduler. Replay its
    /// query scope and closure discharges when admitting it.
    fn install_provider_relation(
        &mut self,
        operation: &mut Resources<'_, 'a>,
        endpoint: RelationKey,
        discovery: RootDiscovery,
        provider: &(impl RootProvider + ?Sized),
    ) -> RelationAdmission {
        debug_assert!(
            matches!(discovery, RootDiscovery::AlreadyReady { .. })
                || provider.resolved_closure_discharges(&endpoint).is_none(),
            "only a closed endpoint carries closure discharges: {endpoint:?}"
        );
        self.replay_provider_closure(&endpoint, provider);
        let prior_cost = if matches!(discovery, RootDiscovery::AlreadyReady { .. }) {
            provider.order_cost(&endpoint)
        } else {
            0
        };
        let admission = self.install_relation(operation, endpoint, discovery);
        if let RelationAdmission::Ready(id) = admission {
            self.relations[id].order_cost = prior_cost;
        }
        admission
    }

    /// Retain only the negative provider proofs consumed by this selection.
    /// A closed endpoint can predate this scheduler, so consult its provider
    /// when the scheduler has no local discharge record.
    fn member_readiness(
        &mut self,
        requests: &[OwnedBatchCandidateRequest<'_>],
        environment: EnvironmentId,
        consumer: MemberConsumerId,
        session: Option<&ResolutionSession>,
        provider: &(impl RootProvider + ?Sized),
        discharged_provider_reasons: &mut BTreeSet<SemanticId>,
    ) -> DemandForwardReadiness {
        for request in requests {
            let endpoint = RelationKey {
                endpoint: request.request.endpoint().clone(),
                environment,
            };
            if !self
                .relation_ids
                .get(&endpoint)
                .is_some_and(|&id| self.relations[id].closed)
            {
                return DemandForwardReadiness::AwaitingDependencies;
            }
            let id = self.relation_ids[&endpoint];
            if !self.charge_relation_replay(consumer, id, session) {
                return DemandForwardReadiness::AwaitingDependencies;
            }
            if let MemberConsumerId::Relation(parent) = consumer {
                self.relations[parent].child_relations.insert(id);
            }
            if let Some(discharges) = self.closure_discharges.get(&endpoint) {
                discharged_provider_reasons
                    .extend(discharges.discharged_provider_reasons.iter().copied());
            } else if let Some(reasons) = provider.discharged_provider_reasons(&endpoint) {
                discharged_provider_reasons.extend(reasons.iter().copied());
            }
        }
        DemandForwardReadiness::Ready
    }

    fn retain_completed_roots(&self, operation: &Resources<'_, '_>, provider: &dyn RootProvider) {
        if operation.session.completed_root_retention_blocked() {
            return;
        }
        if let Some((memo, _, _)) = operation.completed_roots {
            for task in &self.tasks {
                if let (Some(key), Some(answer)) = (&task.memo_key, &task.answer)
                    && task.memo_prefix_ready
                {
                    memo.retain(key, answer, operation.session, provider);
                }
            }
        }
    }

    /// One resolution per input root, in input order.
    ///
    /// Duplicate roots share one task, so the first input position at a task
    /// moves that task's one answer out and every later position repeats it.
    /// The tasks above the roots are the prefixes this batch admitted; their
    /// frames are the batch's shared work and their metrics go to `metrics`.
    fn take_root_resolutions(
        &mut self,
        root_tasks: &[usize],
        root_task_count: usize,
        metrics: &mut ResolutionBatchMetrics,
    ) -> Vec<RootResolution> {
        for task in &self.tasks[root_task_count..] {
            metrics.accumulate(task.metrics);
        }
        let mut resolutions = Vec::with_capacity(root_tasks.len());
        let mut moved = HashMap::default();
        let mut repeated = Vec::new();
        for (position, &id) in root_tasks.iter().enumerate() {
            if let Some(&source) = moved.get(&id) {
                repeated.push((position, source));
                resolutions.push(None);
                continue;
            }
            assert!(moved.insert(id, position).is_none());
            let task = &mut self.tasks[id];
            resolutions.push(Some(RootResolution {
                answer: task
                    .answer
                    .take()
                    .expect("an answered root task retains its answer"),
                metrics: task.metrics,
            }));
        }
        for (position, source) in repeated {
            let shared = resolutions[source]
                .as_ref()
                .expect("a repeated root reads the position that moved its answer");
            resolutions[position] = Some(RootResolution {
                answer: shared.answer.clone(),
                metrics: shared.metrics,
            });
        }
        resolutions
            .into_iter()
            .map(|resolution| resolution.expect("every input root has one resolution"))
            .collect()
    }

    fn cancelled(mut self, operation: &mut Resources<'_, 'a>) -> BatchOutcome {
        for task in &mut self.tasks {
            let answer = match task.frame.take() {
                Some(mut frame) => frame.cancel(
                    operation.session,
                    operation.hierarchy,
                    operation.candidate_paths,
                ),
                None => task
                    .answer
                    .take()
                    .expect("terminal task retains its answer"),
            };
            include_fact_answer_cancellation_evidence(
                &mut self.evidence,
                &answer,
                operation.session.cancellation,
                &mut self.work,
            );
        }
        for (_, mut wait) in self.qualified_members.drain() {
            self.evidence.include(
                &wait.completion,
                operation.session.cancellation,
                &mut self.work,
            );
            if let Some(frame) = wait.member_selection.take() {
                frame
                    .evaluation
                    .as_ref()
                    .expect("member phase is between polls")
                    .cancellation_reasons
                    .include_retained_evidence(
                        &mut self.evidence,
                        operation.session.cancellation,
                        &mut self.work,
                    );
                self.evidence.include(
                    &frame.completion,
                    operation.session.cancellation,
                    &mut self.work,
                );
                frame.cancel(operation);
            }
        }
        for relation in &mut self.relations {
            if relation.member_completion != ResolutionCompletion::Complete {
                self.evidence.include(
                    &relation.member_completion,
                    operation.session.cancellation,
                    &mut self.work,
                );
            }
            if let Some(frame) = relation.member_selection.take() {
                let state = frame
                    .evaluation
                    .as_ref()
                    .expect("member phase is between polls");
                state.cancellation_reasons.include_retained_evidence(
                    &mut self.evidence,
                    operation.session.cancellation,
                    &mut self.work,
                );
                self.evidence.include(
                    &frame.completion,
                    operation.session.cancellation,
                    &mut self.work,
                );
                frame.cancel(operation);
            }
            if let Some(selected) = &relation.selected_members {
                self.evidence.include(
                    &selected.completion,
                    operation.session.cancellation,
                    &mut self.work,
                );
            }
        }
        operation.include_hierarchy_cancellation_evidence(&mut self.evidence, &mut self.work);
        let (completion, _) =
            self.evidence
                .finish(true, operation.session.cancellation, &mut self.work);
        BatchOutcome::Cancelled(completion)
    }
}

pub(super) fn resolve<'a>(
    operation: &mut Resources<'_, 'a>,
    root: SemanticId,
    provider: &mut (impl RootProvider + ?Sized),
) -> StoreResult<Outcome> {
    resolve_with_metrics(
        operation,
        root,
        provider,
        &mut ResolutionBatchMetrics::default(),
    )
}

pub(super) fn resolve_with_metrics<'a>(
    operation: &mut Resources<'_, 'a>,
    root: SemanticId,
    provider: &mut (impl RootProvider + ?Sized),
    metrics: &mut ResolutionBatchMetrics,
) -> StoreResult<Outcome> {
    // One root is the batch of one. This route reports the root task's own
    // frames and nothing else, which is exactly what it reported when it
    // mirrored task zero's metrics, so the prefix tasks this root's own
    // discovery admits stay out of `metrics` as they always have.
    let mut prefixes = ResolutionBatchMetrics::default();
    Ok(
        match resolve_batch_with_metrics(operation, &[root], provider, &mut prefixes)? {
            BatchOutcome::Ready(resolutions) => {
                let mut resolutions = resolutions.into_iter();
                let resolution = resolutions
                    .next()
                    .expect("a one-root batch answers its root");
                assert!(resolutions.next().is_none());
                *metrics = resolution.metrics;
                Outcome::Ready(resolution.answer)
            }
            BatchOutcome::Cancelled(completion) => Outcome::Cancelled(completion),
            BatchOutcome::Unavailable {
                endpoint,
                reason,
                completion,
                root_seed_completions,
                root_answers,
            } => Outcome::Unavailable {
                endpoint,
                reason,
                completion,
                root_seed_completions,
                root_answers,
            },
            BatchOutcome::Unsupported(unsupported) => Outcome::Unsupported(unsupported),
        },
    )
}

/// Resolve one whole reference batch under one scheduler, reading the roots'
/// seeds first.
///
/// This is the entry point for a caller that holds references and no seeds:
/// the point route and the tests. A caller that already holds the seeds, which
/// the reference enumeration does, calls
/// [`resolve_seeded_batch_with_metrics`] and pays for no seed read at all.
pub(super) fn resolve_batch_with_metrics<'a>(
    operation: &mut Resources<'_, 'a>,
    roots: &[SemanticId],
    provider: &mut (impl RootProvider + ?Sized),
    metrics: &mut ResolutionBatchMetrics,
) -> StoreResult<BatchOutcome> {
    let mut scheduler = new_scheduler();
    assert_batch_arity(roots.len());
    let roots = roots
        .iter()
        .copied()
        .map(ReferenceKey::caller)
        .collect::<Vec<_>>();
    let mut seeds = match read_root_seeds(operation, &roots, &mut scheduler)? {
        Some(seeds) => seeds,
        None => return Ok(scheduler.cancelled(operation)),
    };
    let admitted = roots
        .iter()
        .map(|&root| (root, seeds.remove(&root)))
        .collect::<Vec<_>>();
    resolve_admitted_batch(operation, scheduler, admitted, provider, metrics)
}

/// Resolve one whole reference batch whose roots' seeds the caller already
/// holds.
///
/// The reference enumeration builds its batches by reading exactly these seeds
/// (`visit_reference_inventory` calls the same `persisted_reference_seeds` the
/// scalar and batched seams call), so reading them again here would be a
/// duplicate of a read that just happened. Nothing else differs from
/// [`resolve_batch_with_metrics`].
pub(super) fn resolve_seeded_batch_with_metrics<'a>(
    operation: &mut Resources<'_, 'a>,
    seeds: &[ReferenceSeed],
    provider: &mut (impl RootProvider + ?Sized),
    metrics: &mut ResolutionBatchMetrics,
) -> StoreResult<BatchOutcome> {
    assert_batch_arity(seeds.len());
    let admitted = seeds
        .iter()
        .map(|seed| (ReferenceKey::caller(seed.reference()), Some(seed.clone())))
        .collect::<Vec<_>>();
    resolve_admitted_batch(operation, new_scheduler(), admitted, provider, metrics)
}

/// Poll a prerequisite without a requested root and without root finalization.
/// This uses the ordinary task/relation loop and exposes whether the task
/// actually became Ready, rather than receiving a finalized partial answer.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn resolve_prerequisite_for_test(
    operation: &mut Resources<'_, '_>,
    reference: SemanticId,
    provider: &mut impl RootProvider,
) -> StoreResult<Option<FactResolutionAnswer>> {
    let mut scheduler = new_scheduler();
    let Some(id) = scheduler.admit(operation, ReferenceKey::caller(reference), None) else {
        return Ok(None);
    };
    match drive_scheduler(operation, scheduler, provider, Vec::new(), |scheduler| {
        scheduler.tasks[id].answer.is_some()
    })? {
        SchedulerOutcome::Ready(mut scheduler) => Ok(scheduler.tasks[id].answer.take()),
        SchedulerOutcome::Incomplete(_, _) | SchedulerOutcome::Terminal(_) => Ok(None),
    }
}

/// Select a query-owned member through the existing dependency scheduler and
/// language access hook. No lexical answer is published for the positioned site.
pub(super) fn resolve_member(
    operation: &mut Resources<'_, '_>,
    input: QualifiedMemberInput,
    provider: &mut (impl RootProvider + ?Sized),
) -> StoreResult<Option<MemberQueryResult>> {
    use crate::resolution::demand_reads::Read;
    if provider.qualified_members().is_none() {
        return Ok(None);
    }
    let mut scheduler = new_scheduler();
    let Some(task) = scheduler.admit(operation, input.reference, None) else {
        return Ok(None);
    };
    let id = QualifiedMemberId::issue(HierarchyProvenanceView::new(operation.hierarchy));
    scheduler.member_query = Some(task);
    scheduler.qualified_members.insert(
        task,
        QualifiedMemberWait {
            id,
            completion: input.completion.clone(),
            input: TypedPrerequisiteInput::Member(input),
            member_selection: None,
            selection: None,
            continuation_members: None,
            close_continuation: None,
            close_reference: None,
            phase: QualifiedMemberPhase::Preparing,
        },
    );
    match drive_scheduler(operation, scheduler, provider, Vec::new(), |scheduler| {
        scheduler.member_query_result.is_some()
    })? {
        SchedulerOutcome::Ready(mut scheduler) => Ok(match scheduler.member_query_result.take() {
            Some(Read::Ready { value, .. }) => Some(MemberQueryResult {
                access: value,
                order: scheduler.member_query_order,
            }),
            _ => None,
        }),
        SchedulerOutcome::Incomplete(_, _) | SchedulerOutcome::Terminal(_) => Ok(None),
    }
}

fn new_scheduler<'a>() -> Scheduler<'a> {
    Scheduler {
        close_waiters: HashSet::default(),
        access_reference_answers: HashMap::default(),
        tasks: Vec::new(),
        task_ids: HashMap::default(),
        runnable: VecDeque::new(),
        relations: Vec::new(),
        relation_ids: HashMap::default(),
        replayed_relations: HashSet::default(),
        #[cfg(test)]
        warm_replay_charges: Vec::new(),
        #[cfg(test)]
        pending_replay_charges: Vec::new(),
        qualified_members: HashMap::default(),
        member_query: None,
        member_query_order: None,
        member_query_result: None,
        typed_references: HashMap::default(),
        qualified_dependents: HashMap::default(),
        claims: HashMap::default(),
        query_scopes: HashMap::default(),
        closure_discharges: HashMap::default(),
        evidence: CancellationEvidenceLedger::default(),
        work: 0,
        completed_prefix: 0,
    }
}

/// Shared member prerequisite consumer. Task IDs here always name a held
/// qualified group; ordinary typed task polling remains unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum MemberConsumerId {
    Relation(usize),
    QualifiedTask(usize),
}
impl MemberConsumerId {
    fn environment(self, scheduler: &Scheduler<'_>) -> EnvironmentId {
        match self {
            Self::Relation(id) => scheduler.relations[id].endpoint.environment,
            Self::QualifiedTask(id) => scheduler.tasks[id].root.environment,
        }
    }
    fn pending(self, scheduler: &Scheduler<'_>) -> usize {
        match self {
            Self::Relation(id) => scheduler.relations[id].pending,
            Self::QualifiedTask(id) => scheduler.tasks[id].waiting,
        }
    }
    fn enqueue(self, scheduler: &mut Scheduler<'_>) {
        scheduler.runnable.push_back(match self {
            Self::Relation(id) => Runnable::Relation(id),
            Self::QualifiedTask(id) => Runnable::Task(id),
        });
    }
    fn await_task(self, scheduler: &mut Scheduler<'_>, dependency: usize) {
        match self {
            Self::Relation(id) => {
                if !scheduler.relations[id].dependencies.contains(&dependency) {
                    scheduler.relations[id].dependencies.push(dependency);
                    scheduler.tasks[dependency].dependents.push(id);
                    scheduler.relations[id].pending += 1;
                }
            }
            Self::QualifiedTask(id) => {
                if !scheduler.tasks[id].hierarchy_waits.contains(&dependency) {
                    scheduler.tasks[id].hierarchy_waits.push(dependency);
                    scheduler
                        .qualified_dependents
                        .entry(dependency)
                        .or_default()
                        .push(id);
                    scheduler.tasks[id].waiting += 1;
                }
            }
        }
    }
    fn await_relation(self, scheduler: &mut Scheduler<'_>, dependency: usize) {
        match self {
            Self::Relation(id) => {
                scheduler.relations[dependency].relation_waiters.push(id);
                scheduler.relations[id].child_relations.insert(dependency);
                scheduler.relations[id].waits_on.push(dependency);
                scheduler.relations[id].pending += 1;
            }
            Self::QualifiedTask(id) => {
                scheduler.relations[dependency].waiters.push(id);
                scheduler.tasks[id].waits_on.push(dependency);
                scheduler.tasks[id].waiting += 1;
            }
        }
    }
}

fn suspend_access_reference<'source>(
    operation: &mut Resources<'_, 'source>,
    scheduler: &mut Scheduler<'source>,
    consumer: MemberConsumerId,
    continuation: CloseContinuationId,
    key: ReferenceKey,
) -> bool {
    continuation.assert_current(HierarchyProvenanceView::new(operation.hierarchy));
    assert_eq!(
        key.environment,
        consumer.environment(scheduler),
        "access prerequisites stay in the selected environment"
    );
    if !operation.session.charge_scope_steps(1) {
        return false;
    }
    let Some(task) = scheduler.admit(operation, key, None) else {
        return false;
    };
    match consumer {
        MemberConsumerId::Relation(id) => {
            scheduler.relations[id].close_continuation = Some(continuation);
            scheduler.relations[id].close_reference = Some((key, task));
        }
        MemberConsumerId::QualifiedTask(id) => {
            let wait = scheduler
                .qualified_members
                .get_mut(&id)
                .expect("held qualified group");
            wait.close_continuation = Some(continuation);
            wait.close_reference = Some((key, task));
        }
    }
    await_access_reference(scheduler, consumer, task);
    true
}

/// Shared Reference continuation bookkeeping for member access and typed seeds.
/// Admission always uses the caller's exact ReferenceKey before reaching here.
fn await_access_reference(scheduler: &mut Scheduler<'_>, consumer: MemberConsumerId, task: usize) {
    if scheduler.tasks[task].answer.is_some() {
        consumer.enqueue(scheduler);
    } else {
        consumer.await_task(scheduler, task);
    }
}

fn suspend_access_members<'source>(
    operation: &mut Resources<'_, 'source>,
    scheduler: &mut Scheduler<'source>,
    consumer: MemberConsumerId,
    continuation: CloseContinuationId,
    request: MemberSelectionRequest,
) -> bool {
    continuation.assert_current(HierarchyProvenanceView::new(operation.hierarchy));
    let Some(frame) = MemberSelectionFrame::new(operation, request) else {
        return false;
    };
    match consumer {
        MemberConsumerId::Relation(id) => {
            scheduler.relations[id].close_continuation = Some(continuation);
            scheduler.relations[id].member_selection = Some(Box::new(frame));
        }
        MemberConsumerId::QualifiedTask(id) => {
            let wait = scheduler
                .qualified_members
                .get_mut(&id)
                .expect("held qualified group");
            wait.close_continuation = Some(continuation);
            wait.member_selection = Some(Box::new(frame));
        }
    }
    consumer.enqueue(scheduler);
    true
}

enum MemberConsumerPoll {
    Pending,
    Ready(MemberSelection),
    Cancelled,
}

/// One selection/order driver and one prerequisite admission algorithm for
/// source relations and typed qualified groups.
fn poll_member_consumer<'source>(
    operation: &mut Resources<'_, 'source>,
    scheduler: &mut Scheduler<'source>,
    provider: &mut (impl RootProvider + ?Sized),
    consumer: MemberConsumerId,
    frame: &mut MemberSelectionFrame<'source>,
) -> StoreResult<MemberConsumerPoll> {
    let environment = consumer.environment(scheduler);
    let mut discharged_provider_reasons = BTreeSet::new();
    let before = operation.hierarchy.order_work;
    let session = operation.session.resolution_session;
    let polled = frame.poll(operation, &mut |requests| {
        Ok(scheduler.member_readiness(
            requests,
            environment,
            consumer,
            session,
            provider,
            &mut discharged_provider_reasons,
        ))
    })?;
    if operation.session.resolution_stopped() {
        return Ok(MemberConsumerPoll::Cancelled);
    }
    if let MemberConsumerId::Relation(id) = consumer {
        scheduler.relations[id].order_cost += operation.hierarchy.order_work - before;
    }
    frame
        .discharged_provider_reasons
        .extend(discharged_provider_reasons);
    match polled {
        MemberSelectionPoll::Ready(selection) => {
            match consumer {
                MemberConsumerId::Relation(id) => {
                    let endpoint = scheduler.relations[id].endpoint.clone();
                    scheduler
                        .query_scopes
                        .entry(endpoint)
                        .or_default()
                        .query_obligations
                        .union(&selection.query_obligations);
                }
                MemberConsumerId::QualifiedTask(id) => {
                    let reference = scheduler.tasks[id].root.reference;
                    scheduler.tasks[id]
                        .frame
                        .as_mut()
                        .expect("held member consumer")
                        .evaluation
                        .as_mut()
                        .expect("held member evaluation")
                        .query_obligations
                        .node(QueryNode::Hierarchy(reference))
                        .union(&selection.query_obligations);
                }
            }
            return Ok(MemberConsumerPoll::Ready(selection));
        }
        MemberSelectionPoll::Cancelled => return Ok(MemberConsumerPoll::Cancelled),
        MemberSelectionPoll::Continue => consumer.enqueue(scheduler),
        MemberSelectionPoll::AwaitingHierarchyReferences(references) => {
            assert!(!references.is_empty());
            for reference in references {
                let Some(dependency) = scheduler.admit(
                    operation,
                    ReferenceKey {
                        reference,
                        environment,
                    },
                    None,
                ) else {
                    return Ok(MemberConsumerPoll::Cancelled);
                };
                if let Some(answer) = &scheduler.tasks[dependency].answer {
                    let mut evaluation =
                        FactEvaluation::new(operation.session, operation.hierarchy, reference);
                    if !evaluation.publish_qualified_hierarchy_reference(reference, answer)? {
                        return Ok(MemberConsumerPoll::Cancelled);
                    }
                } else {
                    scheduler.tasks[dependency].hierarchy_answer_needed = true;
                    consumer.await_task(scheduler, dependency);
                }
            }
            if consumer.pending(scheduler) == 0 {
                consumer.enqueue(scheduler);
            }
        }
        MemberSelectionPoll::AwaitingDependencies(endpoints) => {
            let mut seen = HashSet::default();
            for endpoint in endpoints {
                let endpoint = RelationKey {
                    endpoint,
                    environment,
                };
                if !operation.session.charge_scope_steps(1) {
                    return Ok(MemberConsumerPoll::Cancelled);
                }
                let dependency = if let Some(&dependency) = scheduler.relation_ids.get(&endpoint) {
                    dependency
                } else {
                    let discovery = provider.discover(&endpoint, operation.session)?;
                    match scheduler
                        .install_provider_relation(operation, endpoint, discovery, provider)
                    {
                        RelationAdmission::Ready(id) => id,
                        RelationAdmission::Cancelled => return Ok(MemberConsumerPoll::Cancelled),
                    }
                };
                if !scheduler.relations[dependency].closed && seen.insert(dependency) {
                    consumer.await_relation(scheduler, dependency);
                    scheduler.replayed_relations.insert((consumer, dependency));
                }
            }
            if consumer.pending(scheduler) == 0 {
                consumer.enqueue(scheduler);
            }
        }
    }
    Ok(MemberConsumerPoll::Pending)
}

/// Run preparation, owner selection, and access through the same parked
/// prerequisite state. A poll never calls another evaluator.
fn poll_qualified_member_consumer<'source>(
    operation: &mut Resources<'_, 'source>,
    scheduler: &mut Scheduler<'source>,
    provider: &mut (impl RootProvider + ?Sized),
    task: usize,
    active: &mut HashSet<QualifiedMemberId>,
) -> StoreResult<bool> {
    use crate::resolution::demand_reads::Read;
    let Some(receiver_uses) = scheduler.tasks[task]
        .frame
        .as_mut()
        .expect("held typed task")
        .reacquire_receiver_uses(operation)?
    else {
        return Ok(false);
    };
    let mut wait = scheduler
        .qualified_members
        .remove(&task)
        .expect("held qualified group");
    assert!(
        active.contains(&wait.id),
        "qualified reply uses the actual live request serial"
    );
    if let Some(mut frame) = wait.member_selection.take() {
        let polled = poll_member_consumer(
            operation,
            scheduler,
            provider,
            MemberConsumerId::QualifiedTask(task),
            &mut frame,
        )?;
        match polled {
            MemberConsumerPoll::Ready(mut selection) => {
                selection
                    .discharged_provider_reasons
                    .extend(frame.discharged_provider_reasons);
                frame
                    .evaluation
                    .as_ref()
                    .expect("member phase is between polls")
                    .cancellation_reasons
                    .include_retained_evidence(
                        &mut scheduler.evidence,
                        operation.session.cancellation,
                        &mut scheduler.work,
                    );
                selection.completion = selection.completion.combine(&wait.completion);
                match wait.phase {
                    QualifiedMemberPhase::Selecting => {
                        wait.selection = Some(selection);
                        wait.phase = QualifiedMemberPhase::Access;
                    }
                    QualifiedMemberPhase::Preparing
                    | QualifiedMemberPhase::Access
                    | QualifiedMemberPhase::Constructing => {
                        assert!(wait.close_continuation.is_some());
                        wait.continuation_members = Some(selection);
                    }
                }
                scheduler.qualified_members.insert(task, wait);
                scheduler.runnable.push_back(Runnable::Task(task));
            }
            MemberConsumerPoll::Pending => {
                wait.member_selection = Some(frame);
                scheduler.qualified_members.insert(task, wait);
            }
            MemberConsumerPoll::Cancelled => {
                wait.member_selection = Some(frame);
                scheduler.qualified_members.insert(task, wait);
                return Ok(false);
            }
        }
        return Ok(true);
    }
    let provenance = HierarchyProvenanceView::new(operation.hierarchy);
    wait.id.assert_current(provenance);
    let reference_reply = wait.close_reference.take();
    let terminal_reference = reference_reply.and_then(|_| {
        scheduler
            .access_reference_answers
            .remove(&MemberConsumerId::QualifiedTask(task))
    });
    let members_reply = wait.continuation_members.take();
    let resume = match (
        wait.close_continuation.take(),
        members_reply.as_ref(),
        reference_reply,
    ) {
        (None, None, None) => CloseResume::Start,
        (Some(continuation), Some(selection), None) => {
            continuation.assert_current(provenance);
            CloseResume::Members {
                continuation,
                selection,
            }
        }
        (Some(continuation), None, Some((key, dependency))) => {
            continuation.assert_current(provenance);
            assert_eq!(scheduler.tasks[dependency].root, key);
            CloseResume::Reference {
                continuation,
                key,
                answer: terminal_reference
                    .as_deref()
                    .or_else(|| scheduler.tasks[dependency].answer.as_ref())
                    .expect("reference prerequisite is terminal"),
            }
        }
        _ => panic!("one exact qualified continuation receives one reply"),
    };
    let hook = provider
        .qualified_members()
        .expect("registered group retains its provider");
    let progress = if let TypedPrerequisiteInput::Construction(input) = &wait.input {
        hook.poll_construction(input, provenance, resume, operation.session)?
            .map(TypedPrerequisiteAnswer::Construction)
    } else {
        let progress = match wait.phase {
            QualifiedMemberPhase::Preparing => {
                match hook.prepare_qualified_member(
                    wait.id,
                    wait.input.member(),
                    provenance,
                    resume,
                    operation.session,
                )? {
                    CloseProgress::Ready(MemberSelectionOutcome::OwnDictionary(owners)) => {
                        wait.selection = Some(MemberSelection {
                            own_dictionary: true,
                            query_obligations: super::super::QueryObligations::empty(),
                            order: None,
                            provenance: provenance.selection(Default::default()),
                            owners,
                            completion: wait.input.member().completion.clone(),
                            discharged_provider_reasons: Default::default(),
                        });
                        wait.phase = QualifiedMemberPhase::Access;
                        scheduler.qualified_members.insert(task, wait);
                        scheduler.runnable.push_back(Runnable::Task(task));
                        return Ok(true);
                    }
                    CloseProgress::Ready(MemberSelectionOutcome::AdmittedBinding(token)) => {
                        let reference = wait.input.reference().reference;
                        let answer = ResolutionAnswer::new(
                            vec![token],
                            Vec::new(),
                            ResolutionCompletion::Complete,
                        );
                        let complete = scheduler.tasks[task]
                            .frame
                            .as_mut()
                            .expect("held binding task")
                            .resume_qualified_answer(operation, reference, answer, Vec::new())?;
                        hook.cancel_qualified_member(wait.id);
                        active.remove(&wait.id);
                        scheduler.tasks[task].waiting = 0;
                        scheduler.tasks[task].hierarchy_waits.clear();
                        scheduler.tasks[task].waits_on.clear();
                        if complete {
                            scheduler.runnable.push_back(Runnable::Task(task));
                        }
                        return Ok(complete);
                    }
                    CloseProgress::Ready(MemberSelectionOutcome::QualifierIsNamespace) => {
                        let complete = scheduler.tasks[task]
                            .frame
                            .as_mut()
                            .expect("held typed task")
                            .resume_qualified_namespace(
                                operation,
                                wait.input.reference().reference,
                                wait.input.member().route_ordinal,
                            )?;
                        if !complete {
                            scheduler.qualified_members.insert(task, wait);
                            return Ok(false);
                        }
                        hook.cancel_qualified_member(wait.id);
                        active.remove(&wait.id);
                        scheduler.tasks[task].hierarchy_waits.clear();
                        scheduler.tasks[task].waits_on.clear();
                        scheduler.runnable.push_back(Runnable::Task(task));
                        return Ok(true);
                    }
                    CloseProgress::Ready(MemberSelectionOutcome::Ready {
                        request: Some(request),
                        completion,
                    }) => {
                        assert_eq!(
                            request.policy.identity().0,
                            wait.input.member().registration.hierarchy_identity,
                            "executable hierarchy policy matches the language registration"
                        );
                        assert_eq!(request.reference, wait.input.reference().reference);
                        assert_eq!(
                            request.language,
                            wait.input.member().registration.language,
                            "owner selection uses the registered provenance language"
                        );
                        wait.completion = wait.completion.combine(&completion);
                        let Some(frame) = MemberSelectionFrame::new(operation, request) else {
                            scheduler.qualified_members.insert(task, wait);
                            return Ok(false);
                        };
                        wait.member_selection = Some(Box::new(frame));
                        wait.phase = QualifiedMemberPhase::Selecting;
                        scheduler.qualified_members.insert(task, wait);
                        scheduler.runnable.push_back(Runnable::Task(task));
                        return Ok(true);
                    }
                    CloseProgress::Ready(
                        MemberSelectionOutcome::Ready {
                            request: None,
                            completion,
                        }
                        | MemberSelectionOutcome::Unavailable(completion),
                    ) => CloseProgress::Ready(Read::Unavailable {
                        reason: RootUnavailableReason::IncompletePreparation,
                        completion,
                    }),
                    CloseProgress::Ready(MemberSelectionOutcome::Cancelled(completion))
                    | CloseProgress::Cancelled(completion) => CloseProgress::Cancelled(completion),
                    CloseProgress::Members {
                        continuation,
                        request,
                        completion,
                    } => CloseProgress::Members {
                        continuation,
                        request,
                        completion,
                    },
                    CloseProgress::Reference {
                        continuation,
                        key,
                        completion,
                    } => CloseProgress::Reference {
                        continuation,
                        key,
                        completion,
                    },
                }
            }
            QualifiedMemberPhase::Access => hook.poll_qualified_member(
                wait.id,
                wait.selection
                    .as_ref()
                    .expect("access retains its original owner selection"),
                provenance,
                resume,
                operation.session,
            )?,
            QualifiedMemberPhase::Constructing => unreachable!("construction uses its value hook"),
            QualifiedMemberPhase::Selecting => unreachable!("selection phase retains its frame"),
        };
        progress.map(TypedPrerequisiteAnswer::Member)
    };
    let progress = match progress {
        CloseProgress::Ready(TypedPrerequisiteAnswer::Construction(mut value)) => {
            value.completion = value.completion.combine(&wait.completion);
            let TypedPrerequisiteInput::Construction(input) = wait.input else {
                unreachable!("a construction reply retains its construction input")
            };
            scheduler.tasks[task]
                .frame
                .as_mut()
                .expect("held typed task")
                .install_constructed_value(
                    input.output,
                    input.binding.targets()[0],
                    value,
                    &receiver_uses,
                );
            scheduler.tasks[task].hierarchy_waits.clear();
            scheduler.tasks[task].waits_on.clear();
            active.remove(&wait.id);
            scheduler.runnable.push_back(Runnable::Task(task));
            return Ok(true);
        }
        other => other.map(|answer| match answer {
            TypedPrerequisiteAnswer::Member(result) => result,
            TypedPrerequisiteAnswer::Construction(_) => {
                unreachable!("construction reply handled above")
            }
        }),
    };
    match progress {
        CloseProgress::Members {
            continuation,
            request,
            completion,
        } => {
            wait.completion = wait.completion.combine(&completion);
            scheduler.evidence.include(
                &completion,
                operation.session.cancellation,
                &mut scheduler.work,
            );
            scheduler.qualified_members.insert(task, wait);
            Ok(suspend_access_members(
                operation,
                scheduler,
                MemberConsumerId::QualifiedTask(task),
                continuation,
                request,
            ))
        }
        CloseProgress::Reference {
            continuation,
            key,
            completion,
        } => {
            wait.completion = wait.completion.combine(&completion);
            scheduler.evidence.include(
                &completion,
                operation.session.cancellation,
                &mut scheduler.work,
            );
            scheduler.qualified_members.insert(task, wait);
            Ok(suspend_access_reference(
                operation,
                scheduler,
                MemberConsumerId::QualifiedTask(task),
                continuation,
                key,
            ))
        }
        CloseProgress::Cancelled(completion)
        | CloseProgress::Ready(Read::Cancelled(completion)) => {
            wait.completion = wait.completion.combine(&completion);
            scheduler.qualified_members.insert(task, wait);
            Ok(false)
        }
        CloseProgress::Ready(mut result) => {
            if scheduler.member_query == Some(task) {
                if let Read::Ready { value, completion } = &mut result {
                    value.completion = value
                        .completion
                        .combine(completion)
                        .combine(&wait.completion);
                }
                scheduler.member_query_order = wait
                    .selection
                    .as_ref()
                    .and_then(|selection| selection.order);
                scheduler.member_query_result = Some(result);
                scheduler.tasks[task].frame = None;
                hook.cancel_qualified_member(wait.id);
                active.remove(&wait.id);
                return Ok(true);
            }
            let mut member_owners = Vec::new();
            let answer = match result {
                Read::Ready {
                    mut value,
                    completion,
                } => {
                    wait.completion = wait.completion.combine(&completion);
                    // The provider may discharge its own hierarchy evidence,
                    // but never the typed input or prerequisite obligations.
                    value.completion = value.completion.combine(&wait.completion);
                    scheduler.tasks[task]
                        .frame
                        .as_mut()
                        .expect("held member task")
                        .evaluation
                        .as_mut()
                        .expect("held member evaluator")
                        .query_obligations
                        .node(QueryNode::Hierarchy(wait.input.reference().reference))
                        .union(&value.query_obligations);
                    match value.into_typed_answer(
                        wait.input.reference().reference,
                        operation.session.resolution_session,
                        operation.session.cancellation,
                    )? {
                        Read::Ready {
                            value: (answer, evidence),
                            ..
                        } => {
                            member_owners = evidence.member_owners;
                            let completion = super::dedupe_access_denials(
                                operation.hierarchy,
                                answer.completion(),
                            );
                            if &completion == answer.completion() {
                                answer
                            } else {
                                super::answer_with_completion(answer, completion)
                            }
                        }
                        Read::Cancelled(completion) => {
                            wait.completion = wait.completion.combine(&completion);
                            scheduler.qualified_members.insert(task, wait);
                            return Ok(false);
                        }
                        Read::Unavailable { .. } => {
                            unreachable!("binding adaptation performs no unavailable reads")
                        }
                    }
                }
                Read::Unavailable { completion, .. } => {
                    wait.completion = wait.completion.combine(&completion);
                    // An empty answer is only sound while it stays incomplete.
                    assert_ne!(wait.completion, ResolutionCompletion::Complete);
                    ResolutionAnswer::new(Vec::new(), Vec::new(), wait.completion.clone())
                }
                Read::Cancelled(_) => unreachable!("cancelled read handled above"),
            };
            assert_eq!(scheduler.tasks[task].waiting, 0);
            scheduler.tasks[task].hierarchy_waits.clear();
            scheduler.tasks[task].waits_on.clear();
            let complete = scheduler.tasks[task]
                .frame
                .as_mut()
                .expect("held typed task")
                .resume_qualified_answer(
                    operation,
                    wait.input.reference().reference,
                    answer,
                    member_owners,
                )?;
            hook.cancel_qualified_member(wait.id);
            active.remove(&wait.id);
            if complete {
                scheduler.runnable.push_back(Runnable::Task(task));
            }
            Ok(complete)
        }
    }
}

fn assert_batch_arity(roots: usize) {
    assert!(roots > 0, "a demand batch resolves at least one root");
    assert!(
        roots <= MAX_REFERENCE_SEEDS_PER_BATCH,
        "a demand batch has {roots} roots; maximum is {MAX_REFERENCE_SEEDS_PER_BATCH}"
    );
}

/// Admit every root before the first poll, then run the FIFO loop.
///
/// Because every root is live before anything is polled, a prefix reference
/// that many of the batch's roots share is admitted, seeded and evaluated once
/// for the batch instead of once per dependent root, and two input positions
/// naming the same reference share one task and repeat its one answer. A task
/// admitted without a seed, which is every prefix task discovered inside the
/// loop, is seeded by the round that first polls it.
///
/// `metrics` receives the batch's shared work: the frames of the tasks that are
/// not roots of this batch. Each root's own frames stay with its resolution.
fn resolve_admitted_batch<'a>(
    operation: &mut Resources<'_, 'a>,
    mut scheduler: Scheduler<'a>,
    admitted: Vec<(ReferenceKey, Option<ReferenceSeed>)>,
    provider: &mut (impl RootProvider + ?Sized),
    metrics: &mut ResolutionBatchMetrics,
) -> StoreResult<BatchOutcome> {
    let root_seed_completions = admitted
        .iter()
        .filter_map(|(root, seed)| {
            let seed = seed.as_ref()?;
            matches!(seed.completion(), ResolutionCompletion::Incomplete(_))
                .then(|| (root.reference, seed.completion().clone()))
        })
        .collect::<Vec<_>>();
    let mut root_tasks = Vec::with_capacity(admitted.len());
    for (root, seed) in admitted {
        let Some(id) = scheduler.admit(operation, root, seed) else {
            return Ok(scheduler.cancelled(operation));
        };
        root_tasks.push(id);
    }
    // Roots are admitted before anything else, so a task id below this count is
    // a root of this batch and every id at or above it is a shared prefix.
    let root_task_count = scheduler.tasks.len();
    match drive_scheduler(
        operation,
        scheduler,
        provider,
        root_seed_completions,
        |scheduler| scheduler.completed_prefix >= root_task_count,
    )? {
        SchedulerOutcome::Ready(mut scheduler) => {
            scheduler.retain_completed_roots(operation, provider.as_dyn_root_provider());
            Ok(BatchOutcome::Ready(scheduler.take_root_resolutions(
                &root_tasks,
                root_task_count,
                metrics,
            )))
        }
        SchedulerOutcome::Incomplete(mut scheduler, mut outcome) => {
            scheduler.finish_incomplete_roots(
                operation,
                root_task_count,
                Some(provider.as_dyn_root_provider()),
            )?;
            if operation.session.cancellation.is_cancelled()
                || operation.session.resolution_stopped()
            {
                return Ok(scheduler.cancelled(operation));
            }
            // Incomplete roots are request-local; only independently completed
            // roots were eligible for memo retention before finalization.
            let answers = scheduler
                .take_root_resolutions(&root_tasks, root_task_count, metrics)
                .into_iter()
                .map(|resolution| {
                    metrics.accumulate(resolution.metrics);
                    resolution.answer
                })
                .collect();
            match &mut outcome {
                BatchOutcome::Unavailable { root_answers, .. }
                | BatchOutcome::Unsupported(Unsupported::CyclicPrefixDependency {
                    root_answers,
                    ..
                }) => *root_answers = answers,
                _ => unreachable!("an incomplete scheduler retains its failure"),
            }
            Ok(outcome)
        }
        SchedulerOutcome::Terminal(outcome) => Ok(outcome),
    }
}

enum SchedulerOutcome<'source> {
    Ready(Box<Scheduler<'source>>),
    Terminal(BatchOutcome),
    Incomplete(Box<Scheduler<'source>>, BatchOutcome),
}

/// Drive reference tasks and relation member selection in one dependency graph.
/// The completion predicate chooses the caller's requested roots or endpoint;
/// both use the same admission, cancellation and cycle handling.
fn drive_scheduler<'source>(
    operation: &mut Resources<'_, 'source>,
    mut scheduler: Scheduler<'source>,
    provider: &mut (impl RootProvider + ?Sized),
    root_seed_completions: Vec<(SemanticId, ResolutionCompletion)>,
    is_complete: impl Fn(&Scheduler<'source>) -> bool,
) -> StoreResult<SchedulerOutcome<'source>> {
    let mut active_closes = std::mem::take(&mut scheduler.close_waiters);
    let mut active_qualified = scheduler
        .qualified_members
        .values()
        .map(|wait| wait.id)
        .collect::<HashSet<_>>();
    let mut result = drive_scheduler_inner(
        operation,
        scheduler,
        provider,
        root_seed_completions,
        is_complete,
        &mut active_closes,
        &mut active_qualified,
    );
    if !active_qualified.is_empty() {
        if let Ok(SchedulerOutcome::Ready(scheduler) | SchedulerOutcome::Incomplete(scheduler, _)) =
            &mut result
        {
            for (&id, wait) in &mut scheduler.qualified_members {
                for dependency in std::mem::take(&mut scheduler.tasks[id].waits_on) {
                    scheduler.relations[dependency]
                        .waiters
                        .retain(|waiter| *waiter != id);
                }
                for dependency in std::mem::take(&mut scheduler.tasks[id].hierarchy_waits) {
                    if let Some(waiters) = scheduler.qualified_dependents.get_mut(&dependency) {
                        waiters.retain(|waiter| *waiter != id);
                    }
                }
                wait.close_continuation = None;
                wait.continuation_members = None;
                wait.close_reference = None;
                if let Some(frame) = wait.member_selection.take() {
                    frame
                        .evaluation
                        .as_ref()
                        .expect("member phase is between polls")
                        .cancellation_reasons
                        .include_retained_evidence(
                            &mut scheduler.evidence,
                            operation.session.cancellation,
                            &mut scheduler.work,
                        );
                    wait.completion = wait.completion.combine(&frame.completion);
                    frame.abandon(operation);
                }
            }
        }
        let hook = provider
            .qualified_members()
            .expect("an active qualified slot has a provider");
        for id in active_qualified {
            hook.cancel_qualified_member(id);
        }
    }
    if !active_closes.is_empty() {
        if let Ok(SchedulerOutcome::Ready(scheduler) | SchedulerOutcome::Incomplete(scheduler, _)) =
            &mut result
        {
            // Remove each waiter before invalidating its provider-side token.
            for id in 0..scheduler.relations.len() {
                if !active_closes.contains(&scheduler.relations[id].endpoint) {
                    continue;
                }
                for dependency in std::mem::take(&mut scheduler.relations[id].waits_on) {
                    scheduler.relations[dependency]
                        .relation_waiters
                        .retain(|waiter| *waiter != id);
                }
                for dependency in &scheduler.relations[id].dependencies {
                    scheduler.tasks[*dependency]
                        .dependents
                        .retain(|waiter| *waiter != id);
                }
                scheduler.relations[id].close_continuation = None;
                scheduler.relations[id].continuation_members = None;
                scheduler.relations[id].close_reference = None;
                if let Some(frame) = scheduler.relations[id].member_selection.take() {
                    frame
                        .evaluation
                        .as_ref()
                        .expect("member phase is between polls")
                        .cancellation_reasons
                        .include_retained_evidence(
                            &mut scheduler.evidence,
                            operation.session.cancellation,
                            &mut scheduler.work,
                        );
                    scheduler.evidence.include(
                        &frame.completion,
                        operation.session.cancellation,
                        &mut scheduler.work,
                    );
                    frame.abandon(operation);
                }
            }
        }
        for endpoint in active_closes {
            provider.cancel_close(&endpoint);
        }
    }
    result
}

fn drive_scheduler_inner<'source>(
    operation: &mut Resources<'_, 'source>,
    mut scheduler: Scheduler<'source>,
    provider: &mut (impl RootProvider + ?Sized),
    root_seed_completions: Vec<(SemanticId, ResolutionCompletion)>,
    is_complete: impl Fn(&Scheduler<'source>) -> bool,
    active_closes: &mut HashSet<RelationKey>,
    active_qualified: &mut HashSet<QualifiedMemberId>,
) -> StoreResult<SchedulerOutcome<'source>> {
    // The round: the leading run of runnable tasks, drained together so one
    // statement per keyed reader can carry all of their keys. Draining a FIFO
    // prefix and polling it in order, pushing every new runnable to the back,
    // is the same order a one-at-a-time loop uses.
    let mut round = Vec::new();
    loop {
        let cancellation = operation.session.cancellation;
        if cancellation.is_cancelled()
            || operation.session.resolution_stopped()
            || scheduler.evidence.cancellation_observed()
        {
            return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
        }
        if is_complete(&scheduler) {
            return Ok(SchedulerOutcome::Ready(Box::new(scheduler)));
        }
        round.clear();
        while let Some(&Runnable::Task(id)) = scheduler.runnable.front() {
            scheduler.runnable.pop_front();
            round.push(id);
        }
        if !round.is_empty() {
            merge_round_reads(operation, &mut scheduler, &round)?;
            match poll_round(
                operation,
                &mut scheduler,
                &round,
                provider,
                &is_complete,
                active_qualified,
            )? {
                RoundOutcome::Continue => continue,
                RoundOutcome::Ready => return Ok(SchedulerOutcome::Ready(Box::new(scheduler))),
                RoundOutcome::Cancelled => {
                    return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
                }
            }
        }
        let Some(runnable) = scheduler.runnable.pop_front() else {
            if scheduler.resume_drained_access_references(operation)? {
                continue;
            }
            if let Some((endpoint, reason)) = scheduler.relations.iter().find_map(|relation| {
                relation
                    .unavailable
                    .as_ref()
                    .map(|(reason, _)| (relation.endpoint.clone(), *reason))
            }) {
                return Ok(scheduler.unavailable(
                    operation,
                    endpoint.endpoint,
                    reason,
                    root_seed_completions,
                ));
            }
            // Every discover call has returned and every runnable task has
            // drained. The remaining finite dependency graph is cyclic. Keep
            // independently completed answers and name the blocked roots.
            // No cyclic relation is published.
            let mut pending_roots = scheduler
                .tasks
                .iter()
                .filter(|task| task.answer.is_none())
                .map(|task| task.root.reference)
                .collect::<Vec<_>>();
            // A member-selection cycle can leave all positioned receivers
            // terminal while only relation-to-relation edges remain blocked.
            // Name those selections' source references instead of assuming a
            // live ordinary reference task must still exist.
            for relation in &scheduler.relations {
                if let Some(frame) = &relation.member_selection {
                    let reference = frame
                        .evaluation
                        .as_ref()
                        .expect("member phase is between polls")
                        .root;
                    if !pending_roots.contains(&reference) {
                        pending_roots.push(reference);
                    }
                }
            }
            assert!(
                !pending_roots.is_empty(),
                "a drained scheduler with no pending root has an answer"
            );
            // Record typed evidence while the wait graph still exists. The
            // driver's cleanup detaches those edges before root finalization.
            let typed_cycles = scheduler
                .tasks
                .iter()
                .enumerate()
                .filter_map(|(id, task)| {
                    if task.answer.is_some() {
                        return None;
                    }
                    let (nodes, _, _, unavailable) =
                        scheduler.blocked_task_component(id, cancellation);
                    (!unavailable && scheduler.has_typed_reference_cycle(&nodes, cancellation))
                        .then_some(id)
                })
                .collect::<Vec<_>>();
            if cancellation.is_cancelled() {
                return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
            }
            for id in typed_cycles {
                let root = scheduler.tasks[id].root.reference;
                let completion =
                    ResolutionCompletion::incomplete([typed_fixed_point_cycle_reason(
                        operation.session,
                        operation.hierarchy,
                        root,
                        false,
                    )?]);
                let state = scheduler.tasks[id]
                    .frame
                    .as_mut()
                    .expect("a blocked typed task retains its frame")
                    .evaluation
                    .as_mut()
                    .expect("task is between polls");
                let gap = state
                    .forced_reference_gaps
                    .entry(root)
                    .or_insert(ResolutionCompletion::Complete);
                *gap = gap.combine(&completion);
            }
            let initial = ResolutionCompletion::incomplete(
                pending_roots
                    .iter()
                    .map(|&root| ResolutionIncompleteReason::CyclicPrefixDependency(root)),
            );
            let mut operands = vec![&initial];
            for relation in &scheduler.relations {
                operands.push(&relation.member_completion);
                if let Some(frame) = &relation.member_selection {
                    operands.push(&frame.completion);
                }
            }
            for wait in scheduler.qualified_members.values() {
                operands.push(&wait.completion);
                if let Some(frame) = &wait.member_selection {
                    operands.push(&frame.completion);
                }
            }
            let completion = ResolutionCompletion::combine_all_with_poll(operands, &mut || {
                cancellation.is_cancelled()
            })
            .unwrap_or_else(incomplete_cancelled);
            let outcome = BatchOutcome::Unsupported(Unsupported::CyclicPrefixDependency {
                pending_roots,
                pending_endpoints: scheduler
                    .relations
                    .iter()
                    .filter(|relation| !relation.closed)
                    .map(|relation| relation.endpoint.endpoint.clone())
                    .collect(),
                completion,
                root_answers: Vec::new(),
            });
            return Ok(SchedulerOutcome::Incomplete(Box::new(scheduler), outcome));
        };
        if !operation.session.charge_scope_steps(1) {
            return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
        }
        // The round above drained every leading runnable task, so the only
        // runnable this loop still takes one at a time is a relation.
        let Runnable::Relation(id) = runnable else {
            unreachable!("a drained round leaves no leading runnable task")
        };
        // Only the final dependency completion queues this work. No
        // whole-arena rescans occur between evaluator polls.
        assert!(!scheduler.relations[id].closed && scheduler.relations[id].pending == 0);
        let endpoint = scheduler.relations[id].endpoint.clone();
        let environment = endpoint.environment;
        if !scheduler.relations[id].member_requested
            && scheduler.relations[id].member_selection.is_none()
            && scheduler.relations[id].selected_members.is_none()
        {
            scheduler.relations[id].member_requested = true;
            let relation = &scheduler.relations[id];
            let inputs = relation.dependencies[..relation.prefix_count]
                .iter()
                .map(|&id| {
                    (
                        scheduler.tasks[id].root,
                        scheduler.tasks[id]
                            .answer
                            .as_ref()
                            .expect("positioned input is terminal"),
                    )
                })
                .collect::<Vec<_>>();
            let request = match provider.member_selection(&endpoint, &inputs, operation.session)? {
                MemberSelectionOutcome::Ready {
                    request,
                    completion,
                } => {
                    if completion != ResolutionCompletion::Complete {
                        scheduler
                            .evidence
                            .include(&completion, cancellation, &mut scheduler.work);
                    }
                    scheduler.relations[id].member_completion = completion;
                    request
                }
                MemberSelectionOutcome::AdmittedBinding(_)
                | MemberSelectionOutcome::OwnDictionary(_)
                | MemberSelectionOutcome::QualifierIsNamespace => {
                    unreachable!("namespace classification belongs to registered preparation")
                }
                MemberSelectionOutcome::Unavailable(completion) => {
                    scheduler
                        .evidence
                        .include(&completion, cancellation, &mut scheduler.work);
                    scheduler.relations[id].unavailable =
                        Some((RootUnavailableReason::IncompletePreparation, completion));
                    continue;
                }
                MemberSelectionOutcome::Cancelled(completion) => {
                    scheduler
                        .evidence
                        .include(&completion, cancellation, &mut scheduler.work);
                    return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
                }
            };
            if let Some(request) = request {
                assert_eq!(
                    environment, CALLER_ENVIRONMENT,
                    "G0 does not enable remote member selection"
                );
                let Some(frame) = MemberSelectionFrame::new(operation, request) else {
                    return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
                };
                scheduler.relations[id].member_selection = Some(Box::new(frame));
            }
        }
        if let Some(mut frame) = scheduler.relations[id].member_selection.take() {
            let polled = poll_member_consumer(
                operation,
                &mut scheduler,
                provider,
                MemberConsumerId::Relation(id),
                &mut frame,
            )?;
            scheduler.relations[id].member_selection = Some(frame);
            match polled {
                MemberConsumerPoll::Pending => continue,
                MemberConsumerPoll::Cancelled => {
                    return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
                }
                MemberConsumerPoll::Ready(mut selection) => {
                    let frame = scheduler.relations[id]
                        .member_selection
                        .take()
                        .expect("completed member phase");
                    selection
                        .discharged_provider_reasons
                        .extend(frame.discharged_provider_reasons);
                    if !selection.discharged_provider_reasons.is_empty() {
                        scheduler
                            .closure_discharges
                            .entry(scheduler.relations[id].endpoint.clone())
                            .or_default()
                            .discharged_provider_reasons
                            .extend(selection.discharged_provider_reasons.iter().copied());
                    }
                    selection.completion = selection
                        .completion
                        .combine(&scheduler.relations[id].member_completion);
                    frame
                        .evaluation
                        .as_ref()
                        .expect("member phase is between polls")
                        .cancellation_reasons
                        .include_retained_evidence(
                            &mut scheduler.evidence,
                            cancellation,
                            &mut scheduler.work,
                        );
                    if scheduler.relations[id].close_continuation.is_some() {
                        scheduler.relations[id].continuation_members = Some(selection);
                    } else {
                        scheduler.relations[id].selected_members = Some(selection);
                    }
                }
            }
        }
        if cancellation.is_cancelled()
            || operation.session.resolution_stopped()
            || scheduler.evidence.cancellation_observed()
        {
            return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
        }
        // A query may request the member selection itself, without publishing
        // a lexical relation. Existing endpoint callers finish after closure.
        if is_complete(&scheduler) {
            return Ok(SchedulerOutcome::Ready(Box::new(scheduler)));
        }
        let child_cost = scheduler.relations[id]
            .child_relations
            .iter()
            .map(|child| scheduler.relations[*child].order_cost)
            .sum::<usize>();
        let relation = &mut scheduler.relations[id];
        if !relation.prefix_charged {
            if !operation.session.charge_scope_steps(relation.prefix_count) {
                return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
            }
            relation.prefix_charged = true;
        }
        let inputs = relation.dependencies[..relation.prefix_count]
            .iter()
            .map(|&id| {
                (
                    scheduler.tasks[id].root,
                    scheduler.tasks[id]
                        .answer
                        .as_ref()
                        .expect("positioned input is terminal"),
                )
            })
            .collect::<Vec<_>>();
        // Consume the outstanding suspension before invoking any resume code.
        let continuation = relation.close_continuation.take();
        let resumed = relation.continuation_members.take();
        let reference_reply = relation.close_reference.take();
        let terminal_reference = reference_reply.and_then(|_| {
            scheduler
                .access_reference_answers
                .remove(&MemberConsumerId::Relation(id))
        });
        let provenance = HierarchyProvenanceView::new(operation.hierarchy);
        let resume = match (continuation, resumed.as_ref(), reference_reply) {
            (None, None, None) => CloseResume::Start,
            (Some(continuation), None, Some((key, task))) => {
                continuation.assert_current(provenance);
                assert_eq!(scheduler.tasks[task].root, key);
                CloseResume::Reference {
                    continuation,
                    key,
                    answer: terminal_reference
                        .as_deref()
                        .or_else(|| scheduler.tasks[task].answer.as_ref())
                        .expect("reference wait is terminal"),
                }
            }
            (Some(continuation), Some(selection), None) => {
                continuation.assert_current(provenance);
                CloseResume::Members {
                    continuation,
                    selection,
                }
            }
            _ => panic!("a continuation and its exact member reply become ready together"),
        };
        let outcome = match provider.poll_close(
            &endpoint,
            &inputs,
            relation.selected_members.as_ref(),
            &relation.member_completion,
            provenance,
            resume,
            operation.session,
        )? {
            CloseProgress::Ready(RootClosure::Cancelled(completion))
            | CloseProgress::Cancelled(completion) => {
                scheduler
                    .evidence
                    .include(&completion, cancellation, &mut scheduler.work);
                return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
            }
            CloseProgress::Ready(outcome) => outcome,
            CloseProgress::Reference {
                continuation,
                key,
                completion,
            } => {
                continuation.assert_current(provenance);
                assert_eq!(
                    key.environment, environment,
                    "access prerequisites stay in the selected environment"
                );
                scheduler
                    .evidence
                    .include(&completion, cancellation, &mut scheduler.work);
                active_closes.insert(endpoint.clone());
                if !suspend_access_reference(
                    operation,
                    &mut scheduler,
                    MemberConsumerId::Relation(id),
                    continuation,
                    key,
                ) {
                    return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
                }
                continue;
            }
            CloseProgress::Members {
                continuation,
                request,
                completion,
            } => {
                continuation.assert_current(provenance);
                scheduler
                    .evidence
                    .include(&completion, cancellation, &mut scheduler.work);
                active_closes.insert(endpoint.clone());
                if !suspend_access_members(
                    operation,
                    &mut scheduler,
                    MemberConsumerId::Relation(id),
                    continuation,
                    request,
                ) {
                    return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
                }
                continue;
            }
        };
        let outcome = outcome.combine(&relation.member_completion);
        relation.order_cost += child_cost;
        let completion = outcome.completion();
        provider.record_order_cost(&relation.endpoint, relation.order_cost);
        let replay_count = relation.waiters.len() + relation.relation_waiters.len();
        let replay_steps = relation
            .order_cost
            .saturating_mul(replay_count.saturating_sub(1));
        if !operation.session.charge_scope_steps(replay_steps) {
            return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
        }
        if let Some(discharges) = scheduler.closure_discharges.get(&relation.endpoint)
            && !discharges.discharged_provider_reasons.is_empty()
        {
            provider.retain_member_provider_reasons(
                &relation.endpoint,
                &discharges.discharged_provider_reasons,
            );
        }
        let endpoint = relation.endpoint.clone();
        scheduler.replay_provider_closure(&endpoint, provider);
        let relation = &mut scheduler.relations[id];
        scheduler
            .evidence
            .include(completion, cancellation, &mut scheduler.work);
        if cancellation.is_cancelled()
            || operation.session.resolution_stopped()
            || scheduler.evidence.cancellation_observed()
        {
            return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
        }
        active_closes.remove(&relation.endpoint);
        relation.completion = Some(outcome);
        relation.closed = true;
        let relation_waiters = std::mem::take(&mut relation.relation_waiters);
        for waiter in std::mem::take(&mut relation.waiters) {
            if !operation.session.charge_scope_steps(1) {
                return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
            }
            let task = &mut scheduler.tasks[waiter];
            assert!(task.waiting > 0);
            task.waiting -= 1;
            if task.waiting == 0 {
                task.waits_on.clear();
                scheduler.runnable.push_back(Runnable::Task(waiter));
            }
        }
        for waiter in relation_waiters {
            if !operation.session.charge_scope_steps(1) {
                return Ok(SchedulerOutcome::Terminal(scheduler.cancelled(operation)));
            }
            let relation = &mut scheduler.relations[waiter];
            assert!(relation.pending > 0);
            relation.pending -= 1;
            if relation.pending == 0 {
                relation.waits_on.clear();
                scheduler.runnable.push_back(Runnable::Relation(waiter));
            }
        }
    }
}

/// How one round of polls ended.
enum RoundOutcome {
    /// Every task of the round was polled and the scheduler loop continues.
    Continue,
    /// Every root of this batch now has an answer.
    Ready,
    /// The scheduler must drain its retained evidence and stop.
    Cancelled,
}

fn readiness_after_closed_relation_replay(
    requests: &[OwnedBatchCandidateRequest<'_>],
    environment: EnvironmentId,
    relations: &[Relation],
    relation_ids: &HashMap<RelationKey, usize>,
    closure_discharges: &HashMap<RelationKey, ClosureDischarges>,
    replayed_endpoints: &HashSet<(SemanticId, EndpointSignature)>,
) -> DemandForwardReadiness {
    let closed = requests.iter().all(|request| {
        relation_ids
            .get(&RelationKey {
                endpoint: request.request.endpoint().clone(),
                environment,
            })
            .is_some_and(|&id| relations[id].closed)
    });
    let needs_replay = requests.iter().any(|request| {
        !replayed_endpoints.contains(&(request.owner, request.request.endpoint().clone()))
            && closure_discharges.contains_key(&RelationKey {
                endpoint: request.request.endpoint().clone(),
                environment,
            })
    });
    if closed && !needs_replay {
        DemandForwardReadiness::Ready
    } else {
        DemandForwardReadiness::AwaitingDependencies
    }
}

/// Poll every task of one round, in the FIFO order it was drained in.
///
/// This is the body a one-at-a-time loop ran per dequeued task, unchanged:
/// each task pays its own dequeue step, is polled once, and its outcome is
/// handled before the next task is polled. The checks the scheduler loop makes
/// before a dequeue are repeated before every poll, so a stop or a completed
/// batch ends the round exactly where it would have ended the loop.
fn poll_round<'a>(
    operation: &mut Resources<'_, 'a>,
    scheduler: &mut Scheduler<'a>,
    round: &[usize],
    provider: &mut (impl RootProvider + ?Sized),
    is_complete: &impl Fn(&Scheduler<'a>) -> bool,
    active_qualified: &mut HashSet<QualifiedMemberId>,
) -> StoreResult<RoundOutcome> {
    let mut awaiting_dependencies = Vec::new();
    for &id in round {
        let cancellation = operation.session.cancellation;
        if cancellation.is_cancelled()
            || operation.session.resolution_stopped()
            || scheduler.evidence.cancellation_observed()
        {
            return Ok(RoundOutcome::Cancelled);
        }
        if is_complete(scheduler) {
            return Ok(RoundOutcome::Ready);
        }
        if !operation.session.charge_scope_steps(1) {
            return Ok(RoundOutcome::Cancelled);
        }
        let environment = scheduler.tasks[id].root.environment;
        assert_eq!(
            environment, CALLER_ENVIRONMENT,
            "G0 does not enable remote task execution"
        );
        let Some(receiver_uses) = scheduler.tasks[id]
            .frame
            .as_mut()
            .expect("runnable task is live")
            .reacquire_receiver_uses(operation)?
        else {
            return Ok(RoundOutcome::Cancelled);
        };
        if let Some((reference, dependency)) = scheduler.typed_references.remove(&id) {
            let dependency_answer = scheduler.tasks[dependency]
                .answer
                .as_ref()
                .expect("a resumed typed prerequisite has its selected answer");
            let scope = dependency_answer.query_obligations.clone();
            let answer = dependency_answer.binding().clone();
            scheduler.tasks[id]
                .frame
                .as_mut()
                .expect("held typed task")
                .install_typed_reference_answer(
                    reference,
                    Arc::new(answer),
                    &scope,
                    &receiver_uses,
                );
            assert_eq!(scheduler.tasks[id].waiting, 0);
            scheduler.tasks[id].hierarchy_waits.clear();
        }
        if scheduler.qualified_members.contains_key(&id) {
            if !poll_qualified_member_consumer(
                operation,
                scheduler,
                provider,
                id,
                active_qualified,
            )? {
                return Ok(RoundOutcome::Cancelled);
            }
            continue;
        }
        let mut granted = Vec::new();
        scheduler.tasks[id]
            .frame
            .as_mut()
            .expect("runnable task is live")
            .inject_closure_discharges(&scheduler.closure_discharges, environment);
        scheduler.tasks[id]
            .frame
            .as_mut()
            .expect("runnable task is live")
            .inject_query_scopes(
                &scheduler.query_scopes,
                &scheduler.closure_discharges,
                environment,
            );
        let cached = if let Some((memo, access, context)) = operation.completed_roots {
            let task = &mut scheduler.tasks[id];
            let evaluation = task
                .frame
                .as_ref()
                .expect("runnable task is live")
                .evaluation
                .as_ref()
                .expect("task is between polls");
            if !task.memo_key_attempted && evaluation.root_seed.is_some() {
                task.memo_key_attempted = true;
                task.memo_key = evaluation.root_seed.as_ref().and_then(|seed| {
                    RootMemoKey::new(
                        operation.session,
                        task.root,
                        seed,
                        access,
                        context,
                        provider.as_dyn_root_provider(),
                    )
                });
                if task.memo_key.as_ref().is_some_and(|key| {
                    !key.matches_authority(operation.session, provider.as_dyn_root_provider())
                }) {
                    task.memo_key = None;
                }
                task.memo_key
                    .as_ref()
                    .and_then(|key| memo.lookup(key, operation.session))
            } else {
                None
            }
        } else {
            None
        };
        #[cfg(debug_assertions)]
        let mut yielded_endpoints = HashSet::default();
        let polled = if let Some(answer) = cached {
            Ok(DemandFactEvaluationPoll::Ready(Box::new(answer)))
        } else {
            // A frame can build its next page inside this poll. If that page
            // finds an already-closed relation, yield once so the same pre-poll
            // replay used after suspension can install its owned discharges.
            let frame = scheduler.tasks[id]
                .frame
                .as_ref()
                .expect("runnable task is live");
            let replayed_endpoints = frame
                .pending_requests()
                .iter()
                .map(|request| {
                    (
                        frame
                            .reference_frame()
                            .expect("pending requests belong to a reference frame")
                            .pending_request_owner(request),
                        request.endpoint().clone(),
                    )
                })
                .collect::<HashSet<_>>();
            let relations = &scheduler.relations;
            let relation_ids = &scheduler.relation_ids;
            let replayed_relations = &mut scheduler.replayed_relations;
            #[cfg(test)]
            let warm_replay_charges = &mut scheduler.warm_replay_charges;
            let bounded_session = operation.session.resolution_session;
            let closure_discharges = &scheduler.closure_discharges;
            let claims = &mut scheduler.claims;
            scheduler.tasks[id]
                .frame
                .as_mut()
                .expect("runnable task is live")
                .poll_with_dependencies(
                    operation.session,
                    operation.hierarchy,
                    operation.forward_candidate_artifacts,
                    operation.candidate_paths,
                    &mut |requests| {
                        let readiness = readiness_after_closed_relation_replay(
                            requests,
                            environment,
                            relations,
                            relation_ids,
                            closure_discharges,
                            &replayed_endpoints,
                        );
                        #[cfg(debug_assertions)]
                        if readiness == DemandForwardReadiness::AwaitingDependencies {
                            yielded_endpoints.extend(requests.iter().map(|request| {
                                (request.owner, request.request.endpoint().clone())
                            }));
                        }
                        // A request that yields for closed-relation discharges is
                        // charged once, by charge_relation_replay on the pending
                        // path of the next poll; charging it here would charge it
                        // twice. Only requests that are ready now are charged here.
                        if readiness == DemandForwardReadiness::AwaitingDependencies {
                            return Ok(readiness);
                        }
                        for request in requests {
                            let relation = relation_ids[&RelationKey {
                                endpoint: request.request.endpoint().clone(),
                                environment,
                            }];
                            let consumer = (MemberConsumerId::QualifiedTask(id), relation);
                            if replayed_relations.contains(&consumer) {
                                continue;
                            }
                            if bounded_session.is_some_and(|session| {
                                !session.hierarchy_order_steps(relations[relation].order_cost)
                            }) {
                                return Ok(DemandForwardReadiness::AwaitingDependencies);
                            }
                            #[cfg(test)]
                            warm_replay_charges.push((
                                consumer.0,
                                relation,
                                relations[relation].order_cost,
                            ));
                            replayed_relations.insert(consumer);
                        }
                        Ok(DemandForwardReadiness::Ready)
                    },
                    &mut |reference| {
                        let reference = ReferenceKey {
                            reference,
                            environment,
                        };
                        match claims.get(&reference) {
                            Some(claim) if claim.owner == id || claim.bypass.contains(&id) => {
                                DemandedReferenceClaim::Claimed
                            }
                            Some(_) => DemandedReferenceClaim::AwaitOwner,
                            None => {
                                claims.insert(
                                    reference,
                                    DemandedReferenceOwner {
                                        owner: id,
                                        waiters: Vec::new(),
                                        bypass: HashSet::default(),
                                    },
                                );
                                granted.push(reference);
                                DemandedReferenceClaim::Claimed
                            }
                        }
                    },
                    Some(provider.as_dyn_root_provider()),
                )
        };
        scheduler.tasks[id].metrics = scheduler.tasks[id]
            .frame
            .as_ref()
            .expect("polled task retains its checkpoint")
            .evaluation
            .as_ref()
            .expect("task is between polls")
            .binding_metrics;
        // Error polls are terminal too. Propagate them before claim release
        // can turn the error into a cancellation that drains this frame.
        let polled = polled?;
        #[cfg(debug_assertions)]
        if matches!(polled, DemandFactEvaluationPoll::AwaitingDependencies) {
            let frame = scheduler.tasks[id]
                .frame
                .as_ref()
                .expect("suspended task retains its frame");
            let references = frame
                .reference_frame()
                .expect("pending requests belong to a reference frame");
            let pending = frame
                .pending_requests()
                .iter()
                .map(|request| {
                    (
                        references.pending_request_owner(request),
                        request.endpoint().clone(),
                    )
                })
                .collect::<HashSet<_>>();
            debug_assert!(
                yielded_endpoints.is_subset(&pending),
                "yielded requests must retain their owner and endpoint until replay: yielded={yielded_endpoints:?}, pending={pending:?}"
            );
        }
        let task = &mut scheduler.tasks[id];
        assert!(
            granted.is_empty() || task.claims.is_empty(),
            "a task claims references only when it opens a lexical frame"
        );
        task.claims.extend(granted);
        if !matches!(polled, DemandFactEvaluationPoll::Ready(_))
            && !release_task_claims(operation, scheduler, id)
        {
            return Ok(RoundOutcome::Cancelled);
        }
        match polled {
            DemandFactEvaluationPoll::Continue => scheduler.runnable.push_back(Runnable::Task(id)),
            DemandFactEvaluationPoll::Ready(mut answer) => {
                include_fact_answer_cancellation_evidence(
                    &mut scheduler.evidence,
                    &answer,
                    cancellation,
                    &mut scheduler.work,
                );
                let mut cancelled = cancellation.is_cancelled()
                    || operation.session.resolution_stopped()
                    || scheduler.evidence.cancellation_observed()
                    || answer
                        .completion()
                        .contains_reason(ResolutionIncompleteReason::Cancelled);
                // A cancelled evaluation can finish before registering its root prefix.
                if !cancelled {
                    let prefix_scope = scheduler.tasks[id]
                        .frame
                        .as_ref()
                        .and_then(|frame| frame.evaluation.as_ref())
                        .and_then(|state| {
                            prefix_read_scope_from_parts(
                                scheduler.tasks[id].root.reference,
                                &state.root_prefixes,
                                &state.member_applicability_answers,
                                &state.query_obligations,
                            )
                        });
                    if let Some(scope) = prefix_scope {
                        answer.query_obligations.union(&scope);
                        scheduler.tasks[id].memo_prefix_ready = true;
                    }
                    if select_universe_binding(
                        operation.session,
                        scheduler.tasks[id]
                            .frame
                            .as_ref()
                            .and_then(|frame| frame.evaluation.as_ref())
                            .map_or(Language::None, |state| {
                                if state.selected_route_language != Language::None {
                                    state.selected_route_language
                                } else {
                                    state
                                        .root_seed
                                        .as_ref()
                                        .map_or(Language::None, ReferenceSeed::language)
                                }
                            }),
                        scheduler.tasks[id].root.reference,
                        &mut answer,
                    )? {
                        super::include_resolution_answer_cancellation_evidence(
                            &mut scheduler.evidence,
                            answer.binding(),
                            cancellation,
                            &mut scheduler.work,
                        );
                    }
                    cancelled |= cancellation.is_cancelled()
                        || operation.session.resolution_stopped()
                        || scheduler.evidence.cancellation_observed();
                }
                // Claim release is cancellable work, so retire the terminal
                // frame and retain its answer first. The cancellation drain
                // must never cancel it twice or lose its answer's evidence.
                scheduler.tasks[id].frame = None;
                scheduler.tasks[id].answer = Some(*answer);
                if !release_task_claims(operation, scheduler, id) {
                    return Ok(RoundOutcome::Cancelled);
                }
                if !cancelled
                    && (scheduler.tasks[id].hierarchy_answer_needed
                        || !scheduler.tasks[id].hierarchy_dependents.is_empty())
                {
                    let root = scheduler.tasks[id].root.reference;
                    let mut evaluation =
                        FactEvaluation::new(operation.session, operation.hierarchy, root);
                    if !evaluation.publish_qualified_hierarchy_reference(
                        root,
                        scheduler.tasks[id].answer.as_ref().unwrap(),
                    )? {
                        return Ok(RoundOutcome::Cancelled);
                    }
                }
                while scheduler
                    .tasks
                    .get(scheduler.completed_prefix)
                    .is_some_and(|task| task.answer.is_some())
                {
                    scheduler.completed_prefix += 1;
                }
                if cancelled {
                    return Ok(RoundOutcome::Cancelled);
                }
                for waiter in std::mem::take(&mut scheduler.tasks[id].hierarchy_dependents) {
                    if !operation.session.charge_scope_steps(1) {
                        return Ok(RoundOutcome::Cancelled);
                    }
                    let task = &mut scheduler.tasks[waiter];
                    assert!(task.waiting > 0);
                    task.waiting -= 1;
                    if task.waiting == 0 {
                        task.hierarchy_waits.clear();
                        scheduler.runnable.push_back(Runnable::Task(waiter));
                    }
                }
                if let Some(waiters) = scheduler.qualified_dependents.remove(&id) {
                    for waiter in waiters {
                        if !operation.session.charge_scope_steps(1) {
                            return Ok(RoundOutcome::Cancelled);
                        }
                        let task = &mut scheduler.tasks[waiter];
                        assert!(task.waiting > 0);
                        task.waiting -= 1;
                        if task.waiting == 0 {
                            task.hierarchy_waits.clear();
                            scheduler.runnable.push_back(Runnable::Task(waiter));
                        }
                    }
                }
                for dependent in std::mem::take(&mut scheduler.tasks[id].dependents) {
                    if !operation.session.charge_scope_steps(1) {
                        return Ok(RoundOutcome::Cancelled);
                    }
                    let relation = &mut scheduler.relations[dependent];
                    assert!(relation.pending > 0);
                    relation.pending -= 1;
                    if relation.pending == 0 {
                        relation.waits_on.clear();
                        scheduler.runnable.push_back(Runnable::Relation(dependent));
                    }
                }
            }
            DemandFactEvaluationPoll::AwaitingQualifiedMember(mut input) => {
                input.reference.environment = environment;
                if provider.qualified_members().is_none() {
                    let answer = registered_qualified_open_answer(
                        operation.session,
                        operation.hierarchy,
                        input.reference.reference,
                        &input.completion,
                    )?;
                    if !scheduler.tasks[id]
                        .frame
                        .as_mut()
                        .expect("held typed task")
                        .resume_qualified_answer(
                            operation,
                            input.reference.reference,
                            answer,
                            Vec::new(),
                        )?
                    {
                        return Ok(RoundOutcome::Cancelled);
                    }
                    scheduler.runnable.push_back(Runnable::Task(id));
                    continue;
                }
                let request_id =
                    QualifiedMemberId::issue(HierarchyProvenanceView::new(operation.hierarchy));
                assert!(
                    scheduler
                        .qualified_members
                        .insert(
                            id,
                            QualifiedMemberWait {
                                id: request_id,
                                completion: input.completion.clone(),
                                input: TypedPrerequisiteInput::Member(*input),
                                member_selection: None,
                                selection: None,
                                continuation_members: None,
                                close_continuation: None,
                                close_reference: None,
                                phase: QualifiedMemberPhase::Preparing,
                            }
                        )
                        .is_none()
                );
                active_qualified.insert(request_id);
                scheduler.runnable.push_back(Runnable::Task(id));
            }
            DemandFactEvaluationPoll::AwaitingTypedConstruction(mut input) => {
                input.reference.environment = environment;
                let Some(_) = provider.qualified_members() else {
                    scheduler.tasks[id]
                        .frame
                        .as_mut()
                        .expect("held typed task")
                        .install_constructed_value(
                            input.output,
                            input.binding.targets()[0],
                            TypedConstructionResult {
                                value: None,
                                completion: ResolutionCompletion::Complete,
                            },
                            &receiver_uses,
                        );
                    scheduler.runnable.push_back(Runnable::Task(id));
                    continue;
                };
                let request_id =
                    QualifiedMemberId::issue(HierarchyProvenanceView::new(operation.hierarchy));
                assert!(
                    scheduler
                        .qualified_members
                        .insert(
                            id,
                            QualifiedMemberWait {
                                id: request_id,
                                completion: input.binding.completion().clone(),
                                input: TypedPrerequisiteInput::Construction(*input),
                                member_selection: None,
                                selection: None,
                                continuation_members: None,
                                close_continuation: None,
                                close_reference: None,
                                phase: QualifiedMemberPhase::Constructing,
                            }
                        )
                        .is_none()
                );
                active_qualified.insert(request_id);
                scheduler.runnable.push_back(Runnable::Task(id));
            }
            DemandFactEvaluationPoll::AwaitingTypedReference(reference) => {
                if !operation.session.charge_scope_steps(1) {
                    return Ok(RoundOutcome::Cancelled);
                }
                let Some(dependency) = scheduler.admit(
                    operation,
                    ReferenceKey {
                        reference,
                        environment,
                    },
                    None,
                ) else {
                    return Ok(RoundOutcome::Cancelled);
                };
                assert!(
                    scheduler
                        .typed_references
                        .insert(id, (reference, dependency))
                        .is_none()
                );
                await_access_reference(scheduler, MemberConsumerId::QualifiedTask(id), dependency);
            }
            DemandFactEvaluationPoll::AwaitingHierarchyReferences(references) => {
                assert!(!references.is_empty());
                assert_eq!(scheduler.tasks[id].waiting, 0);
                assert!(scheduler.tasks[id].hierarchy_waits.is_empty());
                for reference in references {
                    let Some(dependency) = scheduler.admit(
                        operation,
                        ReferenceKey {
                            reference,
                            environment,
                        },
                        None,
                    ) else {
                        return Ok(RoundOutcome::Cancelled);
                    };
                    if let Some(answer) = &scheduler.tasks[dependency].answer {
                        let mut evaluation =
                            FactEvaluation::new(operation.session, operation.hierarchy, reference);
                        if !evaluation.publish_qualified_hierarchy_reference(reference, answer)? {
                            return Ok(RoundOutcome::Cancelled);
                        }
                    } else {
                        scheduler.tasks[dependency].hierarchy_dependents.push(id);
                        scheduler.tasks[id].hierarchy_waits.push(dependency);
                        scheduler.tasks[id].waiting += 1;
                    }
                }
                if scheduler.tasks[id].waiting == 0 {
                    scheduler.runnable.push_back(Runnable::Task(id));
                }
            }
            DemandFactEvaluationPoll::AwaitingDemandedReference(reference) => {
                let reference = ReferenceKey {
                    reference,
                    environment,
                };
                if !operation.session.charge_scope_steps(1) {
                    return Ok(RoundOutcome::Cancelled);
                }
                let owner = scheduler
                    .claims
                    .get(&reference)
                    .expect("an awaited demanded reference has a live owner")
                    .owner;
                assert_ne!(owner, id, "a task never waits on its own claim");
                let Some(closes_a_cycle) =
                    demanded_reference_wait_closes_a_cycle(scheduler, id, owner, cancellation)
                else {
                    return Ok(RoundOutcome::Cancelled);
                };
                let claim = scheduler
                    .claims
                    .get_mut(&reference)
                    .expect("an awaited demanded reference has a live owner");
                if closes_a_cycle {
                    // The owner already waits, directly or through relations,
                    // on this task. Evaluating the reference here is what
                    // every task did before the claim existed.
                    record_resolution_work(ResolutionWork::WaitCycleBypass, 1);
                    claim.bypass.insert(id);
                    scheduler.runnable.push_back(Runnable::Task(id));
                } else {
                    claim.waiters.push(id);
                    scheduler.tasks[id].waiting += 1;
                    assert!(scheduler.tasks[id].claim_wait.replace(reference).is_none());
                }
            }
            DemandFactEvaluationPoll::AwaitingLanguageCallContext(reference, site) => {
                operation.session.block_completed_root_retention();
                let Some(source) = operation.session.typed_source.selected_type_heads() else {
                    return Ok(RoundOutcome::Cancelled);
                };
                let Some(context) =
                    source.produce_language_call_context(reference, site, cancellation)?
                else {
                    return Ok(RoundOutcome::Cancelled);
                };
                scheduler.tasks[id]
                    .frame
                    .as_mut()
                    .expect("suspended task")
                    .evaluation
                    .as_mut()
                    .expect("task is between polls")
                    .language_call_contexts
                    .insert((reference, site), context);
                scheduler.runnable.push_back(Runnable::Task(id));
            }
            DemandFactEvaluationPoll::AwaitingDependencies => {
                let endpoints = scheduler.tasks[id]
                    .frame
                    .as_ref()
                    .unwrap()
                    .pending_requests()
                    .iter()
                    .map(|request| RelationKey {
                        endpoint: request.endpoint().clone(),
                        environment,
                    })
                    .collect::<Vec<_>>();
                assert!(
                    !endpoints.is_empty(),
                    "pending task retains exact endpoint requests"
                );
                if provider.supports_batched_discoveries() {
                    awaiting_dependencies.push((id, endpoints));
                    continue;
                }
                let mut waiting = HashSet::default();
                for endpoint in endpoints {
                    if !operation.session.charge_scope_steps(1) {
                        return Ok(RoundOutcome::Cancelled);
                    }
                    let relation_id =
                        if let Some(&relation_id) = scheduler.relation_ids.get(&endpoint) {
                            relation_id
                        } else {
                            if !operation.session.charge_scope_steps(1) {
                                return Ok(RoundOutcome::Cancelled);
                            }
                            let discovery = provider.discover(&endpoint, operation.session)?;
                            match scheduler
                                .install_provider_relation(operation, endpoint, discovery, provider)
                            {
                                RelationAdmission::Ready(id) => id,
                                RelationAdmission::Cancelled => return Ok(RoundOutcome::Cancelled),
                            }
                        };
                    if !scheduler.relations[relation_id].closed && waiting.insert(relation_id) {
                        scheduler.relations[relation_id].waiters.push(id);
                        scheduler
                            .replayed_relations
                            .insert((MemberConsumerId::QualifiedTask(id), relation_id));
                        scheduler.tasks[id].waiting += 1;
                        scheduler.tasks[id].waits_on.push(relation_id);
                    } else if scheduler.relations[relation_id].closed
                        && !scheduler.charge_relation_replay(
                            MemberConsumerId::QualifiedTask(id),
                            relation_id,
                            operation.session.resolution_session,
                        )
                    {
                        return Ok(RoundOutcome::Cancelled);
                    }
                }
                if scheduler.tasks[id].waiting == 0 {
                    scheduler.runnable.push_back(Runnable::Task(id));
                }
            }
        }
    }
    if awaiting_dependencies.is_empty() {
        return Ok(RoundOutcome::Continue);
    }

    // Discover all new endpoints from this poll round together. Languages
    // with a keyed source can then batch those reads per blob while the
    // scheduler still installs relations in task and request order below.
    let mut new_endpoints = Vec::new();
    let mut seen_endpoints = HashSet::default();
    for (_, endpoints) in &awaiting_dependencies {
        for endpoint in endpoints {
            if !operation.session.charge_scope_steps(1) {
                return Ok(RoundOutcome::Cancelled);
            }
            if !scheduler.relation_ids.contains_key(endpoint)
                && seen_endpoints.insert(endpoint.clone())
            {
                if !operation.session.charge_scope_steps(1) {
                    return Ok(RoundOutcome::Cancelled);
                }
                new_endpoints.push(endpoint.clone());
            }
        }
    }
    let discovered = provider.discover_many(&new_endpoints, operation.session)?;
    assert_eq!(
        discovered.len(),
        new_endpoints.len(),
        "batched root discovery returns one result per endpoint"
    );
    let mut discovered = new_endpoints
        .into_iter()
        .zip(discovered)
        .collect::<HashMap<_, _>>();

    for (id, endpoints) in awaiting_dependencies {
        let mut waiting = HashSet::default();
        for endpoint in endpoints {
            let relation_id = if let Some(&relation_id) = scheduler.relation_ids.get(&endpoint) {
                relation_id
            } else {
                let discovery = discovered
                    .remove(&endpoint)
                    .expect("every new pending endpoint was batch-discovered");
                match scheduler.install_provider_relation(operation, endpoint, discovery, provider)
                {
                    RelationAdmission::Ready(id) => id,
                    RelationAdmission::Cancelled => return Ok(RoundOutcome::Cancelled),
                }
            };
            if !scheduler.relations[relation_id].closed && waiting.insert(relation_id) {
                scheduler.relations[relation_id].waiters.push(id);
                scheduler
                    .replayed_relations
                    .insert((MemberConsumerId::QualifiedTask(id), relation_id));
                scheduler.tasks[id].waiting += 1;
                scheduler.tasks[id].waits_on.push(relation_id);
            } else if scheduler.relations[relation_id].closed
                && !scheduler.charge_relation_replay(
                    MemberConsumerId::QualifiedTask(id),
                    relation_id,
                    operation.session.resolution_session,
                )
            {
                return Ok(RoundOutcome::Cancelled);
            }
        }
        // The readiness gate covered the complete lexical frontier.
        // Discovery may certify every endpoint as already served by the base
        // source, leaving no selected relation to await.
        if scheduler.tasks[id].waiting == 0 {
            scheduler.runnable.push_back(Runnable::Task(id));
        }
    }
    Ok(RoundOutcome::Continue)
}

// A claim lasts exactly as long as the lexical frame that took it. One
// frame answers every reference it claimed when it finishes; leaving that
// frame is what the waiters were waiting for. Ready tasks retire first.
fn release_task_claims<'a>(
    operation: &mut Resources<'_, 'a>,
    scheduler: &mut Scheduler<'a>,
    id: usize,
) -> bool {
    let task = &mut scheduler.tasks[id];
    if !task.claims.is_empty()
        && !task
            .frame
            .as_ref()
            .is_some_and(DemandFactEvaluationTask::holds_demanded_reference_claims)
    {
        for reference in std::mem::take(&mut task.claims) {
            if !release_demanded_reference(operation, scheduler, reference) {
                return false;
            }
        }
    }
    true
}

/// Release the demanded reference this task owned and wake what waited on it.
///
/// A waiter resumes as a miss. The owner publishes the operation's memo when
/// it finishes the reference cleanly and publishes nothing when it is
/// cancelled, so the waiter takes the memo in the first case and evaluates the
/// reference itself in the second. Returns false when waking the waiters
/// exhausted the request budget.
fn release_demanded_reference<'a>(
    operation: &mut Resources<'_, 'a>,
    scheduler: &mut Scheduler<'a>,
    reference: ReferenceKey,
) -> bool {
    let Some(claim) = scheduler.claims.remove(&reference) else {
        return true;
    };
    for waiter in claim.waiters {
        if !operation.session.charge_scope_steps(1) {
            return false;
        }
        let task = &mut scheduler.tasks[waiter];
        assert_eq!(task.claim_wait.take(), Some(reference));
        assert!(task.waiting > 0);
        task.waiting -= 1;
        if task.waiting == 0 {
            task.waits_on.clear();
            scheduler.runnable.push_back(Runnable::Task(waiter));
        }
    }
    true
}

/// Would this task waiting on that one close a cycle in the wait graph?
///
/// A task waits on the relations it registered for and on at most one demanded
/// reference another task owns; a relation waits on its prefix tasks that have
/// no answer yet. Walk those edges from the owner with an explicit stack: if
/// they reach the waiter, the wait would deadlock, and the waiter evaluates
/// the reference itself instead.
fn demanded_reference_wait_closes_a_cycle(
    scheduler: &Scheduler<'_>,
    waiter: usize,
    owner: usize,
    cancellation: &CancellationToken,
) -> Option<bool> {
    let mut seen = HashSet::default();
    let mut stack = vec![Runnable::Task(owner)];
    while let Some(node) = stack.pop() {
        if cancellation.is_cancelled() {
            return None;
        }
        if node == Runnable::Task(waiter) {
            return Some(true);
        }
        if !seen.insert(node) {
            continue;
        }
        match node {
            Runnable::Task(task) => {
                stack.extend(
                    scheduler.tasks[task]
                        .waits_on
                        .iter()
                        .copied()
                        .map(Runnable::Relation),
                );
                for &dependency in &scheduler.tasks[task].hierarchy_waits {
                    if scheduler.tasks[dependency].answer.is_none() {
                        stack.push(Runnable::Task(dependency));
                    }
                }
                if let Some(reference) = scheduler.tasks[task].claim_wait
                    && let Some(claim) = scheduler.claims.get(&reference)
                {
                    stack.push(Runnable::Task(claim.owner));
                }
            }
            Runnable::Relation(relation) => {
                let relation = &scheduler.relations[relation];
                if !relation.closed {
                    stack.extend(relation.waits_on.iter().copied().map(Runnable::Relation));
                    for &dependency in &relation.dependencies {
                        if scheduler.tasks[dependency].answer.is_none() {
                            stack.push(Runnable::Task(dependency));
                        }
                    }
                }
            }
        }
    }
    Some(false)
}

/// Read this round's keyed source rows once for the whole round.
///
/// Every frame of a round asks the same three keyed statements for its own one
/// or two keys, so a round's width is spent one key at a time. This collects
/// the keys of the frames that are ready for them, reads each statement once
/// for the deduplicated union, and publishes the rows to the operation's
/// artifact cache, which is where each frame's own poll then finds exactly its
/// own keys.
///
/// What stays per frame: readiness, so a frame whose endpoints are not closed
/// is left out of the merged read and polled unchanged; the budget, because
/// nothing here charges the session and each frame still charges the keys it
/// contributed when it takes them; and cancellation, because a merged read
/// that observes it publishes nothing and every frame then reads and retains
/// its own evidence. No frame's answer is built from another frame's rows.
///
/// Retention: the collected keys and the rows they return live for this call.
/// What outlives it is the operation's artifact cache, which already held
/// exactly these artifacts for its own lifetime.
fn merge_round_reads<'a>(
    operation: &mut Resources<'_, 'a>,
    scheduler: &mut Scheduler<'a>,
    round: &[usize],
) -> StoreResult<()> {
    if round.len() < 2 {
        return Ok(());
    }
    for &id in round {
        assert_eq!(
            scheduler.tasks[id].root.environment, CALLER_ENVIRONMENT,
            "G0 does not enable remote round reads"
        );
    }
    // One seed read for every task this round admitted. A prefix task arrives
    // without a seed and would otherwise read its own in its first lexical
    // frame; a root arrives with the one its batch already read.
    let unseeded = round
        .iter()
        .filter(|&&id| {
            scheduler.tasks[id]
                .frame
                .as_ref()
                .expect("runnable task is live")
                .unseeded_root()
        })
        .map(|&id| scheduler.tasks[id].root)
        .collect::<Vec<_>>();
    if unseeded.len() > 1 {
        for group in unseeded.chunks(MAX_REFERENCE_SEEDS_PER_BATCH) {
            let Some(mut seeds) = read_root_seeds(operation, group, scheduler)? else {
                return Ok(());
            };
            for &id in round {
                if let Some(seed) = seeds.remove(&scheduler.tasks[id].root) {
                    scheduler.tasks[id]
                        .frame
                        .as_mut()
                        .expect("runnable task is live")
                        .install_round_root_seed(seed);
                }
            }
        }
    }
    let cancellation = operation.session.cancellation;
    let maximum_page_rows =
        operation
            .session
            .resolution_session
            .map_or(MAX_SOURCE_ROWS_PER_BATCH, |session| {
                session
                    .scope_lookahead_limit()
                    .clamp(1, MAX_SOURCE_ROWS_PER_BATCH)
            });
    let Scheduler {
        tasks,
        relations,
        relation_ids,
        work,
        ..
    } = scheduler;
    let mut endpoints = Vec::new();
    let mut nodes = Vec::new();
    let mut hydrations = Vec::new();
    for &id in round {
        let environment = tasks[id].root.environment;
        let Some(frame) = tasks[id]
            .frame
            .as_mut()
            .and_then(DemandFactEvaluationTask::active_forward_frame)
        else {
            continue;
        };
        frame.round_endpoint_classifications(operation.forward_candidate_artifacts, &mut nodes);
        frame.round_candidate_hydrations(operation.candidate_paths, &mut hydrations);
        // Building the page is the work this frame's own poll does, and the
        // page its poll then reads is this one.
        let page = frame.round_request_page(cancellation);
        if page.is_empty()
            || !page.iter().all(|request| {
                relation_ids
                    .get(&RelationKey {
                        endpoint: request.endpoint().clone(),
                        environment,
                    })
                    .is_some_and(|&relation| relations[relation].closed)
            })
        {
            continue;
        }
        for request in page {
            let Some(endpoint) = request
                .endpoint()
                .clone_with_poll(&mut || poll_cancelled(cancellation, work))
            else {
                return Ok(());
            };
            endpoints.push(endpoint);
        }
    }
    prefetch_endpoint_classifications(
        operation.session.lexical_source,
        operation.forward_candidate_artifacts,
        &nodes,
        cancellation,
        work,
        &mut |definitions| operation.session.classification_member_owners(definitions),
    )?;
    prefetch_forward_candidate_artifacts(
        operation.session.lexical_source,
        operation.forward_candidate_artifacts,
        endpoints,
        maximum_page_rows,
        cancellation,
        work,
    )?;
    prefetch_candidate_hydrations(
        operation.session.lexical_source,
        operation.candidate_paths,
        &hydrations,
        cancellation,
        work,
    )?;
    Ok(())
}

/// Read every distinct root's seed in one batched statement set.
///
/// `None` means the read was cancelled: its evidence is already in the
/// scheduler's ledger and the caller must drain the scheduler. A root the
/// exhausted read reports absent is simply missing from the map; its task then
/// reads its own seed, which is the path that has always produced that root's
/// exhausted-absence lexical answer.
fn read_root_seeds<'a>(
    operation: &mut Resources<'_, 'a>,
    roots: &[ReferenceKey],
    scheduler: &mut Scheduler<'a>,
) -> StoreResult<Option<HashMap<ReferenceKey, ReferenceSeed>>> {
    let cancellation = operation.session.cancellation;
    let source = operation.session.lexical_source;
    let mut queries = Vec::with_capacity(roots.len());
    let mut queried = HashMap::default();
    for &root in roots {
        assert_eq!(
            root.environment, CALLER_ENVIRONMENT,
            "G0 does not enable remote source reads"
        );
        if queried.insert(root.reference, root).is_none() {
            queries.push(ResolutionQuery::new(root.reference));
        }
    }
    let outcome = source.lookup_reference_seeds(&queries, cancellation)?;
    let (rows, terminal, evidence) = outcome.into_parts();
    if terminal == ReferenceSeedReadTerminal::Cancelled {
        assert!(rows.is_empty(), "cancelled seed reads publish no rows");
        scheduler
            .evidence
            .include(&evidence, cancellation, &mut scheduler.work);
        scheduler
            .evidence
            .include_reason(ResolutionIncompleteReason::Cancelled);
        return Ok(None);
    }
    super::validate_reference_seed_rows(&rows, &queries, "demand batch seed read")?;
    let mut seeds = HashMap::default();
    for row in rows.into_vec() {
        let reference = row.query().reference();
        if let Some(seed) = row.into_seed() {
            assert!(
                seeds.insert(queried[&reference], seed).is_none(),
                "one batched seed read answers each reference once"
            );
        }
    }
    Ok(Some(seeds))
}

/// Run the shared selection phase without installing a lexical answer. The
/// caller retains the selected owners and their operation-local C3 provenance.
pub(super) fn select_members(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    request: MemberSelectionRequest,
) -> StoreResult<(Option<MemberSelection>, ResolutionCompletion)> {
    let symbols = [request.reference, request.lookup];
    select_with_frame(resources, provider, symbols, |resources| {
        MemberSelectionFrame::new(resources, request)
    })
    .map(|(selection, completion, _)| (selection, completion))
}

/// The same selection phase for a request that names no member.
pub(super) fn select_hierarchy(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    request: HierarchyDemandRequest,
) -> StoreResult<(
    Option<MemberSelection>,
    ResolutionCompletion,
    Option<HierarchyStop>,
)> {
    let symbols = [request.root, request.shape];
    let selected = select_with_frame(resources, provider, symbols, |resources| {
        MemberSelectionFrame::for_hierarchy(resources, request)
    })?;
    // The scheduler stops as cancelled whenever the resolution session stops.
    // Only the operation's token is cancellation: a stop with a live token,
    // such as a request store failure, is a provider stop that keeps the
    // walk's other evidence (#21369). Member selections keep the scheduler's
    // completion, which is their only stop signal.
    let cancellation = resources.session.cancellation;
    if let (None, completion, Some(HierarchyStop::Cancelled(_))) = &selected
        && let Some(evidence) = completion
            .without_reasons_with_poll(&[ResolutionIncompleteReason::Cancelled], &mut || {
                cancellation.is_cancelled()
            })
    {
        return Ok((
            None,
            evidence.clone(),
            Some(HierarchyStop::Provider(evidence)),
        ));
    }
    Ok(selected)
}

pub(super) fn prove_guard(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    request: HierarchyDemandRequest,
    rule: crate::resolution::BasePreservationRule,
) -> StoreResult<bool> {
    let owner = request.root;
    let policy = request.policy.identity();
    let symbols = [owner, request.shape];
    let (selection, completion, _) =
        select_with_frame(resources, provider, symbols, |resources| {
            MemberSelectionFrame::for_guard(resources, request, rule)
        })?;
    if selection.is_none()
        || completion != ResolutionCompletion::Complete
        || resources.session.cancellation.is_cancelled()
    {
        return Ok(false);
    }
    let key = hierarchy_policy::BaseGuardKey {
        owner: HierarchyOwnerKey { owner, policy },
        rule,
    };
    Ok(resources
        .hierarchy
        .base_guard_proofs
        .get(&key)
        .is_some_and(|proof| {
            proof
                .read(&mut super::super::QueryObligations::empty())
                .admitted
        }))
}

/// A scheduler refusal, retained with its endpoint and actual completion.
pub use crate::resolution::hierarchy_dto::HierarchyStop;

fn select_with_frame<'source>(
    resources: &mut Resources<'_, 'source>,
    provider: &mut (impl RootProvider + ?Sized),
    symbols: [SemanticId; 2],
    make_frame: impl FnOnce(&mut Resources<'_, 'source>) -> Option<MemberSelectionFrame<'source>>,
) -> StoreResult<(
    Option<MemberSelection>,
    ResolutionCompletion,
    Option<HierarchyStop>,
)> {
    let endpoint = RelationKey::caller(EndpointSignature::new(
        BindingNodeId::universal_root(),
        StackPattern::closed(symbols),
        StackPattern::closed(Vec::<BindingNodeId>::new()),
    ));
    let (mut scheduler, admission) = seed_close_scheduler(
        resources,
        &endpoint,
        Vec::new(),
        ResolutionCompletion::Complete,
    );
    let RelationAdmission::Ready(relation) = admission else {
        return Ok((
            None,
            incomplete_cancelled(),
            Some(HierarchyStop::Cancelled(incomplete_cancelled())),
        ));
    };
    let Some(frame) = make_frame(resources) else {
        return Ok((
            None,
            incomplete_cancelled(),
            Some(HierarchyStop::Cancelled(incomplete_cancelled())),
        ));
    };
    scheduler.relations[relation].member_requested = true;
    scheduler.relations[relation].member_selection = Some(Box::new(frame));
    scheduler.runnable.push_back(Runnable::Relation(relation));
    match drive_scheduler(resources, scheduler, provider, Vec::new(), |scheduler| {
        scheduler.relations[relation].selected_members.is_some()
    })? {
        SchedulerOutcome::Ready(mut scheduler) => {
            let selection = scheduler.relations[relation]
                .selected_members
                .take()
                .expect("requested selection is ready");
            let completion = selection.completion.clone();
            scheduler.retain_completed_roots(resources, provider.as_dyn_root_provider());
            Ok((Some(selection), completion, None))
        }
        SchedulerOutcome::Incomplete(_, outcome) | SchedulerOutcome::Terminal(outcome) => {
            let (completion, stop) = match outcome {
                BatchOutcome::Cancelled(completion) => {
                    (completion.clone(), HierarchyStop::Cancelled(completion))
                }
                BatchOutcome::Unavailable {
                    endpoint,
                    reason,
                    completion,
                    ..
                } => (
                    completion.clone(),
                    HierarchyStop::Unavailable {
                        endpoint,
                        reason,
                        completion,
                    },
                ),
                BatchOutcome::Unsupported(Unsupported::CyclicPrefixDependency {
                    completion,
                    ..
                }) => (completion.clone(), HierarchyStop::Cyclic(completion)),
                BatchOutcome::Ready(_) => unreachable!("ready selection returns its scheduler"),
            };
            Ok((None, completion, Some(stop)))
        }
    }
}

/// Resolve a query-local qualified member through the same preparation,
/// hierarchy selection, access certificates and prerequisites as source roots.
pub(super) fn qualified_member(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    input: &QualifiedMemberInput,
) -> StoreResult<(Vec<SemanticId>, ResolutionCompletion)> {
    use crate::resolution::demand_reads::Read;
    use crate::resolution::member_access::MemberAccessResult;
    enum Reply {
        Members(CloseContinuationId, MemberSelection),
        Reference(CloseContinuationId, ReferenceKey, Box<FactResolutionAnswer>),
    }
    enum Step {
        Prepared(MemberSelectionOutcome),
        Access(Read<MemberAccessResult>),
    }
    let id = QualifiedMemberId::issue(HierarchyProvenanceView::new(resources.hierarchy));
    let result = (|| {
        let mut selection = None;
        let mut reply = None;
        let mut evidence = input.completion.clone();
        loop {
            if !resources.session.charge_scope_steps(1) {
                return Ok((Vec::new(), evidence.combine(&incomplete_cancelled())));
            }
            let provenance = HierarchyProvenanceView::new(resources.hierarchy);
            let resume = match &reply {
                None => CloseResume::Start,
                Some(Reply::Members(continuation, selection)) => CloseResume::Members {
                    continuation: *continuation,
                    selection,
                },
                Some(Reply::Reference(continuation, key, answer)) => CloseResume::Reference {
                    continuation: *continuation,
                    key: *key,
                    answer,
                },
            };
            let hook = provider
                .qualified_members()
                .expect("qualified member has a language provider");
            let progress = match &selection {
                None => hook
                    .prepare_qualified_member(id, input, provenance, resume, resources.session)?
                    .map(Step::Prepared),
                Some(selection) => hook
                    .poll_qualified_member(id, selection, provenance, resume, resources.session)?
                    .map(Step::Access),
            };
            match progress {
                CloseProgress::Ready(Step::Prepared(MemberSelectionOutcome::AdmittedBinding(
                    token,
                ))) => {
                    return Ok((vec![token], ResolutionCompletion::Complete));
                }
                CloseProgress::Ready(Step::Prepared(MemberSelectionOutcome::OwnDictionary(
                    owners,
                ))) => {
                    selection = Some(MemberSelection {
                        own_dictionary: true,
                        query_obligations: super::super::QueryObligations::empty(),
                        order: None,
                        provenance: provenance.selection(Default::default()),
                        owners,
                        completion: input.completion.clone(),
                        discharged_provider_reasons: Default::default(),
                    });
                    reply = None;
                }
                CloseProgress::Ready(Step::Access(Read::Ready { value, completion })) => {
                    // Successful access already applied its exclusion certificates.
                    // Intermediate snapshots are retained only for cancellation.
                    let completion = input
                        .completion
                        .combine(&completion)
                        .combine(&value.completion);
                    let targets = value
                        .targets
                        .into_iter()
                        .map(|target| target.target.token)
                        .collect();
                    return Ok((targets, completion));
                }
                CloseProgress::Ready(Step::Access(Read::Unavailable { completion, .. }))
                | CloseProgress::Ready(Step::Prepared(MemberSelectionOutcome::Unavailable(
                    completion,
                ))) => {
                    return Ok((
                        Vec::new(),
                        evidence
                            .combine(&completion)
                            .combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(
                                    input.reference.reference,
                                ),
                            ])),
                    ));
                }
                CloseProgress::Ready(Step::Access(Read::Cancelled(completion)))
                | CloseProgress::Ready(Step::Prepared(MemberSelectionOutcome::Cancelled(
                    completion,
                )))
                | CloseProgress::Cancelled(completion) => {
                    return Ok((Vec::new(), evidence.combine(&completion)));
                }
                CloseProgress::Ready(Step::Prepared(MemberSelectionOutcome::Ready {
                    request: Some(request),
                    completion,
                })) => {
                    evidence = evidence.combine(&completion);
                    let (selected, completion) = select_members(resources, provider, request)?;
                    evidence = evidence.combine(&completion);
                    let Some(selected) = selected else {
                        return Ok((Vec::new(), evidence));
                    };
                    selection = Some(selected);
                    reply = None;
                }
                CloseProgress::Ready(Step::Prepared(MemberSelectionOutcome::Ready {
                    request: None,
                    completion,
                })) => {
                    return Ok((
                        Vec::new(),
                        evidence
                            .combine(&completion)
                            .combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(
                                    input.reference.reference,
                                ),
                            ])),
                    ));
                }
                CloseProgress::Ready(Step::Prepared(
                    MemberSelectionOutcome::QualifierIsNamespace,
                )) => {
                    return Ok((
                        Vec::new(),
                        evidence.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(
                                input.reference.reference,
                            ),
                        ])),
                    ));
                }
                CloseProgress::Members {
                    continuation,
                    request,
                    completion,
                } => {
                    evidence = evidence.combine(&completion);
                    let (selected, completion) = select_members(resources, provider, request)?;
                    evidence = evidence.combine(&completion);
                    let Some(selected) = selected else {
                        return Ok((Vec::new(), evidence));
                    };
                    reply = Some(Reply::Members(continuation, selected));
                }
                CloseProgress::Reference {
                    continuation,
                    key,
                    completion,
                } => {
                    assert_eq!(key.environment, CALLER_ENVIRONMENT);
                    evidence = evidence.combine(&completion);
                    let answer = match resolve(resources, key.reference, provider)? {
                        Outcome::Ready(answer) => answer,
                        Outcome::Unavailable { completion, .. }
                        | Outcome::Cancelled(completion)
                        | Outcome::Unsupported(Unsupported::CyclicPrefixDependency {
                            completion,
                            ..
                        }) => {
                            return Ok((Vec::new(), evidence.combine(&completion)));
                        }
                    };
                    reply = Some(Reply::Reference(continuation, key, Box::new(answer)));
                }
            }
        }
    })();
    provider
        .qualified_members()
        .expect("qualified member has a language provider")
        .cancel_qualified_member(id);
    result
}

/// Drive a language's ordinary construction proof through the shared member
/// scheduler. This is also used by reverse queries after the callee is bound.
pub(super) fn prove_construction(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    input: &TypedConstructionInput,
) -> StoreResult<(Option<ResolutionSlotValue>, ResolutionCompletion)> {
    let mut reply: Option<(CloseContinuationId, MemberSelection)> = None;
    let mut evidence = input.binding.completion().clone();
    loop {
        let provenance = HierarchyProvenanceView::new(resources.hierarchy);
        let resume = match &reply {
            None => CloseResume::Start,
            Some((continuation, selection)) => CloseResume::Members {
                continuation: *continuation,
                selection,
            },
        };
        match provider
            .qualified_members()
            .expect("construction has a language provider")
            .poll_construction(input, provenance, resume, resources.session)?
        {
            CloseProgress::Ready(TypedConstructionResult {
                value,
                completion: construction,
            }) => {
                // The language proof certifies the returned value. Its member
                // selection was a prerequisite, not a binding of this call. The
                // construction's own evidence (an unproven class decorator, for
                // example) joins the binding's and never replaces it.
                let completion = if value.is_some() {
                    input.binding.completion().combine(&construction)
                } else {
                    evidence.combine(&construction)
                };
                return Ok((value, completion));
            }
            CloseProgress::Cancelled(completion) => {
                return Ok((None, evidence.combine(&completion)));
            }
            CloseProgress::Members {
                continuation,
                request,
                completion,
            } => {
                evidence = evidence.combine(&completion);
                let (selection, completion) = select_members(resources, provider, request)?;
                evidence = evidence.combine(&completion);
                let Some(selection) = selection else {
                    return Ok((None, evidence));
                };
                reply = Some((continuation, selection));
            }
            CloseProgress::Reference { .. } => {
                unreachable!("construction requests member selection")
            }
        }
    }
}

pub(super) enum EndpointPreparation {
    Ready(RootClosure),
    Incomplete(ResolutionCompletion),
    Failed {
        completion: ResolutionCompletion,
        atom: ResolutionIncompleteReason,
    },
}

/// Close one endpoint between evaluator polls. Its positioned prefix tasks run
/// through the same iterative scheduler as a point query.
pub(super) fn prepare_forward(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    endpoint: &RelationKey,
    target: SemanticId,
) -> StoreResult<EndpointPreparation> {
    let plan = match provider.discover(endpoint, resources.session)? {
        RootDiscovery::AlreadyReady { completion } => {
            return Ok(EndpointPreparation::Ready(RootClosure::Published(
                completion,
            )));
        }
        RootDiscovery::Ready(plan) => plan,
        RootDiscovery::Cancelled(completion) => {
            return Ok(EndpointPreparation::Incomplete(completion));
        }
        RootDiscovery::Unavailable { completion, .. } => {
            let atom = ResolutionIncompleteReason::UnsupportedSemantic(target);
            return Ok(EndpointPreparation::Failed {
                completion: completion.combine(&ResolutionCompletion::incomplete([atom])),
                atom,
            });
        }
    };
    let mut answers = Vec::new();
    for root in plan.prefixes {
        assert_eq!(
            root.environment, CALLER_ENVIRONMENT,
            "G0 does not enable remote prefix execution"
        );
        match resolve(resources, root.reference, provider)? {
            Outcome::Ready(answer) => answers.push((root, answer)),
            Outcome::Unavailable { completion, .. } => {
                let atom = ResolutionIncompleteReason::UnsupportedSemantic(root.reference);
                return Ok(EndpointPreparation::Failed {
                    completion: completion.combine(&ResolutionCompletion::incomplete([atom])),
                    atom,
                });
            }
            Outcome::Cancelled(completion)
            | Outcome::Unsupported(Unsupported::CyclicPrefixDependency { completion, .. }) => {
                return Ok(EndpointPreparation::Incomplete(completion));
            }
        }
    }
    let inputs = answers
        .iter()
        .map(|(root, answer)| (*root, answer))
        .collect::<Vec<_>>();
    let (request, member_completion) =
        match provider.member_selection(endpoint, &inputs, resources.session)? {
            MemberSelectionOutcome::Ready {
                request,
                completion,
            } => (request, completion),
            MemberSelectionOutcome::AdmittedBinding(_)
            | MemberSelectionOutcome::OwnDictionary(_)
            | MemberSelectionOutcome::QualifierIsNamespace => {
                unreachable!("namespace classification belongs to registered preparation")
            }
            MemberSelectionOutcome::Unavailable(completion)
            | MemberSelectionOutcome::Cancelled(completion) => {
                let completion = inputs.iter().fold(
                    plan.completion.combine(&completion),
                    |completion, (_, answer)| completion.combine(answer.completion()),
                );
                return Ok(EndpointPreparation::Incomplete(completion));
            }
        };
    let completion = if let Some(request) = request {
        return prepare_selected_member_relation(
            resources,
            provider,
            endpoint,
            answers,
            plan.completion.combine(&member_completion),
            request,
            member_completion,
            None,
        );
    } else {
        let provenance = HierarchyProvenanceView::new(resources.hierarchy);
        match provider.poll_close(
            endpoint,
            &inputs,
            None,
            &member_completion,
            provenance,
            CloseResume::Start,
            resources.session,
        )? {
            CloseProgress::Ready(RootClosure::Cancelled(completion))
            | CloseProgress::Cancelled(completion) => {
                return Ok(EndpointPreparation::Incomplete(completion));
            }
            CloseProgress::Ready(outcome) => outcome,
            CloseProgress::Reference {
                continuation,
                key,
                completion,
            } => {
                continuation.assert_current(provenance);
                return prepare_reference_relation(
                    resources,
                    provider,
                    endpoint,
                    answers,
                    plan.completion.combine(&completion),
                    key,
                    member_completion,
                    continuation,
                );
            }
            CloseProgress::Members {
                continuation,
                request,
                completion,
            } => {
                continuation.assert_current(provenance);
                return prepare_selected_member_relation(
                    resources,
                    provider,
                    endpoint,
                    answers,
                    plan.completion.combine(&completion),
                    request,
                    member_completion,
                    Some(continuation),
                );
            }
        }
    };
    if resources.session.cancellation.is_cancelled() || resources.session.resolution_stopped() {
        return Ok(EndpointPreparation::Incomplete(
            completion
                .completion()
                .combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::Cancelled,
                ])),
        ));
    }
    Ok(EndpointPreparation::Ready(completion))
}

/// Endpoint preparation has already exhausted its positioned receiver answers.
/// Only a requested member selection creates a relation scheduler here; ordinary
/// providers retain their previous prefix order, duplicates and close behavior.
// Keep the selected prefix evidence and optional continuation lease explicit.
#[allow(clippy::too_many_arguments)]
fn seed_close_scheduler<'source>(
    resources: &mut Resources<'_, 'source>,
    endpoint: &RelationKey,
    answers: Vec<(ReferenceKey, FactResolutionAnswer)>,
    completion: ResolutionCompletion,
) -> (Scheduler<'source>, RelationAdmission) {
    let mut scheduler = new_scheduler();
    for (_, answer) in &answers {
        include_fact_answer_cancellation_evidence(
            &mut scheduler.evidence,
            answer,
            resources.session.cancellation,
            &mut scheduler.work,
        );
    }
    let prefixes = answers.iter().map(|(root, _)| *root).collect::<Vec<_>>();
    let discovery = RootDiscovery::Ready(RootPlan {
        prefixes,
        completion,
    });
    let admission = scheduler.install_relation(resources, endpoint.clone(), discovery);
    let RelationAdmission::Ready(relation) = admission else {
        return (scheduler, admission);
    };
    // These are immutable, terminal evaluations from this same Resources. The
    // newly admitted frame has not performed reads and is replaced by its answer.
    for (reference, answer) in answers {
        let id = scheduler.task_ids[&reference];
        scheduler.tasks[id].frame = None;
        scheduler.tasks[id].answer = Some(answer);
        scheduler.tasks[id].dependents.clear();
    }
    scheduler.completed_prefix = scheduler.tasks.len();
    scheduler.runnable.clear();
    scheduler.relations[relation].pending = 0;
    (scheduler, RelationAdmission::Ready(relation))
}

#[allow(clippy::too_many_arguments)]
fn prepare_reference_relation(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    endpoint: &RelationKey,
    answers: Vec<(ReferenceKey, FactResolutionAnswer)>,
    completion: ResolutionCompletion,
    key: ReferenceKey,
    member_completion: ResolutionCompletion,
    continuation: CloseContinuationId,
) -> StoreResult<EndpointPreparation> {
    assert_eq!(
        key.environment, endpoint.environment,
        "reference prerequisite environment"
    );
    let (mut scheduler, admission) = seed_close_scheduler(resources, endpoint, answers, completion);
    let relation = match admission {
        RelationAdmission::Ready(id) => id,
        RelationAdmission::Cancelled => {
            provider.cancel_close(endpoint);
            let BatchOutcome::Cancelled(completion) = scheduler.cancelled(resources) else {
                unreachable!("cancel ledger");
            };
            return Ok(EndpointPreparation::Incomplete(completion));
        }
    };
    if !resources.session.charge_scope_steps(1) {
        provider.cancel_close(endpoint);
        let BatchOutcome::Cancelled(completion) = scheduler.cancelled(resources) else {
            unreachable!("cancel ledger");
        };
        return Ok(EndpointPreparation::Incomplete(completion));
    }
    let Some(task) = scheduler.admit(resources, key, None) else {
        provider.cancel_close(endpoint);
        let BatchOutcome::Cancelled(completion) = scheduler.cancelled(resources) else {
            unreachable!("cancel ledger");
        };
        return Ok(EndpointPreparation::Incomplete(completion));
    };
    scheduler.relations[relation].member_completion = member_completion;
    scheduler.relations[relation].member_requested = true;
    scheduler.relations[relation].close_continuation = Some(continuation);
    scheduler.relations[relation].close_reference = Some((key, task));
    scheduler.close_waiters.insert(endpoint.clone());
    if scheduler.tasks[task].answer.is_some() {
        scheduler.runnable.push_back(Runnable::Relation(relation));
    } else {
        if !scheduler.relations[relation].dependencies.contains(&task) {
            scheduler.relations[relation].dependencies.push(task);
        }
        scheduler.tasks[task].dependents.push(relation);
        scheduler.relations[relation].pending += 1;
    }
    finish_prepared_relation(resources, scheduler, provider, relation)
}

#[allow(clippy::too_many_arguments)] // Explicit retained suspension inputs.
fn prepare_selected_member_relation(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    endpoint: &RelationKey,
    answers: Vec<(ReferenceKey, FactResolutionAnswer)>,
    completion: ResolutionCompletion,
    request: MemberSelectionRequest,
    member_completion: ResolutionCompletion,
    continuation: Option<CloseContinuationId>,
) -> StoreResult<EndpointPreparation> {
    let (mut scheduler, admission) = seed_close_scheduler(resources, endpoint, answers, completion);
    let relation = match admission {
        RelationAdmission::Ready(id) => id,
        RelationAdmission::Cancelled => {
            if continuation.is_some() {
                provider.cancel_close(endpoint);
            }
            let BatchOutcome::Cancelled(completion) = scheduler.cancelled(resources) else {
                unreachable!("cancellation returns ledger");
            };
            return Ok(EndpointPreparation::Incomplete(completion));
        }
    };
    let Some(frame) = MemberSelectionFrame::new(resources, request) else {
        if continuation.is_some() {
            provider.cancel_close(endpoint);
        }
        let BatchOutcome::Cancelled(completion) = scheduler.cancelled(resources) else {
            unreachable!("cancellation returns its ledger");
        };
        return Ok(EndpointPreparation::Incomplete(completion));
    };
    scheduler.relations[relation].member_completion = member_completion;
    scheduler.relations[relation].close_continuation = continuation;
    if continuation.is_some() {
        scheduler.close_waiters.insert(endpoint.clone());
    }
    scheduler.relations[relation].member_requested = true;
    // The scalar root charged no prefix work before handing off; the scheduler
    // performs the original charge once before it invokes the resume.
    scheduler.relations[relation].member_selection = Some(Box::new(frame));
    scheduler.runnable.push_back(Runnable::Relation(relation));
    finish_prepared_relation(resources, scheduler, provider, relation)
}

fn finish_prepared_relation<'source>(
    resources: &mut Resources<'_, 'source>,
    scheduler: Scheduler<'source>,
    provider: &mut (impl RootProvider + ?Sized),
    relation: usize,
) -> StoreResult<EndpointPreparation> {
    match drive_scheduler(resources, scheduler, provider, Vec::new(), |scheduler| {
        scheduler.relations[relation].closed
    })? {
        SchedulerOutcome::Ready(scheduler) => {
            scheduler.retain_completed_roots(resources, provider.as_dyn_root_provider());
            Ok(EndpointPreparation::Ready(
                scheduler.relations[relation]
                    .completion
                    .clone()
                    .expect("closed relation retains its completion"),
            ))
        }
        SchedulerOutcome::Terminal(outcome) | SchedulerOutcome::Incomplete(_, outcome) => {
            let completion = match outcome {
                BatchOutcome::Cancelled(completion)
                | BatchOutcome::Unavailable { completion, .. }
                | BatchOutcome::Unsupported(Unsupported::CyclicPrefixDependency {
                    completion,
                    ..
                }) => completion,
                BatchOutcome::Ready(_) => unreachable!("driver returns its scheduler on success"),
            };
            Ok(EndpointPreparation::Incomplete(completion))
        }
    }
}

/// Close only the forward relations an exact reverse endpoint admits.
pub(super) fn prepare_reverse(
    resources: &mut Resources<'_, '_>,
    provider: &mut (impl RootProvider + ?Sized),
    endpoint: &RelationKey,
    target: SemanticId,
) -> StoreResult<EndpointPreparation> {
    let mut completion = ResolutionCompletionAccumulator::default();
    for dependency in provider.reverse_dependencies(endpoint)? {
        match prepare_forward(resources, provider, &dependency, target)? {
            EndpointPreparation::Ready(evidence) => completion.include(evidence.completion()),
            EndpointPreparation::Incomplete(evidence) => {
                completion.include(&evidence);
                return Ok(EndpointPreparation::Incomplete(completion.finish()));
            }
            EndpointPreparation::Failed {
                completion: evidence,
                atom,
            } => {
                completion.include(&evidence);
                return Ok(EndpointPreparation::Failed {
                    completion: completion.finish(),
                    atom,
                });
            }
        }
    }
    if resources.session.cancellation.is_cancelled() || resources.session.resolution_stopped() {
        return Ok(EndpointPreparation::Incomplete(
            completion
                .finish()
                .combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::Cancelled,
                ])),
        ));
    }
    provider.close_reverse(endpoint);
    Ok(EndpointPreparation::Ready(RootClosure::Published(
        completion.finish(),
    )))
}

/// A complete lexical certificate remains useful when independent typed or
/// receiver prerequisites stay open. Retain those whole-answer frontiers;
/// replace only the otherwise empty binding through the shared universe rule.
fn select_universe_binding(
    session: &FactReadSession<'_>,
    language: Language,
    reference: SemanticId,
    answer: &mut FactResolutionAnswer,
) -> StoreResult<bool> {
    if session.resolution_stopped() || session.cancellation.is_cancelled() {
        return Ok(false);
    }
    if let Some(binding) = super::super::batch::selected_universe_binding(
        session.lexical_source,
        language,
        reference,
        session.cancellation,
    )? {
        if !answer.binding.targets().is_empty() && answer.binding.targets() != binding.targets() {
            return Ok(false);
        }
        // A typed evaluation can retain unrelated runtime/type obligations on
        // the same intrinsic target. The published lexical certificate proves
        // this binding, while the answer's other channels retain their gaps.
        if answer
            .site_metadata
            .is_some_and(FactReferenceSiteMetadata::is_callable_reference)
        {
            answer.callable_receiver_dispositions = binding
                .targets()
                .iter()
                .map(|&target| {
                    FactCallableReceiverTargetDisposition::new(
                        target,
                        FactCallableReceiverDisposition::unresolved(
                            FactReferenceReceiverGap::UnresolvedReceiver,
                        ),
                    )
                })
                .collect();
        }
        answer.binding = binding;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    struct UnusedReads;
    impl super::DemandFactReads for UnusedReads {
        fn visit_member_owners_by_owner(
            &mut self,
            _: &[super::SemanticId],
            _: &mut dyn FnMut(
                &super::SelectedTypedRow<super::LoweredMemberOwnerProperty>,
            ) -> super::StoreResult<bool>,
        ) -> super::StoreResult<super::DemandOwnerRead> {
            unreachable!("this test does not read member-owner facts")
        }
        fn visit_member_scopes_by_definition(
            &mut self,
            _: &[super::SemanticId],
            _: &mut dyn FnMut(
                &super::SelectedTypedRow<super::LoweredMemberScopeProperty>,
            ) -> super::StoreResult<bool>,
        ) -> super::StoreResult<super::DemandOwnerRead> {
            unreachable!("this test does not read member-scope facts")
        }
    }

    use super::*;
    use crate::resolution::StackPattern;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;

    #[test]
    fn newly_built_page_waits_for_closed_relation_discharge_replay() {
        with_resources(|resources| {
            let endpoint = member_endpoint();
            let mut scheduler = new_scheduler();
            assert!(matches!(
                scheduler.install_relation(
                    resources,
                    endpoint.clone(),
                    RootDiscovery::AlreadyReady {
                        completion: ResolutionCompletion::Complete,
                    },
                ),
                RelationAdmission::Ready(_)
            ));
            scheduler.closure_discharges.insert(
                endpoint.clone(),
                ClosureDischarges::exact([SemanticId::for_test("closed-relation-reason")]),
            );
            let page = [BatchCandidateRequest::new(0, endpoint.endpoint.clone())];
            let owner = SemanticId::for_test("closed-relation-owner");
            let owned = [OwnedBatchCandidateRequest {
                owner,
                request: &page[0],
            }];
            let other_owner = SemanticId::for_test("second-closed-relation-owner");
            let other = [OwnedBatchCandidateRequest {
                owner: other_owner,
                request: &page[0],
            }];
            assert_eq!(
                readiness_after_closed_relation_replay(
                    &owned,
                    CALLER_ENVIRONMENT,
                    &scheduler.relations,
                    &scheduler.relation_ids,
                    &scheduler.closure_discharges,
                    &HashSet::default(),
                ),
                DemandForwardReadiness::AwaitingDependencies,
            );
            assert_eq!(
                readiness_after_closed_relation_replay(
                    &owned,
                    CALLER_ENVIRONMENT,
                    &scheduler.relations,
                    &scheduler.relation_ids,
                    &scheduler.closure_discharges,
                    &std::iter::once((owner, endpoint.endpoint.clone())).collect(),
                ),
                DemandForwardReadiness::Ready,
            );
            assert_eq!(
                readiness_after_closed_relation_replay(
                    &other,
                    CALLER_ENVIRONMENT,
                    &scheduler.relations,
                    &scheduler.relation_ids,
                    &scheduler.closure_discharges,
                    &std::iter::once((owner, endpoint.endpoint.clone())).collect(),
                ),
                DemandForwardReadiness::AwaitingDependencies,
            );
            scheduler.closure_discharges.clear();
            assert_eq!(
                readiness_after_closed_relation_replay(
                    &other,
                    CALLER_ENVIRONMENT,
                    &scheduler.relations,
                    &scheduler.relation_ids,
                    &scheduler.closure_discharges,
                    &HashSet::default(),
                ),
                DemandForwardReadiness::Ready,
            );
        });
    }

    use brokk_bifrost_core::analyzer::resolution_facts::{
        FileResolutionFacts, PositionedIdentifierFact, ResolutionIdentifierRole,
        ResolutionNameFact, ResolutionNameId, ResolutionScopeFact, ResolutionScopeId,
        ResolutionScopeInheritance, ResolutionScopeKind, ResolutionSiteKind,
    };

    struct ClosedProvider {
        discharge: Option<ClosureDischarges>,
        discharge_endpoint: Option<RelationKey>,
    }
    impl RootProvider for ClosedProvider {
        fn discover(
            &mut self,
            _: &RelationKey,
            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<RootDiscovery> {
            Ok(RootDiscovery::AlreadyReady {
                completion: ResolutionCompletion::Complete,
            })
        }
        fn close(
            &mut self,
            _: &RelationKey,
            _: &[(ReferenceKey, &FactResolutionAnswer)],

            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<RootClosure> {
            unreachable!("closed provider")
        }
        fn resolved_closure_discharges(&self, endpoint: &RelationKey) -> Option<ClosureDischarges> {
            if self
                .discharge_endpoint
                .as_ref()
                .is_some_and(|target| target != endpoint)
            {
                return None;
            }
            self.discharge.clone()
        }
    }

    fn with_closed_relation_replay_fixture(
        run: impl FnOnce(
            &PreloadedFactResolutionService,
            SemanticId,
            SemanticId,
            RelationKey,
            RelationKey,
            SemanticId,
        ),
    ) {
        let mut facts = FileResolutionFacts::default();
        let scope = ResolutionScopeId::new(0);
        facts.scopes.push(ResolutionScopeFact {
            id: scope,
            parent: None,
            owner: None,
            kind: ResolutionScopeKind::CompilationUnit,
            inheritance: ResolutionScopeInheritance::Root,
            start_byte: 0,
            end_byte: 5,
        });
        let site = facts.add_site(scope, ResolutionSiteKind::ValueReference, 2, 3);
        let other_site = facts.add_site(scope, ResolutionSiteKind::ValueReference, 3, 4);
        facts.names.push(ResolutionNameFact {
            id: ResolutionNameId::new(0),
            spelling: "lookup".into(),
        });
        facts.identifiers.push(PositionedIdentifierFact {
            site,
            name: ResolutionNameId::new(0),
            role: ResolutionIdentifierRole::Reference,
            namespace: ResolutionNamespace::Value,
            qualifier: None,
        });
        facts.identifiers.push(PositionedIdentifierFact {
            site: other_site,
            name: ResolutionNameId::new(0),
            role: ResolutionIdentifierRole::Reference,
            namespace: ResolutionNamespace::Value,
            qualifier: None,
        });
        let lowered = super::super::super::fact_lowering::lower_for_test(
            BindingFragmentId::for_test("closed-replay-task"),
            Language::Rust,
            &facts,
        );
        let reference = lowered
            .lexical()
            .semantics()
            .iter()
            .find(|semantic| {
                semantic.site() == site
                    && semantic.role() == super::super::super::LoweredSemanticRole::Reference
            })
            .expect("lowered reference")
            .semantic();
        let other_reference = lowered
            .lexical()
            .semantics()
            .iter()
            .find(|semantic| {
                semantic.site() == other_site
                    && semantic.role() == super::super::super::LoweredSemanticRole::Reference
            })
            .expect("second lowered reference")
            .semantic();
        let source = PreloadedFactResolutionService::from_lowered_fragments(
            [lowered.lexical().clone()],
            [lowered.typed().clone()],
        );
        let mut endpoint = None;
        let mut shared_endpoint = None;
        with_source_resources(&source, None, |resources| {
            let mut scheduler = new_scheduler();
            let task = scheduler
                .admit(resources, ReferenceKey::caller(reference), None)
                .expect("task admitted");
            let mut provider = ClosedProvider {
                discharge: None,
                discharge_endpoint: None,
            };
            for _ in 0..128 {
                scheduler.runnable.clear();
                let _ = poll_round(
                    resources,
                    &mut scheduler,
                    &[task],
                    &mut provider,
                    &|_| false,
                    &mut HashSet::default(),
                )
                .unwrap();
                if endpoint.is_none() {
                    endpoint = scheduler
                        .relations
                        .first()
                        .map(|relation| relation.endpoint.clone());
                }
                if let Some(relation) = scheduler
                    .relations
                    .iter()
                    .find(|relation| !relation.endpoint.endpoint.symbols().fixed.is_empty())
                {
                    shared_endpoint = Some(relation.endpoint.clone());
                }
                if shared_endpoint.is_some() {
                    break;
                }
            }
        });
        let endpoint = endpoint.expect("task builds a relation request");
        let shared_endpoint =
            shared_endpoint.expect("both references reach a shared name relation");
        let reason = SemanticId::for_test("closed-replay-task-reason");
        run(
            &source,
            reference,
            other_reference,
            endpoint,
            shared_endpoint,
            reason,
        );
    }

    #[test]
    fn closed_relation_replay_runs_through_task_poll() {
        with_closed_relation_replay_fixture(|source, reference, _, endpoint, _, reason| {
            for initially_closed in [false, true] {
                for with_discharges in [false, true] {
                    with_source_resources(source, None, |resources| {
                        let mut scheduler = new_scheduler();
                        let task = scheduler
                            .admit(resources, ReferenceKey::caller(reference), None)
                            .expect("task admitted");
                        let discharge = with_discharges.then(|| ClosureDischarges::exact([reason]));
                        let mut provider = ClosedProvider {
                            discharge: discharge.clone(),
                            discharge_endpoint: None,
                        };
                        if initially_closed {
                            assert!(matches!(
                                scheduler.install_provider_relation(
                                    resources,
                                    endpoint.clone(),
                                    RootDiscovery::AlreadyReady {
                                        completion: ResolutionCompletion::Complete,
                                    },
                                    &provider,
                                ),
                                RelationAdmission::Ready(_)
                            ));
                        }
                        let mut installs = 0;
                        let mut present = false;
                        for _ in 0..128 {
                            scheduler.runnable.clear();
                            let _ = poll_round(
                                resources,
                                &mut scheduler,
                                &[task],
                                &mut provider,
                                &|_| false,
                                &mut HashSet::default(),
                            )
                            .unwrap();
                            if let Some(frame) = &scheduler.tasks[task].frame {
                                let current = frame.evaluation.as_ref().is_some_and(|evaluation| {
                                    evaluation.closure_discharges.contains_key(&reference)
                                });
                                if current && !present {
                                    installs += 1;
                                }
                                present = current;
                            }
                            if scheduler.tasks[task].answer.is_some() {
                                assert_eq!(installs, usize::from(with_discharges));
                                let relation = scheduler.relation_ids[&endpoint];
                                let consumer = MemberConsumerId::QualifiedTask(task);
                                let closure_charges = scheduler
                                    .warm_replay_charges
                                    .iter()
                                    .filter(|(charged, id, _)| {
                                        *charged == consumer && *id == relation
                                    })
                                    .count();
                                let pending_charges = scheduler
                                    .pending_replay_charges
                                    .iter()
                                    .filter(|(charged, id, _)| {
                                        *charged == consumer && *id == relation
                                    })
                                    .count();
                                assert_eq!(
                                    closure_charges + pending_charges,
                                    1,
                                    "replay charge for initially_closed={initially_closed}, with_discharges={with_discharges}: closure={closure_charges}, pending={pending_charges}"
                                );
                                if with_discharges {
                                    // The discharge yield is charged by the pending path after suspension.
                                    assert_eq!(pending_charges, 1);
                                }
                                return;
                            }
                        }
                        panic!(
                            "task never became ready: initially_closed={initially_closed}, with_discharges={with_discharges}"
                        );
                    });
                }
            }
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8811: a request built after its relation closed skipped discharge replay for its owner"
    )]
    fn closed_relation_replay_two_owners_share_one_relation() {
        with_closed_relation_replay_fixture(
            |source, reference, other_reference, _, shared_endpoint, reason| {
                with_source_resources(source, None, |resources| {
                    let mut scheduler = new_scheduler();
                    let task = scheduler
                        .admit(resources, ReferenceKey::caller(reference), None)
                        .expect("task admitted");
                    let state = scheduler.tasks[task]
                        .frame
                        .as_mut()
                        .unwrap()
                        .evaluation
                        .as_mut()
                        .unwrap();
                    assert!(state.demanded_references.insert(other_reference));
                    state.demands.push_back(Demand::Reference(other_reference));
                    let mut provider = ClosedProvider {
                        discharge: Some(ClosureDischarges::exact([reason])),
                        discharge_endpoint: Some(shared_endpoint.clone()),
                    };
                    assert!(matches!(
                        scheduler.install_provider_relation(
                            resources,
                            shared_endpoint.clone(),
                            RootDiscovery::AlreadyReady {
                                completion: ResolutionCompletion::Complete,
                            },
                            &provider,
                        ),
                        RelationAdmission::Ready(_)
                    ));
                    let mut installs = HashMap::<SemanticId, usize>::default();
                    let mut present = HashSet::default();
                    let mut requested_owners = HashSet::default();
                    for _ in 0..256 {
                        scheduler.runnable.clear();
                        let _ = poll_round(
                            resources,
                            &mut scheduler,
                            &[task],
                            &mut provider,
                            &|_| false,
                            &mut HashSet::default(),
                        )
                        .unwrap();
                        if let Some(frame) = &scheduler.tasks[task].frame {
                            if let Some(references) = frame.reference_frame() {
                                requested_owners.extend(
                                    frame
                                        .pending_requests()
                                        .iter()
                                        .filter(|request| {
                                            request.endpoint() == &shared_endpoint.endpoint
                                        })
                                        .map(|request| references.pending_request_owner(request)),
                                );
                            }
                            let evaluation = frame.evaluation.as_ref().unwrap();
                            for owner in [reference, other_reference] {
                                if evaluation.closure_discharges.contains_key(&owner)
                                    && present.insert(owner)
                                {
                                    *installs.entry(owner).or_default() += 1;
                                }
                            }
                        }
                        if scheduler.tasks[task].answer.is_some() {
                            let relation = scheduler.relation_ids[&shared_endpoint];
                            let consumer = MemberConsumerId::QualifiedTask(task);
                            let closure_charges = scheduler
                                .warm_replay_charges
                                .iter()
                                .filter(|(charged, id, _)| *charged == consumer && *id == relation)
                                .count();
                            let pending_charges = scheduler
                                .pending_replay_charges
                                .iter()
                                .filter(|(charged, id, _)| *charged == consumer && *id == relation)
                                .count();
                            assert_eq!(
                                (closure_charges, pending_charges),
                                (0, 1),
                                "both owners share one pending replay charge per (consumer, relation)"
                            );
                            assert_eq!(
                                requested_owners,
                                [reference, other_reference].into_iter().collect()
                            );
                            assert_eq!(installs.get(&reference), Some(&1));
                            assert_eq!(installs.get(&other_reference), Some(&1));
                            return;
                        }
                    }
                    panic!("two-owner task never became ready");
                });
            },
        );
    }

    fn with_resources(run: impl FnOnce(&mut Resources<'_, '_>)) {
        with_resources_in_session(None, run);
    }

    fn with_resources_in_session(
        resolution_session: Option<&ResolutionSession>,
        run: impl FnOnce(&mut Resources<'_, '_>),
    ) {
        let mut source = PreloadedFactResolutionService::from_lowered_fragments([], []);
        source.typed_authority = Some([0x51; 32]);
        with_source_resources(&source, resolution_session, run);
    }

    fn with_source_resources(
        source: &PreloadedFactResolutionService,
        resolution_session: Option<&ResolutionSession>,
        run: impl FnOnce(&mut Resources<'_, '_>),
    ) {
        let cancellation = CancellationToken::new();
        let mut session = FactReadSession::from_split_sources(source, source, &cancellation);
        session.resolution_session = resolution_session;
        let mut hierarchy = HierarchyOperationArena::default();
        let mut forward_candidate_artifacts = ForwardCandidateArtifactCache::default();
        let mut candidate_paths = CandidatePathStore::default();
        run(&mut Resources {
            session: &mut session,
            hierarchy: &mut hierarchy,
            completed_roots: None,
            forward_candidate_artifacts: &mut forward_candidate_artifacts,
            candidate_paths: &mut candidate_paths,
        });
    }

    fn member_endpoint() -> RelationKey {
        RelationKey::caller(EndpointSignature::new(
            BindingNodeId::universal_root(),
            StackPattern::closed([SemanticId::for_test("review-member-lookup")]),
            StackPattern::closed(Vec::<BindingNodeId>::new()),
        ))
    }

    struct MemberProvider<'a> {
        member: ResolutionCompletion,
        plan: ResolutionCompletion,
        memo: Option<ResolutionCompletion>,
        exhaust: Option<&'a ResolutionSession>,
        reads: usize,
    }
    impl RootProvider for MemberProvider<'_> {
        fn discover(
            &mut self,
            _: &RelationKey,
            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<RootDiscovery> {
            Ok(if let Some(completion) = &self.memo {
                RootDiscovery::AlreadyReady {
                    completion: completion.clone(),
                }
            } else {
                RootDiscovery::Ready(RootPlan {
                    prefixes: Vec::new(),
                    completion: self.plan.clone(),
                })
            })
        }
        fn close(
            &mut self,
            _: &RelationKey,
            _: &[(ReferenceKey, &FactResolutionAnswer)],

            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<RootClosure> {
            panic!("the scheduler must send member evidence before publication")
        }
        fn close_with_member_completion(
            &mut self,
            _: &RelationKey,
            _: &[(ReferenceKey, &FactResolutionAnswer)],
            member: &ResolutionCompletion,

            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<RootClosure> {
            self.memo = Some(self.plan.combine(member));
            Ok(RootClosure::Published(self.memo.clone().unwrap()))
        }
        fn member_selection(
            &mut self,
            _: &RelationKey,
            _: &[(ReferenceKey, &FactResolutionAnswer)],

            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<MemberSelectionOutcome> {
            self.reads += 1;
            let request = self.exhaust.map(|session| {
                session.mark_exceeded(
                    brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork,
                );
                assert!(!session.scope_step(), "exhaust only after member read");
                MemberSelectionRequest {
                    policy: &crate::resolution::DEFAULT_HIERARCHY_POLICY,
                    order: None,
                    reference: SemanticId::for_test("review-member-reference"),
                    values: vec![ResolutionSlotValue::runtime(
                        ResolutionTypeRef::new(SemanticId::for_test("review-owner"), 0),
                        false,
                    )],
                    lookup: SemanticId::for_test("review-member-lookup"),
                    namespace: ResolutionNamespace::Value,
                    language: brokk_bifrost_core::analyzer::Language::Scala,
                }
            });
            Ok(MemberSelectionOutcome::Ready {
                request,
                completion: self.member.clone(),
            })
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: independent review ad985610 found Ready member evidence vanished on budget exhaustion, cycles and blocked roots"
    )]
    fn shared_closer_member_read_terminal_evidence() {
        let gap = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
            "ready-member-gap",
        ));
        let member = ResolutionCompletion::incomplete([gap]);
        let bounded = ResolutionSession::bounded(
            ReceiverAnalysisBudget {
                ..ReceiverAnalysisBudget::default()
            },
            None,
        );
        with_resources_in_session(Some(&bounded), |resources| {
            let endpoint = member_endpoint();
            let mut provider = MemberProvider {
                member: member.clone(),
                plan: ResolutionCompletion::Complete,
                memo: None,
                exhaust: Some(&bounded),
                reads: 0,
            };
            let mut scheduler = new_scheduler();
            let discovery = provider.discover(&endpoint, &mut UnusedReads).unwrap();
            assert!(matches!(
                scheduler.install_relation(resources, endpoint, discovery),
                RelationAdmission::Ready(_)
            ));
            let SchedulerOutcome::Terminal(BatchOutcome::Cancelled(completion)) =
                drive_scheduler(resources, scheduler, &mut provider, Vec::new(), |_| false)
                    .unwrap()
            else {
                panic!("member frame exhausted its budget")
            };
            assert_eq!(provider.reads, 1);
            assert!(completion.contains_reason(gap));
        });
        with_resources(|resources| {
            let endpoint = member_endpoint();
            let mut scheduler = new_scheduler();
            let RelationAdmission::Ready(id) = scheduler.install_relation(
                resources,
                endpoint,
                RootDiscovery::Ready(RootPlan {
                    prefixes: Vec::new(),
                    completion: ResolutionCompletion::Complete,
                }),
            ) else {
                panic!("relation admission")
            };
            let root = SemanticId::for_test("blocked-member-root");
            let task = scheduler
                .admit(resources, ReferenceKey::caller(root), None)
                .unwrap();
            scheduler.tasks[task].waits_on.push(id);
            scheduler.relations[id].member_completion = member.clone();
            scheduler.relations[id].member_selection = Some(Box::new(
                MemberSelectionFrame::new(
                    resources,
                    MemberSelectionRequest {
                        policy: &crate::resolution::DEFAULT_HIERARCHY_POLICY,
                        order: None,
                        reference: root,
                        values: Vec::new(),
                        lookup: SemanticId::for_test("cycle-lookup"),
                        namespace: ResolutionNamespace::Value,
                        language: brokk_bifrost_core::analyzer::Language::Scala,
                    },
                )
                .unwrap(),
            ));
            scheduler.relations[id].waits_on.push(id);
            scheduler.runnable.clear();
            scheduler
                .finish_incomplete_roots(resources, 1, None)
                .unwrap();
            assert!(
                scheduler.tasks[task]
                    .answer
                    .as_ref()
                    .unwrap()
                    .completion()
                    .contains_reason(gap),
                "blocked-root reduction retains ready member evidence"
            );
            let SchedulerOutcome::Incomplete(
                _,
                BatchOutcome::Unsupported(Unsupported::CyclicPrefixDependency {
                    completion, ..
                }),
            ) = drive_scheduler(
                resources,
                scheduler,
                &mut MemberProvider {
                    member: member.clone(),
                    plan: ResolutionCompletion::Complete,
                    memo: None,
                    exhaust: None,
                    reads: 0,
                },
                Vec::new(),
                |_| false,
            )
            .unwrap()
            else {
                panic!("relation-to-relation cycle")
            };
            assert!(
                completion.contains_reason(gap),
                "global cycle reduction retains ready member evidence"
            );
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: owner review found both scheduler entries lost Ready(None,incomplete) on repeated publication"
    )]
    fn shared_closer_member_none_memo_reuses_exact_completion() {
        let gap =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                SemanticId::for_test("none-member-gap"),
            )]);
        for scalar in [false, true] {
            with_resources(|resources| {
                let endpoint = member_endpoint();
                let mut provider = MemberProvider {
                    member: gap.clone(),
                    plan: ResolutionCompletion::Complete,
                    memo: None,
                    exhaust: None,
                    reads: 0,
                };
                for _ in 0..2 {
                    let completion = if scalar {
                        match prepare_forward(
                            resources,
                            &mut provider,
                            &endpoint,
                            SemanticId::for_test("unused-target"),
                        )
                        .unwrap()
                        {
                            EndpointPreparation::Ready(c) => c.completion().clone(),
                            EndpointPreparation::Incomplete(c)
                            | EndpointPreparation::Failed { completion: c, .. } => c,
                        }
                    } else {
                        let mut scheduler = new_scheduler();
                        let discovery = provider.discover(&endpoint, &mut UnusedReads).unwrap();
                        let RelationAdmission::Ready(id) =
                            scheduler.install_relation(resources, endpoint.clone(), discovery)
                        else {
                            panic!("relation admission")
                        };
                        let SchedulerOutcome::Ready(scheduler) =
                            drive_scheduler(resources, scheduler, &mut provider, Vec::new(), |s| {
                                s.relations[id].closed
                            })
                            .unwrap()
                        else {
                            panic!("ordinary relation closes")
                        };
                        scheduler.relations[id]
                            .completion
                            .as_ref()
                            .unwrap()
                            .completion()
                            .clone()
                    };
                    assert_eq!(
                        completion, gap,
                        "both entries and positive memo retain exactly the read evidence"
                    );
                }
                assert_eq!(
                    provider.reads, 1,
                    "positive memo does not poll the member hook"
                );
            });
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: independent review ad985610 found scalar member terminal returns dropped discovery evidence"
    )]
    fn shared_closer_scalar_member_terminal_keeps_discovery() {
        struct TerminalProvider(
            ResolutionCompletion,
            ResolutionCompletion,
            bool,
            ReferenceKey,
            Option<ResolutionCompletion>,
        );
        impl RootProvider for TerminalProvider {
            fn discover(
                &mut self,
                endpoint: &RelationKey,
                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootDiscovery> {
                // The prefix's own source boundary is already closed. Only
                // the outer member endpoint owns a plan with this prefix.
                if endpoint != &member_endpoint() {
                    return Ok(RootDiscovery::AlreadyReady {
                        completion: ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                                "scalar-prefix-provider-gap",
                            )),
                        ]),
                    });
                }
                Ok(RootDiscovery::Ready(RootPlan {
                    prefixes: vec![self.3],
                    completion: self.0.clone(),
                }))
            }
            fn close(
                &mut self,
                _: &RelationKey,
                _: &[(ReferenceKey, &FactResolutionAnswer)],

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootClosure> {
                unreachable!("unavailable member proof cannot publish")
            }
            fn member_selection(
                &mut self,
                _: &RelationKey,
                inputs: &[(ReferenceKey, &FactResolutionAnswer)],

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<MemberSelectionOutcome> {
                let [(key, prefix)] = inputs else {
                    panic!("one resolved positioned prefix")
                };
                assert_eq!(*key, self.3);
                self.4 = Some(prefix.completion().clone());
                Ok(if self.2 {
                    MemberSelectionOutcome::Cancelled(self.1.clone())
                } else {
                    MemberSelectionOutcome::Unavailable(self.1.clone())
                })
            }
        }
        let plan =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                SemanticId::for_test("scalar-plan-gap"),
            )]);
        let member =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                SemanticId::for_test("scalar-member-gap"),
            )]);
        use brokk_bifrost_core::analyzer::resolution_facts::{
            FileResolutionFacts, PositionedIdentifierFact, ResolutionGapKind,
            ResolutionIdentifierRole, ResolutionNameFact, ResolutionNameId, ResolutionScopeFact,
            ResolutionScopeId, ResolutionScopeInheritance, ResolutionScopeKind, ResolutionSiteKind,
        };
        let mut facts = FileResolutionFacts::default();
        let scope = ResolutionScopeId::new(0);
        facts.scopes.push(ResolutionScopeFact {
            id: scope,
            parent: None,
            owner: None,
            kind: ResolutionScopeKind::CompilationUnit,
            inheritance: ResolutionScopeInheritance::Root,
            start_byte: 0,
            end_byte: 3,
        });
        let site = facts.add_site(scope, ResolutionSiteKind::ValueReference, 2, 3);
        facts.names.push(ResolutionNameFact {
            id: ResolutionNameId::new(0),
            spelling: "prefix".into(),
        });
        facts.identifiers.push(PositionedIdentifierFact {
            site,
            name: ResolutionNameId::new(0),
            role: ResolutionIdentifierRole::Reference,
            namespace: ResolutionNamespace::Value,
            qualifier: None,
        });
        let declaration = facts.add_site(scope, ResolutionSiteKind::ValueDeclaration, 0, 1);
        facts.identifiers.push(PositionedIdentifierFact {
            site: declaration,
            name: ResolutionNameId::new(0),
            role: ResolutionIdentifierRole::Declaration,
            namespace: ResolutionNamespace::Value,
            qualifier: None,
        });
        facts.binders.push(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinderFact::scope_wide(
                declaration,
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinderKind::Local,
                facts.scopes[0],
            ),
        );
        facts.add_gap(site, ResolutionGapKind::UnsupportedExpression);
        let fragment = BindingFragmentId::for_test("member-terminal-prefix");
        let lowered = super::super::super::fact_lowering::lower_for_test(
            fragment,
            brokk_bifrost_core::analyzer::Language::Rust,
            &facts,
        );
        let prefix = ReferenceKey::caller(
            lowered
                .lexical()
                .semantics()
                .iter()
                .find(|semantic| {
                    semantic.site() == site
                        && semantic.role() == super::super::super::LoweredSemanticRole::Reference
                })
                .expect("the prefix is a lowered reference")
                .semantic(),
        );
        let source = PreloadedFactResolutionService::from_lowered_fragments(
            [lowered.lexical().clone()],
            [lowered.typed().clone()],
        );
        for cancelled in [false, true] {
            with_source_resources(&source, None, |resources| {
                let mut provider =
                    TerminalProvider(plan.clone(), member.clone(), cancelled, prefix, None);
                let EndpointPreparation::Incomplete(completion) = prepare_forward(
                    resources,
                    &mut provider,
                    &member_endpoint(),
                    SemanticId::for_test("unused-target"),
                )
                .unwrap() else {
                    panic!("terminal member read")
                };
                let prefix = provider
                    .4
                    .expect("prefix resolved before member terminal outcome");
                assert_ne!(
                    prefix,
                    ResolutionCompletion::Complete,
                    "positioned prefix carries independent reason B"
                );
                assert_ne!(prefix, plan);
                assert_ne!(prefix, member);
                assert_eq!(
                    completion,
                    plan.combine(&prefix).combine(&member),
                    "retain discovery A, prefix B and member C"
                );
            });
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: member provider proof was stranded on its endpoint instead of the requesting relation"
    )]
    fn shared_member_selection_scopes_provider_witnesses_to_requesting_relation() {
        struct Provider {
            endpoint: RelationKey,
            witness: SemanticId,
            witnesses: BTreeSet<SemanticId>,
            reason: SemanticId,
            selected: bool,
            retained: HashMap<RelationKey, BTreeSet<SemanticId>>,
        }
        impl RootProvider for Provider {
            fn discover(
                &mut self,
                _: &RelationKey,
                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootDiscovery> {
                unreachable!("the fixture supplies terminal dependency admission")
            }
            fn close(
                &mut self,
                _: &RelationKey,
                _: &[(ReferenceKey, &FactResolutionAnswer)],

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootClosure> {
                Ok(RootClosure::Published(ResolutionCompletion::Complete))
            }
            fn close_selected_members(
                &mut self,
                _: &RelationKey,
                _: &[(ReferenceKey, &FactResolutionAnswer)],
                selection: &MemberSelection,

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootClosure> {
                assert_eq!(
                    selection.discharged_provider_reasons,
                    BTreeSet::from([self.witness])
                );
                self.selected = true;
                Ok(RootClosure::Published(ResolutionCompletion::Complete))
            }
            fn retain_member_provider_reasons(
                &mut self,
                endpoint: &RelationKey,
                reasons: &BTreeSet<SemanticId>,
            ) {
                self.retained
                    .entry(endpoint.clone())
                    .or_default()
                    .extend(reasons);
            }
            fn discharged_provider_reasons(
                &self,
                endpoint: &RelationKey,
            ) -> Option<&BTreeSet<SemanticId>> {
                (*endpoint == self.endpoint).then_some(&self.witnesses)
            }
            fn resolved_closure_discharges(
                &self,
                endpoint: &RelationKey,
            ) -> Option<ClosureDischarges> {
                Some(if *endpoint == self.endpoint {
                    // Only the provider proof may cross the selection boundary.
                    ClosureDischarges::exact([self.witness])
                        .with_discharged_provider_reasons([self.witness])
                        .with_authoritative_empty_result()
                } else {
                    ClosureDischarges::exact([self.reason]).with_discharged_provider_reasons(
                        self.retained.get(endpoint).into_iter().flatten().copied(),
                    )
                })
            }
        }
        // Exercise both a provider closed here and a previously closed provider.
        for local in [true, false] {
            with_resources(|resources| {
                let endpoint = |name| {
                    RelationKey::caller(EndpointSignature::new(
                        BindingNodeId::universal_root(),
                        StackPattern::closed([SemanticId::for_test(name)]),
                        StackPattern::closed(Vec::<BindingNodeId>::new()),
                    ))
                };
                let requested = endpoint("witness-requested");
                let unrelated = endpoint("witness-unrelated");
                let dependency = endpoint("witness-provider");
                let witness = SemanticId::for_test("negative-provider-witness");
                let reason = SemanticId::for_test("terminal-reason");
                let mut provider = Provider {
                    endpoint: dependency.clone(),
                    witness,
                    witnesses: BTreeSet::from([witness]),
                    reason,
                    selected: false,
                    retained: HashMap::default(),
                };
                let mut scheduler = new_scheduler();
                let mut ids = Vec::new();
                for key in [&requested, &unrelated] {
                    let RelationAdmission::Ready(id) = scheduler.install_relation(
                        resources,
                        key.clone(),
                        RootDiscovery::Ready(RootPlan {
                            prefixes: Vec::new(),
                            completion: ResolutionCompletion::Complete,
                        }),
                    ) else {
                        panic!("admitted relation")
                    };
                    ids.push(id);
                }
                assert!(matches!(
                    scheduler.install_relation(
                        resources,
                        dependency.clone(),
                        RootDiscovery::AlreadyReady {
                            completion: ResolutionCompletion::Complete,
                        },
                    ),
                    RelationAdmission::Ready(_)
                ));
                if local {
                    scheduler.closure_discharges.insert(
                        dependency.clone(),
                        provider.resolved_closure_discharges(&dependency).unwrap(),
                    );
                }
                // The sibling has its own provider proof; it must never enter
                // the requesting selection merely because it shares a request.
                let sibling_witness = SemanticId::for_test("sibling-provider-witness");
                scheduler.closure_discharges.insert(
                    unrelated.clone(),
                    ClosureDischarges::default()
                        .with_discharged_provider_reasons([sibling_witness]),
                );
                let mut witnesses = BTreeSet::new();
                assert!(matches!(
                    scheduler.member_readiness(
                        &[OwnedBatchCandidateRequest {
                            owner: sibling_witness,
                            request: &BatchCandidateRequest::new(0, dependency.endpoint.clone())
                        }],
                        CALLER_ENVIRONMENT,
                        MemberConsumerId::Relation(0),
                        None,
                        &provider,
                        &mut witnesses,
                    ),
                    DemandForwardReadiness::Ready
                ));
                let evaluation = FactEvaluation::new_with_forward_artifacts(
                    resources.session,
                    resources.hierarchy,
                    resources.forward_candidate_artifacts,
                    resources.candidate_paths,
                    SemanticId::for_test("selection-reference"),
                )
                .into_checkpoint_state();
                // Start at the aggregate boundary after its exact provider
                // dependency, without invoking any language adapter or hook.
                scheduler.relations[ids[0]].member_requested = true;
                scheduler.relations[ids[0]].member_selection =
                    Some(Box::new(MemberSelectionFrame {
                        direct: None,
                        order: None,
                        provenance: HierarchyProvenanceId::default(),
                        evaluation: Some(evaluation),
                        groups: BTreeMap::new(),
                        active: None,
                        owners: BTreeSet::new(),
                        completion: ResolutionCompletion::Complete,
                        discharged_provider_reasons: witnesses,
                    }));
                let SchedulerOutcome::Ready(scheduler) = drive_scheduler(
                    resources,
                    scheduler,
                    &mut provider,
                    Vec::new(),
                    |scheduler| ids.iter().all(|&id| scheduler.relations[id].closed),
                )
                .unwrap() else {
                    panic!("both relations close")
                };
                assert!(provider.selected);
                assert_eq!(
                    provider.resolved_closure_discharges(&requested),
                    Some(
                        ClosureDischarges::exact([reason])
                            .with_discharged_provider_reasons([witness])
                    )
                );
                assert_eq!(
                    scheduler.closure_discharges[&requested],
                    ClosureDischarges::exact([reason]).with_discharged_provider_reasons([witness])
                );
                assert_eq!(
                    scheduler.closure_discharges[&unrelated],
                    ClosureDischarges::exact([reason])
                        .with_discharged_provider_reasons([sibling_witness])
                );
            });
        }
    }

    #[test]
    fn demand_scheduler_environment_keys_keep_answers_and_relations_separate() {
        struct Provider {
            closed: HashMap<RelationKey, FactResolutionAnswer>,
        }
        impl RootProvider for Provider {
            fn discover(
                &mut self,
                _: &RelationKey,
                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootDiscovery> {
                unreachable!("the test admits both root plans before driving closure")
            }

            fn close(
                &mut self,
                endpoint: &RelationKey,
                inputs: &[(ReferenceKey, &FactResolutionAnswer)],

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootClosure> {
                assert_eq!(inputs.len(), 1);
                assert_eq!(inputs[0].0.environment, endpoint.environment);
                assert!(
                    self.closed
                        .insert(endpoint.clone(), inputs[0].1.clone())
                        .is_none()
                );
                Ok(RootClosure::Published(ResolutionCompletion::Complete))
            }

            fn resolved_closure_discharges(
                &self,
                endpoint: &RelationKey,
            ) -> Option<ClosureDischarges> {
                Some(ClosureDischarges::exact(
                    self.closed[endpoint].binding().targets().iter().copied(),
                ))
            }
        }
        with_resources(|resources| {
            let reference = SemanticId::for_test("environment-reference");
            let endpoint = EndpointSignature::new(
                BindingNodeId::universal_root(),
                StackPattern::closed([SemanticId::for_test("environment-lookup")]),
                StackPattern::closed(Vec::<BindingNodeId>::new()),
            );
            let keys = [CALLER_ENVIRONMENT, EnvironmentId(1)].map(|environment| ReferenceKey {
                reference,
                environment,
            });
            let relations = keys.map(|key| RelationKey {
                endpoint: endpoint.clone(),
                environment: key.environment,
            });
            let targets = [
                SemanticId::for_test("environment-target-zero"),
                SemanticId::for_test("environment-target-one"),
            ];
            let mut scheduler = new_scheduler();
            for (key, relation) in keys.into_iter().zip(&relations) {
                assert!(matches!(
                    scheduler.install_relation(
                        resources,
                        relation.clone(),
                        RootDiscovery::Ready(RootPlan {
                            prefixes: vec![key, key],
                            completion: ResolutionCompletion::Complete,
                        })
                    ),
                    RelationAdmission::Ready(_)
                ));
            }
            assert_eq!(scheduler.tasks.len(), 2);
            assert_eq!(scheduler.relations.len(), 2);
            assert_eq!(scheduler.task_ids.len(), 2);
            for (key, target) in keys.into_iter().zip(targets) {
                let id = scheduler.task_ids[&key];
                assert_eq!(scheduler.admit(resources, key, None), Some(id));
                let mut answer = empty_fact_resolution_answer(
                    ResolutionCompletion::Complete,
                    resources.session.cancellation,
                );
                answer.binding =
                    ResolutionAnswer::new(vec![target], Vec::new(), ResolutionCompletion::Complete);
                scheduler.tasks[id].frame = None;
                scheduler.tasks[id].answer = Some(answer);
            }
            // G0 has no remote source reader. Supply terminal answers directly,
            // then exercise the real relation driver and provider callbacks.
            scheduler.runnable.clear();
            for (id, relation) in scheduler.relations.iter_mut().enumerate() {
                assert_eq!(relation.dependencies.len(), 1);
                relation.pending = 0;
                scheduler.runnable.push_back(Runnable::Relation(id));
            }
            let mut provider = Provider {
                closed: HashMap::default(),
            };
            let SchedulerOutcome::Ready(scheduler) = drive_scheduler(
                resources,
                scheduler,
                &mut provider,
                Vec::new(),
                |scheduler| scheduler.relations.iter().all(|relation| relation.closed),
            )
            .unwrap() else {
                panic!("both environment relations close independently");
            };
            for (relation, target) in relations.iter().zip(targets) {
                assert_eq!(provider.closed[relation].binding().targets(), &[target]);
                assert_eq!(
                    scheduler.closure_discharges[relation],
                    ClosureDischarges::exact([target])
                );
            }
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6572: a budget stop while releasing claims cancelled a finished task's Terminal frame"
    )]
    fn ready_task_claim_release_budget_cutoffs_retire_before_cancellation() {
        let mut release_cutoff = None;
        for cap in 0..128 {
            let budget = ResolutionSession::bounded_with_total_work(
                ReceiverAnalysisBudget::default(),
                cap,
                None,
            );
            with_resources_in_session(Some(&budget), |resources| {
                let resolution_session = resources.session.resolution_session.take();
                let mut scheduler = new_scheduler();
                let owner_root = ReferenceKey::caller(SemanticId::for_test("finished-owner"));
                let waiter_root = ReferenceKey::caller(SemanticId::for_test("claim-waiter"));
                let reference = ReferenceKey::caller(SemanticId::for_test("shared-reference"));
                let owner = scheduler.admit(resources, owner_root, None).unwrap();
                let waiter = scheduler.admit(resources, waiter_root, None).unwrap();
                // Resume a task at the end of a lexical round, with another
                // task waiting for the reference that round owned. Empty
                // inputs make the fixed point deterministic and immediately
                // ready, without a language adapter or corpus dependency.
                let frame = scheduler.tasks[owner].frame.as_mut().unwrap();
                frame.phase = super::super::DemandFactEvaluationPhase::Round;
                let reason = ResolutionIncompleteReason::UnsupportedSemantic(owner_root.reference);
                let state = frame.evaluation.as_mut().unwrap();
                // This synthetic task skips root initialization and has no
                // seed; publish its explicit open prefix state as a real
                // initialization would before the forced round.
                state
                    .root_prefixes
                    .insert(owner_root.reference, RootPrefixRead::Unknown(reason));
                state.cancellation_reasons.include_reason_with_poll(
                    reason,
                    state.cancellation,
                    &mut state.work,
                    &mut state.cancellation_observed,
                );
                assert!(matches!(
                    frame
                        .poll_with_dependencies(
                            resources.session,
                            resources.hierarchy,
                            resources.forward_candidate_artifacts,
                            resources.candidate_paths,
                            &mut |_| panic!("empty round has no dependencies"),
                            &mut |_| panic!("empty round opens no lexical frame"),
                            None,
                        )
                        .unwrap(),
                    DemandFactEvaluationPoll::Continue
                ));
                assert!(frame.reference_frame().unwrap().references.is_empty());
                let binding = Arc::new(ResolutionAnswer::new(
                    Vec::new(),
                    Vec::new(),
                    ResolutionCompletion::incomplete([reason]),
                ));
                frame.answers.insert(
                    owner_root.reference,
                    AnswerEntry::no_member_lookup(Arc::clone(&binding)),
                );
                frame
                    .reference_frame_mut()
                    .unwrap()
                    .answers
                    .insert(owner_root.reference, AnswerEntry::no_member_lookup(binding));
                scheduler.tasks[owner].claims.push(reference);
                scheduler.claims.insert(
                    reference,
                    DemandedReferenceOwner {
                        owner,
                        waiters: vec![waiter],
                        bypass: HashSet::default(),
                    },
                );
                scheduler.tasks[waiter].waiting = 1;
                scheduler.tasks[waiter].claim_wait = Some(reference);
                resources.session.resolution_session = resolution_session;
                let outcome = poll_round(
                    resources,
                    &mut scheduler,
                    &[owner],
                    &mut SourceProvider::new(),
                    &|_| false,
                    &mut HashSet::default(),
                )
                .unwrap();
                if matches!(outcome, RoundOutcome::Cancelled) {
                    let released = !scheduler.claims.contains_key(&reference);
                    let retired = scheduler.tasks[owner].frame.is_none();
                    let answer_stored = scheduler.tasks[owner].answer.is_some();
                    if released {
                        release_cutoff = Some(cap);
                        assert_eq!(scheduler.tasks[waiter].claim_wait, Some(reference));
                        assert_eq!(scheduler.tasks[waiter].waiting, 1);
                    }
                    let BatchOutcome::Cancelled(completion) = scheduler.cancelled(resources) else {
                        panic!("the cancellation drain must retain a cancelled outcome");
                    };
                    assert!(completion.contains_reason(reason));
                    if released {
                        assert!(retired && answer_stored);
                    }
                }
            });
        }
        assert!(
            release_cutoff.is_some(),
            "the sweep must stop during claim release"
        );
        eprintln!("claim-release cutoff: {release_cutoff:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "3eec006ab65d: the demanded-reference wait-cycle walk ignored cancellation"
    )]
    fn demand_scheduler_environment_claim_wait_and_cycle_edges_are_separate() {
        with_resources(|resources| {
            let mut scheduler = new_scheduler();
            let reference = SemanticId::for_test("claimed-environment-reference");
            let waiting_reference = SemanticId::for_test("waiting-environment-reference");
            let keys = [CALLER_ENVIRONMENT, EnvironmentId(1)].map(|environment| ReferenceKey {
                reference,
                environment,
            });
            let owners = keys.map(|key| scheduler.admit(resources, key, None).unwrap());
            let waiters = keys.map(|key| {
                scheduler
                    .admit(
                        resources,
                        ReferenceKey {
                            reference: waiting_reference,
                            ..key
                        },
                        None,
                    )
                    .unwrap()
            });
            scheduler.runnable.clear();
            for ((key, owner), waiter) in keys.into_iter().zip(owners).zip(waiters) {
                assert!(
                    scheduler
                        .claims
                        .insert(
                            key,
                            DemandedReferenceOwner {
                                owner,
                                waiters: vec![waiter],
                                bypass: HashSet::default()
                            }
                        )
                        .is_none()
                );
                scheduler.tasks[owner].claims.push(key);
                scheduler.tasks[waiter].claim_wait = Some(key);
                scheduler.tasks[waiter].waiting = 1;
            }
            assert!(
                demanded_reference_wait_closes_a_cycle(
                    &scheduler,
                    owners[0],
                    waiters[0],
                    &CancellationToken::new()
                )
                .expect("uncancelled cycle check")
            );
            assert!(
                !demanded_reference_wait_closes_a_cycle(
                    &scheduler,
                    owners[0],
                    waiters[1],
                    &CancellationToken::new()
                )
                .expect("uncancelled cycle check")
            );
            assert!(
                demanded_reference_wait_closes_a_cycle(
                    &scheduler,
                    owners[1],
                    waiters[1],
                    &CancellationToken::new()
                )
                .expect("uncancelled cycle check")
            );
            assert!(
                !demanded_reference_wait_closes_a_cycle(
                    &scheduler,
                    owners[1],
                    waiters[0],
                    &CancellationToken::new()
                )
                .expect("uncancelled cycle check")
            );
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            assert_eq!(
                demanded_reference_wait_closes_a_cycle(
                    &scheduler, owners[0], waiters[0], &cancelled
                ),
                None
            );
            assert!(release_demanded_reference(
                resources,
                &mut scheduler,
                keys[0]
            ));
            assert!(scheduler.tasks[waiters[0]].claim_wait.is_none());
            assert_eq!(scheduler.tasks[waiters[0]].waiting, 0);
            assert_eq!(scheduler.tasks[waiters[1]].claim_wait, Some(keys[1]));
            assert_eq!(scheduler.tasks[waiters[1]].waiting, 1);
            assert_eq!(scheduler.claims.len(), 1);
            assert_eq!(
                scheduler.runnable.pop_front(),
                Some(Runnable::Task(waiters[0]))
            );
            assert!(release_demanded_reference(
                resources,
                &mut scheduler,
                keys[1]
            ));
            assert_eq!(
                scheduler.runnable.pop_front(),
                Some(Runnable::Task(waiters[1]))
            );
            assert!(scheduler.claims.is_empty());
        });
    }

    #[test]
    fn demand_scheduler_environment_memo_keeps_authority_and_answers_separate() {
        with_resources(|resources| {
            let reference = SemanticId::for_test("environment-memo-reference");
            let seed = ReferenceSeed::new_with_site_metadata(
                BindingFragmentId::for_test("environment-memo-fragment"),
                ResolutionQuery::new(reference),
                BindingNodeId::for_test("environment-memo-node"),
                Some(FactReferenceSiteMetadata::new(
                    ResolutionSiteId::new(1),
                    ResolutionNamespace::Value,
                    ResolutionSiteKind::ValueReference,
                    0,
                    1,
                    true,
                    Some(None),
                    None,
                )),
                ResolutionCompletion::Complete,
            );
            let keys = [CALLER_ENVIRONMENT, EnvironmentId(1)].map(|environment| {
                RootMemoKey::new(
                    resources.session,
                    ReferenceKey {
                        reference,
                        environment,
                    },
                    &seed,
                    7,
                    [0x42; 32],
                    &super::super::completed_roots::TestProvider,
                )
                .unwrap()
            });
            let memo = SelectedDemandState::default();
            let gaps = [[0x51; 32], [0x52; 32]]
                .map(|digest| SemanticId::operation_local(memo.intern_identity(digest)));
            for (key, gap) in keys.iter().zip(gaps) {
                let mut answer = empty_fact_resolution_answer(
                    ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(gap),
                    ]),
                    resources.session.cancellation,
                );
                answer
                    .query_obligations
                    .insert(crate::resolution::QueryObligation::new(
                        "jvm-default-import-package-open",
                        "scala",
                        "unacquired",
                    ));
                answer.binding = ResolutionAnswer::new(
                    vec![gap],
                    Vec::new(),
                    answer.binding().completion().clone(),
                );
                memo.retain(
                    key,
                    &answer,
                    resources.session,
                    &super::super::completed_roots::TestProvider,
                );
            }
            for (key, gap) in keys.iter().zip(gaps) {
                let warm = memo.lookup(key, resources.session).unwrap();
                assert_eq!(
                    warm.query_obligations.iter().next().unwrap().detail,
                    "unacquired"
                );
                assert_eq!(
                    warm.binding().targets(),
                    &[gap],
                    "cached fixed identity survives with its scope"
                );
                assert_eq!(
                    memo.lookup(key, resources.session).unwrap().completion(),
                    &ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(gap)
                    ])
                );
            }
            for (access, context) in [(8, [0x42; 32]), (7, [0x43; 32])] {
                let key = RootMemoKey::new(
                    resources.session,
                    ReferenceKey::caller(reference),
                    &seed,
                    access,
                    context,
                    &super::super::completed_roots::TestProvider,
                )
                .unwrap();
                assert!(memo.lookup(&key, resources.session).is_none());
            }
            let mut answer = empty_fact_resolution_answer(
                ResolutionCompletion::Complete,
                resources.session.cancellation,
            );
            answer.projected_type_shapes = Some(Box::new(FactProjectedTypeShapeSet {
                shapes: vec![FactProjectedTypeShape {
                    output_slot: reference,
                    root_slot: reference,
                    nodes: Box::new([]),
                    completion: ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::ReceiverBudgetExhausted(reference),
                    ]),
                    supported: true,
                }]
                .into_boxed_slice(),
            }));
            let nested_stop_key = RootMemoKey::new(
                resources.session,
                ReferenceKey::caller(reference),
                &seed,
                9,
                [0x42; 32],
                &super::super::completed_roots::TestProvider,
            )
            .unwrap();
            memo.retain(
                &nested_stop_key,
                &answer,
                resources.session,
                &super::super::completed_roots::TestProvider,
            );
            assert!(memo.lookup(&nested_stop_key, resources.session).is_none());
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13216: the completed-roots memo key bound the remaining budget, so equal questions missed or diverged"
    )]
    fn completed_root_memo_key_ignores_the_remaining_budget() {
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        with_resources_in_session(Some(&session), |resources| {
            let reference = SemanticId::for_test("budget-free-memo-reference");
            let seed = ReferenceSeed::new_with_site_metadata(
                BindingFragmentId::for_test("budget-free-memo-fragment"),
                ResolutionQuery::new(reference),
                BindingNodeId::for_test("budget-free-memo-node"),
                Some(FactReferenceSiteMetadata::new(
                    ResolutionSiteId::new(1),
                    ResolutionNamespace::Value,
                    ResolutionSiteKind::ValueReference,
                    0,
                    1,
                    true,
                    Some(None),
                    None,
                )),
                ResolutionCompletion::Complete,
            );
            let key = |resources: &Resources<'_, '_>| {
                RootMemoKey::new(
                    resources.session,
                    ReferenceKey::caller(reference),
                    &seed,
                    7,
                    [0x42; 32],
                    &super::super::completed_roots::TestProvider,
                )
                .unwrap()
            };
            let before = key(resources);
            // Unrelated work moves every remaining allowance of the session.
            for _ in 0..5 {
                assert!(session.scope_step());
            }
            assert!(session.summary_step());
            assert!(session.round_step());
            let after = key(resources);
            assert_eq!(before, after, "the same question is the same key");

            let memo = SelectedDemandState::default();
            let answer = empty_fact_resolution_answer(
                ResolutionCompletion::Complete,
                resources.session.cancellation,
            );
            memo.retain(
                &before,
                &answer,
                resources.session,
                &super::super::completed_roots::TestProvider,
            );
            let warm = memo
                .lookup(&after, resources.session)
                .expect("the answer stored under the earlier allowance is found");
            assert_eq!(warm.completion(), answer.completion());
            assert_eq!(memo.hits_for_test(), 1);

            // A budget stop that cut the answer short is never stored.
            let mut stopped = empty_fact_resolution_answer(
                ResolutionCompletion::Complete,
                resources.session.cancellation,
            );
            stopped.projected_type_shapes = Some(Box::new(FactProjectedTypeShapeSet {
                shapes: vec![FactProjectedTypeShape {
                    output_slot: reference,
                    root_slot: reference,
                    nodes: Box::new([]),
                    completion: ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::ReceiverBudgetExhausted(reference),
                    ]),
                    supported: true,
                }]
                .into_boxed_slice(),
            }));
            let other = SelectedDemandState::default();
            other.retain(
                &before,
                &stopped,
                resources.session,
                &super::super::completed_roots::TestProvider,
            );
            assert!(other.lookup(&before, resources.session).is_none());
        });
    }

    struct SourceProvider {
        cancel_on_yield: Option<CancellationToken>,
        values: Vec<ResolutionSlotValue>,
        outstanding: Option<CloseContinuationId>,
        polls: usize,
        initial_reads: usize,
        cancelled: usize,
        error_at: Option<usize>,
        published: bool,
    }
    impl SourceProvider {
        fn new() -> Self {
            Self {
                cancel_on_yield: None,
                values: Vec::new(),
                outstanding: None,
                polls: 0,
                initial_reads: 0,
                cancelled: 0,
                error_at: None,
                published: false,
            }
        }
    }
    impl RootProvider for SourceProvider {
        fn discover(
            &mut self,
            _: &RelationKey,
            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<RootDiscovery> {
            Ok(RootDiscovery::Ready(RootPlan {
                prefixes: Vec::new(),
                completion: ResolutionCompletion::Complete,
            }))
        }
        fn close(
            &mut self,
            _: &RelationKey,
            _: &[(ReferenceKey, &FactResolutionAnswer)],

            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<RootClosure> {
            panic!("source continuations close through the one scheduler protocol")
        }
        fn member_selection(
            &mut self,
            _: &RelationKey,
            _: &[(ReferenceKey, &FactResolutionAnswer)],

            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<MemberSelectionOutcome> {
            self.initial_reads += 1;
            Ok(MemberSelectionOutcome::Ready {
                request: None,
                completion: ResolutionCompletion::Complete,
            })
        }
        fn cancel_close(&mut self, _: &RelationKey) {
            self.outstanding.take();
            self.cancelled += 1;
        }
        fn poll_close(
            &mut self,
            _: &RelationKey,
            _: &[(ReferenceKey, &FactResolutionAnswer)],
            _: Option<&MemberSelection>,
            _: &ResolutionCompletion,
            view: HierarchyProvenanceView<'_>,
            resume: CloseResume<'_>,

            _reads: &mut dyn crate::resolution::DemandFactReads,
        ) -> StoreResult<CloseProgress<RootClosure>> {
            self.polls += 1;
            match resume {
                CloseResume::Start => assert!(self.outstanding.is_none()),
                CloseResume::Reference { .. } => {
                    panic!("member fixture never requests a reference")
                }
                CloseResume::Members {
                    continuation,
                    selection,
                } => {
                    continuation.assert_current(view);
                    assert_eq!(self.outstanding.take(), Some(continuation));
                    assert!(selection.owners.is_empty());
                    assert_eq!(selection.completion, ResolutionCompletion::Complete);
                }
            }
            if self.error_at == Some(self.polls) {
                return Err(StoreError::new("source continuation fault"));
            }
            if self.polls == 3 {
                self.published = true;
                return Ok(CloseProgress::Ready(RootClosure::Published(
                    ResolutionCompletion::Complete,
                )));
            }
            if let Some(cancellation) = self.cancel_on_yield.take() {
                cancellation.cancel();
            }
            let continuation = CloseContinuationId::issue(view);
            self.outstanding = Some(continuation);
            Ok(CloseProgress::Members {
                continuation,
                request: MemberSelectionRequest {
                    policy: &crate::resolution::DEFAULT_HIERARCHY_POLICY,
                    order: None,
                    reference: SemanticId::for_test("source-continuation-reference"),
                    values: self.values.clone(),
                    lookup: SemanticId::for_test("source-continuation-lookup"),
                    namespace: ResolutionNamespace::Type,
                    language: Language::Scala,
                },
                completion: ResolutionCompletion::Complete,
            })
        }
    }
    #[test]
    fn shared_closer_source_continuations_share_scalar_and_batch_scheduling() {
        with_resources(|resources| {
            let mut provider = SourceProvider::new();
            assert!(matches!(
                prepare_forward(
                    resources,
                    &mut provider,
                    &member_endpoint(),
                    SemanticId::for_test("source-target")
                )
                .unwrap(),
                EndpointPreparation::Ready(RootClosure::Published(ResolutionCompletion::Complete))
            ));
            assert_eq!(
                (provider.polls, provider.initial_reads, provider.cancelled),
                (3, 1, 0)
            );
            assert!(provider.published && provider.outstanding.is_none());
        });
        with_resources(|resources| {
            let mut provider = SourceProvider::new();
            let mut scheduler = new_scheduler();
            let endpoint = member_endpoint();
            let discovery = provider.discover(&endpoint, &mut UnusedReads).unwrap();
            let RelationAdmission::Ready(id) =
                scheduler.install_relation(resources, endpoint, discovery)
            else {
                panic!("admitted source root");
            };
            let SchedulerOutcome::Ready(scheduler) = drive_scheduler(
                resources,
                scheduler,
                &mut provider,
                Vec::new(),
                |scheduler| scheduler.relations[id].closed,
            )
            .unwrap() else {
                panic!("source root finishes through member waits");
            };
            assert!(scheduler.relations[id].prefix_charged);
            assert!(scheduler.relations[id].close_continuation.is_none());
            assert!(scheduler.relations[id].waits_on.is_empty());
            assert_eq!(
                (provider.polls, provider.initial_reads, provider.cancelled),
                (3, 1, 0)
            );
            assert!(provider.published && provider.outstanding.is_none());
        });
    }
    #[test]
    fn shared_closer_source_continuation_error_invalidates_outstanding_state() {
        with_resources(|resources| {
            let mut provider = SourceProvider::new();
            provider.error_at = Some(2);
            assert!(
                prepare_forward(
                    resources,
                    &mut provider,
                    &member_endpoint(),
                    SemanticId::for_test("source-target")
                )
                .is_err()
            );
            assert!(!provider.published);
            assert!(provider.outstanding.is_none());
            assert_eq!(provider.cancelled, 1);
        });
    }

    #[test]
    fn shared_closer_source_continuation_cycle_removes_waiters_and_token() {
        with_resources(|resources| {
            let mut provider = SourceProvider::new();
            let endpoint = member_endpoint();
            let view = HierarchyProvenanceView::new(resources.hierarchy);
            let CloseProgress::Members {
                continuation,
                request,
                ..
            } = provider
                .poll_close(
                    &endpoint,
                    &[],
                    None,
                    &ResolutionCompletion::Complete,
                    view,
                    CloseResume::Start,
                    &mut UnusedReads,
                )
                .unwrap()
            else {
                panic!("source yields");
            };
            let mut scheduler = new_scheduler();
            let discovery = provider.discover(&endpoint, &mut UnusedReads).unwrap();
            let RelationAdmission::Ready(id) =
                scheduler.install_relation(resources, endpoint.clone(), discovery)
            else {
                panic!("admitted");
            };
            scheduler.relations[id].member_selection = Some(Box::new(
                MemberSelectionFrame::new(resources, request).unwrap(),
            ));
            scheduler.relations[id].close_continuation = Some(continuation);
            scheduler.relations[id].member_requested = true;
            scheduler.relations[id].waits_on.push(id);
            scheduler.relations[id].relation_waiters.push(id);
            scheduler.relations[id].pending = 1;
            scheduler.close_waiters.insert(endpoint);
            scheduler.runnable.clear();
            let SchedulerOutcome::Incomplete(
                scheduler,
                BatchOutcome::Unsupported(Unsupported::CyclicPrefixDependency { .. }),
            ) = drive_scheduler(resources, scheduler, &mut provider, Vec::new(), |_| false)
                .unwrap()
            else {
                panic!("a source member dependency cycle stays incomplete");
            };
            assert!(scheduler.relations[id].waits_on.is_empty());
            assert!(scheduler.relations[id].relation_waiters.is_empty());
            assert!(scheduler.relations[id].member_selection.is_none());
            assert!(scheduler.relations[id].close_continuation.is_none());
            assert!(provider.outstanding.is_none() && !provider.published);
            assert_eq!(provider.cancelled, 1);
        });
    }
    #[test]
    fn shared_closer_source_continuation_cancel_keeps_both_ledgers() {
        with_resources(|resources| {
            let mut provider = SourceProvider::new();
            let endpoint = member_endpoint();
            let view = HierarchyProvenanceView::new(resources.hierarchy);
            let CloseProgress::Members {
                continuation,
                request,
                ..
            } = provider
                .poll_close(
                    &endpoint,
                    &[],
                    None,
                    &ResolutionCompletion::Complete,
                    view,
                    CloseResume::Start,
                    &mut UnusedReads,
                )
                .unwrap()
            else {
                panic!("source yields");
            };
            let mut scheduler = new_scheduler();
            let discovery = provider.discover(&endpoint, &mut UnusedReads).unwrap();
            let RelationAdmission::Ready(id) =
                scheduler.install_relation(resources, endpoint.clone(), discovery)
            else {
                panic!("admitted");
            };
            let source_gap = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                "source-read-gap",
            ));
            let member_gap = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                "hierarchy-read-gap",
            ));
            let mut frame = MemberSelectionFrame::new(resources, request).unwrap();
            frame.completion = ResolutionCompletion::incomplete([member_gap]);
            scheduler.evidence.include(
                &ResolutionCompletion::incomplete([source_gap]),
                resources.session.cancellation,
                &mut scheduler.work,
            );
            scheduler.relations[id].member_selection = Some(Box::new(frame));
            scheduler.relations[id].close_continuation = Some(continuation);
            scheduler.relations[id].member_requested = true;
            scheduler.close_waiters.insert(endpoint);
            resources.session.cancellation.cancel();
            let SchedulerOutcome::Terminal(BatchOutcome::Cancelled(completion)) =
                drive_scheduler(resources, scheduler, &mut provider, Vec::new(), |_| false)
                    .unwrap()
            else {
                panic!("source continuation cancellation is terminal");
            };
            assert!(completion.contains_reason(source_gap));
            assert!(completion.contains_reason(member_gap));
            assert!(completion.contains_reason(ResolutionIncompleteReason::Cancelled));
            assert!(provider.outstanding.is_none() && !provider.published);
            assert_eq!(provider.cancelled, 1);
        });
    }
    #[test]
    fn shared_closer_source_cancellation_before_member_frame_cleans_up() {
        with_resources(|resources| {
            let mut provider = SourceProvider::new();
            provider.cancel_on_yield = Some(resources.session.cancellation.clone());
            provider
                .values
                .push(ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                    SemanticId::for_test("cancel-owner"),
                    0,
                )));
            let outcome = prepare_forward(
                resources,
                &mut provider,
                &member_endpoint(),
                SemanticId::for_test("cancel-target"),
            )
            .unwrap();
            assert!(matches!(outcome, EndpointPreparation::Incomplete(_)));
            assert!(provider.outstanding.is_none() && !provider.published);
            assert_eq!(provider.cancelled, 1);
        });
        with_resources(|resources| {
            let mut provider = SourceProvider::new();
            provider.cancel_on_yield = Some(resources.session.cancellation.clone());
            provider
                .values
                .push(ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                    SemanticId::for_test("cancel-owner"),
                    0,
                )));
            let endpoint = member_endpoint();
            let mut scheduler = new_scheduler();
            let discovery = provider.discover(&endpoint, &mut UnusedReads).unwrap();
            let RelationAdmission::Ready(_) =
                scheduler.install_relation(resources, endpoint, discovery)
            else {
                panic!("admitted source");
            };
            assert!(matches!(
                drive_scheduler(resources, scheduler, &mut provider, Vec::new(), |_| false)
                    .unwrap(),
                SchedulerOutcome::Terminal(BatchOutcome::Cancelled(_))
            ));
            assert!(provider.outstanding.is_none() && !provider.published);
            assert_eq!(provider.cancelled, 1);
        });
    }
    #[derive(Debug)]
    struct RepairOrder;
    impl HierarchyLinearizationPolicy for RepairOrder {
        fn identity(&self) -> HierarchyOrderPolicyId {
            HierarchyOrderPolicyId(5658)
        }
        fn next(
            &self,
            frontier: &HierarchyOrderFrontier<'_>,
            _: &mut HierarchyOrderBudget<'_>,
        ) -> StoreResult<HierarchyOrderDecision> {
            let first = &frontier.heads[0];
            Ok(HierarchyOrderDecision::Emit {
                owner: first.owner,
                advance: frontier
                    .heads
                    .iter()
                    .filter(|head| head.owner == first.owner)
                    .map(|head| head.sequence)
                    .collect(),
                provenance: first.provenance,
            })
        }
    }
    static REPAIR_ORDER: RepairOrder = RepairOrder;

    struct OrderFixtureResult {
        owners: Vec<SemanticId>,
        completion: ResolutionCompletion,
        work: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork,
        complete: Option<bool>,
        order_completion: Option<ResolutionCompletion>,
        ordered: Vec<SemanticId>,
        order_work: usize,
    }
    fn order_fixture(enabled: bool, cap: usize, bases: bool, cancel: bool) -> OrderFixtureResult {
        order_fixture_with_extra_root(enabled, cap, bases, cancel, false)
    }
    fn order_fixture_with_extra_root(
        enabled: bool,
        cap: usize,
        bases: bool,
        cancel: bool,
        extra_root: bool,
    ) -> OrderFixtureResult {
        let session = ResolutionSession::bounded(
            ReceiverAnalysisBudget {
                max_hierarchy_order_steps: cap,
                ..ReceiverAnalysisBudget::default()
            },
            None,
        );
        let mut result = None;
        with_resources_in_session(Some(&session), |resources| {
            let root = SemanticId::for_test("repair-order-root");
            let base = SemanticId::for_test("repair-order-base");
            let mut frame = MemberSelectionFrame::new(
                resources,
                MemberSelectionRequest {
                    policy: &crate::resolution::DEFAULT_HIERARCHY_POLICY,
                    order: enabled.then_some(HierarchyOrderRequest {
                        policy: &REPAIR_ORDER,
                        start_after: None,
                    }),
                    reference: root,
                    values: Vec::new(),
                    lookup: root,
                    namespace: ResolutionNamespace::Type,
                    language: Language::Scala,
                },
            )
            .unwrap();
            // This fixture starts at the completed aggregate boundary, including
            // independent provider reasons, then enables optional discharge order.
            frame.owners.insert(root);
            frame.completion = ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(root),
                ResolutionIncompleteReason::UnsupportedSemantic(base),
            ]);
            let leaf = resources.hierarchy.order.owner(
                base,
                Vec::new(),
                HierarchyProvenanceId::default(),
                false,
            );
            let expression = resources.hierarchy.order.owner(
                root,
                if bases {
                    vec![HierarchyOrderedBase {
                        expression: leaf,
                        reference: base,
                        kind: None,
                        ordinal: 0,
                    }]
                } else {
                    Vec::new()
                },
                HierarchyProvenanceId::default(),
                false,
            );
            if let Some(order) = &mut frame.order {
                order.root(expression, root);
                if extra_root {
                    let other = SemanticId::for_test("repair-order-other");
                    let other_expression = resources.hierarchy.order.owner(
                        other,
                        if bases {
                            vec![HierarchyOrderedBase {
                                expression: leaf,
                                reference: base,
                                kind: None,
                                ordinal: 0,
                            }]
                        } else {
                            Vec::new()
                        },
                        HierarchyProvenanceId::default(),
                        false,
                    );
                    order.root(other_expression, other);
                }
            }
            if cancel {
                resources.session.cancellation.cancel();
            }
            let outcome = frame
                .poll(resources, &mut |_| {
                    unreachable!("aggregate is already complete")
                })
                .unwrap();
            if cancel {
                assert!(matches!(outcome, MemberSelectionPoll::Cancelled));
                return;
            }
            let MemberSelectionPoll::Ready(selection) = outcome else {
                panic!("optional ordering must retain the aggregate");
            };
            let view = HierarchyProvenanceView::new(resources.hierarchy);
            let mut ordered = Vec::new();
            let order_status = selection.order.map(|id| {
                assert!(
                    view.visit_order(id, &mut || false, &mut |owner| {
                        ordered.push(owner.owner);
                        Ok(())
                    })
                    .unwrap()
                );
                let status = view.order_status(id);
                (status.is_closed(), status.completion.clone())
            });
            let BoundedResolution::Complete { work, .. } = session.finish(()) else {
                panic!("ordering must not stop the aggregate budget");
            };
            result = Some(OrderFixtureResult {
                owners: selection.owners,
                completion: selection.completion,
                work,
                complete: order_status.as_ref().map(|(complete, _)| *complete),
                order_completion: order_status.map(|(_, completion)| completion),
                ordered,
                order_work: resources.hierarchy.order_work,
            });
        });
        result.unwrap_or_else(|| OrderFixtureResult {
            owners: Vec::new(),
            completion: ResolutionCompletion::Complete,
            work: session.finish(()).work(),
            complete: None,
            order_completion: None,
            ordered: Vec::new(),
            order_work: 0,
        })
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: optional ordering consumed aggregate scope and cancelled completed member selection"
    )]
    fn shared_closer_order_preserves_finite_aggregate_and_scope() {
        let plain = order_fixture(false, 100, true, false);
        let ordered = order_fixture(true, 100, true, false);
        assert_eq!(plain.owners, ordered.owners);
        assert_eq!(plain.completion, ordered.completion);
        assert!(ordered.work.hierarchy_order_steps > plain.work.hierarchy_order_steps);
        assert_eq!(ordered.complete, Some(true));
        assert!(ordered.order_work > 0);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: order exhaustion must discard provisional discharges and retain aggregate reasons"
    )]
    fn shared_closer_order_cap_discards_prefix_and_preserves_aggregate() {
        let plain = order_fixture(false, 0, true, false);
        for cap in 0..12 {
            let stopped = order_fixture(true, cap, true, false);
            assert_eq!(plain.owners, stopped.owners);
            assert_eq!(plain.completion, stopped.completion);
            assert!(stopped.work.scope_nodes >= plain.work.scope_nodes);
            assert!(stopped.order_work <= cap);
            if cap == 0 {
                assert_eq!(stopped.complete, Some(false));
            }
            if stopped.complete == Some(false) {
                assert!(stopped.ordered.is_empty());
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8704: a capped hierarchy order reported Complete and hid its budget cause"
    )]
    fn shared_closer_order_cap_reports_incomplete() {
        let stopped = order_fixture(true, 0, true, false);
        assert_eq!(stopped.complete, Some(false));
        assert!(stopped.order_completion.unwrap().contains_reason(
            ResolutionIncompleteReason::ReceiverBudgetExhausted(SemanticId::for_test(
                "repair-order-root"
            ))
        ));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8704: two selected class orders incorrectly shared one hierarchy-order cap"
    )]
    fn shared_closer_order_gives_each_class_its_own_cap() {
        let single = order_fixture(true, 100, true, false);
        assert!(single.order_work > 0);
        let both = order_fixture_with_extra_root(true, single.order_work, true, false, true);
        assert_eq!(both.complete, Some(true));
        assert_eq!(both.order_completion, Some(ResolutionCompletion::Complete));
        assert!(both.order_work > single.order_work);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8704: replaying a closed relation skipped or double-charged a bounded session"
    )]
    fn relation_order_replay_charges_once_per_consumer_in_either_order() {
        for consumers in [[0, 1], [1, 0]] {
            let session = ResolutionSession::bounded(
                ReceiverAnalysisBudget {
                    max_hierarchy_order_work: 5,
                    ..ReceiverAnalysisBudget::default()
                },
                None,
            );
            with_resources_in_session(Some(&session), |resources| {
                let mut scheduler = new_scheduler();
                let RelationAdmission::Ready(relation) = scheduler.install_relation(
                    resources,
                    member_endpoint(),
                    RootDiscovery::AlreadyReady {
                        completion: ResolutionCompletion::Complete,
                    },
                ) else {
                    panic!("closed relation admitted");
                };
                scheduler.relations[relation].order_cost = 3;
                let first = MemberConsumerId::QualifiedTask(consumers[0]);
                assert!(scheduler.charge_relation_replay(first, relation, Some(&session)));
                let charged = session.finish(()).work().hierarchy_order_steps;
                assert!(scheduler.charge_relation_replay(first, relation, Some(&session)));
                assert_eq!(session.finish(()).work().hierarchy_order_steps, charged);
                assert!(!scheduler.charge_relation_replay(
                    MemberConsumerId::QualifiedTask(consumers[1]),
                    relation,
                    Some(&session),
                ));
                assert!(matches!(
                    session.finish(()),
                    BoundedResolution::Exceeded { .. }
                ));
                assert!(scheduler.relations[relation].closed);
            });
        }
    }

    #[test]
    fn closed_relation_charges_later_lexical_task_its_nested_order_cost() {
        struct Provider;
        impl RootProvider for Provider {
            fn discover(
                &mut self,
                _: &RelationKey,
                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootDiscovery> {
                Ok(RootDiscovery::Ready(RootPlan {
                    prefixes: Vec::new(),
                    completion: ResolutionCompletion::Complete,
                }))
            }
            fn close(
                &mut self,
                _: &RelationKey,
                _: &[(ReferenceKey, &FactResolutionAnswer)],

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootClosure> {
                Ok(RootClosure::Published(ResolutionCompletion::Complete))
            }
            fn close_selected_members(
                &mut self,
                endpoint: &RelationKey,
                inputs: &[(ReferenceKey, &FactResolutionAnswer)],
                _: &MemberSelection,

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootClosure> {
                self.close(endpoint, inputs, _reads)
            }
        }
        fn attach_order<'source>(
            scheduler: &mut Scheduler<'source>,
            resources: &mut Resources<'_, 'source>,
            relation: usize,
            name: &str,
        ) {
            let root = SemanticId::for_test(name);
            let base = SemanticId::for_test(format!("{name}-base"));
            let leaf = resources.hierarchy.order.owner(
                base,
                Vec::new(),
                HierarchyProvenanceId::default(),
                false,
            );
            let expression = resources.hierarchy.order.owner(
                root,
                vec![HierarchyOrderedBase {
                    expression: leaf,
                    reference: base,
                    kind: None,
                    ordinal: 0,
                }],
                HierarchyProvenanceId::default(),
                false,
            );
            let mut frame = MemberSelectionFrame::new(
                resources,
                MemberSelectionRequest {
                    policy: &crate::resolution::DEFAULT_HIERARCHY_POLICY,
                    order: Some(HierarchyOrderRequest {
                        policy: &REPAIR_ORDER,
                        start_after: None,
                    }),
                    reference: root,
                    values: Vec::new(),
                    lookup: root,
                    namespace: ResolutionNamespace::Type,
                    language: Language::Scala,
                },
            )
            .unwrap();
            frame.order.as_mut().unwrap().root(expression, root);
            scheduler.relations[relation].member_requested = true;
            scheduler.relations[relation].member_selection = Some(Box::new(frame));
        }
        let session = ResolutionSession::bounded(
            ReceiverAnalysisBudget {
                ..ReceiverAnalysisBudget::default()
            },
            None,
        );
        with_resources_in_session(Some(&session), |resources| {
            let mut provider = Provider;
            let mut scheduler = new_scheduler();
            let parent_endpoint = member_endpoint();
            let first = ReferenceKey::caller(SemanticId::for_test("warm-relation-first"));
            let first_task = scheduler.admit(resources, first, None).unwrap();
            let state = scheduler.tasks[first_task]
                .frame
                .take()
                .unwrap()
                .evaluation
                .unwrap();
            scheduler.tasks[first_task].frame =
                Some(DemandFactEvaluationTask::pending_relation_for_test(
                    state,
                    first.reference,
                    parent_endpoint.endpoint.clone(),
                ));
            scheduler.runnable.clear();
            assert!(matches!(
                poll_round(
                    resources,
                    &mut scheduler,
                    &[first_task],
                    &mut provider,
                    &|_| false,
                    &mut HashSet::default(),
                )
                .unwrap(),
                RoundOutcome::Continue
            ));
            let parent = scheduler.relation_ids[&parent_endpoint];
            assert_eq!(scheduler.tasks[first_task].waiting, 1);
            let child_endpoint = RelationKey::caller(EndpointSignature::new(
                BindingNodeId::universal_root(),
                StackPattern::closed([SemanticId::for_test("warm-relation-child")]),
                StackPattern::closed(Vec::<BindingNodeId>::new()),
            ));
            let RelationAdmission::Ready(child) = scheduler.install_relation(
                resources,
                child_endpoint,
                provider
                    .discover(&parent_endpoint, &mut UnusedReads)
                    .unwrap(),
            ) else {
                panic!("child admitted");
            };
            attach_order(&mut scheduler, resources, child, "warm-child-order");
            let spent_before_child = session.finish(()).work().hierarchy_order_steps;
            scheduler.runnable.clear();
            scheduler.runnable.push_back(Runnable::Relation(child));
            let SchedulerOutcome::Ready(scheduler) = drive_scheduler(
                resources,
                scheduler,
                &mut provider,
                Vec::new(),
                |scheduler| scheduler.relations[child].closed,
            )
            .unwrap() else {
                panic!("child order closes");
            };
            let mut scheduler = *scheduler;
            let child_cost = scheduler.relations[child].order_cost;
            assert!(child_cost > 0);
            attach_order(&mut scheduler, resources, parent, "warm-parent-order");
            scheduler.relations[parent].child_relations.insert(child);
            scheduler.runnable.clear();
            scheduler.runnable.push_back(Runnable::Relation(parent));
            let SchedulerOutcome::Ready(scheduler) = drive_scheduler(
                resources,
                scheduler,
                &mut provider,
                Vec::new(),
                |scheduler| scheduler.relations[parent].closed,
            )
            .unwrap() else {
                panic!("parent order closes");
            };
            let mut scheduler = *scheduler;
            let total = scheduler.relations[parent].order_cost;
            assert!(total > child_cost);
            let cold_spend = session.finish(()).work().hierarchy_order_steps - spent_before_child;
            assert!(
                cold_spend >= total,
                "cold parent and child order steps charge the bounded session",
            );
            let second = ReferenceKey::caller(SemanticId::for_test("warm-relation-second"));
            let second_task = scheduler.admit(resources, second, None).unwrap();
            let state = scheduler.tasks[second_task]
                .frame
                .take()
                .unwrap()
                .evaluation
                .unwrap();
            scheduler.tasks[second_task].frame =
                Some(DemandFactEvaluationTask::pending_relation_for_test(
                    state,
                    second.reference,
                    parent_endpoint.endpoint.clone(),
                ));
            scheduler.runnable.clear();
            let spent_before_second = session.finish(()).work().hierarchy_order_steps;
            let outcome = poll_round(
                resources,
                &mut scheduler,
                &[second_task],
                &mut provider,
                &|_| false,
                &mut HashSet::default(),
            );
            assert!(outcome.is_ok(), "warm task poll failed");
            assert_eq!(
                session.finish(()).work().hierarchy_order_steps - spent_before_second,
                cold_spend,
                "warm and cold scheduler polls pay equal total session work",
            );
            assert_eq!(
                scheduler.warm_replay_charges,
                vec![(MemberConsumerId::QualifiedTask(second_task), parent, total)]
            );
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8704: a session-budget stop during order work was mislabeled as a local cap"
    )]
    fn bounded_session_order_stop_is_execution_dependent_and_unmemoized() {
        let session = ResolutionSession::bounded(
            ReceiverAnalysisBudget {
                max_hierarchy_order_work: 1,
                max_hierarchy_order_steps: 100,
                ..ReceiverAnalysisBudget::default()
            },
            None,
        );
        with_resources_in_session(Some(&session), |resources| {
            let root = SemanticId::for_test("bounded-order-root");
            let base = SemanticId::for_test("bounded-order-base");
            let mut frame = MemberSelectionFrame::new(
                resources,
                MemberSelectionRequest {
                    policy: &crate::resolution::DEFAULT_HIERARCHY_POLICY,
                    order: Some(HierarchyOrderRequest {
                        policy: &REPAIR_ORDER,
                        start_after: None,
                    }),
                    reference: root,
                    values: Vec::new(),
                    lookup: root,
                    namespace: ResolutionNamespace::Type,
                    language: Language::Scala,
                },
            )
            .unwrap();
            let leaf = resources.hierarchy.order.owner(
                base,
                Vec::new(),
                HierarchyProvenanceId::default(),
                false,
            );
            let expression = resources.hierarchy.order.owner(
                root,
                vec![HierarchyOrderedBase {
                    expression: leaf,
                    reference: base,
                    kind: None,
                    ordinal: 0,
                }],
                HierarchyProvenanceId::default(),
                false,
            );
            frame.order.as_mut().unwrap().root(expression, root);
            assert!(matches!(
                frame
                    .poll(resources, &mut |_| unreachable!("no member dependencies"))
                    .unwrap(),
                MemberSelectionPoll::Cancelled
            ));
            assert!(resources.hierarchy.order_outcomes.is_empty());
        });
        assert!(matches!(
            session.finish(()),
            BoundedResolution::Exceeded {
                limit: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::HierarchyOrderSteps,
                ..
            }
        ));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: no-base member ordering charged aggregate work before the policy could finish"
    )]
    fn shared_closer_order_no_bases_is_done_without_work() {
        let done = order_fixture(true, 0, false, false);
        assert_eq!(done.complete, Some(true));
        assert_eq!(done.order_work, 0);
        assert_eq!(
            done.ordered,
            vec![SemanticId::for_test("repair-order-root")]
        );
        assert_eq!(done.work.scope_nodes, 0);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: real order cancellation must remain distinct from optional-order cap exhaustion"
    )]
    fn shared_closer_order_real_cancellation_is_cancelled() {
        order_fixture(true, 100, true, true);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: unanswered access rows lost declarations and mixed downstream-cycle evidence"
    )]
    fn shared_reference_close_wait_reuses_terminal_task_and_preserves_cycles_and_admission_cancellation()
     {
        struct Provider<'a> {
            key: ReferenceKey,
            delayed: bool,
            identities: &'a SelectedContextIdentities,
            cancellation: &'a CancellationToken,
            cancel_at_admission: bool,
            resumes: usize,
            abandoned: bool,
            incomplete_reason: Option<ResolutionIncompleteReason>,
            additional_reason: Option<ResolutionIncompleteReason>,
        }
        impl RootProvider for Provider<'_> {
            fn discover(
                &mut self,
                _: &RelationKey,
                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootDiscovery> {
                assert!(self.delayed, "other modes supply the root plan");
                Ok(RootDiscovery::AlreadyReady {
                    completion: ResolutionCompletion::Complete,
                })
            }
            fn close(
                &mut self,
                _: &RelationKey,
                _: &[(ReferenceKey, &FactResolutionAnswer)],

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootClosure> {
                unreachable!("poll protocol owns close");
            }
            fn cancel_close(&mut self, _: &RelationKey) {
                self.abandoned = true;
            }
            fn poll_close(
                &mut self,
                _: &RelationKey,
                _: &[(ReferenceKey, &FactResolutionAnswer)],
                _: Option<&MemberSelection>,
                _: &ResolutionCompletion,
                provenance: HierarchyProvenanceView<'_>,
                resume: CloseResume<'_>,

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<CloseProgress<RootClosure>> {
                match resume {
                    CloseResume::Start => {
                        if self.cancel_at_admission {
                            self.cancellation.cancel();
                        }
                        Ok(CloseProgress::Reference {
                            continuation: CloseContinuationId::issue(provenance),
                            key: self.key,
                            completion: ResolutionCompletion::Complete,
                        })
                    }
                    CloseResume::Reference {
                        continuation,
                        key,
                        answer,
                    } => {
                        continuation.assert_current(provenance);
                        assert_eq!(key, self.key);
                        if self.delayed {
                            // The real prerequisite uses the empty fact source.
                            assert!(answer.binding().targets().is_empty());
                            assert_eq!(
                                answer.completion(),
                                &ResolutionCompletion::incomplete([
                                    ResolutionIncompleteReason::UnsupportedSemantic(key.reference),
                                ]),
                                "{answer:?}"
                            );
                        } else {
                            assert!(
                                answer
                                    .query_obligations
                                    .iter()
                                    .any(|obligation| obligation.kind == "cycle-scope"),
                                "{answer:?}"
                            );
                        }
                        if let Some(reason) = self.incomplete_reason {
                            assert!(answer.binding().targets().is_empty());
                            assert_ne!(answer.completion(), &ResolutionCompletion::Complete);
                            assert!(answer.completion().contains_reason(reason));
                            if let Some(additional) = self.additional_reason {
                                assert!(answer.completion().contains_reason(additional));
                            }
                        } else if !self.delayed {
                            assert_eq!(
                                answer.binding().targets(),
                                &[SemanticId::for_test("selected-reference-target")]
                            );
                        }
                        self.resumes += 1;
                        if self.delayed {
                            self.identities.record_rust_external_type_route(
                                crate::resolution::selected_context::ExternalTypeRouteOwner::new(
                                    SemanticId::shared_name(crate::resolution::SharedNameId::interned(1)),
                                    SemanticId::local(0, 113),
                                ),
                                [vec!["std".into(), "boxed".into(), "Box".into()]],
                                crate::resolution::selected_type_reads::SelectedExternalRouteCoverage::Incomplete,
                            );
                        }
                        Ok(CloseProgress::Ready(RootClosure::Published(
                            answer.completion().clone(),
                        )))
                    }
                    CloseResume::Members { .. } => {
                        panic!("reference wait never consumes a member selection")
                    }
                }
            }
        }
        for mode in 0..7 {
            with_resources(|resources| {
                let key =
                    ReferenceKey::caller(SemanticId::for_test("selected-reference-prerequisite"));
                let endpoint = RelationKey::caller(EndpointSignature::new(
                    BindingNodeId::universal_root(),
                    StackPattern::closed([SemanticId::for_test("reference-close-lookup")]),
                    StackPattern::closed(Vec::<BindingNodeId>::new()),
                ));
                let mut scheduler = new_scheduler();
                let RelationAdmission::Ready(relation) = scheduler.install_relation(
                    resources,
                    endpoint.clone(),
                    RootDiscovery::Ready(RootPlan {
                        prefixes: vec![],
                        completion: ResolutionCompletion::Complete,
                    }),
                ) else {
                    panic!("root admitted");
                };
                let task = scheduler.admit(resources, key, None).unwrap();
                let mut scope = crate::resolution::QueryObligations::empty();
                scope.insert(crate::resolution::QueryObligation::new(
                    "cycle-scope",
                    "dependency",
                    "closed-input",
                ));
                if mode < 5 {
                    scheduler.tasks[task]
                        .frame
                        .as_mut()
                        .unwrap()
                        .evaluation
                        .as_mut()
                        .unwrap()
                        .query_obligations
                        .node(QueryNode::Lexical(key.reference))
                        .union(&scope);
                }
                if mode == 0 {
                    let mut answer = empty_fact_resolution_answer(
                        ResolutionCompletion::Complete,
                        resources.session.cancellation,
                    );
                    answer.query_obligations = scope;
                    answer.binding = ResolutionAnswer::new(
                        vec![SemanticId::for_test("selected-reference-target")],
                        Vec::new(),
                        ResolutionCompletion::Complete,
                    );
                    scheduler.tasks[task].frame = None;
                    scheduler.tasks[task].answer = Some(answer);
                } else if mode == 1 {
                    scheduler.tasks[task].waiting = 1;
                    scheduler.tasks[task].waits_on.push(relation);
                    scheduler.relations[relation].waiters.push(task);
                }
                let missing = SemanticId::for_test("missing-nested-access-source");
                if mode == 3 || mode == 4 {
                    let nested =
                        ReferenceKey::caller(SemanticId::for_test("nested-access-reference"));
                    let nested_task = scheduler.admit(resources, nested, None).unwrap();
                    let nested_endpoint = RelationKey::caller(EndpointSignature::new(
                        BindingNodeId::universal_root(),
                        StackPattern::closed([nested.reference]),
                        StackPattern::closed(Vec::<BindingNodeId>::new()),
                    ));
                    let RelationAdmission::Ready(nested_relation) = scheduler.install_relation(
                        resources,
                        nested_endpoint,
                        RootDiscovery::Ready(RootPlan {
                            prefixes: vec![nested],
                            completion: ResolutionCompletion::Complete,
                        }),
                    ) else {
                        panic!("nested relation admitted")
                    };
                    if mode == 3 {
                        let missing_endpoint = RelationKey::caller(EndpointSignature::new(
                            BindingNodeId::universal_root(),
                            StackPattern::closed([missing]),
                            StackPattern::closed(Vec::<BindingNodeId>::new()),
                        ));
                        let RelationAdmission::Ready(missing_relation) = scheduler
                            .install_relation(
                                resources,
                                missing_endpoint,
                                RootDiscovery::Unavailable {
                                    reason: RootUnavailableReason::MissingSourceProvenance,
                                    completion: ResolutionCompletion::incomplete([
                                        ResolutionIncompleteReason::UnsupportedSemantic(missing),
                                    ]),
                                },
                            )
                        else {
                            panic!("unavailable relation stays in graph")
                        };
                        scheduler.tasks[nested_task].waiting = 1;
                        scheduler.tasks[nested_task].waits_on.push(missing_relation);
                        scheduler.relations[missing_relation]
                            .waiters
                            .push(nested_task);
                    } else {
                        // This cycle is downstream of the access consumer and
                        // already has a real incomplete member observation.
                        scheduler.relations[nested_relation].member_completion =
                            ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(missing),
                            ]);
                        scheduler.tasks[nested_task].waiting = 1;
                        scheduler.tasks[nested_task].waits_on.push(nested_relation);
                        scheduler.relations[nested_relation]
                            .waiters
                            .push(nested_task);
                    }
                    scheduler.tasks[task].waiting = 1;
                    scheduler.tasks[task].waits_on.push(nested_relation);
                    scheduler.relations[nested_relation].waiters.push(task);
                }
                scheduler.runnable.clear();
                scheduler.runnable.push_back(Runnable::Relation(relation));
                if mode >= 5 {
                    // Install the wait first, then let the existing prerequisite
                    // run when the driver resumes the scheduler.
                    scheduler.runnable.push_back(Runnable::Task(task));
                }
                let identities = SelectedContextIdentities::new();
                let mut provider = Provider {
                    key,
                    delayed: mode >= 5,
                    identities: &identities,
                    cancellation: resources.session.cancellation,
                    cancel_at_admission: mode == 2,
                    resumes: 0,
                    abandoned: false,
                    incomplete_reason: match mode {
                        1 | 4 => Some(ResolutionIncompleteReason::CyclicPrefixDependency(
                            key.reference,
                        )),
                        3 => Some(ResolutionIncompleteReason::UnsupportedSemantic(missing)),
                        _ => None,
                    },
                    additional_reason: (mode == 4)
                        .then_some(ResolutionIncompleteReason::UnsupportedSemantic(missing)),
                };
                if mode >= 5 {
                    // Stop at the real Reference suspension BEFORE any terminal
                    // reply. inner is the existing scheduler seam; unlike its
                    // outer cancellation guard it intentionally keeps this wait.
                    let mut active = HashSet::default();
                    let mut qualified = HashSet::default();
                    let SchedulerOutcome::Ready(waiting) = drive_scheduler_inner(
                        resources,
                        scheduler,
                        &mut provider,
                        Vec::new(),
                        |s| s.relations[relation].close_reference.is_some(),
                        &mut active,
                        &mut qualified,
                    )
                    .unwrap() else {
                        panic!("parent is suspended")
                    };
                    scheduler = *waiting;
                    assert!(scheduler.relations[relation].pending > 0);
                    assert!(scheduler.tasks[task].answer.is_none());
                    assert!(
                        matches!(scheduler.runnable.front(), Some(Runnable::Task(id)) if *id == task)
                    );
                    assert!(!scheduler.relations[relation].closed);
                    assert_eq!(provider.resumes, 0);
                    assert_eq!(identities.external_type_import_routes(SemanticId::local(0,113)).coverage,
                        crate::resolution::selected_type_reads::SelectedExternalRouteCoverage::Unrecorded);
                    assert!(active.contains(&endpoint));
                    scheduler.close_waiters = active;
                    if mode == 6 {
                        resources.session.cancellation.cancel();
                    }
                }
                let outcome =
                    drive_scheduler(resources, scheduler, &mut provider, Vec::new(), |s| {
                        s.relations[relation].closed
                    })
                    .unwrap();
                match (mode, outcome) {
                    (0 | 5, SchedulerOutcome::Ready(s)) => {
                        assert_eq!(s.task_ids.len(), 1);
                        assert!(
                            s.tasks[task].answer.is_some(),
                            "resume must consume the prerequisite answer"
                        );
                        assert_eq!(provider.resumes, 1);
                        assert!(!provider.abandoned);
                    }
                    (1 | 3 | 4, SchedulerOutcome::Ready(s)) => {
                        assert!(
                            s.tasks[task].answer.is_none(),
                            "terminal access replies never publish a dependency answer"
                        );
                        assert!(s.relations[relation].close_reference.is_none());
                        assert!(s.relations[relation].close_continuation.is_none());
                        assert!(
                            s.access_reference_answers.is_empty(),
                            "reply consumed exactly once"
                        );
                        assert!(!provider.abandoned);
                        assert_eq!(provider.resumes, 1);
                    }
                    (2 | 6, SchedulerOutcome::Terminal(BatchOutcome::Cancelled(_))) => {
                        assert!(provider.abandoned);
                        assert_eq!(provider.resumes, 0);
                    }
                    _ => panic!(
                        "expected terminal memo, cyclic incompleteness or admission cancellation"
                    ),
                }
                if mode >= 5 {
                    assert_eq!(
                        identities
                            .external_type_import_routes(SemanticId::local(0, 113))
                            .coverage,
                        if mode == 5 {
                            crate::resolution::selected_type_reads::SelectedExternalRouteCoverage::Incomplete
                        } else {
                            crate::resolution::selected_type_reads::SelectedExternalRouteCoverage::Unrecorded
                        }
                    );
                }
            });
        }
    }
    #[test]
    fn qualified_preparation_shares_reference_member_waits_memo_cycles_and_cancellation() {
        use crate::resolution::demand_reads::Read;
        use crate::resolution::member_access::MemberAccessResult;
        struct Provider<'a> {
            key: ReferenceKey,
            cancel_at_yield: bool,
            cancellation: &'a CancellationToken,
            context_reads: usize,
            preparations: usize,
            accesses: usize,
            abandoned: bool,
        }
        impl RootProvider for Provider<'_> {
            fn qualified_members(&mut self) -> Option<&mut dyn QualifiedMemberProvider> {
                Some(self)
            }
            fn discover(
                &mut self,
                _: &RelationKey,
                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootDiscovery> {
                panic!("fixture has no lexical endpoint prerequisites")
            }
            fn close(
                &mut self,
                _: &RelationKey,
                _: &[(ReferenceKey, &FactResolutionAnswer)],

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<RootClosure> {
                panic!("typed group is not a ROOT close")
            }
        }
        impl QualifiedMemberProvider for Provider<'_> {
            fn prepare_qualified_member(
                &mut self,
                id: QualifiedMemberId,
                input: &QualifiedMemberInput,
                view: HierarchyProvenanceView<'_>,
                resume: CloseResume<'_>,

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<CloseProgress<MemberSelectionOutcome>> {
                id.assert_current(view);
                self.preparations += 1;
                let continuation = CloseContinuationId::issue(view);
                match resume {
                    CloseResume::Start => {
                        self.context_reads += 1;
                        if self.cancel_at_yield {
                            self.cancellation.cancel();
                        }
                        Ok(CloseProgress::Reference {
                            continuation,
                            key: self.key,
                            completion: input.completion.clone(),
                        })
                    }
                    CloseResume::Reference { key, answer, .. } => {
                        assert_eq!(key, self.key);
                        assert_eq!(
                            answer.binding().targets(),
                            &[SemanticId::for_test("qualified-prerequisite-target")]
                        );
                        Ok(CloseProgress::Members {
                            continuation,
                            request: MemberSelectionRequest {
                                policy: &DEFAULT_HIERARCHY_POLICY,
                                order: None,
                                reference: input.reference.reference,
                                values: Vec::new(),
                                lookup: input.lookup,
                                namespace: input.namespace,
                                language: input.registration.language,
                            },
                            completion: ResolutionCompletion::Complete,
                        })
                    }
                    CloseResume::Members { selection, .. } => {
                        assert!(selection.owners.is_empty());
                        Ok(CloseProgress::Ready(MemberSelectionOutcome::Ready {
                            request: Some(MemberSelectionRequest {
                                policy: &DEFAULT_HIERARCHY_POLICY,
                                order: None,
                                reference: input.reference.reference,
                                values: Vec::new(),
                                lookup: input.lookup,
                                namespace: input.namespace,
                                language: input.registration.language,
                            }),
                            completion: ResolutionCompletion::Complete,
                        }))
                    }
                }
            }
            fn poll_qualified_member(
                &mut self,
                _: QualifiedMemberId,
                selection: &MemberSelection,
                view: HierarchyProvenanceView<'_>,
                resume: CloseResume<'_>,

                _reads: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<CloseProgress<Read<MemberAccessResult>>> {
                assert!(selection.owners.is_empty());
                self.accesses += 1;
                match resume {
                    CloseResume::Start => Ok(CloseProgress::Reference {
                        continuation: CloseContinuationId::issue(view),
                        key: self.key,
                        completion: ResolutionCompletion::Complete,
                    }),
                    CloseResume::Reference { key, answer, .. } => {
                        assert_eq!(key, self.key);
                        assert_eq!(
                            answer.binding().targets(),
                            &[SemanticId::for_test("qualified-prerequisite-target")]
                        );
                        Ok(CloseProgress::Ready(Read::Unavailable {
                            reason: RootUnavailableReason::IncompletePreparation,
                            completion: incomplete(SemanticId::for_test("access-gap")),
                        }))
                    }
                    CloseResume::Members { .. } => {
                        panic!("access requests only the memoized reference")
                    }
                }
            }
            fn cancel_qualified_member(&mut self, _: QualifiedMemberId) {
                self.abandoned = true;
            }
        }
        // This is a scheduler-protocol fixture, not expression-type evidence:
        // no receiver values are injected and no Python result is asserted.
        for mode in 0..3 {
            with_resources(|resources| {
                let root = ReferenceKey::caller(SemanticId::for_test("held-qualified-reference"));
                let mut scheduler = new_scheduler();
                let task = scheduler.admit(resources, root, None).unwrap();
                let key = if mode == 1 {
                    root
                } else {
                    ReferenceKey::caller(SemanticId::for_test("qualified-reference-prerequisite"))
                };
                if mode == 0 {
                    let dependency = scheduler.admit(resources, key, None).unwrap();
                    let mut answer = empty_fact_resolution_answer(
                        ResolutionCompletion::Complete,
                        resources.session.cancellation,
                    );
                    answer.binding = ResolutionAnswer::new(
                        [SemanticId::for_test("qualified-prerequisite-target")],
                        [],
                        ResolutionCompletion::Complete,
                    );
                    scheduler.tasks[dependency].frame = None;
                    scheduler.tasks[dependency].answer = Some(answer);
                }
                let frame = scheduler.tasks[task].frame.as_mut().unwrap();
                frame.phase = DemandFactEvaluationPhase::References(Box::new(
                    DemandReferenceEvaluationFrame {
                        references: vec![root.reference],
                        cursor: 0,
                        routes: HashMap::default(),
                        calls: HashMap::default(),
                        answers: AnswerMap::default(),
                        literal_keys: Default::default(),
                        expression_reference: None,
                        active: None,
                        qualified: None,
                        registered_qualified: Some(Box::new(RegisteredQualifiedFrame {
                            pending: VecDeque::new(),
                            active: Some(ActiveRegisteredQualifiedGroup::Members { precedence: 0 }),
                            answers: Vec::new(),
                            pending_dependency: false,
                        })),
                        scheduler_members: true,
                        root_metadata: None,
                        lexical_hierarchy: None,
                        implicit: None,
                        implicit_answer: None,
                        applied_members: None,
                        applied_hierarchy: None,
                    },
                ));
                let id =
                    QualifiedMemberId::issue(HierarchyProvenanceView::new(resources.hierarchy));
                let input = QualifiedMemberInput {
                    reference: root,
                    route_ordinal: 0,
                    precedence: 0,
                    fragment: BindingFragmentId::for_test("qualified-fixture-fragment"),
                    source_lookup: SemanticId::for_test("qualified-lookup"),
                    lookup: SemanticId::for_test("qualified-lookup"),
                    namespace: ResolutionNamespace::Value,
                    values: Vec::new(),
                    completion: incomplete(SemanticId::for_test("retained-receiver-obligation")),
                    registration: QualifiedMemberRegistration {
                        language: Language::Rust,
                        hierarchy_identity: 0,
                        member_access: true,
                    },
                };
                scheduler.qualified_members.insert(
                    task,
                    QualifiedMemberWait {
                        id,
                        completion: input.completion.clone(),
                        input: TypedPrerequisiteInput::Member(input),
                        member_selection: None,
                        selection: None,
                        continuation_members: None,
                        close_continuation: None,
                        close_reference: None,
                        phase: QualifiedMemberPhase::Preparing,
                    },
                );
                scheduler.runnable.clear();
                scheduler.runnable.push_back(Runnable::Task(task));
                // Register the already-parked provider slot before the driver owns it.
                let mut active = HashSet::from_iter([id]);
                let mut provider = Provider {
                    key,
                    cancel_at_yield: mode == 2,
                    cancellation: resources.session.cancellation,
                    context_reads: 0,
                    preparations: 0,
                    accesses: 0,
                    abandoned: false,
                };
                let outcome = drive_scheduler_inner(
                    resources,
                    scheduler,
                    &mut provider,
                    Vec::new(),
                    |scheduler| scheduler.qualified_members.is_empty(),
                    &mut HashSet::default(),
                    &mut active,
                )
                .unwrap();
                match (mode, outcome) {
                    (0, SchedulerOutcome::Ready(scheduler)) => {
                        assert_eq!(
                            (
                                provider.context_reads,
                                provider.preparations,
                                provider.accesses
                            ),
                            (1, 3, 2)
                        );
                        assert_eq!(
                            scheduler.task_ids.len(),
                            2,
                            "both phases reuse the terminal reference task"
                        );
                        assert!(scheduler.tasks[task].hierarchy_waits.is_empty());
                        let group = scheduler.tasks[task]
                            .frame
                            .as_ref()
                            .unwrap()
                            .reference_frame()
                            .unwrap()
                            .registered_qualified
                            .as_ref()
                            .unwrap();
                        assert_eq!(group.answers.len(), 1);
                        assert!(group.answers[0].1.completion().contains_reason(
                            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                                "retained-receiver-obligation"
                            ))
                        ));
                        assert!(active.is_empty());
                        assert!(provider.abandoned);
                    }
                    (
                        1,
                        SchedulerOutcome::Incomplete(
                            scheduler,
                            BatchOutcome::Unsupported(Unsupported::CyclicPrefixDependency {
                                completion,
                                ..
                            }),
                        ),
                    ) => {
                        assert_eq!(provider.context_reads, 1);
                        assert_eq!(provider.accesses, 0);
                        assert!(
                            demanded_reference_wait_closes_a_cycle(
                                &scheduler,
                                task,
                                task,
                                &CancellationToken::new()
                            )
                            .expect("uncancelled cycle check")
                        );
                        assert!(completion.contains_reason(
                            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                                "retained-receiver-obligation"
                            ))
                        ));
                    }
                    (2, SchedulerOutcome::Terminal(BatchOutcome::Cancelled(_))) => {
                        assert_eq!(provider.context_reads, 1);
                        assert_eq!(provider.accesses, 0);
                    }
                    _ => panic!("expected memo reuse, cycle, or admission cancellation"),
                }
                for id in active {
                    provider.cancel_qualified_member(id);
                }
            });
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23708: cancelled demand before root prefix registration panicked in poll_round"
    )]
    fn cancellation_before_root_prefix_registration_stops_demand() {
        use super::super::go_failure_fixture_support::{
            go_reference_at, parsed_go_service_fixture,
        };

        let _rules = crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
            Language::Go,
        ]);
        let source = "package main\nimport \"os\"\nfunc read(path string) string {\n f, err := os.Open(path)\n if err != nil { return \"\" }\n return f.Name()\n}";
        let fixture = parsed_go_service_fixture(source, b"cancel-root");
        let reference = go_reference_at(&fixture, source.find("Name").unwrap());
        let resolve = |token: &CancellationToken| {
            FactResolutionOperation::new(&fixture.service, &fixture.service, token)
                .resolve_prerequisite_for_test(reference, &mut super::AssembledSource)
                .unwrap()
        };
        for checks in 0..50 {
            let result = resolve(&CancellationToken::cancel_after_checks_for_test(checks));
            if checks < 20 {
                assert!(result.is_none(), "unexpected answer after {checks} checks");
            }
        }
        assert!(resolve(&CancellationToken::new()).is_some());
    }
}
