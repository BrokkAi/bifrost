//! Completed demand roots and their identity authority for one selected query.

use super::*;
use std::sync::Mutex;

#[cfg(test)]
pub(super) struct TestProvider;
#[cfg(test)]
impl DemandRootProvider for TestProvider {
    fn provider_authority(&self) -> Option<[u8; 32]> {
        Some([0x31; 32])
    }
    fn discover(
        &mut self,
        _: &DemandRelationKey,
        _: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<DemandRootDiscovery> {
        unimplemented!()
    }
    fn close(
        &mut self,
        _: &DemandRelationKey,
        _: &[(DemandReferenceKey, &FactResolutionAnswer)],
        _: &mut dyn crate::resolution::DemandFactReads,
    ) -> StoreResult<super::demand_scheduler::RootClosure> {
        unimplemented!()
    }
}

#[derive(Debug, Default)]
#[doc(hidden)]
pub struct SelectedDemandState {
    pub(super) identities: Arc<Mutex<crate::resolution::CanonicalIdentityNumbers>>,
    pub(super) service_reasons: Arc<Mutex<HashMap<SemanticId, ServiceReasonDetails>>>,
    roots: Mutex<HashMap<RootMemoKey, FactResolutionAnswer>>,
    #[cfg(test)]
    last_hit: Mutex<Option<DemandReferenceKey>>,
    #[cfg(any(test, feature = "test-support"))]
    hits: std::sync::atomic::AtomicUsize,
}

impl SelectedDemandState {
    /// Drop accumulated root answers once a long-lived retained operation
    /// exceeds `max_entries`, while preserving canonical identity numbers and
    /// service-reason descriptors.
    #[doc(hidden)]
    pub fn prune_if_over(&self, max_entries: usize) {
        let mut roots = self.roots.lock().expect("demand roots poisoned");
        if roots.len() > max_entries {
            roots.clear();
            roots.shrink_to_fit();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct RootMemoKey {
    declaration_access: u64,
    typed_authority: [u8; 32],
    finalizer_authority: [u8; 32],
    provider_authority: [u8; 32],
    query_result_slot: Option<(SemanticId, SemanticId)>,
    query_value_root: Option<SemanticId>,
    // None is distinct from any installed source identity.
    access_policy: Option<SemanticId>,
    context: [u8; 32],
    // The environment is request-local; authority and context remain part of
    // this key and must describe the resources used to produce the answer.
    reference: DemandReferenceKey,
    fragment: BindingFragmentId,
    site: FactReferenceSiteMetadata,
    request: u64,
    epoch: u64,
    scope: [u8; 32],
    /// The question's parameters (context depth, target cap), never an allowance:
    /// a complete answer does not depend on how much work remained (#13216).
    parameters: Option<(usize, usize)>,
}

impl RootMemoKey {
    pub(super) fn new(
        session: &FactReadSession<'_>,
        root: DemandReferenceKey,
        seed: &ReferenceSeed,
        declaration_access: u64,
        context: [u8; 32],
        provider: &dyn DemandRootProvider,
    ) -> Option<Self> {
        if session.selected_receiver_slot_override.is_some() {
            return None;
        }
        let authority = session.lexical_source.selection_authority()?;
        Some(Self {
            declaration_access,
            typed_authority: session.typed_source.typed_selection_authority()?,
            finalizer_authority: session.lexical_answer_finalizer.finalizer_authority()?,
            provider_authority: provider.provider_authority()?,
            query_result_slot: session.query_result_slot,
            query_value_root: session.query_value_root,
            access_policy: session
                .declaration_access_source
                .map(|source| source.identity()),
            context,
            reference: root,
            fragment: seed.fragment(),
            site: seed.site_metadata()?,
            request: authority.request,
            epoch: authority.content_epoch,
            scope: authority.scope,
            parameters: session
                .resolution_session
                .and_then(ResolutionSession::question_parameters),
        })
    }

    pub(super) fn matches_authority(
        &self,
        session: &FactReadSession<'_>,
        provider: &dyn DemandRootProvider,
    ) -> bool {
        session.selected_receiver_slot_override.is_none()
            && session.query_result_slot == self.query_result_slot
            && session.query_value_root == self.query_value_root
            && session.typed_source.typed_selection_authority() == Some(self.typed_authority)
            && session.lexical_answer_finalizer.finalizer_authority()
                == Some(self.finalizer_authority)
            && provider.provider_authority() == Some(self.provider_authority)
            && self.access_policy
                == session
                    .declaration_access_source
                    .map(|source| source.identity())
            && session
                .lexical_source
                .selection_authority()
                .is_some_and(|authority| {
                    (self.request, self.epoch, self.scope)
                        == (authority.request, authority.content_epoch, authority.scope)
                })
    }
}

impl SelectedDemandState {
    /// Retain canonical identity authority, discard completed query answers.
    pub fn discard_completed_answers(&self) {
        self.roots
            .lock()
            .expect("selected demand roots are not poisoned")
            .clear();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn completed_answers_empty(&self) -> bool {
        self.roots
            .lock()
            .expect("selected demand roots are not poisoned")
            .is_empty()
    }

    #[cfg(test)]
    pub(super) fn completed_answer_count_for_test(&self) -> usize {
        self.roots
            .lock()
            .expect("selected demand roots are not poisoned")
            .len()
    }

    pub fn identity_digest(&self, number: u64) -> Option<[u8; 32]> {
        self.identities
            .lock()
            .expect("selected demand identities are not poisoned")
            .digest(number)
    }

    pub fn intern_identity(&self, digest: [u8; 32]) -> u64 {
        self.identities
            .lock()
            .expect("selected demand identities are not poisoned")
            .number(digest)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn hits_for_test(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn last_hit_for_test(&self) -> Option<DemandReferenceKey> {
        *self
            .last_hit
            .lock()
            .expect("memo hit observation is not poisoned")
    }

    pub(super) fn lookup(
        &self,
        key: &RootMemoKey,
        session: &FactReadSession<'_>,
    ) -> Option<FactResolutionAnswer> {
        if session.cancellation.is_cancelled() || session.resolution_stopped() {
            return None;
        }
        let answer = self
            .roots
            .lock()
            .expect("completed roots are not poisoned")
            .get(key)
            .cloned();
        record_resolution_work(
            if answer.is_some() {
                ResolutionWork::CompletedRootMemoHit
            } else {
                ResolutionWork::CompletedRootMemoMiss
            },
            1,
        );
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "typed_root_memo request={} root={:?} hit={} miss={}",
                key.request,
                key.reference,
                usize::from(answer.is_some()),
                usize::from(answer.is_none())
            )
        });
        if let Some(answer) = &answer {
            #[cfg(test)]
            {
                *self
                    .last_hit
                    .lock()
                    .expect("memo hit observation is not poisoned") = Some(key.reference);
            }
            #[cfg(any(test, feature = "test-support"))]
            crate::resolution::query_obligations::replay_observations::record(
                crate::resolution::query_obligations::replay_observations::Path::CompletedRoot,
                &answer.query_obligations,
            );
            #[cfg(any(test, feature = "test-support"))]
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            debug_assert!(
                self.owns_answer(answer, session),
                "memoized root identities belong to this selected operation"
            );
        }
        answer
    }

    pub(super) fn retain(
        &self,
        key: &RootMemoKey,
        answer: &FactResolutionAnswer,
        session: &FactReadSession<'_>,
        provider: &dyn DemandRootProvider,
    ) {
        // Only an exhausted scheduler publishes. Stage mutations during the
        // solve invalidate the entry's original authority, including macros.
        if session.completed_root_retention_blocked()
            || session.cancellation.is_cancelled()
            || session.resolution_stopped()
            || !key.matches_authority(session, provider)
        {
            return;
        }
        let stopped = |completion: &ResolutionCompletion| matches!(completion, ResolutionCompletion::Incomplete(reasons) if reasons.iter().any(ResolutionIncompleteReason::is_execution_stop));
        // Keep this destructure exhaustive so every new answer field gets an
        // explicit memo-admission decision.
        let FactResolutionAnswer {
            query_obligations: _,
            site_metadata: _,
            callable_receiver_dispositions: _,
            callable_candidate_applicability: _,
            call_target_boundary,
            application_completion,
            member_owners,
            member_rejections: _,
            model_member_selection,
            absent_member: _,
            type_bound_receiver: _,
            external_unindexed_receiver: _,
            untyped_receiver: _,
            observed_type_identity: _,
            binding,
            root_projections: _,
            projected_frontiers,
            projected_type_shapes: _,
            completion,
            external_argument_reasons: _,
            external_call_binding_reasons: _,
            external_constructor_hierarchy_reasons: _,
        } = answer;
        // Request-minted model candidate identities and metadata are a
        // projection for this operation, never completed-root memo payload.
        if model_member_selection.is_some()
            || stopped(completion)
            || stopped(binding.completion())
            || stopped(call_target_boundary)
            || application_completion.as_ref().is_some_and(stopped)
            || binding
                .witnesses()
                .iter()
                .any(|witness| stopped(witness.completion()))
            // A frontier's declared-type edge evidence is built from the
            // same rule completion as the frontier, so checking the frontier
            // covers its edges.
            || projected_frontiers
                .iter()
                .any(|frontier| stopped(frontier.completion()))
            || member_owners
                .iter()
                .filter_map(|owner| owner.unproven_class_creation())
                .any(stopped)
            || answer
                .projected_type_shapes()
                .iter()
                .any(|shape| stopped(shape.completion()))
        {
            return;
        }
        self.roots
            .lock()
            .expect("completed roots are not poisoned")
            .insert(key.clone(), answer.clone());
    }

    fn owns_answer(&self, answer: &FactResolutionAnswer, session: &FactReadSession<'_>) -> bool {
        // Keep this match exhaustive: adding an answer field must also decide
        // how to check any identities it carries.
        let FactResolutionAnswer {
            query_obligations: _,
            site_metadata,
            callable_receiver_dispositions,
            callable_candidate_applicability,
            call_target_boundary,
            application_completion,
            external_argument_reasons,
            external_call_binding_reasons,
            external_constructor_hierarchy_reasons,
            member_owners,
            member_rejections,
            model_member_selection,
            absent_member,
            type_bound_receiver: _,
            external_unindexed_receiver: _,
            untyped_receiver: _,
            observed_type_identity,
            binding,
            root_projections,
            projected_frontiers,
            projected_type_shapes: _,
            completion: answer_completion,
        } = answer;
        // Operation and selected-context identities occupy disjoint halves.
        // The context registry remains separate; both checks only look up ids.
        let numbers = self
            .identities
            .lock()
            .expect("operation identities are not poisoned");
        let semantic = |id: SemanticId| {
            id.operation_local_number().is_none_or(|number| {
                if id.is_context_local() {
                    session
                        .context_identities
                        .as_ref()
                        .is_some_and(|context| context.contains_operation_number(number))
                } else {
                    numbers.digest(number).is_some()
                }
            })
        };
        let path = |id: PartialPathId| {
            id.operation_local_number().is_none_or(|number| {
                if id.is_context_local() {
                    session
                        .context_identities
                        .as_ref()
                        .is_some_and(|context| context.contains_operation_number(number))
                } else {
                    numbers.digest(number).is_some()
                }
            })
        };
        let completion = |completion: &ResolutionCompletion| match completion {
            ResolutionCompletion::Complete => true,
            ResolutionCompletion::Incomplete(reasons) => {
                reasons.iter().all(|reason| match *reason {
                    ResolutionIncompleteReason::Cancelled
                    | ResolutionIncompleteReason::UnmountedFile { .. } => true,
                    ResolutionIncompleteReason::StoredGap { .. } => {
                        unreachable!("a stored-gap origin is attached after resolution")
                    }
                    ResolutionIncompleteReason::CyclicExpansion(id) => path(id),
                    ResolutionIncompleteReason::CyclicPrefixDependency(id)
                    | ResolutionIncompleteReason::ProviderPublicationChanged(id)
                    | ResolutionIncompleteReason::InconsistentPrecedence(id)
                    | ResolutionIncompleteReason::OpenBoundary { semantic: id, .. }
                    | ResolutionIncompleteReason::UnsupportedSemantic(id)
                    | ResolutionIncompleteReason::RustUnownedReverseCaller(id)
                    | ResolutionIncompleteReason::ReceiverSubclassObligation(id)
                    | ResolutionIncompleteReason::ReceiverBudgetExhausted(id)
                    | ResolutionIncompleteReason::TimeBudgetExceeded(id)
                    | ResolutionIncompleteReason::OverlayFrontierUnknown(id)
                    | ResolutionIncompleteReason::InactiveCfgTarget(id)
                    | ResolutionIncompleteReason::Unclassified(id) => semantic(id),
                })
            }
        };
        let owner = |owner: &FactMemberOwner| {
            semantic(owner.target())
                && semantic(owner.owner())
                && semantic(owner.receiver())
                && owner.owner_path().iter().copied().all(semantic)
        };
        model_member_selection.is_none()
            && site_metadata
                .is_none_or(|site| site.reference_owner().flatten().is_none_or(semantic))
            && callable_receiver_dispositions
                .iter()
                .all(|row| semantic(row.target))
            && callable_candidate_applicability
                .iter()
                .all(|row| semantic(row.target()))
            && external_argument_reasons.iter().copied().all(semantic)
            && external_call_binding_reasons.iter().copied().all(semantic)
            && external_constructor_hierarchy_reasons
                .iter()
                .copied()
                .all(semantic)
            && member_owners.iter().all(owner)
            && member_rejections.iter().all(|row| owner(&row.owner))
            && absent_member
                .as_ref()
                .is_none_or(|row| row.owners.iter().copied().all(semantic))
            && observed_type_identity.is_none_or(semantic)
            && binding.targets().iter().copied().all(semantic)
            && completion(binding.completion())
            && completion(call_target_boundary)
            && application_completion.as_ref().is_none_or(completion)
            && binding.witnesses().iter().all(|witness| {
                semantic(witness.reference())
                    && semantic(witness.target())
                    && completion(witness.completion())
                    && witness.steps().iter().all(|step| match *step {
                        WitnessStep::Node(id) => id.operation_local_number().is_none_or(|number| {
                            if id.is_context_local() {
                                session.context_identities.as_ref().is_some_and(|context| {
                                    context.contains_operation_number(number)
                                })
                            } else {
                                numbers.digest(number).is_some()
                            }
                        }),
                        WitnessStep::Candidate { semantic: id, .. }
                        | WitnessStep::Boundary { semantic: id, .. } => semantic(id),
                    })
            })
            && root_projections
                .iter()
                .all(|row| semantic(row.reference()) && semantic(row.output_slot()))
            && projected_frontiers.iter().all(|row| {
                semantic(row.slot())
                    && row
                        .possible_values()
                        .iter()
                        .all(|value| semantic(value.ty().identity()))
                    && completion(row.completion())
                    && row
                        .declared_type_edges
                        .iter()
                        .all(|(edge, evidence)| semantic(*edge) && completion(evidence))
            })
            && answer.projected_type_shapes().iter().all(|shape| {
                semantic(shape.output_slot)
                    && semantic(shape.root_slot)
                    && completion(&shape.completion)
                    && shape.nodes.iter().all(|node| {
                        semantic(node.slot)
                            && semantic(node.identity)
                            && match &node.form {
                                FactProjectedTypeNodeForm::Alias(id)
                                | FactProjectedTypeNodeForm::Slice(id)
                                | FactProjectedTypeNodeForm::Array(id) => semantic(*id),
                                FactProjectedTypeNodeForm::Channel { element, .. } => {
                                    semantic(*element)
                                }
                                FactProjectedTypeNodeForm::Map { key, value } => {
                                    semantic(*key) && semantic(*value)
                                }
                                FactProjectedTypeNodeForm::Applied(ids) => {
                                    ids.iter().copied().all(semantic)
                                }
                                FactProjectedTypeNodeForm::Leaf
                                | FactProjectedTypeNodeForm::Unsupported => true,
                            }
                    })
            })
            && completion(answer_completion)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;

    #[test]
    fn completed_root_keys_partition_installed_access_sources() {
        use crate::resolution::fact_source::{
            FactPageVisitor, TypedFactReadOutcome, TypedFactRequest,
        };
        struct Policy(SemanticId);
        impl SelectedDeclarationAccessSource for Policy {
            fn identity(&self) -> SemanticId {
                self.0
            }
            fn visit_access_pages(
                &self,
                _: &dyn SelectedTypedFactSource,
                _: TypedFactRequest<DeclarationAccessRequest>,
                _: &CancellationToken,
                _: &mut FactPageVisitor<DeclarationAccessRow>,
            ) -> StoreResult<TypedFactReadOutcome> {
                panic!("key construction must not read the policy")
            }
        }
        let mut source = PreloadedFactResolutionService::from_lowered_fragments([], []);
        source.typed_authority = Some([0x51; 32]);
        let mut observed = ObservedBatchSource::new(&source);
        observed.selection_authority = Some(PRELOADED_FIXTURE_AUTHORITY);
        let cancellation = CancellationToken::new();
        let reference = SemanticId::shared_name(crate::resolution::SharedNameId::interned(1));
        let seed = ReferenceSeed::new_with_site_metadata(
            BindingFragmentId::for_test(b"policy-key-fragment"),
            ResolutionQuery::new(reference),
            BindingNodeId::for_test(b"policy-key-node"),
            Some(FactReferenceSiteMetadata::new(
                ResolutionSiteId::new(0),
                ResolutionNamespace::Value,
                ResolutionSiteKind::ValueReference,
                0,
                0,
                true,
                None,
                None,
            )),
            ResolutionCompletion::Complete,
        );
        let allowed = Policy(SemanticId::for_test(b"policy-key-allowed"));
        let denied = Policy(SemanticId::for_test(b"policy-key-denied"));
        let mut session = FactReadSession::from_split_sources(&observed, &source, &cancellation);
        session.declaration_access_source = Some(&allowed);
        let allowed_key = RootMemoKey::new(
            &session,
            DemandReferenceKey::caller(reference),
            &seed,
            0,
            [3; 32],
            &TestProvider,
        )
        .unwrap();
        let memo = SelectedDemandState::default();
        let answer = empty_fact_resolution_answer(ResolutionCompletion::Complete, &cancellation);
        session.block_completed_root_retention();
        memo.retain(&allowed_key, &answer, &session, &TestProvider);
        assert!(memo.lookup(&allowed_key, &session).is_none());
        session = FactReadSession::from_split_sources(&observed, &source, &cancellation);
        session.declaration_access_source = Some(&allowed);
        memo.retain(&allowed_key, &answer, &session, &TestProvider);
        assert!(memo.lookup(&allowed_key, &session).is_some());
        session.declaration_access_source = Some(&denied);
        let denied_key = RootMemoKey::new(
            &session,
            DemandReferenceKey::caller(reference),
            &seed,
            0,
            [3; 32],
            &TestProvider,
        )
        .unwrap();
        assert_ne!(allowed_key, denied_key);
        assert!(memo.lookup(&denied_key, &session).is_none());
        session.declaration_access_source = None;
        let no_source_key = RootMemoKey::new(
            &session,
            DemandReferenceKey::caller(reference),
            &seed,
            0,
            [3; 32],
            &TestProvider,
        )
        .unwrap();
        assert_ne!(no_source_key, allowed_key);
        assert_ne!(no_source_key, denied_key);
        assert!(memo.lookup(&no_source_key, &session).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21342: root inputs and changing providers must not reuse a cached answer"
    )]
    fn completed_root_authority_tracks_query_and_provider_changes() {
        struct Provider(std::cell::Cell<Option<[u8; 32]>>);
        impl DemandRootProvider for Provider {
            fn provider_authority(&self) -> Option<[u8; 32]> {
                self.0.get()
            }
            fn discover(
                &mut self,
                _: &DemandRelationKey,
                _: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<DemandRootDiscovery> {
                unimplemented!()
            }
            fn close(
                &mut self,
                _: &DemandRelationKey,
                _: &[(DemandReferenceKey, &FactResolutionAnswer)],
                _: &mut dyn crate::resolution::DemandFactReads,
            ) -> StoreResult<super::super::demand_scheduler::RootClosure> {
                unimplemented!()
            }
        }
        struct Finalizer(std::cell::Cell<Option<[u8; 32]>>);
        impl LexicalAnswerFinalizer for Finalizer {
            fn finalizer_authority(&self) -> Option<[u8; 32]> {
                self.0.get()
            }
            fn finalize(
                &self,
                _: SemanticId,
                _: SharedAnswer,
                _: &CancellationToken,
            ) -> StoreResult<FinalizedLexicalAnswer> {
                unimplemented!()
            }
        }
        let mut source = PreloadedFactResolutionService::from_lowered_fragments([], []);
        source.typed_authority = Some([0x51; 32]);
        let mut observed = ObservedBatchSource::new(&source);
        observed.selection_authority = Some(PRELOADED_FIXTURE_AUTHORITY);
        let cancellation = CancellationToken::new();
        let reference = SemanticId::for_test(b"authority-root");
        let slot = SemanticId::for_test(b"authority-slot");
        let seed = ReferenceSeed::new_with_site_metadata(
            BindingFragmentId::for_test(b"authority-fragment"),
            ResolutionQuery::new(reference),
            BindingNodeId::for_test(b"authority-node"),
            Some(FactReferenceSiteMetadata::new(
                ResolutionSiteId::new(0),
                ResolutionNamespace::Value,
                ResolutionSiteKind::ValueReference,
                0,
                0,
                true,
                None,
                None,
            )),
            ResolutionCompletion::Complete,
        );
        let provider = Provider(std::cell::Cell::new(Some([1; 32])));
        let finalizer = Finalizer(std::cell::Cell::new(Some([2; 32])));
        let mut session = FactReadSession::from_split_sources(&observed, &source, &cancellation);
        session.lexical_answer_finalizer = &finalizer;
        let key = RootMemoKey::new(
            &session,
            DemandReferenceKey::caller(reference),
            &seed,
            0,
            [3; 32],
            &provider,
        )
        .unwrap();
        for next in [None, Some([4; 32])] {
            provider.0.set(next);
            assert!(!key.matches_authority(&session, &provider));
            if next.is_none() {
                assert!(
                    RootMemoKey::new(
                        &session,
                        DemandReferenceKey::caller(reference),
                        &seed,
                        0,
                        [3; 32],
                        &provider
                    )
                    .is_none()
                );
            }
            let memo = SelectedDemandState::default();
            let answer =
                empty_fact_resolution_answer(ResolutionCompletion::Complete, &cancellation);
            memo.retain(&key, &answer, &session, &provider);
            assert!(
                memo.completed_answers_empty(),
                "changed provider must refuse retention"
            );
        }
        provider.0.set(Some([1; 32]));
        for next in [None, Some([5; 32])] {
            finalizer.0.set(next);
            assert!(!key.matches_authority(&session, &provider));
            if next.is_none() {
                assert!(
                    RootMemoKey::new(
                        &session,
                        DemandReferenceKey::caller(reference),
                        &seed,
                        0,
                        [3; 32],
                        &provider
                    )
                    .is_none()
                );
            }
        }
        finalizer.0.set(Some([2; 32]));
        session.query_result_slot = Some((reference, slot));
        assert!(!key.matches_authority(&session, &provider));
        let with_slot = RootMemoKey::new(
            &session,
            DemandReferenceKey::caller(reference),
            &seed,
            0,
            [3; 32],
            &provider,
        )
        .unwrap();
        session.query_result_slot = Some((reference, reference));
        assert!(!with_slot.matches_authority(&session, &provider));
        session.query_result_slot = None;
        session.query_value_root = Some(reference);
        assert!(!key.matches_authority(&session, &provider));
        session.query_value_root = None;
        session.selected_receiver_slot_override = Some(SelectedReceiverSlotOverride {
            receiver: SelectedSlotEvidence {
                slot,
                value: ResolutionSlotValue::runtime(ResolutionTypeRef::new(reference, 0), false),
                completion: ResolutionCompletion::Complete,
            },
            supporting_slots: Box::new([]),
            language: ReceiverOverrideLanguage::Java(JavaReceiverOverrideSidecar {
                callee: reference,
                call: reference,
                receiver_slot: slot,
                receiver_gap: reference,
            }),
        });
        assert!(
            RootMemoKey::new(
                &session,
                DemandReferenceKey::caller(reference),
                &seed,
                0,
                [3; 32],
                &provider
            )
            .is_none()
        );
        assert!(!key.matches_authority(&session, &provider));
        let answer = empty_fact_resolution_answer(ResolutionCompletion::Complete, &cancellation);
        let memo = SelectedDemandState::default();
        memo.retain(&key, &answer, &session, &provider);
        assert!(
            memo.completed_answers_empty(),
            "changed query inputs must refuse retention"
        );
    }

    #[test]
    fn completed_roots_reject_execution_stops_in_nested_completions() {
        let mut source = PreloadedFactResolutionService::from_lowered_fragments([], []);
        source.typed_authority = Some([0x51; 32]);
        let observed = ObservedBatchSource::new(&source);
        let cancellation = CancellationToken::new();
        let session = FactReadSession::from_split_sources(&observed, &source, &cancellation);
        let reference = SemanticId::shared_name(crate::resolution::SharedNameId::interned(1));
        let stop =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::CyclicPrefixDependency(
                reference,
            )]);
        let content_gap =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                reference,
            )]);
        let authority = PRELOADED_FIXTURE_AUTHORITY;
        let key = RootMemoKey {
            declaration_access: 0,
            typed_authority: [0x51; 32],
            finalizer_authority: *b"bifrost-noop-finalizer-v1.......",
            provider_authority: [0x31; 32],
            query_result_slot: None,
            query_value_root: None,
            access_policy: None,
            context: [0; 32],
            reference: DemandReferenceKey::caller(reference),
            fragment: BindingFragmentId::for_test(b"completed-root-fragment"),
            site: FactReferenceSiteMetadata::new(
                ResolutionSiteId::new(0),
                ResolutionNamespace::Value,
                ResolutionSiteKind::ValueReference,
                0,
                0,
                true,
                None,
                None,
            ),
            request: authority.request,
            epoch: authority.content_epoch,
            scope: authority.scope,
            parameters: None,
        };
        for placement in 0..6 {
            let memo = SelectedDemandState::default();
            let mut answer = empty_fact_resolution_answer(
                if placement == 0 {
                    stop.clone()
                } else {
                    ResolutionCompletion::Complete
                },
                &cancellation,
            );
            match placement {
                1 => answer.application_completion = Some(stop.clone()),
                2 => {
                    answer.projected_frontiers = vec![TypedFrontierState::new(
                        reference,
                        Vec::<ResolutionSlotValue>::new(),
                        stop.clone(),
                    )]
                    .into_boxed_slice()
                }
                3 | 4 => {
                    let completion = if placement == 3 {
                        ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled])
                    } else {
                        content_gap.clone()
                    };
                    answer.member_owners = vec![
                        FactMemberOwner::proven_route(
                            reference,
                            ResolutionMemberKind::Method,
                            vec![reference].into_boxed_slice(),
                        )
                        .with_unproven_class_creation(completion),
                    ]
                    .into_boxed_slice();
                }
                5 => answer.application_completion = Some(content_gap.clone()),
                _ => {}
            }
            memo.retain(&key, &answer, &session, &TestProvider);
            let later_session =
                FactReadSession::from_split_sources(&observed, &source, &cancellation);
            assert_eq!(memo.lookup(&key, &later_session).is_some(), placement >= 4);
            assert_eq!(memo.hits_for_test(), usize::from(placement >= 4));
        }
    }
}
