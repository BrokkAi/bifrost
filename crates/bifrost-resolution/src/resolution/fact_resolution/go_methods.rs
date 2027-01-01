//! Go receiver eligibility uses exact source metadata and each lookup path's
//! runtime value. All memoized rows die with the selected query.

use super::super::fact_source::GoMemberDeclarationKind;
use super::*;
use crate::resolution::go_static_members::{
    GoMemberRejectionCause, GoStaticMemberCandidate, GoStaticMemberRejection, GoStaticMembership,
    GoStaticTypeMember, go_member_membership,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GoReceiverEligibility {
    NotApplicable,
    Eligible,
    Rejected,
    Unknown,
}

// Fixed-point re-entry may ask for the same package membership before a
// receiver slot closes. Retain only immutable input rows, with both identity
// and total-row caps, and drop them with this selected operation's read session.
#[derive(Default)]
pub(super) struct GoPackageMemberInputsMemo {
    authority: Option<SeedReadAuthority>,
    sources: HashMap<SemanticId, Option<Vec<SemanticId>>>,
    placements: HashMap<SemanticId, bool>,
    retained_rows: usize,
}

impl FactReadSession<'_> {
    fn prepare_go_package_inputs(&mut self) {
        // Like the context binder, keep inputs only for this request's current
        // selected scope and stage. A source without authority is never reused.
        let authority = self.lexical_source.selection_authority();
        if authority.is_none() || self.go_package_member_sources.authority != authority {
            self.go_package_member_sources = GoPackageMemberInputsMemo {
                authority,
                ..Default::default()
            };
        }
    }

    fn go_package_member_sources(
        &mut self,
        definitions: &[SemanticId],
    ) -> StoreResult<Option<Vec<Option<Vec<SemanticId>>>>> {
        self.prepare_go_package_inputs();
        if self.cancellation.is_cancelled() {
            return Ok(None);
        }
        let missing = definitions
            .iter()
            .copied()
            .filter(|definition| {
                !self
                    .go_package_member_sources
                    .sources
                    .contains_key(definition)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let mut fresh = HashMap::default();
        if !missing.is_empty() {
            let Some(rows) = self
                .typed_source
                .go_package_member_sources(&missing, self.cancellation)?
            else {
                return Ok(None);
            };
            assert_eq!(rows.len(), missing.len());
            for (definition, sources) in missing.into_iter().zip(rows) {
                let row_count = sources.as_ref().map_or(0, Vec::len);
                let memo = &mut self.go_package_member_sources;
                if memo.sources.len() < 1024 && memo.retained_rows + row_count <= 8192 {
                    memo.retained_rows += row_count;
                    memo.sources.insert(definition, sources);
                } else {
                    fresh.insert(definition, sources);
                }
            }
        }
        Ok((!self.cancellation.is_cancelled()).then(|| {
            definitions
                .iter()
                .map(|definition| {
                    self.go_package_member_sources
                        .sources
                        .get(definition)
                        .or_else(|| fresh.get(definition))
                        .expect("every requested membership was read")
                        .clone()
                })
                .collect()
        }))
    }

    fn go_source_placement_is_complete(
        &mut self,
        sources: &[SemanticId],
    ) -> StoreResult<Option<bool>> {
        self.prepare_go_package_inputs();
        if self.cancellation.is_cancelled() {
            return Ok(None);
        }
        let missing = sources
            .iter()
            .copied()
            .filter(|source| {
                !self
                    .go_package_member_sources
                    .placements
                    .contains_key(source)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let mut fresh = HashMap::default();
        if !missing.is_empty() {
            let Some(proofs) = self
                .typed_source
                .go_source_placement_proofs(&missing, self.cancellation)?
            else {
                return Ok(None);
            };
            assert_eq!(proofs.len(), missing.len());
            for (source, placed) in missing.into_iter().zip(proofs) {
                if self.go_package_member_sources.placements.len() < 8192 {
                    self.go_package_member_sources
                        .placements
                        .insert(source, placed);
                } else {
                    fresh.insert(source, placed);
                }
            }
        }
        Ok((!self.cancellation.is_cancelled()).then(|| {
            sources.iter().all(|source| {
                *self
                    .go_package_member_sources
                    .placements
                    .get(source)
                    .or_else(|| fresh.get(source))
                    .expect("every requested placement was read")
            })
        }))
    }

    pub(super) fn ensure_go_member_declarations(
        &mut self,
        definitions: &[SemanticId],
    ) -> StoreResult<bool> {
        let missing = definitions
            .iter()
            .copied()
            .filter(|definition| !self.go_member_declarations.contains_key(definition))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if missing.is_empty() {
            return Ok(true);
        }
        let mut source_missing = Vec::new();
        for &definition in &missing {
            let external = self.context_identities.as_ref().and_then(|identities| {
                (identities.external_owner_language(definition)
                    == Some(crate::resolution::ExternalOwnerLanguage::Go))
                .then(|| identities.external_owner_identity(definition))
                .flatten()
            });
            let Some(owner) = external else {
                source_missing.push(definition);
                continue;
            };
            let Some(model) = self.typed_source.go_model_owner_declarations(
                definition,
                &owner,
                self.cancellation,
            )?
            else {
                return Ok(false);
            };
            self.go_member_declarations.insert(
                definition,
                model.as_ref().map(|model| model.declaration.clone()),
            );
            if let Some(model) = &model {
                for method in &model.methods {
                    self.go_member_declarations.insert(
                        method.definition,
                        Some(super::super::fact_source::GoMemberDeclaration {
                            definition: method.definition,
                            kind: GoMemberDeclarationKind::Method {
                                pointer_receiver: method
                                    .declaration
                                    .receiver
                                    .map(|receiver| receiver.pointer),
                            },
                        }),
                    );
                    self.go_model_members.insert(method.definition, definition);
                }
            }
            self.go_model_owners.insert(definition, model);
        }
        let missing = source_missing;
        if missing.is_empty() {
            return Ok(!self.cancellation.is_cancelled());
        }
        let Some(rows) = self
            .typed_source
            .go_member_declarations(&missing, self.cancellation)?
        else {
            return Ok(false);
        };
        let mut found = HashMap::default();
        for row in rows {
            if self.cancellation.is_cancelled() {
                return Ok(false);
            }
            assert!(missing.binary_search(&row.definition).is_ok());
            assert!(found.insert(row.definition, row).is_none());
        }
        for definition in missing {
            if self.cancellation.is_cancelled() {
                return Ok(false);
            }
            self.go_member_declarations
                .insert(definition, found.remove(&definition));
        }
        Ok(true)
    }

    pub(super) fn go_receiver_eligibility(
        &self,
        target: SemanticId,
        value: ResolutionSlotValue,
    ) -> GoReceiverEligibility {
        use super::super::fact_source::GoMemberDeclaration;
        use GoReceiverEligibility::*;

        // The method set of *I is empty when I is an interface, even for
        // addressable runtime operands. No implicit dereference applies here.
        if matches!(
            self.go_member_declarations.get(&value.ty().identity()),
            Some(Some(declaration)) if matches!(declaration.kind, GoMemberDeclarationKind::Interface { .. })
        ) {
            return if value.ty().indirection() == 0 {
                Eligible
            } else {
                Rejected
            };
        }
        let Some(Some(GoMemberDeclaration {
            kind: GoMemberDeclarationKind::Method { pointer_receiver },
            ..
        })) = self.go_member_declarations.get(&target)
        else {
            return NotApplicable;
        };
        match pointer_receiver {
            None => Unknown,
            Some(false) => Eligible,
            // Addressable runtime values permit implicit address-taking.
            // Embedded pointers already have the required receiver.
            Some(true) => match value {
                ResolutionSlotValue::TypeObject(ty, _) if ty.indirection() == 1 => Eligible,
                ResolutionSlotValue::Runtime {
                    ty, addressable, ..
                } if ty.indirection() == 1 || addressable => Eligible,
                _ => Rejected,
            },
        }
    }

    pub(super) fn go_receiver_lookup_gap(
        &self,
        target: SemanticId,
        value: ResolutionSlotValue,
    ) -> Option<brokk_bifrost_store_api::resolution::FrozenLabel> {
        use brokk_bifrost_store_api::resolution::FrozenLabel;
        match self.go_receiver_eligibility(target, value) {
            GoReceiverEligibility::Rejected => {
                Some(FrozenLabel::GoPointerMethodRequiresAddressableReceiver)
            }
            // Model lookup already reports unavailable receiver metadata and
            // retains the candidate for navigation.
            GoReceiverEligibility::Unknown if !self.go_model_members.contains_key(&target) => {
                Some(FrozenLabel::GoUnresolvedCallableReceiverType)
            }
            GoReceiverEligibility::Eligible
            | GoReceiverEligibility::NotApplicable
            | GoReceiverEligibility::Unknown => None,
        }
    }

    pub(super) fn go_method_receiver(&self, target: SemanticId) -> Option<bool> {
        self.go_member_declarations
            .get(&target)
            .and_then(Option::as_ref)
            .and_then(|declaration| match declaration.kind {
                GoMemberDeclarationKind::Method { pointer_receiver } => pointer_receiver,
                GoMemberDeclarationKind::Struct { .. }
                | GoMemberDeclarationKind::Interface { .. }
                | GoMemberDeclarationKind::Defined => None,
            })
    }

    pub(super) fn receiver_indirection_supported(
        &self,
        target: SemanticId,
        value: ResolutionSlotValue,
    ) -> bool {
        value.ty().indirection() == 0
            || matches!(value, ResolutionSlotValue::Runtime { ty, .. }
                if ty.has_only_reference_indirection())
            || (value.ty().indirection() == 1 && self.go_method_receiver(target).is_some())
    }
}

impl FactEvaluation<'_, '_> {
    /// Name the owner of a member selected on a type that no pack declares. The
    /// type must be the only one the receiver can have, and the missing provider
    /// its only gap: an unknown embedded type, for example, may promote another
    /// field over the one that was found.
    pub(super) fn record_undeclared_go_owner(
        &mut self,
        reference: SemanticId,
        receiver: ResolutionSlotValue,
        qualifier: &TypedFrontierState,
    ) {
        use crate::resolution::named_reasons::{
            GO_EXTERNAL_MEMBER_UNPROVIDED, GO_IMPORT_INCOMPLETE,
        };
        let root = receiver.ty().identity();
        let Some(selection) = self
            .receiver_target_evidence
            .get_mut(&(reference, root))
            .and_then(|evidence| evidence.model_member_selection.as_mut())
        else {
            return;
        };
        let identities = self
            .session
            .context_identities
            .as_ref()
            .expect("model owner has selected identities");
        let settled = qualifier.possible_values().len() == 1
            && match qualifier.completion() {
                ResolutionCompletion::Complete => true,
                ResolutionCompletion::Incomplete(reasons) => reasons.iter().all(|reason| {
                    matches!(reason, ResolutionIncompleteReason::UnsupportedSemantic(id)
                    if identities.named_reason(*id).is_some_and(|(name, _)| {
                        name == GO_EXTERNAL_MEMBER_UNPROVIDED || name == GO_IMPORT_INCOMPLETE
                    }))
                }),
            };
        selection.undeclared_owner = settled
            .then(|| identities.external_owner_identity(root))
            .flatten()
            .filter(|owner| !owner.is_provider_declared());
    }

    fn go_model_selection_mut(
        &mut self,
        reference: SemanticId,
        target: SemanticId,
    ) -> &mut super::super::FactModelMemberSelection {
        self.receiver_target_evidence
            .entry((reference, target))
            .or_default()
            .model_member_selection
            .get_or_insert_with(|| {
                Box::new(super::super::FactModelMemberSelection {
                    native_target_count: 0,
                    undeclared_owner: None,
                    candidates: Vec::new(),
                    completion: ResolutionCompletion::Complete,
                })
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_go_model_receiver_candidate(
        &mut self,
        reference: SemanticId,
        target: SemanticId,
        owners: &[SemanticId],
        receiver: ResolutionSlotValue,
        completion: &ResolutionCompletion,
        rejected: bool,
        receiver_category_closed: bool,
        selection_completion: &ResolutionCompletion,
    ) -> StoreResult<()> {
        let Some(&owner) = self.session.go_model_members.get(&target) else {
            return Ok(());
        };
        let metadata = self.session.go_model_owners[&owner]
            .as_ref()
            .expect("a reached model member has owner metadata");
        let member = metadata
            .methods
            .iter()
            .find(|member| member.definition == target)
            .expect("reached model method is declared");
        assert_eq!(
            owners.last(),
            Some(&owner),
            "model selection ends at its declaring owner"
        );
        let identity = self
            .session
            .context_identities
            .as_ref()
            .expect("model owner has selected identities")
            .external_owner_identity(owner)
            .expect("model declaration has owner coordinates");
        let candidate = super::super::FactModelMember {
            target,
            member: member.member.clone(),
            declaration: member.declaration.clone(),
            owner: identity,
            owners: owners.into(),
            owner_coordinates: owners
                .iter()
                .map(|owner| {
                    self.session
                        .context_identities
                        .as_ref()
                        .expect("selected identities")
                        .external_owner_identity(*owner)
                })
                .collect(),
            receiver_owner: self
                .session
                .context_identities
                .as_ref()
                .expect("selected identities")
                .external_owner_identity(receiver.ty().identity()),
            receiver_proven: receiver_category_closed
                && match receiver {
                    ResolutionSlotValue::TypeObject(_, obligation)
                    | ResolutionSlotValue::Runtime { obligation, .. } => obligation.is_none(),
                },
            selected: false,
            selection_complete: selection_completion == &ResolutionCompletion::Complete,
            incomplete_reasons: match completion {
                ResolutionCompletion::Complete => Vec::new(),
                ResolutionCompletion::Incomplete(reasons) => {
                    let services = self
                        .hierarchy
                        .service_reasons
                        .lock()
                        .expect("service reasons are not poisoned");
                    reasons
                        .iter()
                        .filter_map(|reason| match reason {
                            ResolutionIncompleteReason::UnsupportedSemantic(reason) => services
                                .get(reason)
                                .map(|(kind, _, _)| kind.clone())
                                .or_else(|| {
                                    self.session
                                        .context_identities
                                        .as_ref()
                                        .and_then(|identities| identities.named_reason(*reason))
                                        .map(|(kind, _)| kind.to_owned())
                                }),
                            _ => None,
                        })
                        .collect()
                }
            },
            receiver,
            abstract_owner: matches!(
                metadata.declaration.kind,
                GoMemberDeclarationKind::Interface { .. }
            ),
            owner_path_members_exact: self.go_member_owner_path_is_depth_exact(owners),
            // Conservative until model field places exist (#7556). Even a
            // source-field promotion cannot prepare the outer receiver here.
            receiver_is_declaring_owner: owners.len() == 1,
            completion: completion.clone(),
            rejected,
        };
        let output = self.go_model_selection_mut(reference, target);
        output.completion = output.completion.combine(completion);
        if !output.candidates.contains(&candidate) {
            output.candidates.push(candidate);
        }
        Ok(())
    }

    pub(super) fn go_member_owner_path_is_depth_exact(&self, owners: &[SemanticId]) -> bool {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::ModelMembersState;
        if self.session.go_model_owners.is_empty() {
            return true;
        }
        owners.iter().all(|owner| {
            self.session
                .go_model_owners
                .get(owner)
                .is_none_or(|metadata| {
                    metadata.as_ref().is_some_and(|metadata| {
                        metadata.members_state == ModelMembersState::Exact
                            && metadata.completion == ResolutionCompletion::Complete
                    })
                })
        })
    }

    fn go_model_owner_completion(
        &mut self,
        owner: SemanticId,
    ) -> StoreResult<ResolutionCompletion> {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::ModelMembersState;
        let Some(metadata) = self.session.go_model_owners.get(&owner) else {
            return Ok(ResolutionCompletion::Complete);
        };
        let (mut completion, reason) = match metadata {
            Some(metadata) => (
                metadata.completion.clone(),
                (metadata.members_state != ModelMembersState::Exact)
                    .then_some(brokk_bifrost_store_api::resolution::FrozenLabel::GoModelMembersNotDepthExact),
            ),
            None => (
                ResolutionCompletion::Complete,
                Some(brokk_bifrost_store_api::resolution::FrozenLabel::GoModelOwnerDeclarationsUnavailable),
            ),
        };
        if let Some(reason) = reason {
            completion = completion.combine(&incomplete(canonical_service_reason(
                self.session,
                &*self.hierarchy,
                reason,
                &[CanonicalIdentityPart::identity(owner)],
            )?));
        }
        Ok(completion)
    }

    /// A known method receiver admits a value receiver, or a pointer receiver
    /// through a pointer value or an addressable operand. Without those facts,
    /// preserve the declaration's applicability marker on the target binding.
    #[doc(hidden)]
    pub fn go_receiver_binding_completion(
        &mut self,
        candidate: SemanticId,
        call: &LoweredCallApplicabilityObligation,
        signature: &LoweredCallableSignatureProperty,
    ) -> StoreResult<Option<ResolutionCompletion>> {
        if let Some(&owner) = self.session.go_model_members.get(&candidate) {
            let mut completion = self.go_model_owner_completion(owner)?;
            let receiver = self
                .receiver_target_evidence
                .get(&(call.callee_reference(), candidate));
            let proven = receiver.is_some_and(|receiver| {
                !receiver.category_open
                    && !receiver.values.is_empty()
                    && self.session.go_method_receiver(candidate).is_some()
                    && receiver.values.iter().all(|&value| {
                        self.session
                            .receiver_indirection_supported(candidate, value)
                            && matches!(
                                self.session.go_receiver_eligibility(candidate, value),
                                GoReceiverEligibility::Eligible
                            )
                    })
            });
            if !proven {
                completion = completion.combine(&incomplete(canonical_service_reason(
                    self.session,
                    &*self.hierarchy,
                    brokk_bifrost_store_api::resolution::FrozenLabel::GoModelReceiverApplicabilityUnproven,
                    &[CanonicalIdentityPart::identity(candidate)],
                )?));
            }
            // Declared signature applicability is independent of receiver proof.
            return Ok(Some(completion.combine(signature.completion())));
        }
        let Some(reasons) = self.call_applicability_reasons([signature.completion()])? else {
            return Ok(None);
        };
        if reasons.is_empty() {
            return Ok(Some(ResolutionCompletion::Complete));
        }
        let read = self
            .session
            .deferred_member_owners_for_definitions(&[candidate])?;
        let Some(owners) = self.accept_session_read(read) else {
            return Ok(None);
        };
        assert!(
            owners.len() <= 1,
            "one method has one deferred receiver owner"
        );
        if owners.is_empty() {
            // An invocation gap on a function literal is not a method-set
            // requirement. Its signature still constrains call-result typing.
            return Ok(Some(ResolutionCompletion::Complete));
        }
        // Member lookup records the actual selected receiver after promotion,
        // including pointer embeddings of a non-addressable outer value.
        if let Some(evidence) = self
            .receiver_target_evidence
            .get(&(call.callee_reference(), candidate))
            && !evidence.category_open
            && !evidence.values.is_empty()
        {
            let mut values = Vec::with_capacity(evidence.values.len());
            for &value in &evidence.values {
                if poll_cancelled(self.cancellation, &mut self.work) {
                    self.cancellation_observed = true;
                    return Ok(None);
                }
                values.push(value);
            }
            let mut definitions = vec![candidate];
            definitions.extend(values.iter().map(|value| value.ty().identity()));
            if !self.session.ensure_go_member_declarations(&definitions)? {
                self.cancellation_observed = true;
                return Ok(None);
            }
            if self.session.go_method_receiver(candidate).is_some()
                && values.iter().all(|&value| {
                    self.session
                        .receiver_indirection_supported(candidate, value)
                        && matches!(
                            self.session.go_receiver_eligibility(candidate, value),
                            GoReceiverEligibility::Eligible
                        )
                })
            {
                return Ok(Some(ResolutionCompletion::Complete));
            }
        }
        Ok(Some(ResolutionCompletion::incomplete(
            reasons
                .into_iter()
                .map(ResolutionIncompleteReason::UnsupportedSemantic),
        )))
    }

    /// A Go interface method declaration is a statically selected name, but
    /// invoking it can dispatch to implementations that are not in this
    /// binding. Preserve that boundary only on the implementation family;
    /// it cannot change which interface declaration the source name denotes.
    pub(super) fn retain_go_interface_dispatch_boundary(
        &mut self,
        answer: ResolutionAnswer,
        obligation: &LoweredCallApplicabilityObligation,
        states: &StateMap,
    ) -> StoreResult<Option<ResolutionAnswer>> {
        if obligation.callee_reference() == self.root {
            // Recompute the selected root's family evidence on each refinement.
            self.call_target_boundary = ResolutionCompletion::Complete;
        }
        if !self.session.lexical_source.supports_go_universe() || answer.targets().len() != 1 {
            return Ok(Some(answer));
        }
        let Some(receiver_slot) = obligation.receiver_slot() else {
            return Ok(Some(answer));
        };
        let Some(receiver) = states.get(&receiver_slot) else {
            return Ok(Some(answer));
        };
        let [value] = receiver.possible_values() else {
            return Ok(Some(answer));
        };
        let owner = value.ty().identity();
        if !self.session.ensure_go_member_declarations(&[owner])? {
            self.cancellation_observed = true;
            return Ok(None);
        }
        if !matches!(
            self.session
                .go_member_declarations
                .get(&owner)
                .and_then(Option::as_ref)
                .map(|declaration| &declaration.kind),
            Some(GoMemberDeclarationKind::Interface { .. })
        ) {
            return Ok(Some(answer));
        }

        let reason = canonical_service_reason(
            self.session,
            &*self.hierarchy,
            brokk_bifrost_store_api::resolution::FrozenLabel::GoInterfaceCallDynamicDispatch,
            &[
                CanonicalIdentityPart::identity(obligation.callee_reference()),
                CanonicalIdentityPart::identity(owner),
            ],
        )?;
        if obligation.callee_reference() == self.root {
            self.call_target_boundary = incomplete(reason);
        }
        Ok(Some(answer))
    }
}

/// One shortest embedding path, retained only during this selected query.
struct GoPromotionPath {
    value: ResolutionSlotValue,
    declared_type: ResolutionTypeRef,
    owners: Vec<SemanticId>,
    fields: Vec<SemanticId>,
    completion: ResolutionCompletion,
}

struct GoInterfaceMethodOrigin {
    method: super::super::fact_source::GoInterfaceMethod,
    owners: Vec<SemanticId>,
    completion: ResolutionCompletion,
}

struct GoReceiverInterfaceCheck {
    outcome: GoMethodSatisfaction,
    selections: Vec<GoReceiverMethodSelection>,
    /// Interface methods this receiver definitely fails on their own.
    rejected_methods: Vec<SemanticId>,
}
#[derive(Clone, Copy)]
struct GoReceiverMethodSelection {
    lookup: SemanticId,
    required_method: SemanticId,
    selected_method: SemanticId,
}

#[derive(Debug)]
pub enum GoMethodSatisfactionBoundedOutcome {
    Ready {
        rows: Vec<GoInterfaceSatisfaction>,
        payload_weight: usize,
    },
    BudgetExhausted,
}
struct GoSolverPayloadBudget {
    used: usize,
    limit: usize,
    exhausted: bool,
}
impl GoSolverPayloadBudget {
    fn new(limit: usize) -> Self {
        Self {
            used: 0,
            limit,
            exhausted: false,
        }
    }
    fn reserve(&mut self, count: usize) -> StoreResult<()> {
        let Some(next) = self.used.checked_add(count).filter(|n| *n <= self.limit) else {
            self.exhausted = true;
            return Err(StoreError::resource_bound(
                "Go method satisfaction proof weight budget exhausted",
            ));
        };
        self.used = next;
        Ok(())
    }
}
#[cfg(any(test, feature = "test-support"))]
thread_local! { static GO_WITNESSES_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_go_witnesses_built_for_test() {
    GO_WITNESSES_BUILT.with(|v| v.set(0));
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_witnesses_built_for_test() -> usize {
    GO_WITNESSES_BUILT.with(|v| v.get())
}

#[cfg(any(test, feature = "test-support"))]
thread_local! { static GO_RECEIVER_CHECKS_AFTER_SUCCESS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_go_receiver_checks_after_success_for_test() {
    GO_RECEIVER_CHECKS_AFTER_SUCCESS.with(|v| v.set(0));
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_receiver_checks_after_success_for_test() -> usize {
    GO_RECEIVER_CHECKS_AFTER_SUCCESS.with(|v| v.get())
}

struct GoInterfaceOwnerPaths {
    paths: Vec<Vec<SemanticId>>,
    /// Every owner on every path is an interface whose embedded frontier was
    /// enumerated. Model gaps in that frontier are in `completion`.
    complete: bool,
    /// A model owner was reached. Its method inventory never closes the
    /// implementation family, but it does enumerate member selection.
    model_family_open: bool,
    completion: ResolutionCompletion,
    source_roots: BTreeSet<SemanticId>,
}

struct GoInterfaceMethodLookup {
    model_receiver: bool,
    source_roots: BTreeSet<SemanticId>,
    methods: Vec<GoInterfaceMethodOrigin>,
    owner_inventory_complete: bool,
    absence: ResolutionCompletion,
}

pub(super) struct GoSelectedMember {
    pub(super) target: SemanticId,
    pub(super) kind: ResolutionMemberKind,
    pub(super) value: ResolutionSlotValue,
    pub(super) owners: Box<[SemanticId]>,
    pub(super) fields: Vec<SemanticId>,
    pub(super) completion: ResolutionCompletion,
    // Source placement is independent of a complete owner type frontier.
    placement_proven: bool,
}

pub(super) enum GoMemberSearchPreparation {
    Missing,
    Pending,
    Ready(GoMemberSearch),
    AwaitingHierarchy(BTreeSet<SemanticId>),
}

pub(super) struct GoMemberSearch {
    pub(super) members: Vec<GoSelectedMember>,
    pub(super) rejected: Vec<GoRejectedMember>,
    pub(super) completion: ResolutionCompletion,
    pub(super) search_completion: ResolutionCompletion,
    pub(super) receiver_is_interface: bool,
    // A closed, same-depth collision excludes this name from the Go method set.
    certified_collision: bool,
}

pub(super) struct GoRejectedMember {
    pub(super) cause: GoMemberRejectionCause,
    pub(super) target: SemanticId,
    pub(super) kind: ResolutionMemberKind,
    pub(super) owners: Box<[SemanticId]>,
}

pub(super) enum GoSatisfactionMember<'a> {
    Method(&'a GoSelectedMember),
    Excluded,
    Open(&'static str),
}

impl GoMemberSearch {
    pub(super) fn method_for_satisfaction(&self) -> GoSatisfactionMember<'_> {
        if self.certified_collision {
            return GoSatisfactionMember::Excluded;
        }
        match go_member_membership(
            self.members.iter().map(|member| member.kind),
            self.rejected.iter().map(|rejection| rejection.cause),
            &self.search_completion,
        ) {
            GoStaticMembership::Present => GoSatisfactionMember::Method(&self.members[0]),
            GoStaticMembership::Excluded => GoSatisfactionMember::Excluded,
            GoStaticMembership::Open => {
                GoSatisfactionMember::Open("method-family endpoint closure is incomplete")
            }
        }
    }
}

impl FactEvaluation<'_, '_> {
    /// Explicit interface declarations own their method names. Signature
    /// compatibility is a separate validity obligation: Go's type checker
    /// collects explicit methods first and checks overlapping signatures later.
    /// Keep that obligation incomplete when the selected types cannot prove it.
    pub(super) fn filter_go_interface_methods(
        &mut self,
        answer: ResolutionAnswer,
        signatures: &HashMap<
            SemanticId,
            InternedFactRow<SelectedTypedRow<LoweredCallableSignatureProperty>>,
        >,
        states: &StateMap,
        provider: Option<&dyn DemandRootProvider>,
    ) -> StoreResult<Option<ResolutionAnswer>> {
        if answer.targets().len() < 2 {
            return Ok(Some(answer));
        }
        let direct = answer
            .targets()
            .iter()
            .copied()
            .filter(|target| {
                self.member_owner_by_target
                    .get(target)
                    .and_then(Option::as_ref)
                    .is_some_and(|owner| {
                        owner.hierarchy_depth() == 0
                            && matches!(
                    self.session.go_member_declarations.get(&owner.receiver()),
                    Some(Some(row)) if matches!(row.kind, GoMemberDeclarationKind::Interface { .. }))
                    })
            })
            .collect::<Vec<_>>();
        if direct.is_empty() {
            return Ok(Some(answer));
        }
        let mut removed = HashSet::default();
        let mut unresolved = false;
        for &base in answer.targets() {
            let Some(Some(base_owner)) = self.member_owner_by_target.get(&base).cloned() else {
                continue;
            };
            if base_owner.hierarchy_depth() == 0 {
                continue;
            }
            for &derived in &direct {
                if self.poll_cancelled() {
                    return Ok(None);
                }
                let Some(Some(derived_owner)) = self.member_owner_by_target.get(&derived) else {
                    continue;
                };
                if derived_owner.receiver() != base_owner.receiver() {
                    continue;
                }
                // Selecting the written declaration does not certify that
                // the interface's overlapping method signatures are valid.
                removed.insert(base);
                let (Some(base_signature), Some(derived_signature)) =
                    (signatures.get(&base), signatures.get(&derived))
                else {
                    unresolved = true;
                    continue;
                };
                let base_signature = base_signature.get(self.session).row().clone();
                let derived_signature = derived_signature.get(self.session).row().clone();
                if self.go_compare_signature_types(
                    &base_signature,
                    &derived_signature,
                    states,
                    provider,
                )? == GoMethodSatisfaction::Satisfies
                {
                    break;
                }
                unresolved = true;
            }
        }
        let (targets, witnesses, mut completion) = answer.into_parts();
        if unresolved {
            completion = completion.combine(&incomplete(canonical_service_reason(
                self.session,
                &*self.hierarchy,
                brokk_bifrost_store_api::resolution::FrozenLabel::GoInterfaceMethodSignatureUnproven,
                &[CanonicalIdentityPart::identity(self.root)],
            )?));
        }
        Ok(Some(ResolutionAnswer::new(
            targets
                .into_vec()
                .into_iter()
                .filter(|target| !removed.contains(target))
                .collect::<Vec<_>>(),
            witnesses
                .into_vec()
                .into_iter()
                .filter(|witness| !removed.contains(&witness.target()))
                .collect::<Vec<_>>(),
            completion,
        )))
    }

    pub(super) fn go_interface_origin_owners(
        &mut self,
        selection: &QualifiedOriginSelection,
    ) -> StoreResult<Option<BTreeSet<SemanticId>>> {
        let owners = selection
            .origins
            .iter()
            .filter(|origin| {
                origin.shape.namespace == ResolutionNamespace::Callable
                    && origin.shape.receiver_indirection == 0
            })
            .map(|origin| origin.owner)
            .collect::<Vec<_>>();
        if !self.session.ensure_go_member_declarations(&owners)? {
            self.cancellation_observed = true;
            return Ok(None);
        }
        Ok(Some(
            owners
                .into_iter()
                .filter(|owner| {
                    matches!(self.session.go_member_declarations.get(owner),
                Some(Some(row)) if matches!(row.kind, GoMemberDeclarationKind::Interface { .. }))
                })
                .collect(),
        ))
    }

    /// A selected Go named type admits member search even when no method has
    /// the requested spelling. Value selectors and calls share one shadowing
    /// space.
    pub(super) fn go_receiver_callable_lookups(
        &mut self,
        routes: &[&SourceSelectedQualifiedRoute],
        states: &StateMap,
    ) -> StoreResult<Option<HashMap<SemanticId, SemanticId>>> {
        let mut receivers = BTreeSet::new();
        for route in routes {
            if self.poll_cancelled() {
                return Ok(None);
            }
            if matches!(
                route.row().namespace(),
                ResolutionNamespace::Value | ResolutionNamespace::Callable
            ) && let Some(state) = states.get(&route.row().qualifier_slot())
            {
                for value in state.possible_values() {
                    if self.poll_cancelled() {
                        return Ok(None);
                    }
                    receivers.insert(value.ty().identity());
                }
            }
        }
        if !self
            .session
            .ensure_go_member_declarations(&receivers.into_iter().collect::<Vec<_>>())?
        {
            self.cancellation_observed = true;
            return Ok(None);
        }
        let mut requested = BTreeSet::new();
        let mut lookups = HashMap::default();
        for route in routes {
            if self.poll_cancelled() {
                return Ok(None);
            }
            if !matches!(
                route.row().namespace(),
                ResolutionNamespace::Value | ResolutionNamespace::Callable
            ) {
                continue;
            }
            let Some(state) = states.get(&route.row().qualifier_slot()) else {
                continue;
            };
            let go_receiver = state.possible_values().iter().any(|value| {
                // A recognized model owner with unavailable metadata must still
                // reach the named incomplete result, never source absence.
                if self
                    .session
                    .go_model_owners
                    .contains_key(&value.ty().identity())
                {
                    return true;
                }
                match self
                    .session
                    .go_member_declarations
                    .get(&value.ty().identity())
                    .and_then(Option::as_ref)
                    .map(|declaration| &declaration.kind)
                {
                    Some(GoMemberDeclarationKind::Struct { .. }) => true,
                    Some(GoMemberDeclarationKind::Interface { .. }) => {
                        route.row().namespace() == ResolutionNamespace::Callable
                            && state.completion() == &ResolutionCompletion::Complete
                    }
                    Some(GoMemberDeclarationKind::Defined) => {
                        state.completion() == &ResolutionCompletion::Complete
                    }
                    Some(GoMemberDeclarationKind::Method { .. }) | None => false,
                }
            });
            if !go_receiver {
                continue;
            }
            let lookup = route.row().lookup();
            if route.row().namespace() == ResolutionNamespace::Callable {
                lookups.insert(lookup, lookup);
            } else if let Some(&callable) = self.session.go_callable_lookups.get(&lookup) {
                lookups.insert(lookup, callable);
            } else {
                requested.insert((route.fragment(), lookup));
            }
        }
        let requested = requested.into_iter().collect::<Vec<_>>();
        for chunk in requested.chunks(MAX_SOURCE_ROWS_PER_BATCH) {
            if !self.session.charge_scope_steps(chunk.len()) {
                self.cancellation_observed = true;
                return Ok(None);
            }
            let Some(rows) = self
                .session
                .typed_source
                .go_callable_lookups(chunk, self.cancellation)?
            else {
                self.cancellation_observed = true;
                return Ok(None);
            };
            for (lookup, callable) in rows {
                if self.poll_cancelled() {
                    return Ok(None);
                }
                assert!(chunk.iter().any(|(_, requested)| *requested == lookup));
                self.session.go_callable_lookups.insert(lookup, callable);
                lookups.insert(lookup, callable);
            }
        }
        Ok(Some(lookups))
    }

    pub(super) fn go_package_inventory_covers_placement_frontier(
        &mut self,
        completion: &ResolutionCompletion,
    ) -> StoreResult<Option<bool>> {
        let ResolutionCompletion::Incomplete(reasons) = completion else {
            return Ok(Some(false));
        };
        let mut evidence = BTreeMap::<SemanticId, (bool, bool)>::new();
        for reason in reasons.iter() {
            if self.poll_cancelled() {
                return Ok(None);
            }
            let ResolutionIncompleteReason::UnsupportedSemantic(reason) = reason else {
                return Ok(Some(false));
            };
            evidence.insert(*reason, (false, true));
        }
        if evidence.is_empty() {
            return Ok(Some(false));
        }
        let candidates = evidence.keys().copied().collect::<Vec<_>>();
        for chunk in candidates.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            let read = self.session.gap_reason_provenance_for_reasons(chunk)?;
            let Some(rows) = self.accept_session_read(read) else {
                return Ok(None);
            };
            for row in rows {
                if self.poll_cancelled() {
                    return Ok(None);
                }
                let row = *row.get(self.session);
                let provenance_is_package_placement = row.origin()
                    == LoweringGapOrigin::Extracted(
                        ResolutionGapKind::UnsupportedPlacementBoundary,
                    )
                    && match self.go_placement_reason_is_proven(row)? {
                        Some(proven) => proven,
                        None => return Ok(None),
                    };
                let reason = evidence
                    .get_mut(&row.reason())
                    .expect("gap provenance belongs to the requested reason batch");
                reason.0 = true;
                reason.1 &= provenance_is_package_placement;
            }
        }
        Ok(Some(evidence.values().all(|(seen, package_placement)| {
            *seen && *package_placement
        })))
    }

    /// Search fields and methods at the same depth before testing callability.
    /// Missing means the receiver has no selected Go type metadata. Cancellation
    /// is also reflected in the evaluation, as at the other selected readers.
    /// Unclosed interface roots are prerequisites, not an unavailable method set.
    pub(super) fn go_receiver_members(
        &mut self,
        reference: SemanticId,
        lookup: SemanticId,
        receiver: ResolutionSlotValue,
        rows: &[LoweredDeferredMemberOwner],
        states: &StateMap,
        provider: Option<&dyn DemandRootProvider>,
    ) -> StoreResult<GoMemberSearchPreparation> {
        self.go_receiver_members_for_package(
            reference, lookup, receiver, rows, states, provider, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn go_receiver_members_for_package(
        &mut self,
        reference: SemanticId,
        lookup: SemanticId,
        receiver: ResolutionSlotValue,
        rows: &[LoweredDeferredMemberOwner],
        states: &StateMap,
        provider: Option<&dyn DemandRootProvider>,
        required_package: Option<i64>,
    ) -> StoreResult<GoMemberSearchPreparation> {
        let root = receiver.ty().identity();
        let mut receiver_is_interface = false;
        if !self.session.ensure_go_member_declarations(&[root])? {
            self.cancellation_observed = true;
            return Ok(GoMemberSearchPreparation::Missing);
        }
        if self
            .session
            .go_model_owners
            .get(&root)
            .is_some_and(Option::is_none)
        {
            let completion = self.go_model_owner_completion(root)?;
            // A value of this type, or one pointer to it, may have the member.
            if matches!(receiver, ResolutionSlotValue::Runtime { .. })
                && receiver.ty().indirection() <= 1
            {
                self.go_model_selection_mut(reference, root).completion = completion.clone();
            }
            return Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
                members: Vec::new(),
                rejected: Vec::new(),
                search_completion: completion.clone(),
                receiver_is_interface,
                certified_collision: false,
                completion,
            }));
        }
        match self
            .session
            .go_member_declarations
            .get(&root)
            .and_then(Option::as_ref)
            .map(|declaration| &declaration.kind)
        {
            Some(
                GoMemberDeclarationKind::Struct { .. }
                | GoMemberDeclarationKind::Interface { .. }
                | GoMemberDeclarationKind::Defined,
            ) => {}
            // Defined is known Go metadata, even when it contributes no fields.
            // Only unavailable metadata falls back to name-first lookup.
            None => return Ok(GoMemberSearchPreparation::Missing),
            Some(GoMemberDeclarationKind::Method { .. }) => {
                return Ok(GoMemberSearchPreparation::Missing);
            }
        }
        let mut level = vec![GoPromotionPath {
            value: receiver,
            declared_type: receiver.ty(),
            owners: vec![root],
            fields: Vec::new(),
            completion: ResolutionCompletion::Complete,
        }];
        let mut completion = ResolutionCompletion::Complete;
        while !level.is_empty() {
            let owners = level
                .iter()
                .map(|path| path.value.ty().identity())
                .collect::<Vec<_>>();
            if !self.session.ensure_go_member_declarations(&owners)? {
                self.cancellation_observed = true;
                return Ok(GoMemberSearchPreparation::Missing);
            }
            for &owner in &owners {
                if self.session.go_model_owners.contains_key(&owner) {
                    self.go_model_selection_mut(reference, owner);
                }
            }
            // The promotion walk already owns this depth's declarations. Close
            // its interface roots together before flattening any method set.
            let roots = owners.iter().copied().filter(|owner| {
                matches!(self.session.go_member_declarations.get(owner),
                    Some(Some(declaration)) if matches!(declaration.kind, GoMemberDeclarationKind::Interface { .. }))
                    && !self.session.go_model_owners.contains_key(owner)
                    && !self.hierarchy.closure_contains(HierarchyOwnerKey {
                        owner: *owner,
                        policy: self.hierarchy_policy,
                    })
            }).collect::<BTreeSet<_>>();
            if !roots.is_empty() {
                return Ok(GoMemberSearchPreparation::AwaitingHierarchy(roots));
            }
            let mut selected = Vec::new();
            let mut expansions = Vec::new();
            let mut unavailable = false;
            for mut path in level {
                if self.poll_cancelled() || !self.session.charge_scope_steps(1) {
                    self.cancellation_observed = true;
                    return Ok(GoMemberSearchPreparation::Missing);
                }
                let owner = path.value.ty().identity();
                let model_completion = self.go_model_owner_completion(owner)?;
                path.completion = path.completion.combine(&model_completion);
                completion = completion.combine(&model_completion);
                let mut fields = Vec::new();
                let mut interface_methods = Vec::new();
                let mut surfaces = vec![owner];
                let mut seen = HashSet::default();
                while let Some(surface) = surfaces.pop() {
                    // This path already charged its owner. Only an underlying
                    // definition adds another surface expansion.
                    if self.poll_cancelled()
                        || (surface != owner && !self.session.charge_scope_steps(1))
                    {
                        self.cancellation_observed = true;
                        return Ok(GoMemberSearchPreparation::Missing);
                    }
                    if !seen.insert(surface) {
                        continue;
                    }
                    if !self.session.ensure_go_member_declarations(&[surface])? {
                        self.cancellation_observed = true;
                        return Ok(GoMemberSearchPreparation::Missing);
                    }
                    if surface != owner {
                        let surface_completion = self.go_model_owner_completion(surface)?;
                        completion = completion.combine(&surface_completion);
                        path.completion = path.completion.combine(&surface_completion);
                    }
                    let metadata = self
                        .session
                        .go_member_declarations
                        .get(&surface)
                        .cloned()
                        .flatten();
                    match metadata.map(|declaration| declaration.kind) {
                        Some(GoMemberDeclarationKind::Struct { fields: declared }) => {
                            fields.extend(declared)
                        }
                        Some(GoMemberDeclarationKind::Interface { .. }) => {
                            receiver_is_interface |= path.fields.is_empty();
                            if matches!(path.value, ResolutionSlotValue::TypeObject(_, _)) {
                                path.value = ResolutionSlotValue::type_object(path.declared_type);
                            }
                            let Some(methods) =
                                self.go_interface_methods_for_lookup(surface, lookup, path.value)?
                            else {
                                return Ok(GoMemberSearchPreparation::Missing);
                            };
                            if !methods.source_roots.is_empty() {
                                return Ok(GoMemberSearchPreparation::AwaitingHierarchy(
                                    methods.source_roots,
                                ));
                            }
                            if methods.model_receiver {
                                self.go_model_selection_mut(reference, surface);
                            }
                            unavailable |= !methods.owner_inventory_complete;
                            completion = completion.combine(&methods.absence);
                            if surface != owner {
                                let ty =
                                    ResolutionTypeRef::new(surface, path.value.ty().indirection());
                                path.value = match path.value {
                                    ResolutionSlotValue::TypeObject(_, _) => {
                                        ResolutionSlotValue::type_object(ty)
                                    }
                                    ResolutionSlotValue::Runtime { addressable, .. } => {
                                        ResolutionSlotValue::runtime(ty, addressable)
                                    }
                                };
                            }
                            interface_methods.extend(methods.methods);
                        }
                        Some(GoMemberDeclarationKind::Defined) => {
                            if let Some(Some(model)) = self.session.go_model_owners.get(&surface) {
                                if !model
                                    .methods
                                    .iter()
                                    .any(|method| method.callable_lookup == lookup)
                                {
                                    let gap = incomplete(canonical_service_reason(
                                        self.session,
                                        &*self.hierarchy,
                                        brokk_bifrost_store_api::resolution::FrozenLabel::GoModelDefinedUnderlyingShapeUnavailable,
                                        &[CanonicalIdentityPart::identity(surface)],
                                    )?);
                                    completion = completion.combine(&gap);
                                    path.completion = path.completion.combine(&gap);
                                }
                                // Own direct methods need no underlying shape.
                                continue;
                            }
                            let Some(underlying) =
                                self.go_underlying_type_objects(surface, states)?
                            else {
                                return Ok(GoMemberSearchPreparation::Missing);
                            };
                            if underlying.pending {
                                return Ok(GoMemberSearchPreparation::Pending);
                            }
                            completion = completion.combine(&underlying.completion);
                            path.completion = path.completion.combine(&underlying.completion);
                            surfaces.extend(underlying.objects.into_iter().map(|ty| ty.identity()));
                        }
                        // Complete underlying type objects may be intrinsic
                        // scalars or structural function/container types. They
                        // contribute no named fields or interface methods.
                        None => {
                            // An underlying predeclared interface can have no
                            // source declaration row. Preserve its type category
                            // for consumers that cannot close interface absence.
                            if path.fields.is_empty()
                                && let Some(entry) =
                                    self.session.go_universe_type_for_identity(surface)?
                                && matches!(entry.spelling, "error" | "any" | "comparable")
                            {
                                receiver_is_interface = true;
                            }
                        }
                        Some(GoMemberDeclarationKind::Method { .. }) => {
                            unavailable = true;
                        }
                    }
                }
                if brokk_bifrost_semantic::analyzer::semantic::languages::language_knowledge(
                    Language::Go,
                )
                .is_some_and(|support| support.call_may_apply_value())
                    && path.fields.is_empty()
                    && matches!(receiver, ResolutionSlotValue::Runtime { .. })
                {
                    let mut direct_fields = fields
                        .iter()
                        .filter(|field| field.callable_lookup == lookup);
                    if let Some(field) = direct_fields.next()
                        && direct_fields.next().is_none()
                        && let (Some(target), Some(_value_type)) = (field.field, field.value_type)
                    {
                        // The receiver identity selected this exact struct,
                        // whose direct field shadows every promoted member.
                        // Its ordinary binding projection carries the field's
                        // declared type; unresolved methods on other owners
                        // cannot make that receiver route incomplete.
                        return Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
                            members: vec![GoSelectedMember {
                                target,
                                kind: ResolutionMemberKind::Field,
                                value: path.value,
                                owners: path.owners.into_boxed_slice(),
                                fields: path.fields,
                                completion: path.completion.clone(),
                                placement_proven: false,
                            }],
                            rejected: Vec::new(),
                            search_completion: path.completion.clone(),
                            receiver_is_interface,
                            certified_collision: false,
                            completion: path.completion,
                        }));
                    }
                }
                // Method ownership belongs to the selected package, not to
                // the file that declares the receiver type. The same keyed
                // source proof admits a sibling's method even when its type
                // frontier has no file context. Package membership comes from
                // the existing source rows, including generic receivers.
                // With no method candidates, there is no package proof to ask
                // for. Keep such requests empty, including profile-free literal
                // field and remote-absence lookups.
                if let Some(Some(model)) = self.session.go_model_owners.get(&owner) {
                    // Interface declarations, including their model parents,
                    // were collected by the one owner-path worklist above.
                    for method in model.methods.iter().filter(|_| {
                        !matches!(
                            model.declaration.kind,
                            GoMemberDeclarationKind::Interface { .. }
                        )
                    }) {
                        if method.callable_lookup != lookup {
                            continue;
                        }
                        if self.cancellation.is_cancelled() || !self.session.charge_scope_steps(1) {
                            self.cancellation_observed = true;
                            return Ok(GoMemberSearchPreparation::Missing);
                        }
                        let mut member_completion = path.completion.clone();
                        if method.declaration.receiver.is_none()
                            && !matches!(
                                model.declaration.kind,
                                GoMemberDeclarationKind::Interface { .. }
                            )
                        {
                            member_completion =
                                member_completion.combine(&incomplete(canonical_service_reason(
                                    self.session,
                                    &*self.hierarchy,
                                    brokk_bifrost_store_api::resolution::FrozenLabel::GoModelMethodReceiverUnavailable,
                                    &[CanonicalIdentityPart::identity(method.definition)],
                                )?));
                        }
                        selected.push(GoSelectedMember {
                            target: method.definition,
                            kind: ResolutionMemberKind::Method,
                            value: path.value,
                            owners: path.owners.clone().into_boxed_slice(),
                            fields: path.fields.clone(),
                            completion: member_completion,
                            placement_proven: false,
                        });
                    }
                } else {
                    let owner_requests = rows
                        .iter()
                        .filter(|_| owner.ordinal().is_some())
                        .filter(|row| row.kind() == ResolutionMemberKind::Method)
                        .take(1)
                        .map(|_| owner)
                        .collect::<Vec<_>>();
                    let Some(mut packages) =
                        self.session.go_package_member_sources(&owner_requests)?
                    else {
                        self.cancellation_observed = true;
                        return Ok(GoMemberSearchPreparation::Missing);
                    };
                    assert_eq!(packages.len(), owner_requests.len());
                    let owner_sources = packages.pop().flatten();
                    if !owner_requests.is_empty() && owner_sources.is_none() {
                        use crate::resolution::go_external_authority::GoDeclaringPackage;
                        let Some(authority) = self
                            .session
                            .typed_source
                            .go_declaring_packages(&[owner], self.session.cancellation)?
                        else {
                            self.cancellation_observed = true;
                            return Ok(GoMemberSearchPreparation::Missing);
                        };
                        if !matches!(authority.as_slice(), [GoDeclaringPackage::Unsupported]) {
                            return Ok(GoMemberSearchPreparation::Missing);
                        }
                    }
                    let method_rows = rows
                        .iter()
                        .filter(|row| {
                            row.kind() == ResolutionMemberKind::Method
                                && owner_sources.as_ref().is_none_or(|sources| {
                                    sources.iter().any(|source| {
                                        source.ordinal() == row.definition().ordinal()
                                    })
                                })
                        })
                        .collect::<Vec<_>>();
                    let candidates = method_rows
                        .iter()
                        .map(|row| (row.definition(), row.owner_frontier()))
                        .collect::<Vec<_>>();
                    let Some(proofs) = self.session.typed_source.deferred_member_owner_proofs(
                        &[owner],
                        &candidates,
                        self.session.cancellation,
                    )?
                    else {
                        self.cancellation_observed = true;
                        return Ok(GoMemberSearchPreparation::Missing);
                    };
                    assert_eq!(
                        proofs.len(),
                        candidates.len(),
                        "one ownership proof per method"
                    );
                    // Named receiver ownership does not close participation of
                    // saved siblings. Prove each package member's placement using
                    // the same selected role reader as placement-gap discharge.
                    let definitions = candidates
                        .iter()
                        .zip(&proofs)
                        .filter(|(_, proof)| {
                            **proof
                                != super::super::fact_source::DeferredMemberOwnerProof::DoesNotMatch
                        })
                        .map(|(candidate, _)| candidate.0)
                        .collect::<Vec<_>>();
                    let Some(packages) = self.session.go_package_member_sources(&definitions)?
                    else {
                        self.cancellation_observed = true;
                        return Ok(GoMemberSearchPreparation::Missing);
                    };
                    assert_eq!(packages.len(), definitions.len());
                    let mut complete_method_packages = HashSet::default();
                    for (definition, sources) in definitions.iter().zip(packages) {
                        let Some(sources) = sources else {
                            continue;
                        };
                        let Some(placed) =
                            self.session.go_source_placement_is_complete(&sources)?
                        else {
                            self.cancellation_observed = true;
                            return Ok(GoMemberSearchPreparation::Missing);
                        };
                        if !sources.is_empty() && placed {
                            complete_method_packages.insert(*definition);
                        }
                    }
                    // Distinct paths intentionally produce distinct candidates,
                    // including paths that end at the very same declaration.
                    for (row, proof) in method_rows.into_iter().zip(proofs) {
                        if self.poll_cancelled() || !self.session.charge_scope_steps(1) {
                            self.cancellation_observed = true;
                            return Ok(GoMemberSearchPreparation::Missing);
                        }
                        use super::super::fact_source::DeferredMemberOwnerProof;
                        let owner_completion = match proof {
                            DeferredMemberOwnerProof::Matches
                                if complete_method_packages.contains(&row.definition()) =>
                            {
                                ResolutionCompletion::Complete
                            }
                            DeferredMemberOwnerProof::DoesNotMatch => continue,
                            DeferredMemberOwnerProof::Matches
                            | DeferredMemberOwnerProof::Unknown => {
                                if !self.charge_owner_expansion(row.owner_frontier()) {
                                    self.cancellation_observed = true;
                                    return Ok(GoMemberSearchPreparation::Missing);
                                }
                                self.demand_slot(row.owner_frontier());
                                let Some(state) = states.get(&row.owner_frontier()) else {
                                    return Ok(GoMemberSearchPreparation::Pending);
                                };
                                let owner_matches = state.possible_values().iter().any(|value| {
                                    matches!(value, ResolutionSlotValue::TypeObject(ty, _)
                                    if ty.indirection() <= 1 && ty.identity() == owner)
                                });
                                if !owner_matches {
                                    completion = completion.combine(state.completion());
                                    continue;
                                }
                                state.completion().clone()
                            }
                        };
                        completion = completion.combine(&owner_completion);
                        selected.push(GoSelectedMember {
                            target: row.definition(),
                            kind: row.kind(),
                            value: path.value,
                            owners: path.owners.clone().into_boxed_slice(),
                            fields: path.fields.clone(),
                            completion: path.completion.combine(&owner_completion),
                            placement_proven: complete_method_packages.contains(&row.definition()),
                        });
                    }
                }
                for origin in &interface_methods {
                    let method = &origin.method;
                    if method.callable_lookup != lookup {
                        continue;
                    }
                    if let Some(target) = method.definition {
                        selected.push(GoSelectedMember {
                            target,
                            kind: ResolutionMemberKind::Method,
                            value: path.value,
                            owners: path.owners[..path.owners.len() - 1]
                                .iter()
                                .copied()
                                .chain(origin.owners.iter().copied())
                                .collect(),
                            fields: path.fields.clone(),
                            completion: path.completion.combine(&origin.completion),
                            placement_proven: false,
                        });
                    } else {
                        unavailable = true;
                    }
                }
                for field in &fields {
                    if self.poll_cancelled() || !self.session.charge_scope_steps(1) {
                        self.cancellation_observed = true;
                        return Ok(GoMemberSearchPreparation::Missing);
                    }
                    if field.callable_lookup == lookup {
                        if let Some(target) = field.field {
                            selected.push(GoSelectedMember {
                                target,
                                kind: ResolutionMemberKind::Field,
                                value: path.value,
                                owners: path.owners.clone().into_boxed_slice(),
                                fields: path.fields.clone(),
                                completion: path.completion.clone(),
                                placement_proven: false,
                            });
                        } else {
                            unavailable = true;
                        }
                    }
                }
                expansions.push((path, fields));
            }
            if let Some(required_package) = required_package {
                use crate::resolution::go_external_authority::GoDeclaringPackage;
                let definitions = selected
                    .iter()
                    .map(|member| member.target)
                    .collect::<Vec<_>>();
                let Some(packages) = self
                    .session
                    .typed_source
                    .go_declaring_packages(&definitions, self.session.cancellation)?
                else {
                    self.cancellation_observed = true;
                    return Ok(GoMemberSearchPreparation::Missing);
                };
                assert_eq!(packages.len(), selected.len());
                let mut packages = packages.into_iter();
                selected.retain(|_| match packages.next().expect("one package per member") {
                    GoDeclaringPackage::Selected(package) => package == required_package,
                    GoDeclaringPackage::Excluded => false,
                    GoDeclaringPackage::Indeterminate
                    | GoDeclaringPackage::UnattestedTestWorld
                    | GoDeclaringPackage::Unsupported => {
                        unavailable = true;
                        false
                    }
                });
            }
            if unavailable {
                completion = completion.combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(canonical_service_reason(
                        self.session,
                        &*self.hierarchy,
                        brokk_bifrost_store_api::resolution::FrozenLabel::GoPromotionFrontierUnavailable,
                        &[
                            CanonicalIdentityPart::identity(reference),
                            CanonicalIdentityPart::identity(lookup),
                        ],
                    )?),
                ]));
            }
            if matches!(receiver, ResolutionSlotValue::TypeObject(_, _))
                && selected
                    .iter()
                    .any(|member| member.kind != ResolutionMemberKind::Method)
            {
                return Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
                    members: Vec::new(),
                    rejected: Vec::new(),
                    search_completion: completion.clone(),
                    receiver_is_interface,
                    certified_collision: false,
                    completion,
                }));
            }
            // Preserve the hierarchy's declaring owners before applying the
            // existing interface precedence and signature validity rules.
            if selected.len() > 1
                && selected.iter().all(|member| {
                    matches!(member.owners.first().and_then(|root|
                        self.session.go_member_declarations.get(root)),
                        Some(Some(row)) if matches!(row.kind, GoMemberDeclarationKind::Interface { .. }))
                })
            {
                let definitions = selected.iter().map(|member| member.target).collect::<Vec<_>>();
                for member in &selected {
                    self.record_member_owner(member.target, member.kind, member.owners.clone(), false);
                }
                let read = self.session.signatures_for_definitions(&definitions)?;
                let Some(signatures) = self.accept_session_read(read) else {
                    return Ok(GoMemberSearchPreparation::Missing);
                };
                let signatures = signatures.into_iter().map(|row| (row.get(self.session).row().definition(), row)).collect();
                let Some(answer) = self.filter_go_interface_methods(
                    ResolutionAnswer::new(definitions, Vec::new(), completion),
                    &signatures, states, provider,
                )? else {
                    return Ok(GoMemberSearchPreparation::Missing);
                };
                selected.retain(|member| answer.targets().contains(&member.target));
                completion = answer.completion().clone();
            }
            // A collision can exclude a method only if every witness has
            // known receiver semantics at the first matching depth.
            let methods = selected
                .iter()
                .filter(|member| member.kind == ResolutionMemberKind::Method)
                .map(|member| member.target)
                .collect::<Vec<_>>();
            if !self.session.ensure_go_member_declarations(&methods)? {
                self.cancellation_observed = true;
                return Ok(GoMemberSearchPreparation::Missing);
            }
            for member in &mut selected {
                if member.kind == ResolutionMemberKind::Method
                    && self
                        .session
                        .go_receiver_eligibility(member.target, member.value)
                        == GoReceiverEligibility::Unknown
                    && !self.session.go_model_members.contains_key(&member.target)
                {
                    let gap = incomplete(canonical_service_reason(
                        self.session,
                        &*self.hierarchy,
                        brokk_bifrost_store_api::resolution::FrozenLabel::GoUnresolvedCallableReceiverType,
                        &[
                            CanonicalIdentityPart::identity(reference),
                            CanonicalIdentityPart::identity(member.target),
                        ],
                    )?);
                    member.completion = member.completion.combine(&gap);
                }
                completion = completion.combine(&member.completion);
            }
            if selected.len() > 1 {
                // Certify before adding the selector precedence reason. The
                // accumulated completion covers shallower depths and every
                // path and witness at this first matching depth.
                // A complete owner frontier does not prove that its deferred
                // member participates in the selected package. Each witness
                // needs its own placement proof before method-set exclusion.
                let certified_collision = !unavailable
                    && completion == ResolutionCompletion::Complete
                    && selected.iter().all(|member| member.placement_proven);
                let precedence = ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::InconsistentPrecedence(reference),
                ]);
                completion = completion.combine(&precedence);
                return Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
                    // Preserve every promotion witness while precedence stays
                    // ambiguous. Consumers may report candidates but cannot
                    // select a unique callable target.
                    members: selected,
                    rejected: Vec::new(),
                    search_completion: completion.clone(),
                    receiver_is_interface,
                    certified_collision,
                    completion,
                }));
            }
            if let Some(member) = selected.pop() {
                // A field still shadows deeper methods, but selecting a field
                // on a type does not form a Go method expression.
                if matches!(receiver, ResolutionSlotValue::TypeObject(_, _))
                    && member.kind != ResolutionMemberKind::Method
                {
                    return Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
                        members: Vec::new(),
                        rejected: Vec::new(),
                        search_completion: completion.clone(),
                        receiver_is_interface,
                        certified_collision: false,
                        completion,
                    }));
                }
                if member.kind == ResolutionMemberKind::Method
                    && !self
                        .session
                        .receiver_indirection_supported(member.target, member.value)
                {
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(canonical_service_reason(
                            self.session,
                            &*self.hierarchy,
                            brokk_bifrost_store_api::resolution::FrozenLabel::GoPointerMethodRequiresAddressableReceiver,
                            &[
                                CanonicalIdentityPart::identity(reference),
                                CanonicalIdentityPart::identity(member.target),
                            ],
                        )?),
                    ]));
                    return Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
                        members: Vec::new(),
                        rejected: Vec::new(),
                        search_completion: completion.clone(),
                        receiver_is_interface,
                        certified_collision: false,
                        completion,
                    }));
                }
                let eligibility = if member.kind == ResolutionMemberKind::Method {
                    self.session
                        .go_receiver_eligibility(member.target, member.value)
                } else {
                    GoReceiverEligibility::NotApplicable
                };
                let members = match eligibility {
                    GoReceiverEligibility::Unknown => {
                        // Keep only modeled navigation candidates. An unknown
                        // source method still shadows any deeper declaration.
                        if self.session.go_model_members.contains_key(&member.target) {
                            vec![member]
                        } else {
                            Vec::new()
                        }
                    }
                    GoReceiverEligibility::Eligible | GoReceiverEligibility::NotApplicable => {
                        vec![member]
                    }
                    GoReceiverEligibility::Rejected => {
                        // Static membership distinguishes a language exclusion from
                        // an open promotion frontier. Keep inherited gaps separate;
                        // ordinary selector consumers retain completion unchanged.
                        let search_completion = completion.clone();
                        completion = completion.combine(&incomplete(canonical_service_reason(
                            self.session,
                            &*self.hierarchy,
                            brokk_bifrost_store_api::resolution::FrozenLabel::GoPointerMethodRequiresAddressableReceiver,
                            &[
                                CanonicalIdentityPart::identity(reference),
                                CanonicalIdentityPart::identity(member.target),
                            ],
                        )?));
                        return Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
                            members: Vec::new(),
                            search_completion,
                            receiver_is_interface,
                            certified_collision: false,
                            rejected: vec![GoRejectedMember {
                                cause: GoMemberRejectionCause::ReceiverNotAddressable,
                                target: member.target,
                                kind: member.kind,
                                owners: member.owners,
                            }],
                            completion,
                        }));
                    }
                };
                return Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
                    members,
                    rejected: Vec::new(),
                    search_completion: completion.clone(),
                    receiver_is_interface,
                    certified_collision: false,
                    completion,
                }));
            }
            if unavailable {
                break;
            }
            let mut next = Vec::new();
            for (path, fields) in expansions {
                for field in fields {
                    if !field.embedded {
                        continue;
                    }
                    if self.poll_cancelled() || !self.session.charge_scope_steps(1) {
                        self.cancellation_observed = true;
                        return Ok(GoMemberSearchPreparation::Missing);
                    }
                    let Some(slot) = field.value_type else {
                        unavailable = true;
                        continue;
                    };
                    if !self.charge_owner_expansion(path.value.ty().identity()) {
                        self.cancellation_observed = true;
                        return Ok(GoMemberSearchPreparation::Missing);
                    }
                    self.demand_slot(slot);
                    let Some(state) = states.get(&slot) else {
                        // This snapshot predates the slot demand above. The
                        // fixed-point pass will revisit the frontier after
                        // materializing the embedded field's type state.
                        return Ok(GoMemberSearchPreparation::Pending);
                    };
                    // This slot models the embedded field's value flow, while
                    // selector promotion needs only its declared type. Keep
                    // every unrelated incompleteness but do not let that
                    // field's own memory blocker prevent type-based lookup.
                    let state_completion = match field.field {
                        Some(field_id) => {
                            completion_without_unsupported_semantic(state.completion(), field_id)
                        }
                        None => state.completion().clone(),
                    };
                    completion = completion.combine(&state_completion);
                    if state.possible_values().is_empty() {
                        let Some(inventory_closes_frontier) =
                            self.go_package_inventory_covers_placement_frontier(&state_completion)?
                        else {
                            return Ok(GoMemberSearchPreparation::Missing);
                        };
                        unavailable |= !inventory_closes_frontier;
                    }
                    for value in state.possible_values() {
                        if self.poll_cancelled() || !self.session.charge_scope_steps(1) {
                            self.cancellation_observed = true;
                            return Ok(GoMemberSearchPreparation::Missing);
                        }
                        // A known cycle cannot add a shorter selector path.
                        // Prune this path without hiding its sibling branches.
                        if path.owners.contains(&value.ty().identity()) {
                            continue;
                        }
                        let mut owners = path.owners.clone();
                        owners.push(value.ty().identity());
                        let mut fields = path.fields.clone();
                        fields.extend(field.field);
                        next.push(GoPromotionPath {
                            declared_type: value.ty(),
                            value: match path.value {
                                ResolutionSlotValue::TypeObject(parent, _) => {
                                    ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                                        value.ty().identity(),
                                        parent.indirection().max(value.ty().indirection()),
                                    ))
                                }
                                ResolutionSlotValue::Runtime { .. } => {
                                    crate::resolution::language_hooks::language_hooks_for_hook(
                                        Language::Go,
                                        "member_value",
                                    )
                                    .expect("Go member traversal has language support")
                                    .member_value(Some(path.value), *value)
                                    .expect("a known Go field receiver projects its value")
                                }
                            },
                            owners,
                            fields,
                            completion: path.completion.combine(&state_completion),
                        });
                    }
                }
            }
            if unavailable {
                completion = completion.combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(canonical_service_reason(
                        self.session,
                        &*self.hierarchy,
                        brokk_bifrost_store_api::resolution::FrozenLabel::GoPromotionFrontierUnavailable,
                        &[
                            CanonicalIdentityPart::identity(reference),
                            CanonicalIdentityPart::identity(lookup),
                        ],
                    )?),
                ]));
                break;
            }
            level = next;
        }
        Ok(GoMemberSearchPreparation::Ready(GoMemberSearch {
            members: Vec::new(),
            rejected: Vec::new(),
            search_completion: completion.clone(),
            receiver_is_interface,
            certified_collision: false,
            completion,
        }))
    }
}

pub use super::super::answer_dto::{
    GoInterfaceMethodInventory, GoInterfaceSatisfaction, GoMethodReceiverCandidates,
    GoMethodSatisfaction, GoTypeSatisfaction,
};

// Receiver-only applicability markers do not change the written signature.
// Share this rule with static member projection; no caller strips gap labels.
fn go_signature_slot_complete(
    state: &TypedFrontierState,
    signature: &LoweredCallableSignatureProperty,
    inventory: Option<bool>,
) -> bool {
    state.completion() == &ResolutionCompletion::Complete
        || (inventory == Some(true)
            && match (state.completion(), signature.completion()) {
                (
                    ResolutionCompletion::Incomplete(slot_reasons),
                    ResolutionCompletion::Incomplete(signature_reasons),
                ) => slot_reasons.iter().all(|reason| {
                    signature_reasons.iter().any(|signature_reason| {
                        super::reason_without_boundary_provenance(*reason)
                            == super::reason_without_boundary_provenance(*signature_reason)
                    })
                }),
                _ => false,
            })
}

const GO_SIGNATURE_UNKNOWN: &str = "unsupported structural type in the required signature";

impl FactResolutionOperation<'_> {
    pub fn go_static_type_member(
        &mut self,
        receiver: ResolutionTypeRef,
        lookup: SemanticId,
        receiver_addressable: bool,
    ) -> StoreResult<GoStaticTypeMember> {
        let request =
            DemandMemberSelectionRequest::for_go_type(receiver, lookup, receiver_addressable);
        let provider = self
            .demand_provider
            .take()
            .expect("Go static membership requires its installed demand provider");
        let unresolved = canonical_service_reason(
            &self.session,
            &self.hierarchy,
            brokk_bifrost_store_api::resolution::FrozenLabel::GoStaticMemberUnresolved,
            &[
                CanonicalIdentityPart::identity(request.reference),
                CanonicalIdentityPart::identity(lookup),
                CanonicalIdentityPart::identity(receiver.identity()),
            ],
        )?;
        let stopped_reason = |terminal: super::super::fact_source::TypedFactReadTerminal,
                              session: &FactReadSession<'_>,
                              hierarchy: &HierarchyOperationArena,
                              label: brokk_bifrost_store_api::resolution::FrozenLabel|
         -> StoreResult<_> {
            // The canonical service mint can fail, so compute it only on the
            // unavailable branch before handing the identities to the classifier.
            let unavailable = if matches!(
                session
                    .resolution_session
                    .and_then(ResolutionSession::current_stop),
                Some(BoundedResolution::Unavailable { .. })
            ) {
                canonical_service_reason(
                    session, hierarchy,
                    brokk_bifrost_store_api::resolution::UnlistedLabel::GoStaticMemberSessionUnavailable,
                    &[
                        CanonicalIdentityPart::identity(request.reference),
                        CanonicalIdentityPart::identity(lookup),
                        CanonicalIdentityPart::identity(receiver.identity()),
                    ],
                )?
            } else {
                unresolved
            };
            Ok(terminal.incomplete_reason(
                session.resolution_session,
                request.reference,
                || {
                    session
                        .context_identities
                        .as_ref()
                        .map_or(unresolved, |identities| {
                            let name = label.label();
                            let mut hash = CanonicalHasher::new(b"go-static-member-read-stop:v1");
                            hash.field("name", name.as_bytes());
                            identities.named_unaudited_semantic(hash.finish(), label, name)
                        })
                },
                || unavailable,
            ))
        };
        let gap =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                unresolved,
            )]);
        let mut result = GoStaticTypeMember {
            candidates: Vec::new(),
            rejected: Vec::new(),
            completion: gap.clone(),
            search_completion: gap,
            intrinsic_types: Vec::new(),
            receiver_is_interface: false,
        };
        let mut evaluation = FactEvaluation::from_lexical_answer(
            &mut self.session,
            &mut self.hierarchy,
            receiver.identity(),
            ResolutionAnswer::new([receiver.identity()], [], ResolutionCompletion::Complete),
        )
        .with_candidate_paths(&mut self.candidate_paths);
        evaluation.forward_candidate_artifacts = Some(&mut self.forward_candidate_artifacts);
        evaluation.hierarchy_policy = evaluation.hierarchy.register_policy(request.policy);
        evaluation.selected_route_language = Language::Go;
        let provider = std::cell::RefCell::new(provider);
        let answer = evaluation.run_with_rounds_and_inspection(
            |evaluation, answers, states| evaluation.evaluate_round_with_dependencies(
                answers, states, provider.borrow_mut().as_mut(),
            ),
            |evaluation, states| {
                // Never retain a previous round's positive or negative answer
                // when this round needs new source closure or slot demands.
                result.candidates.clear();
                result.rejected.clear();
                result.search_completion = ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(unresolved),
                ]);
                result.completion = result.search_completion.clone();
                let read = evaluation.session.deferred_member_owners_for_lookup_names(&[
                    DeferredMemberOwnerLookupName::new(request.lookup),
                ])?;
                let Some(rows) = evaluation.accept_session_read(read) else { return Ok(()); };
                let rows = rows.into_iter().map(|row| *row.get(evaluation.session).row()).collect::<Vec<_>>();
                if !evaluation.session.ensure_go_member_declarations(&[receiver.identity()])? { return Ok(()); }
                result.receiver_is_interface = matches!(evaluation.session.go_member_declarations.get(&receiver.identity()),
                    Some(Some(declaration)) if matches!(declaration.kind, GoMemberDeclarationKind::Interface { .. }));
                let search = loop {
                    let preparation = {
                        let provider = provider.borrow();
                        evaluation.go_receiver_members(request.reference, request.lookup, request.values[0], &rows, states, Some(&**provider))?
                    };
                    match preparation {
                        GoMemberSearchPreparation::Ready(search) => break search,
                        GoMemberSearchPreparation::Missing | GoMemberSearchPreparation::Pending => return Ok(()),
                        GoMemberSearchPreparation::AwaitingHierarchy(roots) => {
                            if !evaluation.close_hierarchy_owner_roots(&roots, provider.borrow_mut().as_mut())? { return Ok(()); }
                        }
                    }
                };
                result.completion = search.completion;
                result.search_completion = search.search_completion;
                result.receiver_is_interface = search.receiver_is_interface;
                // Models are authored evidence, not closed source inventories.
                if evaluation.session.go_model_owners.contains_key(&receiver.identity())
                    || search.members.iter().any(|member| member.owners.iter().any(|owner| evaluation.session.go_model_owners.contains_key(owner)))
                    || search.rejected.iter().any(|member| member.owners.iter().any(|owner| evaluation.session.go_model_owners.contains_key(owner)))
                {
                    result.search_completion = result.search_completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(canonical_service_reason(
                            evaluation.session,
                            &*evaluation.hierarchy,
                            brokk_bifrost_store_api::resolution::FrozenLabel::GoStaticMemberModelAuthored,
                            &[
                                CanonicalIdentityPart::identity(request.reference),
                                CanonicalIdentityPart::identity(lookup),
                                CanonicalIdentityPart::identity(receiver.identity()),
                            ],
                        )?),
                    ]));
                }
                result.rejected = search.rejected.into_iter().map(|member| GoStaticMemberRejection {
                    target: member.target, kind: member.kind, owners: member.owners, cause: member.cause,
                }).collect();
                for member in search.members {
                    let read = evaluation.session.signatures_for_definitions(&[member.target])?;
                    let Some(signatures) = evaluation.accept_session_read(read) else {
                        result.search_completion = result.search_completion.combine(&ResolutionCompletion::incomplete([
                            stopped_reason(
                                super::super::fact_source::TypedFactReadTerminal::Cancelled,
                                evaluation.session, evaluation.hierarchy,
                                brokk_bifrost_store_api::resolution::FrozenLabel::GoStaticMemberSignatureReadStopped,
                            )?,
                        ]));
                        return Ok(());
                    };
                    let signature = signatures.first().map(|row| row.get(evaluation.session).row().clone());
                    let mut signature_types = Vec::new();
                    let mut signature_types_complete = false;
                    if let Some(signature) = &signature {
                        let inventory = evaluation.go_signature_type_inventory_complete(signature)?;
                        signature_types_complete = inventory == Some(true) && signature.type_parameter_count() == 0;
                        for slot in signature.parameters().iter().map(|parameter| parameter.slot())
                            .chain(signature.result_types().iter().map(|result| result.slot()))
                        {
                            evaluation.demand_slot(slot);
                            if let Some(state) = states.get(&slot) {
                                signature_types_complete &= state.possible_values().len() == 1
                                    && go_signature_slot_complete(state, signature, inventory);
                                signature_types.push(state.as_ref().clone());
                            } else { signature_types_complete = false; }
                        }
                    }
                    result.candidates.push(GoStaticMemberCandidate {
                        definition: member.target, kind: member.kind,
                        promotion_depth: member.fields.len(), signature, signature_types, signature_types_complete,
                    });
                }
                Ok(())
            },
        );
        self.demand_provider = Some(provider.into_inner());
        answer?;
        let cancellation_observed = evaluation.cancellation_observed;
        drop(evaluation);
        let identities = result
            .candidates
            .iter()
            .flat_map(|candidate| &candidate.signature_types)
            .flat_map(|state| {
                state
                    .possible_values()
                    .iter()
                    .map(|value| value.ty().identity())
            })
            .collect::<Vec<_>>();
        let descriptors = self.read_intrinsic_type_descriptors(&identities)?;
        if let Some(descriptors) = descriptors {
            result.intrinsic_types = descriptors.into_vec();
        } else {
            result.search_completion =
                result
                    .search_completion
                    .combine(&ResolutionCompletion::incomplete([stopped_reason(
                        if self.session.cancellation.is_cancelled() {
                            super::super::fact_source::TypedFactReadTerminal::Cancelled
                        } else {
                            super::super::fact_source::TypedFactReadTerminal::Stopped
                        },
                        &self.session, &self.hierarchy,
                        brokk_bifrost_store_api::resolution::FrozenLabel::GoStaticMemberDescriptorReadStopped,
                    )?]));
        }
        // Preserve the session's first terminal outcome: a budget stop must
        // not become cancellation when a later read observes the stop.
        let stop_reason = match self
            .session
            .resolution_session
            .and_then(ResolutionSession::current_stop)
        {
            Some(
                BoundedResolution::Exceeded { .. }
                | BoundedResolution::Unavailable { .. }
                | BoundedResolution::Cancelled { .. },
            ) => Some(stopped_reason(
                super::super::fact_source::TypedFactReadTerminal::Stopped,
                &self.session,
                &self.hierarchy,
                brokk_bifrost_store_api::resolution::FrozenLabel::GoStaticMemberSessionStopped,
            )?),
            Some(BoundedResolution::Complete { .. }) | None => (cancellation_observed
                || self.session.cancellation.is_cancelled())
            .then_some(ResolutionIncompleteReason::Cancelled),
        };
        if let Some(reason) = stop_reason {
            result.search_completion = result
                .search_completion
                .combine(&ResolutionCompletion::incomplete([reason]));
        }
        Ok(result)
    }

    // A method-set verdict requires the subject to belong to an attested
    // build world, even when all of its method names are exported.
    fn go_world_subject_available(&self, subject: SemanticId) -> StoreResult<bool> {
        use crate::resolution::go_external_authority::GoDeclaringPackage;
        if subject.ordinal().is_none() {
            return Ok(true);
        }
        let Some(packages) = self
            .session
            .typed_source
            .go_declaring_packages(&[subject], self.session.cancellation)?
        else {
            return Ok(false);
        };
        Ok(matches!(
            packages.as_slice(),
            [GoDeclaringPackage::Selected(_) | GoDeclaringPackage::Unsupported]
        ))
    }

    pub fn go_type_satisfaction(
        &mut self,
        receiver: ResolutionTypeRef,
        interface: SemanticId,
        mut method_identity: impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
    ) -> StoreResult<GoTypeSatisfaction> {
        if !self.go_world_subject_available(receiver.identity())? {
            return Ok(GoTypeSatisfaction {
                outcome: GoMethodSatisfaction::Inconclusive("Go build world is unavailable"),
                selections: Vec::new(),
            });
        }
        let mut provider = self
            .demand_provider
            .take()
            .expect("Go type satisfaction requires its demand provider");
        let mut evaluation = FactEvaluation::from_lexical_answer(
            &mut self.session,
            &mut self.hierarchy,
            receiver.identity(),
            ResolutionAnswer::new([receiver.identity()], [], ResolutionCompletion::Complete),
        )
        .with_candidate_paths(&mut self.candidate_paths);
        evaluation.forward_candidate_artifacts = Some(&mut self.forward_candidate_artifacts);
        if !evaluation
            .close_hierarchy_owner_roots(&BTreeSet::from([interface]), provider.as_mut())?
        {
            self.demand_provider = Some(provider);
            return Ok(GoTypeSatisfaction {
                outcome: GoMethodSatisfaction::Inconclusive(
                    "interface endpoint closure is incomplete",
                ),
                selections: Vec::new(),
            });
        }
        let provider = std::cell::RefCell::new(provider);
        let mut outcome = GoTypeSatisfaction {
            outcome: GoMethodSatisfaction::Inconclusive("type satisfaction is incomplete"),
            selections: Vec::new(),
        };
        let result = evaluation.run_with_rounds_and_inspection(
            |evaluation, answers, states| {
                evaluation.evaluate_round_with_dependencies(
                    answers,
                    states,
                    provider.borrow_mut().as_mut(),
                )
            },
            |evaluation, states| {
                let Some((required, complete)) = evaluation
                    .go_interface_method_set(interface, provider.borrow_mut().as_mut())?
                else {
                    return Ok(());
                };
                if let Some(check) = evaluation.go_check_receiver_interface(
                    ResolutionSlotValue::type_object(receiver),
                    &required,
                    complete,
                    states,
                    &mut method_identity,
                    provider.borrow_mut().as_mut(),
                )? {
                    outcome = GoTypeSatisfaction {
                        outcome: check.outcome.clone(),
                        selections: check
                            .selections
                            .into_iter()
                            .map(|s| (s.lookup, s.selected_method))
                            .collect(),
                    };
                }
                Ok(())
            },
        );
        self.demand_provider = Some(provider.into_inner());
        result?;
        if evaluation.cancellation_observed
            || evaluation.cancellation.is_cancelled()
            || evaluation.session.resolution_stopped()
        {
            return Ok(GoTypeSatisfaction {
                outcome: GoMethodSatisfaction::Inconclusive(
                    "type satisfaction was cancelled or exhausted its budget",
                ),
                selections: Vec::new(),
            });
        }
        Ok(outcome)
    }

    pub fn go_interface_method_inventory(
        &mut self,
        owner: SemanticId,
    ) -> StoreResult<Option<GoInterfaceMethodInventory>> {
        let mut provider = self
            .demand_provider
            .take()
            .expect("Go interface method inventory requires its demand provider");
        let result = {
            let mut evaluation = FactEvaluation::from_lexical_answer(
                &mut self.session,
                &mut self.hierarchy,
                owner,
                ResolutionAnswer::new([owner], [], ResolutionCompletion::Complete),
            )
            .with_candidate_paths(&mut self.candidate_paths);
            evaluation.forward_candidate_artifacts = Some(&mut self.forward_candidate_artifacts);
            evaluation.go_interface_method_set(owner, provider.as_mut())?
        };
        self.demand_provider = Some(provider);
        Ok(
            result.map(|(origins, complete)| GoInterfaceMethodInventory {
                complete: complete
                    && origins.iter().all(|origin| {
                        origin.completion == ResolutionCompletion::Complete
                            && origin.method.definition.is_some()
                    }),
                methods: origins.into_iter().map(|origin| origin.method).collect(),
            }),
        )
    }

    pub fn go_method_receiver_candidates(
        &mut self,
        target: SemanticId,
    ) -> StoreResult<GoMethodReceiverCandidates> {
        let provider = self
            .demand_provider
            .take()
            .expect("Go receiver discovery requires its installed demand provider");
        let mut evaluation = FactEvaluation::from_lexical_answer(
            &mut self.session,
            &mut self.hierarchy,
            target,
            ResolutionAnswer::new([target], [], ResolutionCompletion::Complete),
        )
        .with_candidate_paths(&mut self.candidate_paths);
        evaluation.forward_candidate_artifacts = Some(&mut self.forward_candidate_artifacts);
        let provider = std::cell::RefCell::new(provider);
        let mut result = GoMethodReceiverCandidates::default();
        let answer = evaluation.run_with_rounds_and_inspection(
            |evaluation, answers, states| {
                evaluation.evaluate_round_with_dependencies(
                    answers,
                    states,
                    provider.borrow_mut().as_mut(),
                )
            },
            |evaluation, states| {
                let read = evaluation
                    .session
                    .deferred_member_owners_for_definitions(&[target])?;
                let complete = matches!(&read, SessionFactRead::Exhausted { evidence, .. }
                    if evidence == &ResolutionCompletion::Complete);
                let Some(rows) = evaluation.accept_session_read(read) else {
                    result = GoMethodReceiverCandidates::default();
                    return Ok(());
                };
                let rows = rows
                    .into_iter()
                    .map(|row| *row.get(evaluation.session).row())
                    .collect::<Vec<_>>();
                result = evaluation.go_deferred_method_receivers(&rows, states);
                result.complete &= complete;
                Ok(())
            },
        );
        self.demand_provider = Some(provider.into_inner());
        let answer = answer?;
        result.complete &= answer.completion() == &ResolutionCompletion::Complete;
        if evaluation.cancellation_observed
            || evaluation.cancellation.is_cancelled()
            || evaluation.session.resolution_stopped()
        {
            return Ok(GoMethodReceiverCandidates::default());
        }
        Ok(result)
    }

    pub fn go_method_satisfaction(
        &mut self,
        target: SemanticId,
        lookup: SemanticId,
        interfaces: &[SemanticId],
        method_identity: impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
    ) -> StoreResult<Vec<GoInterfaceSatisfaction>> {
        match self.go_method_satisfaction_inner(
            target,
            lookup,
            interfaces,
            None,
            method_identity,
        )? {
            GoMethodSatisfactionBoundedOutcome::Ready { rows, .. } => Ok(rows),
            GoMethodSatisfactionBoundedOutcome::BudgetExhausted => unreachable!("unbounded proof"),
        }
    }

    pub fn go_method_satisfaction_bounded(
        &mut self,
        target: SemanticId,
        lookup: SemanticId,
        interfaces: &[SemanticId],
        max_payload_weight: usize,
        method_identity: impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
    ) -> StoreResult<GoMethodSatisfactionBoundedOutcome> {
        self.go_method_satisfaction_inner(
            target,
            lookup,
            interfaces,
            Some(max_payload_weight),
            method_identity,
        )
    }

    /// Prove that `receivers`, forms of one type that can promote `target`,
    /// satisfy each interface by selecting `target` for `lookup`.
    pub fn go_method_satisfaction_for_receivers_bounded(
        &mut self,
        target: SemanticId,
        lookup: SemanticId,
        receivers: &[ResolutionTypeRef],
        interfaces: &[SemanticId],
        max_payload_weight: usize,
        mut method_identity: impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
    ) -> StoreResult<GoMethodSatisfactionBoundedOutcome> {
        let root = receivers
            .first()
            .expect("an explicit receiver proof has a receiver form")
            .identity();
        assert!(
            receivers.iter().all(|receiver| receiver.identity() == root),
            "explicit receiver forms share one type: {receivers:?}"
        );
        let receivers = receivers
            .iter()
            .copied()
            .map(ResolutionSlotValue::type_object)
            .collect::<Vec<_>>();
        self.go_satisfaction_rounds(
            root,
            interfaces,
            Some(max_payload_weight),
            |evaluation, interfaces, states, provider, budget| {
                evaluation.go_check_receivers_against_interfaces(
                    target,
                    lookup,
                    &receivers,
                    interfaces,
                    states,
                    &mut method_identity,
                    provider,
                    budget,
                )
            },
        )
    }

    fn go_method_satisfaction_inner(
        &mut self,
        target: SemanticId,
        lookup: SemanticId,
        interfaces: &[SemanticId],
        max_payload_weight: Option<usize>,
        mut method_identity: impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
    ) -> StoreResult<GoMethodSatisfactionBoundedOutcome> {
        self.go_satisfaction_rounds(
            target,
            interfaces,
            max_payload_weight,
            |evaluation, interfaces, states, provider, budget| {
                evaluation.go_check_method_interfaces(
                    target,
                    lookup,
                    interfaces,
                    states,
                    &mut method_identity,
                    provider,
                    budget,
                )
            },
        )
    }

    /// Close every interface endpoint, then run `check` on each stable round
    /// of the fixed point seeded with the declaration `root`.
    fn go_satisfaction_rounds(
        &mut self,
        root: SemanticId,
        interfaces: &[SemanticId],
        max_payload_weight: Option<usize>,
        mut check: impl FnMut(
            &mut FactEvaluation<'_, '_>,
            &[(SemanticId, bool)],
            &StateMap,
            &mut dyn DemandRootProvider,
            Option<&mut GoSolverPayloadBudget>,
        ) -> StoreResult<Vec<GoInterfaceSatisfaction>>,
    ) -> StoreResult<GoMethodSatisfactionBoundedOutcome> {
        if max_payload_weight.is_some()
            && (self.session.cancellation.is_cancelled() || self.session.resolution_stopped())
        {
            return Err(StoreError::cancelled("Go method satisfaction cancelled"));
        }
        if !self.go_world_subject_available(root)? {
            if max_payload_weight.is_some()
                && (self.session.cancellation.is_cancelled() || self.session.resolution_stopped())
            {
                return Err(StoreError::cancelled("Go method satisfaction cancelled"));
            }
            if max_payload_weight.is_some_and(|limit| interfaces.len() > limit) {
                return Ok(GoMethodSatisfactionBoundedOutcome::BudgetExhausted);
            }
            return Ok(GoMethodSatisfactionBoundedOutcome::Ready {
                payload_weight: interfaces.len(),
                rows: interfaces
                    .iter()
                    .map(|&owner| GoInterfaceSatisfaction {
                        owner,
                        methods: Vec::new(),
                        candidate_receivers: Vec::new(),
                        selection_witnesses: Vec::new(),
                        outcome: GoMethodSatisfaction::Inconclusive(
                            "Go build world is unavailable",
                        ),
                        target_rejected: false,
                        interface_open: false,
                    })
                    .collect(),
            });
        }
        let mut provider = self
            .demand_provider
            .take()
            .expect("Go method family requires its installed demand provider");
        // A declaration is the seed for this type query. Its binding is known;
        // the ordinary fixed point owns all receiver/signature slot demands.
        let mut evaluation = FactEvaluation::from_lexical_answer(
            &mut self.session,
            &mut self.hierarchy,
            root,
            ResolutionAnswer::new([root], [], ResolutionCompletion::Complete),
        )
        .with_candidate_paths(&mut self.candidate_paths);
        evaluation.forward_candidate_artifacts = Some(&mut self.forward_candidate_artifacts);
        let mut closed_interfaces = Vec::new();
        let mut unclosed_interfaces = Vec::new();
        let mut unclosed_weight = 0usize;
        for &owner in interfaces {
            match evaluation.close_hierarchy_owner_roots_accepting_published(
                &BTreeSet::from([owner]),
                provider.as_mut(),
            )? {
                HierarchyOwnerClosure::Complete => closed_interfaces.push((owner, true)),
                HierarchyOwnerClosure::PublishedOpen => closed_interfaces.push((owner, false)),
                HierarchyOwnerClosure::Unavailable => {
                    if max_payload_weight.is_some()
                        && (evaluation.cancellation_observed
                            || evaluation.cancellation.is_cancelled()
                            || evaluation.session.resolution_stopped())
                    {
                        self.demand_provider = Some(provider);
                        return Err(StoreError::cancelled("Go method satisfaction cancelled"));
                    }
                    let Some(next) = unclosed_weight.checked_add(1) else {
                        self.demand_provider = Some(provider);
                        return Ok(GoMethodSatisfactionBoundedOutcome::BudgetExhausted);
                    };
                    if max_payload_weight.is_some_and(|limit| next > limit) {
                        self.demand_provider = Some(provider);
                        return Ok(GoMethodSatisfactionBoundedOutcome::BudgetExhausted);
                    }
                    unclosed_weight = next;
                    unclosed_interfaces.push(GoInterfaceSatisfaction {
                        owner,
                        methods: Vec::new(),
                        candidate_receivers: Vec::new(),
                        selection_witnesses: Vec::new(),
                        outcome: GoMethodSatisfaction::Inconclusive(
                            "interface method-set endpoint closure is incomplete or cancelled",
                        ),
                        target_rejected: false,
                        interface_open: true,
                    });
                }
            }
        }
        let mut result = Vec::new();
        let mut budget_exhausted = false;
        let mut last_round_weight = 0usize;
        // Inventory discovery adds roots; each subsequent round closes their
        // endpoints through the same demand provider used by reverse confirmation.
        // Only a stable, closed round is inspected for signature comparison.
        let provider = std::cell::RefCell::new(provider);
        let answer = evaluation.run_with_rounds_and_inspection(
            |evaluation, answers, states| {
                evaluation.evaluate_round_with_dependencies(
                    answers,
                    states,
                    provider.borrow_mut().as_mut(),
                )
            },
            |evaluation, states| {
                if max_payload_weight.is_some()
                    && (evaluation.cancellation_observed
                        || evaluation.cancellation.is_cancelled()
                        || evaluation.session.resolution_stopped())
                {
                    return Err(StoreError::cancelled("Go method satisfaction cancelled"));
                }
                result.clear();
                result.shrink_to_fit();
                let mut round_budget = max_payload_weight
                    .map(|limit| GoSolverPayloadBudget::new(limit.saturating_sub(unclosed_weight)));
                let computed = check(
                    evaluation,
                    &closed_interfaces,
                    states,
                    provider.borrow_mut().as_mut(),
                    round_budget.as_mut(),
                );
                if let Some(budget) = &round_budget {
                    budget_exhausted = budget.exhausted;
                    last_round_weight = budget.used;
                }
                result = computed?;
                Ok(())
            },
        );
        self.demand_provider = Some(provider.into_inner());
        if max_payload_weight.is_some()
            && (evaluation.cancellation_observed
                || evaluation.cancellation.is_cancelled()
                || evaluation.session.resolution_stopped())
        {
            return Err(StoreError::cancelled("Go method satisfaction cancelled"));
        }
        if budget_exhausted {
            match answer {
                Err(error) if error.is_resource_bound() => {
                    return Ok(GoMethodSatisfactionBoundedOutcome::BudgetExhausted);
                }
                other => {
                    other?;
                }
            }
        } else {
            answer?;
        }
        if evaluation.cancellation_observed
            || evaluation.cancellation.is_cancelled()
            || evaluation.session.resolution_stopped()
        {
            return Ok(GoMethodSatisfactionBoundedOutcome::Ready {
                payload_weight: 0,
                rows: interfaces
                    .iter()
                    .map(|&owner| GoInterfaceSatisfaction {
                        owner,
                        methods: result
                            .iter()
                            .find(|interface| interface.owner == owner)
                            .map(|interface| interface.methods.clone())
                            .unwrap_or_default(),
                        candidate_receivers: Vec::new(),
                        selection_witnesses: Vec::new(),
                        outcome: GoMethodSatisfaction::Inconclusive(
                            "method-family endpoint closure was cancelled or exhausted its budget",
                        ),
                        target_rejected: false,
                        interface_open: false,
                    })
                    .collect(),
            });
        }
        result.extend(unclosed_interfaces);
        Ok(GoMethodSatisfactionBoundedOutcome::Ready {
            rows: result,
            payload_weight: unclosed_weight.saturating_add(last_round_weight),
        })
    }
}

impl FactEvaluation<'_, '_> {
    fn go_deferred_method_receivers(
        &mut self,
        rows: &[LoweredDeferredMemberOwner],
        states: &StateMap,
    ) -> GoMethodReceiverCandidates {
        let mut result = GoMethodReceiverCandidates {
            receivers: Vec::new(),
            complete: !rows.is_empty(),
        };
        for row in rows {
            self.demand_slot(row.owner_frontier());
            if let Some(state) = states.get(&row.owner_frontier())
                && state.completion() == &ResolutionCompletion::Complete
                && let [value] = state.possible_values()
            {
                // Value-receiver methods belong to T and *T. Pointer methods
                // belong only to *T; neither lookup is addressable.
                result.receivers.push(value.ty());
                if value.ty().indirection() == 0 {
                    result
                        .receivers
                        .push(ResolutionTypeRef::new(value.ty().identity(), 1));
                }
            } else {
                result.complete = false;
            }
        }
        result
    }

    // Flatten a selected interface's method set, using the shared hierarchy
    // closure and edge authority. This also serves struct-embedded interfaces.
    fn go_interface_method_set(
        &mut self,
        root: SemanticId,
        provider: &mut dyn DemandRootProvider,
    ) -> StoreResult<Option<(Vec<GoInterfaceMethodOrigin>, bool)>> {
        loop {
            let Some(paths) = self.go_interface_owner_paths(root)? else {
                return Ok(None);
            };
            if !paths.source_roots.is_empty() {
                if !self.close_hierarchy_owner_roots(&paths.source_roots, provider)? {
                    return Ok(None);
                }
                continue;
            }
            let complete = paths.complete && !paths.model_family_open;
            return Ok(self
                .go_interface_declared_methods(&paths.paths)?
                .map(|methods| (methods, complete)));
        }
    }

    fn go_interface_declared_methods(
        &mut self,
        paths: &[Vec<SemanticId>],
    ) -> StoreResult<Option<Vec<GoInterfaceMethodOrigin>>> {
        let mut methods = Vec::new();
        for owners in paths {
            if self.poll_cancelled() {
                return Ok(None);
            }
            let owner = *owners.last().expect("interface route has its owner");
            let mut completion = ResolutionCompletion::Complete;
            for &ancestor in owners {
                completion = completion.combine(&self.go_model_owner_completion(ancestor)?);
            }
            if let Some(Some(row)) = self.session.go_member_declarations.get(&owner)
                && let GoMemberDeclarationKind::Interface { methods: declared } = &row.kind
            {
                methods.extend(
                    declared
                        .iter()
                        .cloned()
                        .map(|method| GoInterfaceMethodOrigin {
                            method,
                            owners: owners.clone(),
                            completion: completion.clone(),
                        }),
                );
            }
        }
        methods.sort_unstable_by_key(|origin| {
            (origin.method.callable_lookup, origin.method.definition)
        });
        methods.dedup_by(|a, b| a.method == b.method);
        Ok(Some(methods))
    }

    fn go_interface_methods_for_lookup(
        &mut self,
        root: SemanticId,
        lookup: SemanticId,
        receiver: ResolutionSlotValue,
    ) -> StoreResult<Option<GoInterfaceMethodLookup>> {
        let Some(paths) = self.go_interface_owner_paths(root)? else {
            return Ok(None);
        };
        let owner_inventory_complete = paths.complete;
        let model_receiver = paths
            .paths
            .iter()
            .flatten()
            .any(|owner| self.session.go_model_owners.contains_key(owner));
        if !paths.source_roots.is_empty() {
            return Ok(Some(GoInterfaceMethodLookup {
                model_receiver,
                source_roots: paths.source_roots,
                methods: Vec::new(),
                owner_inventory_complete: false,
                absence: paths.completion,
            }));
        }
        let model_completion = paths.completion;
        let paths = paths.paths;
        let Some(mut methods) = self.go_interface_declared_methods(&paths)? else {
            return Ok(None);
        };
        methods.retain(|origin| origin.method.callable_lookup == lookup);
        let shape = self.hierarchy_shape(
            lookup,
            ResolutionNamespace::Callable,
            QualifierCategory::of(receiver),
            i64::from(receiver.ty().indirection()),
        );
        let source_paths = paths
            .iter()
            .filter(|owners| {
                let owner = *owners.last().expect("interface route has its owner");
                !self.session.go_model_owners.contains_key(&owner)
            })
            .collect::<Vec<_>>();
        let keys = source_paths
            .iter()
            .map(|owners| HierarchyNodeKey {
                shape,
                owner: *owners.last().expect("interface route has its owner"),
            })
            .collect::<Vec<_>>();
        if !self.ensure_hierarchy_local_nodes(&keys)? {
            return Ok(None);
        }
        let mut absence = ResolutionCompletion::Complete;
        for key in keys {
            if self.poll_cancelled() {
                return Ok(None);
            }
            let node = &self.hierarchy.local_nodes[&key];
            let evidence = {
                let cancellation = self.cancellation;
                let work = &mut self.work;
                self.hierarchy
                    .evidence
                    .flatten(&node.evidence, u32::MAX, &mut || {
                        poll_cancelled(cancellation, work)
                    })
            };
            let Some(evidence) = evidence else {
                self.cancellation_observed = true;
                return Ok(None);
            };
            absence = absence.combine(&evidence);
        }
        methods.sort_unstable_by_key(|origin| {
            (origin.method.callable_lookup, origin.method.definition)
        });
        methods.dedup_by(|a, b| a.method == b.method);
        if !methods.is_empty() {
            absence = ResolutionCompletion::Complete;
        }
        // A positive source declaration can discharge source absence, but
        // never a model inventory gap or a malformed embedded interface.
        absence = absence.combine(&model_completion);
        for method in &mut methods {
            method.completion = method.completion.combine(&model_completion);
        }
        Ok(Some(GoInterfaceMethodLookup {
            model_receiver,
            source_roots: BTreeSet::new(),
            methods,
            owner_inventory_complete,
            absence,
        }))
    }

    fn go_interface_owner_paths(
        &mut self,
        root: SemanticId,
    ) -> StoreResult<Option<GoInterfaceOwnerPaths>> {
        let mut pending = vec![vec![root]];
        let mut seen = HashSet::default();
        let mut paths = Vec::new();
        let mut complete = true;
        let mut model_family_open = false;
        let mut completion = ResolutionCompletion::Complete;
        let mut source_roots = BTreeSet::new();
        while let Some(owners) = pending.pop() {
            let owner = *owners.last().expect("interface route has its owner");
            if self.poll_cancelled() || !self.session.charge_scope_steps(1) {
                return Ok(None);
            }
            if !seen.insert(owner) {
                continue;
            }
            if !self.session.ensure_go_member_declarations(&[owner])? {
                return Ok(None);
            }
            let interface = matches!(
                self.session.go_member_declarations.get(&owner),
                Some(Some(row)) if matches!(row.kind, GoMemberDeclarationKind::Interface { .. })
            );
            complete &= interface;
            let is_model = self
                .session
                .context_identities
                .as_ref()
                .is_some_and(|identities| {
                    identities.external_owner_language(owner)
                        == Some(super::super::ExternalOwnerLanguage::Go)
                        && identities.external_owner_identity(owner).is_some()
                });
            if is_model {
                // Source closure may seal an indexed=false boundary terminal
                // for this identity. Its empty edges are not model inventory:
                // only this worklist expands the selected model declarations.
                completion = completion.combine(&self.go_model_owner_completion(owner)?);
                // Model method inventories never close the implementation
                // family, including when all authored methods are available.
                // Member selection needs only the declared method set, whose
                // gaps (inexact members, malformed embeddings) are in
                // `completion`.
                model_family_open = true;
                let embedded = self
                    .session
                    .go_model_owners
                    .get(&owner)
                    .and_then(Option::as_ref)
                    .map(|model| model.embedded.clone())
                    .unwrap_or_default();
                for ty in embedded {
                    if self.poll_cancelled() || !self.session.charge_scope_steps(1) {
                        return Ok(None);
                    }
                    let target = ty.identity();
                    if !self.session.ensure_go_member_declarations(&[target])? {
                        return Ok(None);
                    }
                    let target_interface = matches!(self.session.go_member_declarations.get(&target),
                        Some(Some(row)) if matches!(row.kind, GoMemberDeclarationKind::Interface { .. }));
                    let reason = if !interface || !target_interface || ty.indirection() != 0 {
                        Some(brokk_bifrost_store_api::resolution::FrozenLabel::GoModelEmbeddedInterfaceUnavailable)
                    } else if owners.contains(&target) {
                        Some(
                            brokk_bifrost_store_api::resolution::FrozenLabel::GoModelInterfaceCycle,
                        )
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        completion = completion.combine(&incomplete(canonical_service_reason(
                            self.session,
                            &*self.hierarchy,
                            reason,
                            &[
                                CanonicalIdentityPart::identity(owner),
                                CanonicalIdentityPart::identity(target),
                            ],
                        )?));
                        continue;
                    }
                    let mut path = owners.clone();
                    path.push(target);
                    pending.push(path);
                }
                paths.push(owners);
                continue;
            }
            if !self.hierarchy_owner_roots_closed(&BTreeSet::from([owner])) {
                source_roots.insert(owner);
                continue;
            }
            let node = self
                .hierarchy
                .edge_nodes
                .get(&HierarchyOwnerKey {
                    owner,
                    policy: self.hierarchy_policy,
                })
                .expect("shared hierarchy closure publishes each source owner");
            complete &= node.indexed
                && node.hierarchy_inventory_complete
                && matches!(node.evidence, HierarchyEvidence::Complete);
            for nominal in node.edges.nominal() {
                let edge = &nominal.edge;
                if self.cancellation.is_cancelled() || !self.session.charge_scope_steps(1) {
                    return Ok(None);
                }
                complete &= matches!(edge.residual_evidence, HierarchyEvidence::Complete);
                for &target in &edge.targets {
                    if owners.contains(&target) {
                        complete = false;
                        continue;
                    }
                    let mut path = owners.clone();
                    path.push(target);
                    pending.push(path);
                }
            }
            paths.push(owners);
        }
        Ok(Some(GoInterfaceOwnerPaths {
            paths,
            complete,
            model_family_open,
            completion,
            source_roots,
        }))
    }

    fn go_signature_satisfaction(
        &mut self,
        candidate: SemanticId,
        required: SemanticId,
        required_name: &str,
        states: &StateMap,
        method_identity: &mut impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
        provider: Option<&dyn DemandRootProvider>,
    ) -> StoreResult<GoMethodSatisfaction> {
        use GoMethodSatisfaction::*;
        if !brokk_bifrost_go::declarations::go_identifier_is_exported(required_name) {
            use crate::resolution::go_external_authority::GoDeclaringPackage;
            let Some(packages) = self
                .session
                .typed_source
                .go_declaring_packages(&[required, candidate], self.session.cancellation)?
            else {
                return Ok(Inconclusive("declaring package lookup was cancelled"));
            };
            let [required_authority, candidate_authority] = packages.as_slice() else {
                return Ok(Inconclusive("declaring package lookup was incomplete"));
            };
            let required_package = match required_authority {
                GoDeclaringPackage::Selected(package) => *package,
                GoDeclaringPackage::Unsupported => match method_identity(required)? {
                    Some((name, package)) if name == required_name => package,
                    _ => return Ok(Inconclusive("required method identity is unavailable")),
                },
                GoDeclaringPackage::Indeterminate
                | GoDeclaringPackage::UnattestedTestWorld
                | GoDeclaringPackage::Excluded => {
                    return Ok(Inconclusive("required declaring package is unavailable"));
                }
            };
            let candidate_package = match candidate_authority {
                GoDeclaringPackage::Selected(package) => *package,
                GoDeclaringPackage::Unsupported => match method_identity(candidate)? {
                    Some((name, package)) if name == required_name => package,
                    Some(_) => return Ok(DoesNotSatisfy),
                    None => return Ok(Inconclusive("candidate method identity is unavailable")),
                },
                GoDeclaringPackage::Indeterminate
                | GoDeclaringPackage::UnattestedTestWorld
                | GoDeclaringPackage::Excluded => {
                    return Ok(Inconclusive("candidate declaring package is unavailable"));
                }
            };
            if required_package != candidate_package {
                return Ok(DoesNotSatisfy);
            }
        }
        let read = self
            .session
            .signatures_for_definitions(&[candidate, required])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(Inconclusive("method signature read was cancelled"));
        };
        let signatures = rows
            .into_iter()
            .map(|row| {
                let signature = row.get(self.session).row().clone();
                (signature.definition(), signature)
            })
            .collect::<HashMap<_, _>>();
        let (Some(candidate_signature), Some(required_signature)) =
            (signatures.get(&candidate), signatures.get(&required))
        else {
            return Ok(Inconclusive("method signature is unavailable"));
        };
        self.go_compare_signature_types(candidate_signature, required_signature, states, provider)
    }

    fn go_compare_signature_types(
        &mut self,
        candidate_signature: &LoweredCallableSignatureProperty,
        required_signature: &LoweredCallableSignatureProperty,
        states: &StateMap,
        provider: Option<&dyn DemandRootProvider>,
    ) -> StoreResult<GoMethodSatisfaction> {
        use GoMethodSatisfaction::*;
        if candidate_signature.parameters().len() != required_signature.parameters().len()
            || candidate_signature.result_types().len() != required_signature.result_types().len()
            || candidate_signature
                .parameters()
                .iter()
                .zip(required_signature.parameters())
                .any(|(a, b)| a.repeated() != b.repeated())
        {
            return Ok(DoesNotSatisfy);
        }
        let candidate_complete = self.go_signature_type_inventory_complete(candidate_signature)?;
        let required_complete = self.go_signature_type_inventory_complete(required_signature)?;
        let mut unknown = candidate_complete != Some(true)
            || required_complete != Some(true)
            || candidate_signature.type_parameter_count() != 0
            || required_signature.type_parameter_count() != 0;
        // The lowerer propagates a method's receiver-applicability marker to
        // its written result slots. That exact marker cannot change signature
        // identity after the inventory check classified it as receiver-only.
        let pairs = candidate_signature
            .parameters()
            .iter()
            .zip(required_signature.parameters())
            .map(|(a, b)| (a.slot(), b.slot()))
            .chain(
                candidate_signature
                    .result_types()
                    .iter()
                    .zip(required_signature.result_types())
                    .map(|(a, b)| (a.slot(), b.slot())),
            );
        for (left, right) in pairs {
            if self.poll_cancelled() {
                return Ok(Inconclusive("signature comparison was cancelled"));
            }
            self.demand_slot(left);
            self.demand_slot(right);
            match states.get(&left).zip(states.get(&right)) {
                Some((a, b))
                    if go_signature_slot_complete(a, candidate_signature, candidate_complete)
                        && go_signature_slot_complete(b, required_signature, required_complete) =>
                {
                    match (a.possible_values(), b.possible_values()) {
                        ([_], [_]) => {
                            let Some(shapes) =
                                self.projected_type_shapes(&[left, right], states)?
                            else {
                                unknown = true;
                                continue;
                            };
                            let left_identity =
                                match shapes.iter().find(|shape| shape.output_slot() == left) {
                                    Some(shape) => self.go_signature_shape_identity(
                                        shape,
                                        states,
                                        candidate_signature,
                                        candidate_complete,
                                        provider,
                                    )?,
                                    None => None,
                                };
                            let right_identity =
                                match shapes.iter().find(|shape| shape.output_slot() == right) {
                                    Some(shape) => self.go_signature_shape_identity(
                                        shape,
                                        states,
                                        required_signature,
                                        required_complete,
                                        provider,
                                    )?,
                                    None => None,
                                };
                            match (left_identity, right_identity) {
                                (Some(a), Some(b)) if a == b => {}
                                (Some(_), Some(_)) => return Ok(DoesNotSatisfy),
                                _ => unknown = true,
                            }
                        }
                        _ => unknown = true,
                    }
                }
                _ => unknown = true,
            }
        }
        Ok(if unknown {
            Inconclusive(GO_SIGNATURE_UNKNOWN)
        } else {
            Satisfies
        })
    }

    fn go_signature_shape_identity(
        &mut self,
        shape: &FactProjectedTypeShape,
        states: &StateMap,
        signature: &LoweredCallableSignatureProperty,
        inventory: Option<bool>,
        provider: Option<&dyn DemandRootProvider>,
    ) -> StoreResult<Option<CanonicalTypeIdentity>> {
        if !shape.supported() {
            return Ok(None);
        }
        let mut shape = shape.clone();
        let Some(root_state) = states.get(&shape.root_slot()) else {
            return Ok(None);
        };
        if shape.completion() != &ResolutionCompletion::Complete {
            if shape.completion() != root_state.completion()
                || !go_signature_slot_complete(root_state, signature, inventory)
            {
                return Ok(None);
            }
            shape.completion = ResolutionCompletion::Complete;
        }
        let mut leaves = HashMap::default();
        for node in shape.nodes() {
            if self.poll_cancelled() || !self.session.charge_scope_steps(1) {
                return Ok(None);
            }
            let Some(state) = states.get(&node.slot()) else {
                return Ok(None);
            };
            let [value] = state.possible_values() else {
                return Ok(None);
            };
            if (node.slot() != shape.root_slot()
                && state.completion() != &ResolutionCompletion::Complete)
                || (node.slot() == shape.root_slot()
                    && !go_signature_slot_complete(state, signature, inventory))
                || value.ty().reference_indirection() != 0
                || value.ty().identity() != node.identity()
                || value.ty().indirection() != node.indirection()
            {
                return Ok(None);
            }
            if matches!(node.form(), FactProjectedTypeNodeForm::Alias(_)) {
                return Ok(None);
            }
            let read = self.session.transfers_to_targets(&[node.slot()])?;
            let Some(transfers) = self.accept_session_read(read) else {
                return Ok(None);
            };
            if transfers.iter().any(|row| {
                let transfer = row.get(self.session).row();
                transfer.kind() == ResolutionTypeTransferKind::TypeAlias
                    && transfer.rule().target_slot() == node.slot()
            }) {
                return Ok(None);
            }
            if !matches!(node.form(), FactProjectedTypeNodeForm::Leaf) {
                continue;
            }
            let identity = node.identity();
            // A repeated semantic may have a different slot provenance. Check
            // each occurrence before canonical identity deduplication.
            if self
                .session
                .context_identities
                .as_ref()
                .is_some_and(|identities| {
                    identities.external_owner_language(identity)
                        == Some(super::super::ExternalOwnerLanguage::Go)
                        && identities.external_owner_identity(identity).is_some()
                })
            {
                let Some(provider) = provider else {
                    return Ok(None);
                };
                let read = self.session.projections_for_outputs(&[node.slot()])?;
                let Some(projections) = self.accept_session_read(read) else {
                    return Ok(None);
                };
                let mut provenance = projections
                    .iter()
                    .filter_map(|selected| {
                        let row = selected.get(self.session).row();
                        matches!(
                            row.kind(),
                            BindingProjectionKind::TargetTypeIdentity
                                | BindingProjectionKind::TargetNominalTypeIdentity
                        )
                        .then_some((row.reference(), row.output_slot()))
                    })
                    .collect::<Vec<_>>();
                if provenance.len() != 1 || projections.len() != 1 {
                    provenance.clear();
                    let read = self.session.transfers_to_targets(&[node.slot()])?;
                    let Some(transfers) = self.accept_session_read(read) else {
                        return Ok(None);
                    };
                    let matching = transfers
                        .iter()
                        .filter_map(|selected| {
                            let row = selected.get(self.session).row();
                            (row.kind() == ResolutionTypeTransferKind::DeclaredType
                                && row.rule().target_slot() == node.slot()
                                && row.rule().completion() == &ResolutionCompletion::Complete
                                && row.rule().change().is_empty()
                                && row.rule().value_transform()
                                    != TypeTransferValueTransform::ToNoValue)
                                .then_some(row.source_slot())
                        })
                        .collect::<Vec<_>>();
                    let [source] = matching.as_slice() else {
                        return Ok(None);
                    };
                    let read = self.session.projections_for_outputs(&[*source])?;
                    let Some(source_rows) = self.accept_session_read(read) else {
                        return Ok(None);
                    };
                    let [selected] = &*source_rows else {
                        return Ok(None);
                    };
                    let row = selected.get(self.session).row();
                    if !matches!(row.kind(), BindingProjectionKind::TargetTypeIdentity | BindingProjectionKind::TargetNominalTypeIdentity)
                        || states.get(source).is_none_or(|state| state.completion() != &ResolutionCompletion::Complete
                            || !matches!(state.possible_values(), [value] if value.ty().identity() == identity)) {
                        return Ok(None);
                    }
                    provenance.push((row.reference(), row.output_slot()));
                }
                let [(reference, slot)] = provenance.as_slice() else {
                    return Ok(None);
                };
                // The projected shape does not carry the model declaration kind;
                // the certifier still checks the independently selected semantic.
                if provider
                    .certify_external_owner(*reference, *slot, identity, None)
                    .is_none()
                {
                    return Ok(None);
                }
            }
            if leaves.contains_key(&identity) {
                continue;
            }
            let digest = self.session.semantic_digest(self.hierarchy, identity)?;
            // Predeclared primitives have fixed source-free identities. The
            // selected shared name must have exactly the universe digest.
            let universe_error = identity.shared_name_id().is_some()
                && super::super::go_universe_identity_digest(ResolutionNamespace::Type, "error")
                    == Some(digest);
            let primitive = identity.shared_name_id().is_some()
                && super::super::universe::go_types().any(|entry| {
                    entry.identity_kind
                        == super::super::universe::UniverseIdentityKind::Type(
                            IntrinsicTypeKind::Primitive,
                        )
                        && super::super::universe::identity_digest(entry) == digest
                });
            if !primitive && !universe_error {
                // A selected identity slot leads back to the declaration that
                // owns it. An alias has no defined-type member declaration.
                let read = self.session.declaration_types_for_slots(&[identity])?;
                let Some(declarations) = self.accept_session_read(read) else {
                    return Ok(None);
                };
                let definitions = declarations
                    .iter()
                    .map(|row| row.get(self.session).row())
                    .filter(|row| {
                        matches!(
                            row.role(),
                            DeclarationTypeRole::Identity | DeclarationTypeRole::NominalIdentity
                        )
                    })
                    .map(|row| row.definition())
                    .collect::<BTreeSet<_>>();
                if definitions.len() > 1 {
                    return Ok(None);
                }
                let definition = definitions.into_iter().next().unwrap_or(identity);
                // Anonymous Go structs also publish a synthetic declaration,
                // so a declaration row alone does not establish nominality.
                let read = self
                    .session
                    .declaration_types_for_definitions(&[definition])?;
                let Some(declaration_slots) = self.accept_session_read(read) else {
                    return Ok(None);
                };
                let slots = declaration_slots
                    .iter()
                    .map(|row| row.get(self.session).row())
                    .filter(|row| {
                        matches!(
                            row.role(),
                            DeclarationTypeRole::Identity | DeclarationTypeRole::NominalIdentity
                        )
                    })
                    .map(|row| row.slot())
                    .collect::<Vec<_>>();
                if !slots.is_empty() {
                    let read = self.session.intrinsics_for_slots(&slots)?;
                    let Some(intrinsics) = self.accept_session_read(read) else {
                        return Ok(None);
                    };
                    if intrinsics.iter().any(|row| {
                        row.get(self.session).row().kind() == IntrinsicTypeKind::Structural
                    }) {
                        return Ok(None);
                    }
                }
                if !self.session.ensure_go_member_declarations(&[definition])?
                    || !matches!(
                        self.session.go_member_declarations.get(&definition),
                        Some(Some(declaration))
                            if matches!(
                                declaration.kind,
                                GoMemberDeclarationKind::Defined
                                    | GoMemberDeclarationKind::Interface { .. }
                                    | GoMemberDeclarationKind::Struct { .. }
                            )
                    )
                {
                    return Ok(None);
                }
            }
            leaves.insert(identity, digest);
        }
        Ok(canonical_projected_type_identity_with_poll(
            &shape,
            |identity| leaves.get(&identity).copied(),
            || !self.poll_cancelled() && self.session.charge_scope_steps(1),
        ))
    }

    fn go_check_receiver_interface(
        &mut self,
        receiver: ResolutionSlotValue,
        required_methods: &[GoInterfaceMethodOrigin],
        complete: bool,
        states: &StateMap,
        method_identity: &mut impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
        provider: &mut dyn DemandRootProvider,
    ) -> StoreResult<Option<GoReceiverInterfaceCheck>> {
        use GoMethodSatisfaction::*;
        let mut unknown = !complete;
        let mut unknown_reason =
            (!complete).then_some("interface method-set inventory is incomplete");
        let mut mismatch = false;
        let mut selections = Vec::new();
        let mut rejected_methods = Vec::new();
        for origin in required_methods {
            let required_method = &origin.method;
            let Some(required) = required_method.definition else {
                unknown = true;
                continue;
            };
            let read = self.session.deferred_member_owners_for_lookup_names(&[
                DeferredMemberOwnerLookupName::new(required_method.callable_lookup),
            ])?;
            let Some(rows) = self.accept_session_read(read) else {
                return Ok(None);
            };
            let rows = rows
                .into_iter()
                .map(|row| *row.get(self.session).row())
                .collect::<Vec<_>>();
            // Owner frontiers are not demanded here. go_receiver_members demands
            // only the frontiers its selected source owner proof cannot decide
            // (Unknown, or Matches without complete placement); a proven
            // DoesNotMatch or a complete Matches never reads its slot.
            let definitions = rows.iter().map(|row| row.definition()).collect::<Vec<_>>();
            if !self.session.ensure_go_member_declarations(&definitions)? {
                return Ok(None);
            }
            // The selected interface owner facts carry the method spelling even
            // when the production-only identity callback cannot name a test method.
            let read = self.session.member_owners_for_definitions(&[required])?;
            let Some(owner_rows) = self.accept_session_read(read) else {
                return Ok(None);
            };
            let names = owner_rows
                .into_iter()
                .map(|row| row.get(self.session).row().member_name().to_owned())
                .collect::<BTreeSet<_>>();
            let required_name = match names.iter().next() {
                Some(name) if names.len() == 1 => Some(name.clone()),
                _ => method_identity(required)?.map(|(name, _)| name),
            };
            let Some(required_name) = required_name else {
                unknown = true;
                continue;
            };
            let required_package =
                if brokk_bifrost_go::declarations::go_identifier_is_exported(&required_name) {
                    None
                } else {
                    use crate::resolution::go_external_authority::GoDeclaringPackage;
                    let Some(packages) = self
                        .session
                        .typed_source
                        .go_declaring_packages(&[required], self.session.cancellation)?
                    else {
                        return Ok(None);
                    };
                    match packages.as_slice() {
                        [GoDeclaringPackage::Selected(package)] => Some(*package),
                        [GoDeclaringPackage::Unsupported] => None,
                        _ => {
                            unknown = true;
                            continue;
                        }
                    }
                };
            let search = loop {
                match self.go_receiver_members_for_package(
                    self.root,
                    required_method.callable_lookup,
                    receiver,
                    &rows,
                    states,
                    Some(&*provider),
                    required_package,
                )? {
                    GoMemberSearchPreparation::Ready(search) => break Some(search),
                    GoMemberSearchPreparation::Missing | GoMemberSearchPreparation::Pending => {
                        break None;
                    }
                    GoMemberSearchPreparation::AwaitingHierarchy(roots) => {
                        if !self.close_hierarchy_owner_roots(&roots, provider)? {
                            break None;
                        }
                    }
                }
            };
            let Some(search) = search else {
                unknown = true;
                continue;
            };
            let member = match search.method_for_satisfaction() {
                GoSatisfactionMember::Method(member) => member,
                GoSatisfactionMember::Excluded => {
                    mismatch = true;
                    rejected_methods.push(required);
                    continue;
                }
                GoSatisfactionMember::Open(reason) => {
                    unknown = true;
                    unknown_reason = Some(reason);
                    continue;
                }
            };
            selections.push(GoReceiverMethodSelection {
                lookup: required_method.callable_lookup,
                required_method: required,
                selected_method: member.target,
            });
            match self.go_signature_satisfaction(
                member.target,
                required,
                &required_name,
                states,
                method_identity,
                Some(&*provider),
            )? {
                DoesNotSatisfy => {
                    mismatch = true;
                    rejected_methods.push(required);
                }
                Inconclusive(reason) => {
                    unknown = true;
                    unknown_reason = Some(reason);
                }
                Satisfies if search.completion != ResolutionCompletion::Complete => {
                    unknown = true;
                    unknown_reason = Some("method-family endpoint closure is incomplete");
                }
                Satisfies => {}
            }
        }
        Ok(Some(GoReceiverInterfaceCheck {
            outcome: if mismatch {
                DoesNotSatisfy
            } else if unknown {
                Inconclusive(
                    unknown_reason.unwrap_or("method-family endpoint closure is incomplete"),
                )
            } else {
                Satisfies
            },
            selections,
            rejected_methods,
        }))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared bounded and hierarchy satisfaction"
    )]
    fn go_check_method_interfaces(
        &mut self,
        target: SemanticId,
        lookup: SemanticId,
        interfaces: &[(SemanticId, bool)],
        states: &StateMap,
        method_identity: &mut impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
        provider: &mut dyn DemandRootProvider,
        mut payload_budget: Option<&mut GoSolverPayloadBudget>,
    ) -> StoreResult<Vec<GoInterfaceSatisfaction>> {
        let read = self
            .session
            .deferred_member_owners_for_definitions(&[target])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(Vec::new());
        };
        let rows = rows
            .into_iter()
            .map(|row| *row.get(self.session).row())
            .collect::<Vec<_>>();
        if rows.is_empty() {
            // An interface declaration has a direct owner rather than a
            // deferred receiver frontier. It is coupled to its own contract.
            let read = self.session.member_owners_for_definitions(&[target])?;
            let Some(rows) = self.accept_session_read(read) else {
                return Ok(Vec::new());
            };
            let mut result = Vec::new();
            for row in rows {
                let owner = row.get(self.session).row().owner_definition();
                if interfaces.iter().any(|&(interface, _)| interface == owner) {
                    if payload_budget.is_some()
                        && (self.cancellation_observed
                            || self.cancellation.is_cancelled()
                            || self.session.resolution_stopped())
                    {
                        return Err(StoreError::cancelled("Go method satisfaction cancelled"));
                    }
                    if let Some(budget) = payload_budget.as_deref_mut() {
                        budget.reserve(2)?;
                    }
                    result.push(GoInterfaceSatisfaction {
                        owner,
                        methods: vec![target],
                        outcome: GoMethodSatisfaction::Satisfies,
                        candidate_receivers: Vec::new(),
                        selection_witnesses: Vec::new(),
                        target_rejected: false,
                        interface_open: false,
                    });
                }
            }
            return Ok(result);
        }
        let receivers = self
            .go_deferred_method_receivers(&rows, states)
            .receivers
            .into_iter()
            .map(ResolutionSlotValue::type_object)
            .collect::<Vec<_>>();
        self.go_check_receivers_against_interfaces(
            target,
            lookup,
            &receivers,
            interfaces,
            states,
            method_identity,
            provider,
            payload_budget,
        )
    }

    /// Whether one of these receiver types declares type parameters.
    fn go_receivers_are_generic(
        &mut self,
        receivers: &[ResolutionSlotValue],
    ) -> StoreResult<Option<bool>> {
        let owners = receivers
            .iter()
            .map(|receiver| receiver.ty().identity())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let read = self.session.generic_formals_for_owners(&owners)?;
        Ok(self
            .accept_session_read(read)
            .map(|formals| !formals.is_empty()))
    }

    /// Check known receivers against each interface. A receiver satisfies an
    /// interface here only when it selects `target` for `lookup`.
    #[expect(
        clippy::too_many_arguments,
        reason = "shared by declared and embedding receivers"
    )]
    fn go_check_receivers_against_interfaces(
        &mut self,
        target: SemanticId,
        lookup: SemanticId,
        receivers: &[ResolutionSlotValue],
        interfaces: &[(SemanticId, bool)],
        states: &StateMap,
        method_identity: &mut impl FnMut(SemanticId) -> StoreResult<Option<(String, i64)>>,
        provider: &mut dyn DemandRootProvider,
        mut payload_budget: Option<&mut GoSolverPayloadBudget>,
    ) -> StoreResult<Vec<GoInterfaceSatisfaction>> {
        use GoMethodSatisfaction::*;
        let mut result = Vec::new();
        for &(owner, closure_complete) in interfaces {
            if payload_budget.is_some()
                && (self.cancellation_observed
                    || self.cancellation.is_cancelled()
                    || self.session.resolution_stopped())
            {
                return Err(StoreError::cancelled("Go method satisfaction cancelled"));
            }
            if !self.close_hierarchy_owner_roots(&BTreeSet::from([owner]), provider)? {
                return Ok(result);
            }
            let Some((required_methods, complete)) =
                self.go_interface_method_set(owner, provider)?
            else {
                return Ok(result);
            };
            // A published closure that carried open route evidence keeps the
            // interface's method set open even when every known owner was
            // enumerated. A receiver that already mismatches a known method
            // still disproves satisfaction in `go_check_receiver_interface`.
            let complete = complete && closure_complete;
            let match_count = required_methods
                .iter()
                .filter(|origin| {
                    origin.method.callable_lookup == lookup && origin.method.definition.is_some()
                })
                .count();
            if match_count == 0 && complete {
                continue;
            }
            let mut outcome = Inconclusive("receiver or interface method set is unavailable");
            let mut selection_witnesses = Vec::new();
            // Unexported methods of different packages share a lookup, so the
            // target fails only when it fails all of a complete list.
            let mut target_rejected = complete && !receivers.is_empty();
            for receiver in receivers {
                #[cfg(any(test, feature = "test-support"))]
                if outcome == Satisfies {
                    GO_RECEIVER_CHECKS_AFTER_SUCCESS.with(|v| v.set(v.get().saturating_add(1)));
                }
                let Some(check) = self.go_check_receiver_interface(
                    *receiver,
                    &required_methods,
                    complete,
                    states,
                    method_identity,
                    provider,
                )?
                else {
                    return Ok(result);
                };
                target_rejected &= required_methods
                    .iter()
                    .filter(|origin| origin.method.callable_lookup == lookup)
                    .all(|origin| {
                        origin
                            .method
                            .definition
                            .is_some_and(|method| check.rejected_methods.contains(&method))
                    });
                let selects_target = check.selections.iter().any(|selection| {
                    selection.lookup == lookup && selection.selected_method == target
                });
                let checked = if check.outcome == Satisfies && !selects_target {
                    DoesNotSatisfy
                } else {
                    check.outcome
                };
                if checked == Satisfies {
                    outcome = checked;
                    let Some(budget) = payload_budget.as_deref_mut() else {
                        break;
                    };
                    for selection in check
                        .selections
                        .iter()
                        .filter(|selection| selection.lookup == lookup)
                    {
                        if self.cancellation_observed
                            || self.cancellation.is_cancelled()
                            || self.session.resolution_stopped()
                        {
                            return Err(StoreError::cancelled("Go method satisfaction cancelled"));
                        }
                        budget.reserve(1)?;
                        #[cfg(any(test, feature = "test-support"))]
                        GO_WITNESSES_BUILT.with(|v| v.set(v.get().saturating_add(1)));
                        selection_witnesses.push(GoMethodSelectionWitness {
                            contract: owner,
                            required_method: selection.required_method,
                            selected_method: selection.selected_method,
                            receiver: receiver.ty(),
                        });
                    }
                    continue;
                }
                if outcome != Satisfies
                    && (outcome == DoesNotSatisfy
                        || matches!(checked, Inconclusive(_))
                        || matches!(
                            outcome,
                            Inconclusive("receiver or interface method set is unavailable")
                        ))
                {
                    outcome = checked;
                }
            }
            if payload_budget.is_some()
                && (self.cancellation_observed
                    || self.cancellation.is_cancelled()
                    || self.session.resolution_stopped())
            {
                return Err(StoreError::cancelled("Go method satisfaction cancelled"));
            }
            if target_rejected {
                // Instantiating a type parameter can change the signature.
                let Some(generic) = self.go_receivers_are_generic(receivers)? else {
                    return Ok(result);
                };
                target_rejected = !generic;
            }
            let methods = if payload_budget.is_some() && outcome == DoesNotSatisfy {
                payload_budget.as_deref_mut().unwrap().reserve(1)?;
                Vec::new()
            } else {
                if let Some(budget) = payload_budget.as_deref_mut() {
                    let Some(weight) = 1usize.checked_add(match_count) else {
                        budget.exhausted = true;
                        return Err(StoreError::resource_bound(
                            "Go method satisfaction proof weight budget exhausted",
                        ));
                    };
                    budget.reserve(weight)?;
                }
                let mut matches = Vec::with_capacity(match_count);
                matches.extend(
                    required_methods
                        .iter()
                        .filter(|origin| origin.method.callable_lookup == lookup)
                        .filter_map(|origin| origin.method.definition),
                );
                matches
            };
            result.push(GoInterfaceSatisfaction {
                owner,
                methods,
                outcome,
                candidate_receivers: if payload_budget.is_none() {
                    receivers.iter().map(|receiver| receiver.ty()).collect()
                } else {
                    Vec::new()
                },
                selection_witnesses,
                target_rejected,
                interface_open: !complete,
            });
        }
        Ok(result)
    }
}

impl FactEvaluation<'_, '_> {
    pub(super) fn nested_result_declaration_targets(
        &mut self,
        projections: &HashMap<SemanticId, LoweredBindingProjection>,
        answers: &AnswerMap,
        definitions: &HashSet<SemanticId>,
    ) -> StoreResult<Option<HashSet<SemanticId>>> {
        let mut members = Vec::new();
        if self.session.lexical_source.supports_go_universe() {
            let targets = projections
                .values()
                .filter_map(|projection| {
                    answers
                        .get(&projection.reference())
                        .and_then(|answer| match answer.targets() {
                            [target] => Some(*target),
                            _ => None,
                        })
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            if !targets.is_empty() && !self.session.ensure_go_member_declarations(&targets)? {
                return Ok(None);
            }
            members.extend(targets.into_iter().filter_map(|target| {
                self.session
                    .go_member_declarations
                    .get(&target)
                    .and_then(Option::as_ref)
                    .map(|member| (target, member))
            }));
        }
        Ok(Some(
            crate::resolution::language_hooks::language_hooks(Language::Go)
                .filter(|support| support.callable_results_instantiate_nested_generic_projections())
                .map_or_else(HashSet::default, |support| {
                    support
                        .nested_result_declaration_targets(
                            &definitions.iter().copied().collect::<Vec<_>>(),
                            &members,
                        )
                        .into_iter()
                        .collect()
                }),
        ))
    }
}
