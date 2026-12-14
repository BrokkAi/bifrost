//! SQL-free JVM selected-operation capability and the pure hierarchy engine.
//!
//! [`JvmSelectedOperation`] carries the JVM questions Java, Kotlin and Scala
//! analysis ask of one selected operation. The generic [`JvmHierarchyQuery`]
//! engine, its read-receipt contract and the request-local answers live here
//! too: the engine runs over the operation's lexical, typed and identity views
//! plus one shared forward operation, so no SQL handle crosses the boundary.
//! [`JvmSelectedOperationExt`] builds the engine from those views, which keeps
//! the receipt generic out of the vtable.
use super::native::{SelectedNativeDefinition, SelectedNativeDefinitions};
use super::stage::{GraphStageOperation, JvmForwardOperationContext, JvmImportContextGap};
use super::*;
use crate::resolution::jvm_implicit_root::{jvm_intrinsic_parent, selected_implicit_root_presence};
use crate::resolution::{
    BindingNodeId, ClassifiedSupertypeKind, LoweredSupertypeProperty, ResolutionBatchMetrics,
    ResolutionIncompleteReason, ResolutionSlotValue, SeamProfiled, SelectedSemanticProvenance,
    SupertypeClassification, TypedFactPageVisitor, TypedFactRequest, classify_supertype_kind,
};
use brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason;
use brokk_bifrost_core::analyzer::resolution_facts::{
    BindingProjectionKind, DeclarationTypeRole, ResolutionNamespace, ResolutionSupertypeKind,
    ResolutionTypeTransferKind,
};
use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_store_api::error::StoreError;
use std::any::Any;

/// One authored or implicit parent, with all binding alternatives preserved.
#[derive(Debug)]
pub struct DirectSupertype {
    pub kind: Option<ClassifiedSupertypeKind>,
    pub parent_ordinal: u32,
    pub reference: SemanticId,
    pub applied_arguments: Option<crate::resolution::LoweredSupertypeArguments>,
    pub targets: Vec<SemanticId>,
    pub completion: ResolutionCompletion,
}

/// Request-local parent bindings. Empty or incomplete bindings remain open.
#[derive(Debug)]
pub struct DirectSupertypeAnswer {
    pub parents: Vec<DirectSupertype>,
    pub completion: ResolutionCompletion,
}

impl DirectSupertypeAnswer {
    /// Definite parents, preserving language parent order.
    pub fn edges(&self) -> impl Iterator<Item = &DirectSupertype> {
        self.parents.iter().filter(|parent| {
            parent.targets.len() == 1 && parent.completion == ResolutionCompletion::Complete
        })
    }

    /// Alternatives for one parent reference; never definite edges.
    pub fn ambiguous(&self) -> impl Iterator<Item = &DirectSupertype> {
        self.parents
            .iter()
            .filter(|parent| parent.targets.len() > 1)
    }

    /// Unresolved or incomplete parents with their original binding evidence.
    /// An empty complete binding still leaves the declared parent open.
    pub fn open(&self) -> impl Iterator<Item = &DirectSupertype> {
        self.parents.iter().filter(|parent| {
            parent.targets.is_empty() || parent.completion != ResolutionCompletion::Complete
        })
    }
}

/// Reverse bindings for one hydrated candidate round. All identities and
/// binding receipts are owned by the current hierarchy request.
#[derive(Debug)]
pub struct JvmDirectDescendantAnswer {
    pub edges: Vec<SemanticId>,
    pub ambiguous: Vec<SemanticId>,
    /// Candidate parent references with empty or incomplete bindings.
    pub open: Vec<SemanticId>,
    pub completion: ResolutionCompletion,
    pub open_reasons: Vec<HierarchyOpenReason>,
}

/// One reverse walk with its batched source-unit projection. This value and
/// its alias/name worklist are never retained by an analyzer.
pub struct JvmDescendantWalk {
    pub answer: JvmDirectDescendantAnswer,
    pub definitions: SelectedNativeDefinitions,
    pub rounds: usize,
}

/// The caller owns read attribution; receipts die with this hierarchy query.
pub trait JvmHierarchyReadReceipts {
    type Receipt;
    fn capture<T>(&mut self, read: impl FnOnce() -> T) -> (T, Self::Receipt);
    fn replay(&mut self, receipt: &Self::Receipt);
}

impl JvmHierarchyReadReceipts for () {
    type Receipt = ();
    fn capture<T>(&mut self, read: impl FnOnce() -> T) -> (T, ()) {
        (read(), ())
    }
    fn replay(&mut self, _receipt: &()) {}
}

/// Whether an answer's cone carries the competing-route obligation: an
/// unacquired package provider could still supply this spelling, so no
/// consumer may treat the answer as definite (#20530). Default-import
/// obligations ride on legitimately resolved answers whose winning route
/// outranks the default imports, so they do not count.
fn competing_obligations_outstanding(answer: &crate::resolution::FactResolutionAnswer) -> bool {
    answer.query_obligations.iter().any(|obligation| {
        obligation.kind
            == brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderUnacquired
                .label()
    })
}

/// The snapshot-classified reason for one competing-route obligation: the
/// same frozen provider label the producer registers, minted as
/// request-pinned over the selected package/provider inventory so the
/// ancestor memo can classify an open parent as content-only (#20530).
fn competing_obligation_reason(
    identities: &crate::resolution::SelectedContextIdentities,
    obligation: &crate::resolution::QueryObligation,
) -> SemanticId {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    let mut hash = CanonicalHasher::new(b"bifrost-jvm-package-provider-unacquired:v1");
    hash.field("subject", obligation.subject.as_bytes());
    identities.named_semantic(
        hash.finish(),
        brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderUnacquired.label(),
        crate::resolution::selected_context::ReasonDeterminism::RequestPinned {
            inputs: "selected JVM package/provider inventory rows",
        },
        &format!("Unacquired package provider for {}", obligation.subject),
    )
}

#[derive(Clone)]
struct ReferenceAnswer {
    targets: Vec<SemanticId>,
    completion: ResolutionCompletion,
    // An unacquired package provider could still supply a competing
    // candidate for this spelling (#20530). Default-import-package
    // obligations ride on legitimately resolved answers whose winning
    // route outranks the default imports, so they do not count here.
    obligations_outstanding: bool,
    // Memo-classified reasons for the outstanding obligations, folded
    // into parent completeness by the forward consumer.
    obligation_reasons: Vec<SemanticId>,
}

#[derive(Clone)]
struct AliasStep {
    references: Vec<SemanticId>,
    completion: ResolutionCompletion,
}

/// Return the session's recorded stop, which takes precedence over a
/// cancellation caused by the session itself.
fn recorded_stop_reason(
    session: &ResolutionSession,
    semantic: SemanticId,
) -> Option<ResolutionIncompleteReason> {
    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
    match session.finish(()) {
        BoundedResolution::Exceeded { .. } => Some(
            ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic),
        ),
        BoundedResolution::Cancelled { .. } => Some(ResolutionIncompleteReason::Cancelled),
        BoundedResolution::Unavailable { .. } => {
            Some(ResolutionIncompleteReason::UnsupportedSemantic(semantic))
        }
        BoundedResolution::Complete { .. } => None,
    }
}

fn stopped_read_completion(
    session: &ResolutionSession,
    cancellation: &CancellationToken,
    semantic: SemanticId,
) -> ResolutionCompletion {
    ResolutionCompletion::incomplete([recorded_stop_reason(session, semantic).unwrap_or_else(
        || {
            if cancellation.is_cancelled() {
                ResolutionIncompleteReason::Cancelled
            } else {
                ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic)
            }
        },
    )])
}

fn interrupted_read_completion(
    session: &ResolutionSession,
    semantic: SemanticId,
) -> ResolutionCompletion {
    ResolutionCompletion::incomplete([
        recorded_stop_reason(session, semantic).unwrap_or(ResolutionIncompleteReason::Cancelled)
    ])
}

/// Borrowed inside `with_jvm_hierarchy_query`; never retained across requests.
pub struct JvmHierarchyQuery<'query, 'source, R: JvmHierarchyReadReceipts = ()> {
    forward: &'query mut (dyn JvmForwardReadApi + 'source),
    source: &'query dyn crate::resolution::BatchResolutionFragmentSource,
    typed: &'query dyn SelectedTypedFactSource,
    identities: &'query SelectedContextIdentities,
    cancellation: &'query CancellationToken,
    receipts: &'query mut R,
    references: HashMap<SemanticId, (Result<ReferenceAnswer>, R::Receipt)>,
    alias_steps: HashMap<SemanticId, (Result<Option<AliasStep>>, R::Receipt)>,
    session: &'query ResolutionSession,
    #[cfg(any(test, feature = "test-support"))]
    resolved_references: std::cell::Cell<usize>,
    // Selected language/kind facts certify the intrinsic coordinate. This
    // query-scoped callback retains no answer; its reads join the receipt.
    intrinsic_parent: &'query dyn Fn(
        SemanticId,
        Option<ResolutionSupertypeKind>,
    ) -> Result<
        Option<(crate::resolution::ExternalOwnerIdentity, SemanticId)>,
    >,
}

impl<R: JvmHierarchyReadReceipts> JvmHierarchyQuery<'_, '_, R> {
    /// Follow the selected alias declaration's own type graph. The binding
    /// target identifies its mount; the RHS reference retains that mount's
    /// lexical and import context when resolved by the forward operation.
    fn alias_step(&mut self, alias: SemanticId) -> Result<Option<AliasStep>> {
        // The immediate inventory lookup costs one step on either side of the
        // request-local memo. The forward walk charges its own occurrences.
        if !self.session.scope_step() {
            return Ok(Some(AliasStep {
                references: Vec::new(),
                completion: stopped_read_completion(self.session, self.cancellation, alias),
            }));
        }
        if let Some((_, receipt)) = self.alias_steps.get(&alias) {
            self.receipts.replay(receipt);
        } else {
            let typed = self.typed;
            let cancellation = self.cancellation;
            let session = self.session;
            let identities = &self.identities;
            let reason = || {
                identities.named_unaudited_semantic(
                    brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                        b"jvm-alias-read-stopped:v1",
                    )
                    .finish(),
                    brokk_bifrost_store_api::resolution::FrozenLabel::JvmAliasReadStopped,
                    "JVM alias fact read stopped before exhaustion",
                )
            };
            let unavailable = || {
                identities.named_unlisted_semantic(
                    brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                        b"jvm-alias-session-unavailable:v1",
                    )
                    .finish(),
                    brokk_bifrost_store_api::resolution::UnlistedLabel::JvmAliasSessionUnavailable,
                    "JVM alias session unavailable",
                )
            };
            let (step, receipt) = self.receipts.capture(|| {
                let mut completion = ResolutionCompletion::Complete;
                let mut slots = Vec::new();
                let outcome = typed.visit_declaration_type_pages_for_definitions(
                    TypedFactRequest::new(&[alias]),
                    cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        slots.extend(
                            page.iter()
                                .filter(|selected| {
                                    selected.row().definition() == alias
                                        && selected.row().role() == DeclarationTypeRole::Identity
                                })
                                .map(|selected| selected.row().slot()),
                        );
                        Ok(true)
                    }),
                )?;
                completion = completion.combine(outcome.evidence());
                if !outcome.is_exhausted() {
                    return Ok(Some(AliasStep {
                        references: Vec::new(),
                        completion: completion.combine(&ResolutionCompletion::incomplete([
                            outcome.terminal().incomplete_reason(
                                Some(session),
                                alias,
                                reason,
                                unavailable,
                            ),
                        ])),
                    }));
                }
                if slots.is_empty() {
                    return Ok((completion != ResolutionCompletion::Complete).then_some(
                        AliasStep {
                            references: Vec::new(),
                            completion,
                        },
                    ));
                }
                slots.sort_unstable();
                slots.dedup();
                if slots.len() != 1 {
                    return Ok(Some(AliasStep {
                        references: Vec::new(),
                        completion: completion.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(alias),
                        ])),
                    }));
                }
                let mut transfers = Vec::new();
                let outcome = typed.visit_type_transfer_pages_to_targets(
                    TypedFactRequest::new(&slots),
                    cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        transfers.extend(
                            page.iter()
                                .filter(|selected| {
                                    selected.row().kind() == ResolutionTypeTransferKind::TypeAlias
                                        && selected.row().rule().target_slot() == slots[0]
                                })
                                .map(|selected| selected.row().clone()),
                        );
                        Ok(true)
                    }),
                )?;
                completion = completion.combine(outcome.evidence());
                if !outcome.is_exhausted() {
                    return Ok(Some(AliasStep {
                        references: Vec::new(),
                        completion: completion.combine(&ResolutionCompletion::incomplete([
                            outcome.terminal().incomplete_reason(
                                Some(session),
                                alias,
                                reason,
                                unavailable,
                            ),
                        ])),
                    }));
                }
                if transfers.is_empty() {
                    return Ok((completion != ResolutionCompletion::Complete).then_some(
                        AliasStep {
                            references: Vec::new(),
                            completion,
                        },
                    ));
                }
                // A parameterized or nested alias needs substitution through
                // its use site. Until that payload is available, keep it open.
                let mut parameters = Vec::new();
                let outcome = typed.visit_generic_type_alias_parameter_pages_for_definitions(
                    TypedFactRequest::new(&[alias]),
                    cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        parameters.extend(page.iter().map(|selected| *selected.row()));
                        Ok(true)
                    }),
                )?;
                completion = completion.combine(outcome.evidence());
                if !outcome.is_exhausted() {
                    return Ok(Some(AliasStep {
                        references: Vec::new(),
                        completion: completion.combine(&ResolutionCompletion::incomplete([
                            outcome.terminal().incomplete_reason(
                                Some(session),
                                alias,
                                reason,
                                unavailable,
                            ),
                        ])),
                    }));
                }
                let mut nested = false;
                let outcome = typed.visit_member_owner_pages_for_definitions(
                    TypedFactRequest::new(&[alias]),
                    cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        nested |= page
                            .iter()
                            .any(|selected| selected.row().definition() == alias);
                        Ok(true)
                    }),
                )?;
                completion = completion.combine(outcome.evidence());
                if !outcome.is_exhausted() {
                    return Ok(Some(AliasStep {
                        references: Vec::new(),
                        completion: completion.combine(&ResolutionCompletion::incomplete([
                            outcome.terminal().incomplete_reason(
                                Some(session),
                                alias,
                                reason,
                                unavailable,
                            ),
                        ])),
                    }));
                }
                if !parameters.is_empty()
                    || transfers.len() != 1
                    || nested
                    || transfers.iter().any(|transfer| {
                        transfer.rule().indirection_delta() != 0
                            || transfer.rule().reference_indirection_delta() != 0
                    })
                {
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(alias),
                    ]));
                }
                let mut sources = Vec::new();
                for transfer in &transfers {
                    completion = completion.combine(transfer.rule().completion());
                    sources.push(transfer.source_slot());
                }
                sources.sort_unstable();
                sources.dedup();
                let mut references = Vec::new();
                let outcome = typed.visit_binding_projection_pages_for_outputs(
                    TypedFactRequest::new(&sources),
                    cancellation,
                    &mut TypedFactPageVisitor::new(&mut |page| {
                        references.extend(
                            page.iter()
                                .filter(|selected| {
                                    sources.contains(&selected.row().output_slot())
                                        && selected.row().kind()
                                            == BindingProjectionKind::TargetTypeIdentity
                                })
                                .map(|selected| selected.row().reference()),
                        );
                        Ok(true)
                    }),
                )?;
                completion = completion.combine(outcome.evidence());
                if !outcome.is_exhausted() {
                    return Ok(Some(AliasStep {
                        references: Vec::new(),
                        completion: completion.combine(&ResolutionCompletion::incomplete([
                            outcome.terminal().incomplete_reason(
                                Some(session),
                                alias,
                                reason,
                                unavailable,
                            ),
                        ])),
                    }));
                }
                references.sort_unstable();
                references.dedup();
                if references.is_empty() {
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(alias),
                    ]));
                }
                Ok(Some(AliasStep {
                    references,
                    completion,
                }))
            });
            self.alias_steps.insert(alias, (step, receipt));
        }
        let step = &self.alias_steps[&alias].0;
        let copies = step
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map_or(0, |step| step.references.len());
        if !self.session.scope_steps(copies) {
            return Ok(Some(AliasStep {
                references: Vec::new(),
                completion: stopped_read_completion(self.session, self.cancellation, alias),
            }));
        }
        self.alias_steps[&alias].0.clone()
    }

    fn expand_alias_parents(&mut self, binding: ReferenceAnswer) -> Result<ReferenceAnswer> {
        let mut completion = binding.completion;
        let mut obligations_outstanding = binding.obligations_outstanding;
        let mut obligation_reasons = binding.obligation_reasons.clone();
        let mut targets = Vec::new();
        if !self.session.scope_steps(binding.targets.len()) {
            return Ok(ReferenceAnswer {
                targets,
                completion: completion.combine(&stopped_read_completion(
                    self.session,
                    self.cancellation,
                    binding.targets[0],
                )),
                obligations_outstanding,
                obligation_reasons,
            });
        }
        // Exit events keep the current DFS ancestors separate from finished
        // declarations. Reconverging aliases reuse the completed result.
        let mut pending = binding
            .targets
            .into_iter()
            .map(|target| (target, false))
            .collect::<Vec<_>>();
        let mut on_stack = HashSet::default();
        let mut finished = HashSet::default();
        'walk: while let Some((target, exiting)) = pending.pop() {
            if !self.session.scope_step() {
                completion = completion.combine(&stopped_read_completion(
                    self.session,
                    self.cancellation,
                    target,
                ));
                break;
            }
            if exiting {
                on_stack.remove(&target);
                finished.insert(target);
                continue;
            }
            if on_stack.contains(&target) {
                completion = completion.combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(target),
                ]));
                continue;
            }
            if finished.contains(&target) {
                continue;
            }
            match self.alias_step(target)? {
                Some(step) => {
                    completion = completion.combine(&step.completion);
                    on_stack.insert(target);
                    pending.push((target, true));
                    for reference in step.references {
                        if !self.session.scope_step() {
                            completion = completion.combine(&stopped_read_completion(
                                self.session,
                                self.cancellation,
                                target,
                            ));
                            break 'walk;
                        }
                        let rhs = self.resolve_reference(reference, None, None)?;
                        obligations_outstanding |= rhs.obligations_outstanding;
                        obligation_reasons.extend(rhs.obligation_reasons.iter().copied());
                        completion = completion.combine(&rhs.completion);
                        for next in rhs.targets {
                            if !self.session.scope_step() {
                                completion = completion.combine(&stopped_read_completion(
                                    self.session,
                                    self.cancellation,
                                    target,
                                ));
                                break 'walk;
                            }
                            pending.push((next, false));
                        }
                    }
                }
                None => {
                    targets.push(target);
                    finished.insert(target);
                }
            }
        }
        targets.sort_unstable();
        targets.dedup();
        Ok(ReferenceAnswer {
            targets,
            completion,
            obligations_outstanding,
            obligation_reasons,
        })
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn resolved_reference_count_for_test(&self) -> usize {
        self.resolved_references.get()
    }
    /// Bypass query result reuse only to witness the shared engine's #8290 bug.
    #[cfg(any(test, feature = "test-support"))]
    pub fn resolve_reference_uncached_for_test(
        &mut self,
        reference: SemanticId,
    ) -> Result<crate::resolution::FactResolutionAnswer> {
        self.forward
            .resolve_reference_with_metrics(reference, &mut ResolutionBatchMetrics::default())
    }

    fn resolve_reference(
        &mut self,
        reference: SemanticId,
        kind: Option<ResolutionSupertypeKind>,
        supertype_slot: Option<SemanticId>,
    ) -> Result<ReferenceAnswer> {
        // Count this occurrence on both cold resolution and receipt replay.
        if !self.session.scope_step() {
            return Ok(ReferenceAnswer {
                targets: Vec::new(),
                completion: stopped_read_completion(self.session, self.cancellation, reference),
                obligations_outstanding: false,
                obligation_reasons: Vec::new(),
            });
        }
        // Kind and slot are selected parent metadata, not a caller mode.
        // Synthetic implicit parents have their own reference sites; alias
        // RHSs have no parent kind or supertype slot. Neither can vary for
        // one reference.
        // Resolve each reference only once under this query's authority.
        // Retain errors and incompleteness too; a later read never retries
        // or upgrades the first result. No entry survives the callback.
        if let Some((_, receipt)) = self.references.get(&reference) {
            self.receipts.replay(receipt);
        } else {
            let forward = &mut self.forward;
            let source = self.source;
            let cancellation = self.cancellation;
            let session = self.session;
            #[cfg(any(test, feature = "test-support"))]
            let resolved_references = &self.resolved_references;
            let identities = self.identities;
            let intrinsic_parent = self.intrinsic_parent;
            let (answer, receipt) = self.receipts.capture(|| {
                let root = intrinsic_parent(reference, kind)?;
                if let Some((owner, target)) = &root
                    && selected_implicit_root_presence(source, owner, cancellation)?
                        == crate::resolution::JvmSelectedRootPresence::Ready(false)
                {
                    return Ok(ReferenceAnswer {
                        targets: vec![*target],
                        completion: ResolutionCompletion::Complete,
                        obligations_outstanding: false,
                        obligation_reasons: Vec::new(),
                    });
                }
                #[cfg(any(test, feature = "test-support"))]
                resolved_references.set(resolved_references.get() + 1);
                let answer = forward.resolve_reference_with_metrics(
                    reference,
                    &mut ResolutionBatchMetrics::default(),
                )?;
                let mut targets = answer.binding().targets().to_vec();
                // #8500: the compiler root's selected Type identity is a
                // second shape of this same fact until it is minted as a
                // binding target. Explicit root references still resolve to
                // their selected external owner, which stays open without the JDK.
                // Read only this supertype's type slot.
                if let Some(supertype_slot) = supertype_slot
                    && targets.is_empty()
                    && answer.binding().completion() == &ResolutionCompletion::Complete
                    && answer.projections().iter().any(|projection| {
                        projection.output_slot() == supertype_slot
                            && projection.kind() == BindingProjectionKind::TargetTypeIdentity
                    })
                {
                    let mut frontiers = answer
                        .projected_frontiers()
                        .iter()
                        .filter(|frontier| frontier.slot() == supertype_slot);
                    if let (Some(frontier), None) = (frontiers.next(), frontiers.next())
                        && frontier.completion() == &ResolutionCompletion::Complete
                        && let [ResolutionSlotValue::TypeObject(ty, _)] = frontier.possible_values()
                        && let Some(owner) = identities.external_owner_identity(ty.identity())
                        && owner.provider_id.as_ref() == "jvm-intrinsic"
                        && brokk_bifrost_jvm::intrinsics::intrinsic_root_owner(&owner.owner_fqn)
                            .is_some()
                    {
                        targets.push(ty.identity());
                    }
                }
                // The scheduler adds `Cancelled` when the session's own stop
                // cancels the token; report the recorded cause instead. A
                // binding without that marker was not interrupted and stays
                // as it is.
                let mut completion = answer.binding().completion().clone();
                // Carry only the competing-route obligation: an unacquired
                // package provider could still supply this spelling, so the
                // edge must stay open (#20530). Consumers fold the flag into
                // parent completeness after kind classification.
                let obligations_outstanding = competing_obligations_outstanding(&answer);
                let obligation_reasons = answer
                    .query_obligations
                    .iter()
                    .filter(|obligation| {
                        obligation.kind
                            == brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderUnacquired
                                .label()
                    })
                    .map(|obligation| competing_obligation_reason(identities, obligation))
                    .collect::<Vec<_>>();
                if completion.contains_reason(ResolutionIncompleteReason::Cancelled)
                    && let Some(reason) = recorded_stop_reason(session, reference)
                    && reason != ResolutionIncompleteReason::Cancelled
                {
                    completion = completion
                        .without_reasons_with_poll(
                            &[ResolutionIncompleteReason::Cancelled],
                            &mut || false,
                        )
                        .expect("non-cancelling completion filter")
                        .combine(&ResolutionCompletion::incomplete([reason]));
                }
                Ok(ReferenceAnswer {
                    targets,
                    completion,
                    obligations_outstanding,
                    obligation_reasons,
                })
            });
            self.references.insert(reference, (answer, receipt));
        }
        let answer = &self.references[&reference].0;
        let copies = answer.as_ref().map_or(0, |answer| answer.targets.len());
        if !self.session.scope_steps(copies) {
            return Ok(ReferenceAnswer {
                targets: Vec::new(),
                completion: stopped_read_completion(self.session, self.cancellation, reference),
                obligations_outstanding: false,
                obligation_reasons: Vec::new(),
            });
        }
        self.references[&reference].0.clone()
    }

    /// Classify every parent of every candidate blob, including references
    /// whose spelling differs because an import renamed the target. Discovery
    /// and hydration are batched by the caller; this projection does no reads
    /// to enumerate candidates or map their definitions back to source units.
    pub fn jvm_direct_descendant_answer(
        &mut self,
        target: SemanticId,
        candidates: &[LoweredSupertypeProperty],
        mut completion: ResolutionCompletion,
    ) -> Result<JvmDirectDescendantAnswer> {
        let mut edges = Vec::new();
        let mut ambiguous = Vec::new();
        let mut open = Vec::new();
        let mut owner_answers = HashMap::default();
        for candidate in candidates {
            if matches!(
                classify_supertype_kind(
                    candidate.source_kind(),
                    crate::resolution::SupertypeKindEvidence::ProducerClassified
                ),
                SupertypeClassification::Classified(Some(
                    ClassifiedSupertypeKind::SelfType | ClassifiedSupertypeKind::LookupOnlyRoot
                ))
            ) {
                continue;
            }
            if self.cancellation.is_cancelled() {
                completion = completion.combine(&interrupted_read_completion(
                    self.session,
                    candidate.reference(),
                ));
                break;
            }
            // Producer-classified parents need only their own binding. Keep
            // its alias identity for the reverse alias worklist; unrelated
            // siblings cannot affect this candidate's edge.
            let selected_kind = self
                .typed
                .requires_selected_nominal_parent_kind(candidate.producer_language())
                || candidate.source_kind() == Some(ResolutionSupertypeKind::AuthoredNominalParent);
            if !selected_kind {
                let binding = self.resolve_reference(
                    candidate.reference(),
                    candidate.source_kind(),
                    Some(candidate.frontier()),
                )?;
                if binding.targets.is_empty()
                    || binding.completion != ResolutionCompletion::Complete
                    || binding.obligations_outstanding
                {
                    open.push(candidate.reference());
                }
                if binding.targets.contains(&target) {
                    if binding.targets.len() > 1 {
                        ambiguous.push(candidate.definition());
                    } else if binding.completion == ResolutionCompletion::Complete
                        && !binding.obligations_outstanding
                    {
                        edges.push(candidate.definition());
                    }
                }
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(entry) =
                owner_answers.entry(candidate.definition())
            {
                let answer = self.jvm_direct_supertype_answer(candidate.definition())?;
                completion = completion.combine(&answer.completion);
                open.extend(
                    answer
                        .parents
                        .iter()
                        .filter(|parent| {
                            parent.targets.is_empty()
                                || parent.completion != ResolutionCompletion::Complete
                                || parent.targets.len() > 1
                        })
                        .map(|parent| parent.reference),
                );
                entry.insert(answer);
            }
            let answer = &owner_answers[&candidate.definition()];
            if let Some(parent) = answer
                .parents
                .iter()
                .find(|parent| parent.reference == candidate.reference())
            {
                // The owner answer clears all targets for a proven invalid
                // parent list. An unresolved sibling could only make this
                // list invalid in uncompilable code, already reported open.
                if parent.targets.contains(&target) {
                    if parent.targets.len() > 1 {
                        ambiguous.push(candidate.definition());
                    } else if parent.completion == ResolutionCompletion::Complete {
                        edges.push(candidate.definition());
                    }
                }
            } else {
                open.push(candidate.reference());
            }
        }
        edges.sort_unstable();
        edges.dedup();
        ambiguous.sort_unstable();
        ambiguous.dedup();
        open.sort_unstable();
        open.dedup();
        Ok(JvmDirectDescendantAnswer {
            edges,
            ambiguous,
            open,
            completion,
            open_reasons: Vec::new(),
        })
    }

    /// Resolve a typed argument's reference under this selected query's demand
    /// authority. The caller reads its slot and components from the same typed
    /// source; this does not reconstruct source syntax or decode another edge.
    pub fn type_argument_reference_answer(
        &mut self,
        reference: SemanticId,
    ) -> Result<Option<crate::resolution::FactResolutionAnswer>> {
        if !self.session.scope_step() || self.cancellation.is_cancelled() {
            return Ok(None);
        }
        let forward = &mut self.forward;
        let (answer, receipt) = self.receipts.capture(|| {
            forward
                .resolve_reference_with_metrics(reference, &mut ResolutionBatchMetrics::default())
        });
        self.receipts.replay(&receipt);
        answer.map(Some)
    }

    /// A qualified `super` qualifier must resolve to one complete target,
    /// under the same demand authority, budget step and read receipts as any
    /// other reference this query resolves.
    pub fn qualified_super_qualifier(
        &mut self,
        reference: SemanticId,
    ) -> Result<Option<SemanticId>> {
        let Some(answer) = self.type_argument_reference_answer(reference)? else {
            return Ok(None);
        };
        Ok(
            match (answer.binding().targets(), answer.binding().completion()) {
                ([target], ResolutionCompletion::Complete)
                    if !competing_obligations_outstanding(&answer) =>
                {
                    Some(*target)
                }
                _ => None,
            },
        )
    }

    /// Resolve every parent reference through the same demand-aware operation.
    pub fn jvm_direct_supertype_answer(
        &mut self,
        definition: SemanticId,
    ) -> Result<DirectSupertypeAnswer> {
        let mut rows = Vec::new();
        let outcome = self.typed.visit_supertype_pages_for_definitions(
            TypedFactRequest::new(&[definition]),
            self.cancellation,
            &mut TypedFactPageVisitor::new(&mut |page| {
                rows.extend(page.iter().map(|selected| {
                    let row = selected.row();
                    (
                        selected.row().producer_language(),
                        row.source_kind(),
                        row.parent_ordinal(),
                        row.reference(),
                        row.frontier(),
                        row.applied_arguments().cloned(),
                    )
                }));
                Ok(true)
            }),
        )?;
        let mut completion = outcome.evidence().clone();
        if !outcome.is_exhausted() || self.cancellation.is_cancelled() {
            completion = completion.combine(&interrupted_read_completion(self.session, definition));
            return Ok(DirectSupertypeAnswer {
                parents: Vec::new(),
                completion,
            });
        }
        // Producer-authoritative roles are already proven by the classifier.
        // Preserve their historical binding admission order, including under
        // cutoff. Deferred roles and selected Interface expectations receive
        // no class priority until the post-alias classification below.
        rows.sort_by_key(|(language, stored, ordinal, reference, _, _)| {
            let evidence = if self.typed.requires_selected_nominal_parent_kind(*language) {
                crate::resolution::SupertypeKindEvidence::Selected(
                    crate::resolution::NominalParentTargetKind::Incomplete,
                )
            } else {
                crate::resolution::SupertypeKindEvidence::ProducerClassified
            };
            let tier = match classify_supertype_kind(*stored, evidence) {
                SupertypeClassification::Classified(kind) => {
                    kind.map_or(1, ClassifiedSupertypeKind::nominal_order_tier)
                }
                SupertypeClassification::Open(_) => 1,
            };
            (tier, *ordinal, *reference)
        });
        let mut parents = Vec::new();
        let mut requires_kind = false;
        for (language, kind, parent_ordinal, reference, supertype_slot, applied_arguments) in rows {
            requires_kind |= self.typed.requires_selected_nominal_parent_kind(language)
                || kind == Some(ResolutionSupertypeKind::AuthoredNominalParent);
            if matches!(
                classify_supertype_kind(
                    kind,
                    crate::resolution::SupertypeKindEvidence::ProducerClassified
                ),
                SupertypeClassification::Classified(Some(
                    ClassifiedSupertypeKind::SelfType | ClassifiedSupertypeKind::LookupOnlyRoot
                ))
            ) {
                continue;
            }
            if self.cancellation.is_cancelled() {
                completion =
                    completion.combine(&interrupted_read_completion(self.session, reference));
                break;
            }
            let binding = self.resolve_reference(reference, kind, Some(supertype_slot))?;
            let mut binding = self.expand_alias_parents(binding)?;
            let Some(evidence) = self.typed.supertype_kind_evidence(
                language,
                kind,
                &binding.targets,
                &binding.completion,
                self.cancellation,
            )?
            else {
                completion = completion
                    .combine(&binding.completion)
                    .combine(&interrupted_read_completion(self.session, reference));
                break;
            };
            let kind = match classify_supertype_kind(kind, evidence) {
                SupertypeClassification::Classified(kind) => kind,
                SupertypeClassification::Open(reason) => {
                    binding.targets.clear();
                    binding.completion =
                        binding
                            .completion
                            .combine(&ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(
                                    reason.semantic(self.identities),
                                ),
                            ]));
                    None
                }
            };
            // Fold the competing-route obligation into parent completeness
            // only now: kind classification above reads the binding's own
            // completion, and an open parent keeps its targets as evidence.
            let completion = if binding.obligations_outstanding {
                binding
                    .completion
                    .combine(&ResolutionCompletion::incomplete(
                        binding
                            .obligation_reasons
                            .iter()
                            .map(|reason| ResolutionIncompleteReason::UnsupportedSemantic(*reason))
                            .collect::<Vec<_>>(),
                    ))
            } else {
                binding.completion
            };
            parents.push(DirectSupertype {
                kind,
                parent_ordinal,
                reference,
                applied_arguments,
                targets: binding.targets,
                completion,
            });
        }
        if requires_kind {
            let classes = parents
                .iter()
                .filter(|parent| parent.kind == Some(ClassifiedSupertypeKind::Superclass))
                .collect::<Vec<_>>();
            if classes.len() > 1 || classes.iter().any(|parent| parent.parent_ordinal != 0) {
                let reason = crate::resolution::SupertypeKindOpenReason::InvalidParentList
                    .semantic(self.identities);
                let open = ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(reason),
                ]);
                completion = completion.combine(&open);
                for parent in &mut parents {
                    parent.kind = None;
                    parent.targets.clear();
                    parent.completion = parent.completion.combine(&open);
                }
            }
        }
        parents.sort_by_key(|parent| {
            (
                parent
                    .kind
                    .map_or(1, ClassifiedSupertypeKind::nominal_order_tier),
                parent.parent_ordinal,
                parent.reference,
            )
        });
        Ok(DirectSupertypeAnswer {
            parents,
            completion,
        })
    }
}

/// One semantic site a selected locator names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedSemanticSite {
    semantic: SemanticId,
    node: BindingNodeId,
    namespace: ResolutionNamespace,
}

impl SelectedSemanticSite {
    #[doc(hidden)]
    pub const fn new(
        semantic: SemanticId,
        node: BindingNodeId,
        namespace: ResolutionNamespace,
    ) -> Self {
        Self {
            semantic,
            node,
            namespace,
        }
    }

    #[doc(hidden)]
    pub const fn semantic(self) -> SemanticId {
        self.semantic
    }

    #[doc(hidden)]
    pub const fn node(self) -> BindingNodeId {
        self.node
    }

    #[doc(hidden)]
    pub const fn namespace(self) -> ResolutionNamespace {
        self.namespace
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedSemanticLookupOutcome {
    Found(Vec<SelectedSemanticSite>),
    Missing,
    Cancelled,
}

/// Hydrated candidate round, owned only by its hierarchy request.
#[doc(hidden)]
pub struct JvmHierarchyCandidateRows {
    pub parents: Vec<LoweredSupertypeProperty>,
    pub aliases: Vec<(SemanticId, SemanticId)>,
}

/// One file's JVM import context: the composed context set plus the gaps and
/// static imports it left open.
#[derive(Clone)]
#[doc(hidden)]
pub enum JvmImportContext {
    Ready {
        context: Box<SelectedResolutionContextSet>,
        external_static_imports: Vec<JavaExternalStaticImportBoundary>,
        inventory_reason: Option<SemanticId>,
        open_jvm_alias_imports: Vec<String>,
        scoped_gaps: Vec<JvmImportContextGap>,
    },
    Unavailable,
    Cancelled,
}

impl JvmImportContext {
    pub fn with_open_inventory_gap(self) -> Self {
        match self {
            Self::Ready {
                context,
                external_static_imports,
                inventory_reason,
                open_jvm_alias_imports,
                scoped_gaps,
            } => Self::Ready {
                context: Box::new((*context).with_additional_context_owned_inventory_reason(
                    inventory_reason.expect("Java import context has its open inventory reason"),
                )),
                external_static_imports,
                inventory_reason,
                open_jvm_alias_imports,
                scoped_gaps,
            },
            Self::Unavailable => Self::Unavailable,
            Self::Cancelled => Self::Cancelled,
        }
    }
}

#[doc(hidden)]
pub type JavaImportContext = JvmImportContext;

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct JavaExternalStaticImportBoundary {
    pub member: String,
    pub owner: String,
}

/// Identity of one file's base JVM import context, for reuse by later point
/// operations of the same request. The routing digest and scope cover every
/// selected row the base build reads; the provider list (artifact content
/// digests and model shard hashes) covers external declarations; the active
/// model set covers model authority. Root compilation also reads whether a
/// native rejection trace is active (it then attaches import routes for
/// rejection coverage), so a context built without the trace never serves an
/// operation that has one, or the reverse. The staged epoch is not a field:
/// only an operation at (0, 0) publishes or restores.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct JvmImportContextSnapshotKey {
    pub language: Language,
    pub path: String,
    pub scope: [u8; 32],
    pub routing: [u8; 32],
    pub providers: Vec<String>,
    pub model_set: Option<String>,
    pub native_rejection_trace: bool,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for JvmImportContextSnapshotKey {
    fn retained_bytes(&self) -> usize {
        JvmImportContextSnapshotKey::retained_bytes(self)
    }
}

impl JvmImportContextSnapshotKey {
    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + self.path.capacity()
            + self.providers.capacity() * std::mem::size_of::<String>()
            + self.providers.iter().map(String::capacity).sum::<usize>()
            + self.model_set.as_ref().map_or(0, String::capacity)
    }
}

/// Why an operation neither published nor restored a base context snapshot.
/// Every refusal leaves the operation unchanged and costs a cold build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum JvmImportContextSnapshotRefusal {
    /// The operation is past staged epoch (0, 0) or already holds context
    /// identities or JVM context state.
    UsedOperation,
    /// The operation has already minted shared names or admitted aliases.
    MintedNames,
    /// The store interned a shared name after the snapshot was published.
    StoreInternedSincePublish,
    /// The cold build was not Ready.
    NotReady,
    /// The operation reads frozen or bottom inherited member-type knowledge,
    /// or a JVM decision consumed a walk result. The snapshot key does not
    /// name that evidence.
    InheritedTierKnowledge,
}

/// The operation state a store retains for a published base context. Only the
/// store that built it can restore it, so the state is opaque here: it is
/// immutable once published, shared across the request's point threads, and
/// reports the heap it holds for the request memo's budget.
#[doc(hidden)]
pub trait JvmImportContextSnapshotState: Any + Send + Sync {
    fn retained_bytes(&self) -> usize;

    fn as_any(&self) -> &dyn Any;

    /// Digest of the first shared name the cold build minted, if any.
    #[doc(hidden)]
    fn first_minted_digest(&self) -> Option<[u8; 32]>;
}

/// One file's base JVM import context as a cold build left its operation.
/// Restoring it into a fresh operation of the same request reproduces that
/// state. Immutable once published; every restore copies it.
#[doc(hidden)]
pub struct JvmImportContextSnapshot {
    state: Box<dyn JvmImportContextSnapshotState>,
}

impl JvmImportContextSnapshot {
    #[doc(hidden)]
    pub fn new(state: Box<dyn JvmImportContextSnapshotState>) -> Self {
        Self { state }
    }

    #[doc(hidden)]
    pub fn state(&self) -> &dyn JvmImportContextSnapshotState {
        &*self.state
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        self.state.retained_bytes()
    }

    #[doc(hidden)]
    pub fn first_minted_digest(&self) -> Option<[u8; 32]> {
        self.state.first_minted_digest()
    }
}

/// JVM questions of one selected operation.
///
/// Object-safety rewrites of the concrete inherent API:
///
/// * `with_jvm_forward_operation` is
///   [`JvmSelectedOperation::with_jvm_forward_operation_callback`]; the
///   hierarchy query is built over it by
///   [`JvmSelectedOperationExt::with_jvm_hierarchy_query_receipts`], so the
///   receipt generic never reaches the vtable.
/// * `profile_jvm_import_context_snapshot` takes `&dyn Debug`.
#[doc(hidden)]
pub trait JvmSelectedOperation<'input>: GraphStageOperation<'input> {
    fn compilation_global_using_digest(
        &self,
        label: &str,
    ) -> Result<Option<brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest>>;

    fn jvm_import_context(
        &self,
        source_language: Language,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<JvmImportContext>;

    fn jvm_import_context_for_name(
        &self,
        source_language: Language,
        caller_path: &str,
        lookup: &str,
        cancellation: &CancellationToken,
    ) -> Result<JvmImportContext>;

    /// Compose Java type and static source imports for one file.
    fn java_import_context(
        &self,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<JvmImportContext> {
        self.jvm_import_context(Language::Java, caller_path, cancellation)
    }

    /// The reuse key for this operation's base import context of one file.
    fn jvm_import_context_snapshot_key(
        &self,
        source_language: Language,
        caller_path: &str,
    ) -> Result<
        std::result::Result<JvmImportContextSnapshotKey, super::services::ExternalInventoryStop>,
    >;

    /// Build a file's base import context cold. When this operation started
    /// fresh and the build is Ready, also capture it for later operations.
    #[allow(clippy::type_complexity)]
    fn jvm_import_context_with_snapshot(
        &self,
        source_language: Language,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<(
        JvmImportContext,
        std::result::Result<JvmImportContextSnapshot, JvmImportContextSnapshotRefusal>,
    )>;

    /// Install a published base context into this fresh operation, or report
    /// why not. A refusal leaves the operation unchanged.
    #[allow(clippy::type_complexity)]
    fn restore_jvm_import_context_snapshot(
        &self,
        snapshot: &JvmImportContextSnapshot,
    ) -> Result<std::result::Result<JvmImportContext, JvmImportContextSnapshotRefusal>>;

    fn profile_jvm_import_context_snapshot(&self, outcome: &dyn std::fmt::Debug);

    /// Run `run` once on the shared forward operation of one caller file.
    fn with_jvm_forward_operation_callback(
        &self,
        context: JvmForwardOperationContext<'_>,
        run: &mut dyn FnMut(&mut dyn JvmForwardReadApi) -> Result<()>,
    ) -> Result<()>;

    /// Map hydrated source definitions, whose identities already carry their
    /// mount and local-key coordinates, to their source units.
    fn project_hydrated_source_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedNativeDefinitions>;

    /// Reverse membership selects every selected mount with relation-43
    /// membership, including dependents outside the forward dependency scope.
    /// Callers supply all queued shared type names for one language together.
    fn jvm_supertype_candidate_mounts(
        &self,
        names: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<Vec<SelectedResolutionMountOrdinal>>>;

    /// Hydrate one nominated round using structured terminal identities and
    /// blob-local named import selectors.
    fn jvm_candidate_hierarchy_rows(
        &self,
        mounts: &[SelectedResolutionMountOrdinal],
        producer_language: Language,
        names: &[String],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<JvmHierarchyCandidateRows>>;

    /// The semantic sites a declaration or reference locator names.
    fn lookup_semantic_sites(
        &self,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedSemanticLookupOutcome>;

    /// True when reverse discovery cannot cover the whole selection: a
    /// persisted mount is outside the selected languages' unmasked coverage or
    /// a transient replacement is unindexed.
    fn jvm_descendant_index_incomplete(&self) -> Result<bool>;
}

/// Generic wrappers over [`JvmSelectedOperation`].
#[doc(hidden)]
pub trait JvmSelectedOperationExt<'input>: JvmSelectedOperation<'input> {
    /// Open once around the entire hierarchy or member-family walk. Each call
    /// on the borrowed query reuses the operation and its demand provider.
    fn with_jvm_hierarchy_query<T>(
        &self,
        context: JvmForwardOperationContext<'_>,
        run: impl FnOnce(&mut JvmHierarchyQuery<'_, '_>) -> Result<T>,
    ) -> Result<T> {
        self.with_jvm_hierarchy_query_receipts(context, &mut (), run)
    }

    /// Retain and replay the caller's receipt with each once-per-query binding.
    fn with_jvm_hierarchy_query_receipts<R: JvmHierarchyReadReceipts, T>(
        &self,
        context: JvmForwardOperationContext<'_>,
        receipts: &mut R,
        run: impl FnOnce(&mut JvmHierarchyQuery<'_, '_, R>) -> Result<T>,
    ) -> Result<T> {
        let lexical = self.lexical_source();
        let typed = self.typed_source();
        let lexical = SeamProfiled::observing(&*lexical);
        let typed = SeamProfiled::observing(&*typed);
        let identities = self.context_identities();
        let intrinsic_parent =
            |reference: SemanticId,
             kind|
             -> Result<Option<(crate::resolution::ExternalOwnerIdentity, SemanticId)>> {
                if kind != Some(ResolutionSupertypeKind::ImplicitSuperclass) {
                    return Ok(None);
                }
                let Some(provenance) = self
                    .semantic_provenances(&[reference], context.cancellation)?
                    .map(|mut provenances| {
                        assert_eq!(provenances.len(), 1);
                        provenances.remove(0)
                    })
                else {
                    return Ok(None);
                };
                let mount = match provenance {
                    SelectedSemanticProvenance::FragmentLocal(local) => local.mount(),
                    SelectedSemanticProvenance::Stage(stage) => stage.mount(),
                    SelectedSemanticProvenance::Shared(_) => {
                        return Err(StoreError::corrupt(
                            "an implicit source parent has shared provenance",
                        ));
                    }
                };
                let language = self
                    .mount_table()
                    .mount_by_ordinal(mount.ordinal())?
                    .semantic_language();
                Ok(jvm_intrinsic_parent(language, kind).map(|owner| {
                    let identity = identities
                        .external_owner_semantic(&owner, &*self.inventory().shared_names());
                    (owner, identity)
                }))
            };
        let mut run = Some(run);
        let mut answer = None;
        self.with_jvm_forward_operation_callback(
            JvmForwardOperationContext {
                storage_language: context.storage_language,
                blueprint: context.blueprint,
                caller_path: context.caller_path,
                import_gaps: context.import_gaps,
                lexical: &lexical,
                typed: &typed,
                cancellation: context.cancellation,
                session: context.session,
            },
            &mut |forward| {
                let run = run.take().expect("the forward operation runs once");
                answer = Some(run(&mut JvmHierarchyQuery {
                    forward,
                    source: &lexical,
                    typed: &typed,
                    identities,
                    cancellation: context.cancellation,
                    receipts: &mut *receipts,
                    references: HashMap::default(),
                    alias_steps: HashMap::default(),
                    session: context.session,
                    #[cfg(any(test, feature = "test-support"))]
                    resolved_references: std::cell::Cell::new(0),
                    intrinsic_parent: &intrinsic_parent,
                }));
                Ok(())
            },
        )?;
        answer.expect("the forward operation ran")
    }

    /// Intrinsic roots require a whole-workspace declaration expansion rather
    /// than relation-43 names (implicit parents intentionally have no row).
    /// Refuse that expansion before hydrating candidate blobs: the candidate
    /// set is the whole workspace, so no particular subset is promised. This
    /// deterministic refusal spends no budget and must not stop the session
    /// shared with later descendant queries in the same walk.
    fn jvm_intrinsic_descendant_cut(&self) -> JvmDescendantWalk {
        JvmDescendantWalk {
            answer: JvmDirectDescendantAnswer {
                edges: Vec::new(),
                ambiguous: Vec::new(),
                open: Vec::new(),
                completion: ResolutionCompletion::Complete,
                open_reasons: vec![HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated,
                )],
            },
            definitions: SelectedNativeDefinitions::Ready(Vec::new()),
            rounds: 0,
        }
    }

    /// Discover reverse candidates in language-local rounds. Aliases publish
    /// their own spelling only after their structured RHS binding includes the
    /// requested target. Every round batches membership, hydration and mapping.
    fn jvm_descendant_walk<R: JvmHierarchyReadReceipts>(
        &self,
        query: &mut JvmHierarchyQuery<'_, '_, R>,
        target: (SemanticId, &str),
        language: Language,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        admits: &mut dyn FnMut(
            &brokk_bifrost_core::analyzer::model::CodeUnit,
        ) -> std::result::Result<
            bool,
            brokk_bifrost_core::analyzer::capabilities::SourceExclusionUnavailable,
        >,
    ) -> Result<JvmDescendantWalk> {
        let (target, target_name) = target;
        use crate::resolution::ResolutionLookupSemanticRecipe;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        let shared_names = self.inventory().shared_names();
        let mut queued = vec![target_name.to_owned()];
        let mut visited_names = std::collections::HashSet::new();
        let mut visited_aliases = std::collections::HashSet::new();
        let mut pending_aliases = HashMap::default();
        let mut all_parents = Vec::new();
        let mut visited_parents = std::collections::HashSet::new();
        let mut equivalents = HashMap::default();
        equivalents.insert(target, true);
        let mut mapped = Vec::new();
        let mut answer = JvmDirectDescendantAnswer {
            edges: Vec::new(),
            ambiguous: Vec::new(),
            open: Vec::new(),
            completion: ResolutionCompletion::Complete,
            open_reasons: Vec::new(),
        };
        // Reverse discovery selects all persisted Java/Kotlin/Scala mounts of
        // the current selected snapshots, including forward dependents. Masked
        // mounts without indexed replacements are outside that coverage.
        if self.jvm_descendant_index_incomplete()? {
            answer
                .open_reasons
                .push(HierarchyOpenReason::DescendantIndexUnavailable);
        }
        let mut rounds = 0;
        while !queued.is_empty() {
            let names = std::mem::take(&mut queued)
                .into_iter()
                .filter(|name| visited_names.insert(name.clone()))
                .map(|name| {
                    ResolutionLookupSemanticRecipe::new(language, ResolutionNamespace::Type, &name)
                        .semantic(&*shared_names)
                })
                .collect::<Vec<_>>();
            if names.is_empty() {
                break;
            }
            rounds += 1;
            if !session.scope_step() {
                answer.open_reasons.push(HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated,
                ));
                break;
            }
            let Some(mounts) =
                self.jvm_supertype_candidate_mounts(&names, cancellation, session)?
            else {
                answer.open_reasons.push(
                    if cancellation.is_cancelled() || !session.observe_cancellation() {
                        HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
                    } else {
                        HierarchyOpenReason::DescendantIndexUnavailable
                    },
                );
                answer.completion = answer
                    .completion
                    .combine(&interrupted_read_completion(session, target));
                break;
            };
            let Some(mut candidates) = self.jvm_candidate_hierarchy_rows(
                &mounts,
                language,
                &visited_names.iter().cloned().collect::<Vec<_>>(),
                cancellation,
                session,
            )?
            else {
                answer.open_reasons.push(HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated,
                ));
                answer.completion = answer
                    .completion
                    .combine(&interrupted_read_completion(session, target));
                break;
            };
            candidates
                .parents
                .retain(|parent| visited_parents.insert((parent.definition(), parent.reference())));
            candidates
                .aliases
                .retain(|(alias, reference)| pending_aliases.insert(*alias, *reference).is_none());
            let mut definitions = candidates
                .parents
                .iter()
                .map(|parent| parent.definition())
                .chain(candidates.aliases.iter().map(|(alias, _)| *alias))
                .collect::<Vec<_>>();
            definitions.sort_unstable();
            definitions.dedup();
            let projected =
                self.project_hydrated_source_definition_units(&definitions, cancellation, session)?;
            let SelectedNativeDefinitions::Ready(units) = projected else {
                return Ok(JvmDescendantWalk {
                    answer,
                    definitions: projected,
                    rounds,
                });
            };
            // Scope selects descendant owners, not names visible to them:
            // aliases in excluded files can still resolve admitted children.
            // Membership and projection are batched before this filter, but
            // excluded owners never spend reference-resolution work.
            let owner_ids = candidates
                .parents
                .iter()
                .map(|parent| parent.definition())
                .collect::<HashSet<_>>();
            let mut projected_owners = HashSet::default();
            let mut admitted = HashSet::default();
            for (id, definition) in &units {
                if !owner_ids.contains(id) {
                    continue;
                }
                projected_owners.insert(*id);
                if let SelectedNativeDefinition::Unit(unit) = definition {
                    match admits(unit) {
                        Ok(true) => {
                            admitted.insert(*id);
                        }
                        Ok(false) => {}
                        Err(_) => answer
                            .open_reasons
                            .push(HierarchyOpenReason::DescendantIndexUnavailable),
                    }
                } else {
                    answer
                        .open_reasons
                        .push(HierarchyOpenReason::DescendantIndexUnavailable);
                }
            }
            candidates.parents.retain(|parent| {
                if !projected_owners.contains(&parent.definition()) {
                    answer
                        .open_reasons
                        .push(HierarchyOpenReason::DescendantIndexUnavailable);
                }
                admitted.contains(&parent.definition())
            });
            mapped.extend(units);
            all_parents.extend(candidates.parents);
            // Several aliases can share a blob, and their publication order
            // need not follow their RHS dependencies. Close the discovered
            // alias frontier iteratively before classifying its children.
            loop {
                let mut expanded = false;
                for (&alias, &reference) in &pending_aliases {
                    if visited_aliases.contains(&alias) {
                        continue;
                    }
                    let binding = query.resolve_reference(reference, None, None)?;
                    if binding.targets.is_empty()
                        || binding.completion != ResolutionCompletion::Complete
                        || binding.obligations_outstanding
                    {
                        answer.open.push(reference);
                    }
                    if binding
                        .targets
                        .iter()
                        .any(|target| equivalents.contains_key(target))
                    {
                        let definite = binding.targets.len() == 1
                            && binding.completion == ResolutionCompletion::Complete
                            && !binding.obligations_outstanding
                            && equivalents.get(&binding.targets[0]) == Some(&true);
                        equivalents.insert(alias, definite);
                        visited_aliases.insert(alias);
                        expanded = true;
                        if let Some((_, SelectedNativeDefinition::Unit(unit))) =
                            mapped.iter().find(|(id, _)| *id == alias)
                        {
                            queued.push(unit.identifier().to_owned());
                        } else {
                            answer.open.push(reference);
                        }
                    }
                }
                if !expanded {
                    break;
                }
            }
            for (&equivalent, &definite) in &equivalents {
                let raw = query.jvm_direct_descendant_answer(
                    equivalent,
                    &all_parents,
                    ResolutionCompletion::Complete,
                )?;
                if definite {
                    answer.edges.extend(raw.edges);
                } else {
                    answer.ambiguous.extend(raw.edges);
                }
                answer.ambiguous.extend(raw.ambiguous);
                answer.open.extend(raw.open);
                answer.completion = answer.completion.combine(&raw.completion);
            }
        }
        answer.edges.sort_unstable();
        answer.edges.dedup();
        answer.ambiguous.sort_unstable();
        answer.ambiguous.dedup();
        answer.open.sort_unstable();
        answer.open.dedup();
        mapped.sort_by_key(|(id, _)| *id);
        mapped.dedup_by_key(|(id, _)| *id);
        Ok(JvmDescendantWalk {
            answer,
            definitions: SelectedNativeDefinitions::Ready(mapped),
            rounds,
        })
    }
}

impl<'input, T: JvmSelectedOperation<'input> + ?Sized> JvmSelectedOperationExt<'input> for T {}

pub fn jdk_declaration_extraction_selected(
    models: &crate::active_models::ResolvedActiveSemanticModels,
) -> bool {
    models.shards().iter().any(|shard| {
        shard.manifest.ecosystem == "jdk"
            && shard.extraction().is_some_and(|extraction| {
                matches!(
                    extraction.kind,
                    brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionKind::JdkSourceZip
                        | brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionKind::JdkJmodSet
                )
            })
            && shard.descriptor.payload_kind
                == brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind::DeclarationFacts
    })
}

/// Selected reference reads used by the request-local JVM hierarchy query.
pub trait JvmForwardReadApi {
    fn resolve_reference_with_metrics(
        &mut self,
        reference: SemanticId,
        metrics: &mut ResolutionBatchMetrics,
    ) -> Result<crate::resolution::answer_dto::FactResolutionAnswer>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn competing_obligation_reason_is_request_pinned() {
        let identities = crate::resolution::SelectedContextIdentities::new();
        let obligation = crate::resolution::QueryObligation::new(
            brokk_bifrost_store_api::resolution::FrozenLabel::JvmPackageProviderUnacquired.label(),
            "a.x.Base",
            "unacquired",
        );
        let reason = competing_obligation_reason(&identities, &obligation);
        assert_eq!(
            identities.named_reason_determinism(reason),
            Some(
                crate::resolution::selected_context::ReasonDeterminism::RequestPinned {
                    inputs: "selected JVM package/provider inventory rows",
                }
            )
        );
        assert_eq!(
            identities.named_reason(reason).map(|(name, _)| name),
            Some("jvm-package-provider-unacquired")
        );
    }
}
