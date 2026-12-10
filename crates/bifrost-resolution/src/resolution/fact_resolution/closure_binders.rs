//! The contextual closure-parameter step (#12159, stage 2).
//!
//! A closure written as a call argument has unannotated identifier binders
//! whose types its context decides: when the call's callee is selected
//! uniquely and completely, and the formal at the closure's position is
//! bounded by the standard `Fn`, `FnMut` or `FnOnce` trait, the bound's
//! parameter types, with the callee's solved generics substituted, are the
//! binders' types. This module is the only reader of the closure-literal and
//! function-shape facts. Everything else keeps the binder's `InferredType`
//! gap: an ambiguous or incomplete callee, a formal with no function shape, a
//! head that does not resolve to the standard trait (a user trait named `Fn`),
//! a supertrait-implied or conflicting bound (no shape is published), an
//! arity mismatch, and any type that still names an unsolved generic.
//!
//! Nothing flows from the closure's return into the callee's generics here.
use super::*;
use crate::resolution::fact_source::{ClosureBinderContext, FormalFunctionShape};
use crate::resolution::language_hooks::{
    ContextualDeclaredType, ContextualFunctionTypeRead, ContextualFunctionTypeRequest,
    ContextualFunctionTypeSource, ContextualSelectedRead,
};

struct ClosureContextSource<'a, 'r, 's> {
    evaluation: &'a mut FactEvaluation<'r, 's>,
    answers: &'a AnswerMap,
}

macro_rules! selected_rows {
    ($source:expr, $read:expr) => {{
        if !$source.spend() {
            return Ok(ContextualSelectedRead::Cancelled);
        }
        let read = $read?;
        if matches!(&read, SessionFactRead::Exhausted { evidence, .. } if *evidence != ResolutionCompletion::Complete) {
            return Ok(ContextualSelectedRead::Unknown);
        }
        let Some(rows) = $source.evaluation.accept_session_read(read) else {
            return Ok(ContextualSelectedRead::Cancelled);
        };
        rows
    }};
}

impl ContextualFunctionTypeSource for ClosureContextSource<'_, '_, '_> {
    fn spend(&mut self) -> bool {
        if !self.evaluation.session.charge_scope_steps(1) || self.evaluation.poll_cancelled() {
            self.evaluation.cancellation_observed = true;
            false
        } else {
            true
        }
    }
    fn shapes(&mut self, owners: &[SemanticId]) -> StoreResult<Option<Vec<FormalFunctionShape>>> {
        let shapes = self
            .evaluation
            .session
            .typed_source
            .formal_function_shapes(owners, self.evaluation.cancellation)?;
        if self.evaluation.poll_cancelled() {
            Ok(None)
        } else {
            Ok(Some(shapes))
        }
    }
    fn trait_boundaries(
        &mut self,
        shape: &FormalFunctionShape,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        let Some(head) = self
            .evaluation
            .selected_type_head_reference(shape.trait_head)?
        else {
            return Ok(None);
        };
        let Some(head) = head else {
            return Ok(Some(Vec::new()));
        };
        let Some(answer) = self.evaluation.closure_context_answer(head, self.answers) else {
            return Ok(Some(Vec::new()));
        };
        let ResolutionCompletion::Incomplete(reasons) = answer.completion() else {
            return Ok(Some(Vec::new()));
        };
        let boundaries = reasons.iter().filter_map(|reason| match reason {
            ResolutionIncompleteReason::OpenBoundary { semantic, status: brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus::ExternalDeclaredUnindexed, .. } => Some(*semantic),
            _ => None,
        }).collect::<Vec<_>>();
        if !answer.targets().is_empty()
            || boundaries.is_empty()
            || boundaries.len() != reasons.iter().count()
        {
            return Ok(Some(Vec::new()));
        }
        Ok(Some(boundaries))
    }
    fn selected_type_head(
        &mut self,
        slot: SemanticId,
    ) -> StoreResult<ContextualSelectedRead<SemanticId>> {
        if !self.spend() {
            return Ok(ContextualSelectedRead::Cancelled);
        }
        let Some(reference) = self.evaluation.selected_type_head_reference(slot)? else {
            return Ok(ContextualSelectedRead::Cancelled);
        };
        let Some(reference) = reference else {
            return Ok(ContextualSelectedRead::Unknown);
        };
        self.selected_reference(reference)
    }
    fn selected_reference(
        &mut self,
        reference: SemanticId,
    ) -> StoreResult<ContextualSelectedRead<SemanticId>> {
        if !self.spend() {
            return Ok(ContextualSelectedRead::Cancelled);
        }
        let Some(answer) = self
            .evaluation
            .closure_context_answer(reference, self.answers)
        else {
            return Ok(ContextualSelectedRead::Unknown);
        };
        match (answer.targets(), answer.completion()) {
            ([target], ResolutionCompletion::Complete) => {
                Ok(ContextualSelectedRead::Complete(*target))
            }
            _ => Ok(ContextualSelectedRead::Unknown),
        }
    }
    fn declaration_facts(
        &mut self,
        definitions: &[SemanticId],
    ) -> StoreResult<
        ContextualSelectedRead<Vec<crate::resolution::fact_source::JavaInheritanceDeclaration>>,
    > {
        if !self.spend() {
            return Ok(ContextualSelectedRead::Cancelled);
        }
        match self.evaluation.session.java_declarations(definitions)? {
            Some(rows) => Ok(ContextualSelectedRead::Complete(rows)),
            None => Ok(ContextualSelectedRead::Cancelled),
        }
    }
    fn source_type_body(&mut self, owner: SemanticId) -> StoreResult<ContextualSelectedRead<bool>> {
        let rows = selected_rows!(
            self,
            self.evaluation
                .session
                .member_scopes_for_definitions(&[owner])
        );
        Ok(ContextualSelectedRead::Complete(rows.iter().any(|row| {
            let row = row.get(self.evaluation.session).row();
            row.definition() == owner && row.is_type_body() && row.source_scope_head().is_some()
        })))
    }
    fn generic_formals(
        &mut self,
        owner: SemanticId,
    ) -> StoreResult<ContextualSelectedRead<Vec<LoweredGenericFormal>>> {
        let rows = selected_rows!(
            self,
            self.evaluation.session.generic_formals_for_owners(&[owner])
        );
        Ok(ContextualSelectedRead::Complete(
            rows.iter()
                .map(|row| *row.get(self.evaluation.session).row())
                .collect(),
        ))
    }
    fn declared_arguments(
        &mut self,
        slot: SemanticId,
    ) -> StoreResult<ContextualSelectedRead<Vec<LoweredDeclaredTypeArgument>>> {
        let rows = selected_rows!(
            self,
            self.evaluation
                .session
                .declared_type_arguments_for_owners(&[slot])
        );
        Ok(ContextualSelectedRead::Complete(
            rows.iter()
                .map(|row| *row.get(self.evaluation.session).row())
                .collect(),
        ))
    }
    fn parent_edges(
        &mut self,
        owner: SemanticId,
    ) -> StoreResult<ContextualSelectedRead<Vec<LoweredSupertypeProperty>>> {
        let rows = selected_rows!(
            self,
            self.evaluation.session.supertypes_for_definitions(&[owner])
        );
        let edges = rows
            .iter()
            .map(|row| row.get(self.evaluation.session).row().clone())
            .collect::<Vec<_>>();
        let frontiers = edges
            .iter()
            .map(|edge| (owner, edge.frontier()))
            .collect::<HashSet<_>>();
        let references = edges
            .iter()
            .map(|edge| ((owner, edge.reference()), edge.frontier()))
            .collect::<HashMap<_, _>>();
        // Classify the open gap rows just as hierarchy preparation does;
        // accept_session_read retains aggregate evidence for the operation.
        let read = self
            .evaluation
            .session
            .property_gaps_for_definitions(&[owner])?;
        let Some(gaps) = self.evaluation.accept_session_read(read) else {
            return Ok(ContextualSelectedRead::Cancelled);
        };
        for gap in gaps {
            let gap = gap.get(self.evaluation.session);
            if gap.row().kind() == ResolutionGapKind::UnsupportedHierarchyTraversal
                && !frontiers.contains(&(
                    owner,
                    hierarchy_gap_edge_frontier(gap, &frontiers, &references),
                ))
            {
                return Ok(ContextualSelectedRead::Unknown);
            }
        }
        Ok(ContextualSelectedRead::Complete(edges))
    }
    fn members(
        &mut self,
        owner: SemanticId,
    ) -> StoreResult<ContextualSelectedRead<Vec<LoweredMemberOwnerProperty>>> {
        let rows = selected_rows!(
            self,
            self.evaluation.session.member_owners_for_owners(&[owner])
        );
        Ok(ContextualSelectedRead::Complete(
            rows.iter()
                .map(|row| row.get(self.evaluation.session).row().clone())
                .collect(),
        ))
    }
    fn signatures(
        &mut self,
        definition: SemanticId,
    ) -> StoreResult<ContextualSelectedRead<Vec<LoweredCallableSignatureProperty>>> {
        let rows = selected_rows!(
            self,
            self.evaluation
                .session
                .signatures_for_definitions(&[definition])
        );
        Ok(ContextualSelectedRead::Complete(
            rows.iter()
                .map(|row| row.get(self.evaluation.session).row().clone())
                .collect(),
        ))
    }
    fn declared_types(
        &mut self,
        slot: SemanticId,
    ) -> StoreResult<ContextualSelectedRead<Vec<ContextualDeclaredType>>> {
        let rows = selected_rows!(self, self.evaluation.session.transfers_to_targets(&[slot]));
        if rows
            .iter()
            .map(|row| row.get(self.evaluation.session).row())
            .any(|row| {
                row.kind() == ResolutionTypeTransferKind::DeclaredType
                    && row.rule().target_slot() == slot
                    && row.rule().completion() != &ResolutionCompletion::Complete
            })
        {
            return Ok(ContextualSelectedRead::Unknown);
        }
        Ok(ContextualSelectedRead::Complete(
            rows.iter()
                .map(|row| row.get(self.evaluation.session).row())
                .filter(|row| {
                    row.kind() == ResolutionTypeTransferKind::DeclaredType
                        && row.rule().target_slot() == slot
                })
                .map(|row| ContextualDeclaredType {
                    slot: row.source_slot(),
                    indirection: row.rule().indirection_delta(),
                    reference_indirection: row.rule().reference_indirection_delta(),
                })
                .collect(),
        ))
    }
    fn head_source(&mut self) -> &mut dyn brokk_bifrost_resolution_api::resolution::selected_type_reads::SelectedTypeHeadSource{
        self.evaluation.session
    }
    fn external_identities(
        &mut self,
        semantic: SemanticId,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        let Some(mut identities) = self
            .evaluation
            .session
            .rust_external_type_identities(semantic)?
        else {
            self.evaluation.cancellation_observed = true;
            return Ok(None);
        };
        if let Some((_, identity)) = self
            .evaluation
            .session
            .context_identities
            .as_ref()
            .and_then(|identities| identities.external_provider_type_identity(semantic))
        {
            identities.push(identity);
        }
        Ok(Some(identities))
    }
}

/// What the contextual signature decides for one binder.
pub(super) enum ClosureBinderFill {
    /// The binder keeps its gap.
    Unfilled,
    Filled {
        values: Vec<ResolutionSlotValue>,
        completion: ResolutionCompletion,
    },
}

impl FactEvaluation<'_, '_> {
    /// The answer for `reference`, demanding it when it is not yet known.
    fn closure_context_answer(
        &mut self,
        reference: SemanticId,
        answers: &AnswerMap,
    ) -> Option<SharedAnswer> {
        self.demand_reference(reference);
        if let Some(answer) = answers.get(&reference) {
            return Some(Arc::clone(answer));
        }
        self.query_obligations.node(QueryNode::Lexical(reference));
        self.lexical_answers.get(&reference).map(Arc::clone)
    }

    /// Whether a type names no generic argument of its own: a primitive, or a
    /// source declaration with no generic formal. Anything else may carry
    /// arguments that this step cannot substitute, so it stays gapped. `None`
    /// reports cancellation.
    fn closure_type_has_no_generics(&mut self, identity: SemanticId) -> StoreResult<Option<bool>> {
        let Some(descriptors) = self.session.intrinsic_type_descriptors(&[identity])? else {
            return Ok(None);
        };
        if descriptors
            .iter()
            .any(|descriptor| descriptor.kind() == IntrinsicTypeKind::Primitive)
        {
            return Ok(Some(true));
        }
        if identity.ordinal().is_none() {
            return Ok(Some(false));
        }
        // As in call-result instantiation, a generic parameter's declaration
        // is symbolic even when it declares no generic formals of its own.
        let Some(parameters) = self
            .session
            .typed_source
            .generic_parameter_declarations(&[identity], self.cancellation)?
        else {
            return Ok(None);
        };
        if !parameters.is_empty() {
            return Ok(Some(false));
        }
        let read = self.session.generic_formals_for_owners(&[identity])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(None);
        };
        Ok(Some(rows.is_empty()))
    }

    /// The type a contextual signature gives one closure binder, or the
    /// reason to keep its gap. The outer `None` reports cancellation.
    pub(super) fn contextual_closure_binder(
        &mut self,
        context: &ClosureBinderContext,
        projections: &HashMap<SemanticId, LoweredBindingProjection>,
        answers: &AnswerMap,
        previous_states: &StateMap,
    ) -> StoreResult<Option<ClosureBinderFill>> {
        use ClosureBinderFill::Unfilled;
        // The callee must be selected, uniquely and completely.
        let Some(callee) = self.closure_context_answer(context.callee_reference, answers) else {
            return Ok(Some(Unfilled));
        };
        let [target] = callee.targets() else {
            return Ok(Some(Unfilled));
        };
        let target = *target;
        if callee.completion() != &ResolutionCompletion::Complete {
            return Ok(Some(Unfilled));
        }

        // The formal the closure is passed for.
        let read = self
            .session
            .calls_for_references(&[context.callee_reference])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(None);
        };
        let [call] = rows.as_slice() else {
            return Ok(Some(Unfilled));
        };
        let obligation = call.get(self.session).row().clone();
        let Some(argument_index) = obligation
            .argument_slots()
            .iter()
            .position(|&slot| slot == context.argument)
        else {
            return Ok(Some(Unfilled));
        };
        let read = self.session.signatures_for_definitions(&[target])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(None);
        };
        let [signature] = rows.as_slice() else {
            return Ok(Some(Unfilled));
        };
        let signature = signature.get(self.session).row().clone();
        let call_applicability::MappingAssessment::Mapped { bindings, .. } =
            call_applicability_adapter(obligation.language())
                .map_arguments(&obligation, &signature)
        else {
            return Ok(Some(Unfilled));
        };
        let Some(parameter) = bindings
            .iter()
            .find(|binding| binding.argument_index == argument_index)
            .and_then(|binding| signature.parameters().get(binding.parameter_index))
            .filter(|parameter| !parameter.repeated())
        else {
            return Ok(Some(Unfilled));
        };
        let formal = parameter.slot();

        // The formal's type is written as a type parameter (`f: F`, whose
        // bound sits on the parameter's own identity slot) or as the bounded
        // type itself (`f: impl Fn(A)`).
        let read = self.session.generic_formals_for_owners(&[target])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(None);
        };
        let mut formals = rows
            .iter()
            .map(|row| *row.get(self.session).row())
            .collect::<Vec<_>>();
        formals.sort_unstable_by_key(|formal| formal.ordinal());
        let read = self.session.transfers_to_targets(&[formal])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(None);
        };
        let declared = rows
            .iter()
            .map(|row| row.get(self.session).row())
            .filter(|transfer| {
                transfer.kind() == ResolutionTypeTransferKind::DeclaredType
                    && transfer.rule().target_slot() == formal
            })
            .map(|transfer| {
                (
                    transfer.source_slot(),
                    transfer.rule().indirection_delta(),
                    transfer.rule().reference_indirection_delta(),
                )
            })
            .collect::<Vec<_>>();
        let [(written, 0, 0)] = declared[..] else {
            return Ok(Some(Unfilled));
        };
        let mut owners = vec![written];
        let Some(written_head) = self.selected_type_head_reference(written)? else {
            return Ok(None);
        };
        if let Some(head) = written_head
            && let Some(answer) = self.closure_context_answer(head, answers)
            && answer.completion() == &ResolutionCompletion::Complete
            && let [parameter] = answer.targets()
            && formals
                .iter()
                .any(|formal| formal.parameter() == *parameter)
        {
            let read = self
                .session
                .declaration_types_for_definitions(&[*parameter])?;
            let Some(rows) = self.accept_session_read(read) else {
                return Ok(None);
            };
            owners.extend(
                rows.iter()
                    .map(|row| row.get(self.session).row())
                    .filter(|property| property.role() == DeclarationTypeRole::Identity)
                    .map(|property| property.slot()),
            );
        }
        let Some(support) = crate::resolution::language_hooks::language_hooks_for_hook(
            obligation.language(),
            "contextual_function_type",
        ) else {
            return Ok(Some(Unfilled));
        };
        let request = ContextualFunctionTypeRequest {
            target,
            formal,
            written,
            owners: &owners,
        };
        let mut source = ClosureContextSource {
            evaluation: self,
            answers,
        };
        let parameters = match support.contextual_function_type(request, &mut source)? {
            ContextualFunctionTypeRead::Cancelled => return Ok(None),
            ContextualFunctionTypeRead::Unknown => return Ok(Some(Unfilled)),
            ContextualFunctionTypeRead::Shape(parameters) => parameters,
        };

        // Arity, then the written type at this binder's position.
        if parameters.len() != context.binder_count {
            return Ok(Some(Unfilled));
        }
        let Some(&written_type) = parameters.get(context.ordinal) else {
            return Ok(Some(Unfilled));
        };
        self.demand_slot(written_type.slot);
        let Some(written_state) = previous_states.get(&written_type.slot) else {
            return Ok(Some(Unfilled));
        };
        let read = self.session.transfers_to_targets(&[written_type.slot])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(None);
        };
        let conditional_sources = rows
            .iter()
            .map(|row| row.get(self.session).row())
            .filter(|transfer| {
                transfer.kind() == ResolutionTypeTransferKind::ConditionalPayload
                    && transfer.rule().target_slot() == written_type.slot
            })
            .map(|transfer| transfer.source_slot())
            .collect::<Vec<_>>();
        let head_slot = match conditional_sources.as_slice() {
            [] => written_type.slot,
            [source] => *source,
            _ => return Ok(Some(Unfilled)),
        };
        let arg_owners = if head_slot == written_type.slot {
            vec![head_slot]
        } else {
            vec![written_type.slot, head_slot]
        };
        let read = self
            .session
            .declared_type_arguments_for_owners(&arg_owners)?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(None);
        };
        if !rows.is_empty() {
            return Ok(Some(Unfilled));
        }
        let read = self.session.type_arguments_for_applications(&[head_slot])?;
        let Some(rows) = self.accept_session_read(read) else {
            return Ok(None);
        };
        if !rows.is_empty() {
            return Ok(Some(Unfilled));
        }
        let Some(written_head) = self.selected_type_head_reference(head_slot)? else {
            return Ok(None);
        };
        // A written type names a declaration through a reference. A primitive
        // is seeded directly and names none. A non-generic external unindexed
        // type carries only `ExternalDeclaredUnindexed` boundary evidence.
        let named = match written_head {
            Some(head) => {
                let Some(head_answer) = self.closure_context_answer(head, answers) else {
                    return Ok(Some(Unfilled));
                };
                if head_answer.targets().is_empty()
                    && let Some(head_boundaries) =
                        external_declared_unindexed_boundaries(head_answer.completion())
                {
                    if external_declared_unindexed_boundaries(written_state.completion()).is_none()
                    {
                        return Ok(Some(Unfilled));
                    }
                    let mut allowed_identities = HashSet::default();
                    for semantic in head_boundaries {
                        let mut source = ClosureContextSource {
                            evaluation: self,
                            answers,
                        };
                        let Some(identities) =
                            support.contextual_external_identities(semantic, &mut source)?
                        else {
                            return Ok(None);
                        };
                        let Some(identities) = identities else {
                            return Ok(Some(Unfilled));
                        };
                        allowed_identities.extend(identities);
                    }
                    let rule = call_result_instantiation_rule(
                        context.binder,
                        i64::from(written_type.indirection),
                        i64::from(written_type.reference_indirection),
                    );
                    let mut values = Vec::with_capacity(written_state.possible_values().len());
                    for value in written_state.possible_values() {
                        if !allowed_identities.contains(&value.ty().identity()) {
                            return Ok(Some(Unfilled));
                        }
                        match rule.apply(*value) {
                            TypeTransferApplication::Value(transformed) => values.push(transformed),
                            TypeTransferApplication::NoValue
                            | TypeTransferApplication::IndirectionOutOfRange => {
                                return Ok(Some(Unfilled));
                            }
                        }
                    }
                    return Ok(Some(ClosureBinderFill::Filled {
                        values,
                        completion: written_state.completion().clone(),
                    }));
                }
                let ([named], ResolutionCompletion::Complete) =
                    (head_answer.targets(), head_answer.completion())
                else {
                    return Ok(Some(Unfilled));
                };
                Some(*named)
            }
            None => None,
        };

        // A written type that is one of the callee's own generics takes the
        // type the call decides for it; any other must be exactly its own.
        let own_formal = named.and_then(|named| {
            formals
                .iter()
                .position(|formal| formal.parameter() == named)
        });
        let value = if let Some(position) = own_formal {
            let (actual, pattern) = if obligation.type_argument_slots().is_empty() {
                let Some(actuals) = self.infer_generic_actuals_from_values(
                    &obligation,
                    &signature,
                    &formals,
                    projections,
                    answers,
                    previous_states,
                )?
                else {
                    return Ok(None);
                };
                let Some(actual) = actuals.get(position).copied().flatten() else {
                    return Ok(Some(Unfilled));
                };
                (Some(actual.0), Some(actual.1))
            } else {
                (
                    usize::try_from(formals[position].ordinal())
                        .ok()
                        .and_then(|ordinal| obligation.type_argument_slots().get(ordinal).copied()),
                    None,
                )
            };
            let Some(actual) = actual else {
                return Ok(Some(Unfilled));
            };
            self.demand_slot(actual);
            let Some(state) = previous_states.get(&actual) else {
                return Ok(Some(Unfilled));
            };
            let Some(value) = exact_singleton_value(state) else {
                return Ok(Some(Unfilled));
            };
            // Use the same signed layer transfer as call-result instantiation.
            // Underflow or an unrepresentable pointer/reference shape is incomplete.
            if let Some(pattern) = pattern {
                match call_result_instantiation_rule(
                    context.binder,
                    -i64::from(pattern.indirection()),
                    -i64::from(pattern.reference_indirection()),
                )
                .apply_with_unwrap(value, UnwrapAdjustment::Peel(pattern.unwrap_indirection()))
                {
                    TypeTransferApplication::Value(value) => value,
                    TypeTransferApplication::NoValue
                    | TypeTransferApplication::IndirectionOutOfRange => return Ok(Some(Unfilled)),
                }
            } else {
                value
            }
        } else {
            let Some(value) = exact_singleton_value(written_state) else {
                return Ok(Some(Unfilled));
            };
            if named.is_some_and(|named| value.ty().identity() != named) {
                return Ok(Some(Unfilled));
            }
            value
        };
        match self.closure_type_has_no_generics(value.ty().identity())? {
            None => return Ok(None),
            Some(false) => return Ok(Some(Unfilled)),
            Some(true) => {}
        }
        let rule = call_result_instantiation_rule(
            context.binder,
            i64::from(written_type.indirection),
            i64::from(written_type.reference_indirection),
        );
        Ok(Some(match rule.apply(value) {
            TypeTransferApplication::Value(value) => ClosureBinderFill::Filled {
                values: vec![value],
                completion: ResolutionCompletion::Complete,
            },
            TypeTransferApplication::NoValue | TypeTransferApplication::IndirectionOutOfRange => {
                Unfilled
            }
        }))
    }
}

/// The one exact value of a complete state.
fn exact_singleton_value(state: &TypedFrontierState) -> Option<ResolutionSlotValue> {
    if state.completion() != &ResolutionCompletion::Complete {
        return None;
    }
    match state.possible_values() {
        [value] => Some(*value),
        _ => None,
    }
}

/// The boundary identities when `completion` is non-empty `Incomplete` and
/// every reason is an `ExternalDeclaredUnindexed` open boundary.
fn external_declared_unindexed_boundaries(
    completion: &ResolutionCompletion,
) -> Option<Vec<SemanticId>> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return None;
    };
    let mut boundaries = Vec::new();
    for reason in reasons.iter() {
        match reason {
            ResolutionIncompleteReason::OpenBoundary {
                semantic,
                status: brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus::ExternalDeclaredUnindexed,
                ..
            } => boundaries.push(*semantic),
            _ => return None,
        }
    }
    (!boundaries.is_empty()).then_some(boundaries)
}
