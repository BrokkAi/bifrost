//! Query-local model reads. The overlay owns composition; Python owns meaning.
use super::demand_closure::SelectedMemberTarget;
use super::*;
use crate::analyzer::resolution::{ResolutionSlotValue, ResolutionTypeRef};
use crate::analyzer::semantic_model::{
    ModelOwnerAnswer, ModelOwnerDeclarations, ModelProvider, ModelSymbolRef, ModelTypeOwnerAnswer,
    SemanticModelSymbol, SemanticModelSymbolKind, TypeRef,
};

pub(in crate::analyzer::store) fn symbol_ref(symbol: &SemanticModelSymbol) -> ModelSymbolRef {
    ModelSymbolRef {
        symbol_id: symbol.id.clone(),
        provider: ModelProvider::from(&symbol.provenance),
    }
}
pub(in crate::analyzer::store) fn hash_model_symbol(
    hash: &mut CanonicalHasher,
    model: &ModelSymbolRef,
) {
    hash.field("pack_id", model.provider.pack_id.as_bytes());
    hash.field("pack_version", model.provider.pack_version.as_bytes());
    hash.field("pack_digest", model.provider.pack_digest.as_bytes());
    hash.field("symbol", model.symbol_id.as_bytes());
}
pub(in crate::analyzer::store) fn declaration(
    authority: &dyn SelectedModelAuthority,
    active: &super::super::active_models::ResolvedActiveSemanticModels,
    symbol: &ModelSymbolRef,
    cancellation: &CancellationToken,
) -> Result<Option<ModelOwnerDeclarations>> {
    let answer = authority.model_member_declarations(
        symbol,
        &active.model_provider_selection(),
        cancellation,
    );
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    match answer.map_err(|error| StoreError::new(format!("model declarations: {error:?}")))? {
        Some(ModelOwnerAnswer::Declared(declaration)) => Ok(Some(declaration)),
        Some(ModelOwnerAnswer::UnresolvedForward { .. } | ModelOwnerAnswer::Conflict(_)) | None => {
            Ok(None)
        }
    }
}
pub(in crate::analyzer::store) fn type_owner(
    authority: &dyn SelectedModelAuthority,
    active: &super::super::active_models::ResolvedActiveSemanticModels,
    ty: &TypeRef,
    cancellation: &CancellationToken,
) -> Result<Option<SemanticModelSymbol>> {
    let answer = authority.model_type_owner(
        "python",
        ty,
        &active.model_provider_selection(),
        cancellation,
    );
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(
        match answer.map_err(|error| StoreError::new(format!("model type owner: {error:?}")))? {
            ModelTypeOwnerAnswer::Unique { declaration, .. }
                if declaration.kind == SemanticModelSymbolKind::Class =>
            {
                Some(declaration)
            }
            _ => None,
        },
    )
}
/// The class a hierarchy edge names. Two selected providers that declare the
/// same class (same symbol id and qualified name) make `model_type_owner`
/// answer Ambiguous, because their member rows differ. Ancestry does not: the
/// bases are adjudicated across all providers by the runtime-base authority,
/// so the class is one owner and the first provider (by pack digest) names it.
/// Declarations that disagree on id, name or kind stay unresolved.
pub(in crate::analyzer::store) fn agreed_class_owner(
    authority: &dyn SelectedModelAuthority,
    active: &super::super::active_models::ResolvedActiveSemanticModels,
    ty: &TypeRef,
    cancellation: &CancellationToken,
) -> Result<Option<SemanticModelSymbol>> {
    let answer = authority.model_type_owner(
        "python",
        ty,
        &active.model_provider_selection(),
        cancellation,
    );
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    match answer.map_err(|error| StoreError::new(format!("model type owner: {error:?}")))? {
        ModelTypeOwnerAnswer::Unique { declaration, .. }
            if declaration.kind == SemanticModelSymbolKind::Class =>
        {
            Ok(Some(declaration))
        }
        ModelTypeOwnerAnswer::Ambiguous(mut refs) => {
            refs.sort_by(|a, b| {
                (
                    &a.provider.pack_digest,
                    &a.provider.pack_id,
                    &a.provider.pack_version,
                )
                    .cmp(&(
                        &b.provider.pack_digest,
                        &b.provider.pack_id,
                        &b.provider.pack_version,
                    ))
            });
            let mut chosen: Option<SemanticModelSymbol> = None;
            for reference in &refs {
                let Some(owner) = declaration(authority, active, reference, cancellation)? else {
                    return Ok(None);
                };
                let owner = owner.declaration;
                if owner.kind != SemanticModelSymbolKind::Class
                    || owner.composed_identity().ambiguous
                {
                    return Ok(None);
                }
                match &chosen {
                    None => chosen = Some(owner),
                    Some(first)
                        if first.id == owner.id && first.qualified_name == owner.qualified_name => {
                    }
                    Some(_) => return Ok(None),
                }
            }
            Ok(chosen)
        }
        _ => Ok(None),
    }
}
impl super::SelectedResolutionOperation<'_, '_> {
    /// Return only an exact, complete class owner in this operation's selected
    /// model authority. An overlay spelling alone cannot establish ownership.
    pub fn python_exact_model_type_owner(
        &self,
        fqn: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticModelSymbol>> {
        let Some(analyzer) = self.ready.analyzer else {
            return Ok(None);
        };
        let (Some(authority), Some(active)) =
            (analyzer.model_authority(), analyzer.active_models())
        else {
            return Ok(None);
        };
        let ty = TypeRef::Named {
            name: fqn.to_owned(),
            arguments: Vec::new(),
            nullable: false,
        };
        let owner = type_owner(&*authority, &active, &ty, cancellation)?;
        Ok(owner.filter(|owner| {
            owner.qualified_name == fqn
                && !owner.composed_identity().ambiguous
                && owner.provenance.completeness
                    == crate::analyzer::semantic_model::SemanticModelCompleteness::Complete
        }))
    }
}
impl super::SelectedResolutionOperation<'_, '_> {
    /// The exact, complete class owner behind a selected value-type identity.
    /// Only an identity that this operation admitted as a model member has one;
    /// a workspace class that happens to share the owner's spelling does not.
    pub fn python_model_value_owner(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticModelSymbol>> {
        let Some(symbol) = self
            .ready
            .context_identities
            .model_member_identity(identity)
        else {
            return Ok(None);
        };
        let Some(analyzer) = self.ready.analyzer else {
            return Ok(None);
        };
        let (Some(authority), Some(active)) =
            (analyzer.model_authority(), analyzer.active_models())
        else {
            return Ok(None);
        };
        Ok(declaration(&*authority, &active, &symbol, cancellation)?
            .map(|owner| owner.declaration)
            .filter(|owner| {
                owner.kind == SemanticModelSymbolKind::Class
                    && !owner.composed_identity().ambiguous
                    && owner.provenance.completeness
                        == crate::analyzer::semantic_model::SemanticModelCompleteness::Complete
            }))
    }
}
impl super::python_demand::PythonRules<'_, '_, '_> {
    pub(super) fn model_token(&self, symbol: &SemanticModelSymbol) -> SemanticId {
        self.ready
            .context_identities
            .model_member_semantic(&symbol_ref(symbol), &self.ready.shared_names())
    }
    pub(super) fn model_declaration(
        &self,
        token: SemanticId,
    ) -> Result<Option<ModelOwnerDeclarations>> {
        let Some(symbol) = self.ready.context_identities.model_member_identity(token) else {
            return Ok(None);
        };
        let Some(analyzer) = self.ready.analyzer else {
            return Ok(None);
        };
        let (Some(authority), Some(active)) =
            (analyzer.model_authority(), analyzer.active_models())
        else {
            return Ok(None);
        };
        declaration(&*authority, &active, &symbol, self.cancellation)
    }
    pub(super) fn admit_model(
        &self,
        reference: SemanticId,
        selected: &[super::PythonSelectedExternalImport],
    ) -> Result<Option<SemanticId>> {
        let [selected] = selected else {
            return Ok(None);
        };
        let (Some(analyzer), Some(snapshot)) =
            (self.ready.analyzer, self.ready.snapshots.get("python"))
        else {
            return Ok(None);
        };
        let Some(ordinal) = reference.ordinal() else {
            return Ok(None);
        };
        let mount = self
            .ready
            .inventory
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
        let file = ProjectFile::new(self.ready.project.root(), mount.persisted_relative_path());
        let mut path = selected
            .boundary
            .bound_name
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        path.extend_from_slice(&selected.remaining_member_path);
        match analyzer.admit_selected_external_binding(
            &SelectedExternalBindingRequest {
                file: &file,
                language: Language::Python,
                snapshot,
                selected,
                path: &path,
            },
            self.cancellation,
        ) {
            SelectedExternalBindingRead::Admitted(symbol) => Ok(Some(self.model_token(&symbol))),
            SelectedExternalBindingRead::Refused { code, detail } => {
                self.observations
                    .borrow_mut()
                    .push(format!("{code}: {detail}"));
                Ok(None)
            }
            SelectedExternalBindingRead::Cancelled => Ok(None),
        }
    }
    pub(super) fn model_target(
        &self,
        token: SemanticId,
        lookup: &ResolutionLookupSemanticRecipe,
        fragment: BindingFragmentId,
        completion: &ResolutionCompletion,
    ) -> SelectedMemberTarget {
        let mut hash = CanonicalHasher::new(b"python-model-definition-node:v1");
        let model = self
            .ready
            .context_identities
            .model_member_identity(token)
            .expect("selected model token");
        hash_model_symbol(&mut hash, &model);
        let definition = self.ready.context_identities.node(hash.finish());
        self.ready
            .inventory
            .mount_rebaser()
            .borrow_mut()
            .register_model_definition(definition, token);
        SelectedMemberTarget {
            fragment,
            token,
            definition,
            lookup: lookup.clone(),
            completion: completion.clone(),
        }
    }
    pub(super) fn model_construction(
        &self,
        token: SemanticId,
    ) -> Result<Option<crate::analyzer::resolution::TypedConstructionResult>> {
        let Some(owner) = self.model_declaration(token)? else {
            return Ok(None);
        };
        if owner.declaration.kind != SemanticModelSymbolKind::Class {
            return Ok(None);
        }
        // Keep ambiguous allocator rows as evidence: they are not absence.
        // The callable-result authority refuses them, leaving construction open.
        let allocators = owner
            .members
            .iter()
            .filter(|member| member.declaration.name == "__new__")
            .collect::<Vec<_>>();
        let (constructed_class, exact) = if allocators.is_empty() {
            (Some(token), true)
        } else if let [allocator] = allocators.as_slice() {
            let Some(analyzer) = self.ready.analyzer else {
                return Ok(None);
            };
            let (Some(authority), Some(active)) =
                (analyzer.model_authority(), analyzer.active_models())
            else {
                return Ok(None);
            };
            let results = authority
                .model_callable_results(
                    &allocator.member,
                    &active.model_provider_selection(),
                    self.cancellation,
                )
                .map_err(|error| StoreError::new(format!("model allocator results: {error:?}")))?;
            match results.as_deref() {
                Some([Some(TypeRef::TypeParameter { name })]) if name == "Self" => {
                    (Some(token), true)
                }
                Some([Some(TypeRef::Named { name, .. })])
                    if name == "Self" || name == "typing.Self" =>
                {
                    (Some(token), true)
                }
                Some([Some(ty)]) => {
                    match type_owner(&*authority, &active, ty, self.cancellation)? {
                        Some(target) => (
                            Some(self.model_token(&target)),
                            symbol_ref(&target) == owner.owner,
                        ),
                        None => (None, false),
                    }
                }
                _ => (None, false),
            }
        } else {
            (None, false)
        };
        Ok(Some(crate::analyzer::resolution::TypedConstructionResult {
            value: constructed_class
                .map(|class| ResolutionSlotValue::runtime(ResolutionTypeRef::new(class, 0), false)),
            completion: if exact {
                ResolutionCompletion::Complete
            } else {
                super::python_demand::model_open(
                    self,
                    token,
                    brokk_bifrost_store_api::resolution::FrozenLabel::PythonModelAllocatorResultUnknown,
                )
            },
        }))
    }
}

#[derive(Debug)]
pub(super) struct ModelMemberRow {
    pub symbol: SemanticModelSymbol,
    pub owner: SemanticId,
    pub receiver: ResolutionSlotValue,
    pub provider: crate::analyzer::resolution::HierarchyProviderKey,
    /// Agreed runtime `between_groups` rank across all unambiguous model
    /// declarations on this `(owner, spelling)` class-dictionary slot (`Some(0)`
    /// for all-property, `Some(2)` for all-callable, `None` when any declaration
    /// is unproven, ranks disagree, or an ambiguous sibling exists).
    pub runtime_slot_rank: Option<u32>,
    /// The inventory completion this row was read under. A mixed exact and
    /// ambiguous spelling keeps the rows but never their exactness.
    pub completion: ResolutionCompletion,
}
impl super::python_demand::PythonRules<'_, '_, '_> {
    pub(super) fn own_model_dictionaries(
        &self,
        values: &[ResolutionSlotValue],
        lookup: &str,
    ) -> Result<Option<Vec<SemanticId>>> {
        if values.is_empty() {
            return Ok(None);
        }
        let mut owners = Vec::new();
        for value in values {
            let token = value.ty().identity();
            let Some(owner) = self.model_declaration(token)? else {
                return Ok(None);
            };
            if owner.declaration.kind != SemanticModelSymbolKind::Class
                || !owner
                    .members
                    .iter()
                    .any(|member| member.declaration.name == lookup)
            {
                return Ok(None);
            }
            owners.push(token);
        }
        owners.sort_unstable();
        owners.dedup();
        Ok(Some(owners))
    }
}
pub(super) fn member_rows(
    context: &super::python_members::PythonMemberContext<'_, '_, '_>,
    route: &super::python_members::PythonMemberRoute<'_>,
    token: SemanticId,
) -> Result<Option<super::demand_closure::Read<Vec<super::python_members::PythonMemberRow>>>> {
    use crate::analyzer::resolution::*;
    let Some(owner) = context.rules.model_declaration(token)? else {
        return Ok(None);
    };
    let matching = owner
        .members
        .into_iter()
        .filter(|member| member.declaration.name == route.lookup.spelling())
        .collect::<Vec<_>>();
    // Reach every composed member through its one identity accessor. An
    // ambiguous member can never become an exact target, and it cannot be
    // counted as a known absence either.
    let has_ambiguous = matching
        .iter()
        .any(|member| member.declaration.composed_identity().ambiguous);
    // Keep the clean declarations as possible bindings. An ambiguous sibling
    // opens the spelling even when a clean candidate or complete inventory
    // exists; only an unambiguous complete inventory can prove absence.
    let members = matching
        .into_iter()
        .filter(|member| !member.declaration.composed_identity().ambiguous)
        .collect::<Vec<_>>();
    let known = !has_ambiguous
        && (!members.is_empty()
            || matches!(
                owner.inventory,
                crate::analyzer::semantic_model::ModelInventoryState::Complete
            ));
    let completion = if known {
        ResolutionCompletion::Complete
    } else {
        super::python_demand::model_open(
            context.rules,
            token,
            brokk_bifrost_store_api::resolution::FrozenLabel::PythonModelMemberInventoryOpen,
        )
    };
    let provider = HierarchyProviderKey::source(
        token,
        route.lookup.semantic(&context.rules.ready.shared_names()),
        route.namespace,
        HierarchyProviderAuthority::Declaration(token),
        HierarchyProviderOperand::CandidateInventory,
        context.reference,
        route.step as u32,
    );
    context
        .member_observations
        .borrow_mut()
        .push(HierarchyProviderObservation {
            provider: provider.clone(),
            visit: HierarchyProviderVisit::Observed,
            completion: completion.clone(),
            inventory_complete: Some(known),
        });
    let runtime_slot_rank = if has_ambiguous {
        None
    } else {
        let mut agreed: Option<Option<u32>> = None;
        for member in &members {
            let rank = match member.declaration.kind {
                SemanticModelSymbolKind::Property if !member.declaration.is_static => Some(0),
                SemanticModelSymbolKind::Method
                | SemanticModelSymbolKind::Function
                | SemanticModelSymbolKind::Constructor => Some(2),
                _ => None,
            };
            agreed = Some(match agreed {
                None => rank,
                Some(previous) if previous == rank => previous,
                Some(_) => None,
            });
        }
        agreed.flatten()
    };
    let mut rows = Vec::new();
    for member in members {
        for &receiver in context.member_values {
            rows.push(super::python_members::PythonMemberRow::Model(Box::new(
                ModelMemberRow {
                    symbol: member.declaration.clone(),
                    owner: token,
                    receiver,
                    provider: provider.clone(),
                    runtime_slot_rank,
                    completion: completion.clone(),
                },
            )));
        }
    }
    Ok(Some(super::demand_closure::Read::Ready {
        value: rows,
        completion,
    }))
}
pub(super) fn classify(
    context: &super::python_members::PythonMemberContext<'_, '_, '_>,
    access: &super::member_access::MemberAccessContext<'_>,
    row: &ModelMemberRow,
) -> Result<super::member_access::AccessRowPoll> {
    use super::member_access::*;
    let root = row.receiver.ty().identity();
    let token = context.rules.model_token(&row.symbol);
    let mut binding = if row.symbol.has_receiver() && !row.symbol.is_static {
        match row.receiver {
            ResolutionSlotValue::Runtime { .. } => {
                let mut hash = CanonicalHasher::new(b"python-model-receiver-parameter:v1");
                hash_model_symbol(&mut hash, &symbol_ref(&row.symbol));
                MemberBinding::Receiver {
                    parameter: context
                        .rules
                        .ready
                        .context_identities
                        .semantic(hash.finish()),
                    value: row.receiver,
                }
            }
            ResolutionSlotValue::TypeObject(_, _) => MemberBinding::Unknown,
        }
    } else {
        MemberBinding::Unchanged
    };
    // Axis 0 (`Fixed(0)`) places every modeled runtime binding ahead of
    // source annotation-only declarations (`Fixed(1)`) without reaching an
    // unproven descriptor rank on Axis 1.
    let between_groups: Box<[AccessKey]> = Box::new([
        AccessKey::Fixed(0),
        match row.receiver {
            ResolutionSlotValue::TypeObject(_, _) => AccessKey::Fixed(2),
            ResolutionSlotValue::Runtime { .. } => match row.runtime_slot_rank {
                Some(rank) => AccessKey::Fixed(rank),
                None => AccessKey::unproven(super::python_demand::model_open(
                    context.rules,
                    token,
                    brokk_bifrost_store_api::resolution::FrozenLabel::PythonModelDescriptorRoleUnknown,
                )),
            },
        },
    ]);
    let mut completion = if matches!(binding, MemberBinding::Unknown) {
        row.completion.combine(&super::python_demand::model_open(
            context.rules,
            token,
            brokk_bifrost_store_api::resolution::FrozenLabel::PythonModelDescriptorRoleUnknown,
        ))
    } else {
        row.completion.clone()
    };
    completion = context.super_receiver_completion(&completion);
    if matches!(row.receiver, ResolutionSlotValue::Runtime { .. }) {
        context.apply_super_class_replacements(
            access,
            row.owner,
            token,
            &mut binding,
            &mut completion,
        )?;
    }
    let key = if access.selection.own_dictionary {
        AccessKey::Fixed(0)
    } else {
        access
            .selection
            .order
            .map_or(AccessKey::Unknown, |order| AccessKey::Owner {
                order,
                root,
                owner: row.owner,
            })
    };
    Ok(AccessRowPoll::Ready(super::demand_closure::Read::ready(
        Box::new(AccessFacts {
            member_owner: None,
            ordered_range: context.super_ordered_range(access, row.receiver),
            alternative: super::python_members::receiver_world_alternative(row.receiver),
            group: AccessGroup::ClassDictionary,
            within_group: Box::new([key]),
            between_groups,
            provider: row.provider.clone(),
            occurrence: row.provider.occurrence(),
            binding,
            completion,
            coverage: Box::new([row.provider.clone()]),
            witnesses: Box::new([]),
        }),
    )))
}
