//! Reached Go model declarations, never a provider-wide inventory.
use super::external_owners::{TypeTermHooks, lower_type_term};
use super::*;
use crate::analyzer::resolution::fact_source::{
    GoInterfaceMethod, GoMemberDeclaration, GoMemberDeclarationKind, GoModelMemberDeclaration,
    GoModelOwnerDeclarations, GoStructField, ModelCallableResultDeclaration,
};
use crate::analyzer::resolution::{
    ExternalOwnerIdentity, ExternalOwnerLanguage, ResolutionLookupSemanticRecipe,
};
use crate::analyzer::semantic_model::TypeRef;
use crate::analyzer::semantic_model::overlay::{
    ModelOwnerAnswer, ModelProviderSelection, ModelRefMapping, ModelSymbolRef,
    ModelTypeOwnerAnswer, SemanticModelSymbolKind as Kind,
};
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::resolution_facts::{IntrinsicTypeKind, ResolutionNamespace};

fn member_digest(member: &ModelSymbolRef, domain: &'static [u8]) -> CanonicalHasher {
    let mut hash = CanonicalHasher::new(domain);
    hash.field("pack-id", member.provider.pack_id.as_bytes());
    hash.field("pack-version", member.provider.pack_version.as_bytes());
    hash.field("pack-digest", member.provider.pack_digest.as_bytes());
    hash.field("symbol-id", member.symbol_id.as_bytes());
    hash
}

struct GoTypeTermHooks<'a, 'selection, 'store> {
    source: &'a SelectedResolutionTypedSource<'selection, 'store>,
    owner: &'a ExternalOwnerIdentity,
    owner_kind: Kind,
    member: &'a ModelSymbolRef,
    selection: &'a ModelProviderSelection,
    purpose: &'static str,
    position: usize,
    next_slot: u32,
    nominal_name: Option<String>,
    cancellation: &'a CancellationToken,
}
impl TypeTermHooks for GoTypeTermHooks<'_, '_, '_> {
    fn allocate(&mut self) -> (SemanticId, [u8; 32]) {
        let mut hash = member_digest(self.member, b"bifrost-go-model-type-slot:v1");
        hash.field("purpose", self.purpose.as_bytes());
        hash.field("position", &(self.position as u64).to_be_bytes());
        hash.field("slot", &self.next_slot.to_be_bytes());
        self.next_slot = self
            .next_slot
            .checked_add(1)
            .expect("model type slots fit u32");
        let digest = hash.finish();
        (
            SemanticId::shared_name(self.source.selection.shared_names().intern(digest)),
            digest,
        )
    }
    fn wrap<T>(&self, row: T) -> SelectedTypedRow<T> {
        SelectedTypedRow::external_owner(self.owner.clone(), row)
    }
    fn nominal(
        &mut self,
        term: &TypeRef,
        _owners: &crate::hash::HashMap<String, Option<ExternalOwnerIdentity>>,
    ) -> StoreResult<Option<(SemanticId, IntrinsicTypeKind, String)>> {
        if let TypeRef::Named { name, .. } = term
            && let Some(entry) = crate::analyzer::resolution::universe::lookup(
                Language::Go,
                ResolutionNamespace::Type,
                name,
            )
            && let crate::analyzer::resolution::universe::UniverseIdentityKind::Type(kind) =
                entry.identity_kind
        {
            if let Some(authority) = self.source.model_authority.as_deref() {
                let names = crate::analyzer::resolution::universe::GO_UNIVERSE
                    .iter()
                    .filter(|entry| entry.namespace == ResolutionNamespace::Type)
                    .map(|entry| entry.spelling)
                    .collect::<Vec<_>>();
                let shadows =
                    authority
                        .model_declared_types_named("go", &names)
                        .map_err(|error| {
                            StoreError::new(format!("Go model universe shadows: {error:?}"))
                        })?;
                if !shadows.is_empty()
                    && brokk_bifrost_go::declarations::go_model_owner_package(
                        &self.owner.owner_fqn,
                        self.owner_kind == Kind::Module,
                    )
                    .is_none_or(|package| shadows.contains(&(package.to_owned(), name.clone())))
                {
                    return Ok(None);
                }
            }
            self.nominal_name = Some(name.clone());
            return Ok(Some((
                SemanticId::shared_name(self.source.selection.shared_names().intern(
                    crate::analyzer::resolution::universe::identity_digest(entry),
                )),
                kind,
                entry.identity_spelling.to_owned(),
            )));
        }
        if !matches!(term, TypeRef::Named { .. } | TypeRef::Declared { .. }) {
            return Ok(None);
        }
        let Some(authority) = self.source.model_authority.as_deref() else {
            return Ok(None);
        };
        let result = authority.model_type_owner("go", term, self.selection, self.cancellation);
        if self.cancellation.is_cancelled() {
            return Ok(None);
        }
        let result =
            result.map_err(|error| StoreError::new(format!("Go model field type: {error:?}")))?;
        let ModelTypeOwnerAnswer::Unique { owner, declaration } = result else {
            return Ok(None);
        };
        let identity = self
            .source
            .context_identities
            .external_owner_semantic_for_language(
                ExternalOwnerLanguage::Go,
                &ExternalOwnerIdentity {
                    provider_id: owner.provider.pack_digest.into(),
                    owner_fqn: declaration.qualified_name.clone().into(),
                },
                &self.source.selection.shared_names(),
            );
        self.nominal_name = Some(declaration.name);
        // A model-declared owner is named by its qualified name, not built in.
        // This matches the descriptor that `visit_external_type_descriptors`
        // synthesizes for the same identity before any signature is lowered.
        Ok(Some((
            identity,
            IntrinsicTypeKind::ExternalOwner,
            declaration.qualified_name,
        )))
    }
    fn exact_nominal(&self, term: &TypeRef) -> bool {
        matches!(term, TypeRef::Named { arguments, nullable, .. } | TypeRef::Declared { arguments, nullable, .. } if arguments.is_empty() && !nullable)
    }
    fn pointer_element<'a>(&self, term: &'a TypeRef) -> Option<&'a TypeRef> {
        if let TypeRef::Pointer { element } = term {
            Some(element)
        } else {
            None
        }
    }
    fn slice_element<'a>(&self, term: &'a TypeRef) -> Option<&'a TypeRef> {
        if let TypeRef::Slice { element } = term {
            Some(element)
        } else {
            None
        }
    }
    fn map_elements<'a>(&self, term: &'a TypeRef) -> Option<(&'a TypeRef, &'a TypeRef)> {
        if let TypeRef::Map { key, value } = term {
            Some((key, value))
        } else {
            None
        }
    }
}

struct GoCallableResultHooks<'a, 'selection, 'store>(
    GoTypeTermHooks<'a, 'selection, 'store>,
    std::cell::Cell<usize>,
);

impl TypeTermHooks for GoCallableResultHooks<'_, '_, '_> {
    fn allocate(&mut self) -> (SemanticId, [u8; 32]) {
        self.1.set(self.1.get().saturating_add(1));
        self.0.allocate()
    }
    fn wrap<T>(&self, row: T) -> SelectedTypedRow<T> {
        self.0.wrap(row)
    }
    fn nominal(
        &mut self,
        term: &TypeRef,
        owners: &crate::hash::HashMap<String, Option<ExternalOwnerIdentity>>,
    ) -> StoreResult<Option<(SemanticId, IntrinsicTypeKind, String)>> {
        // #7570: rendered Named results remain open, including inside pointers.
        // Bare predeclared names are trusted only when the active model set
        // has no package-local declaration shadowing the universe type (#8264).
        if !self.0.exact_nominal(term) {
            return Ok(None);
        }
        if let TypeRef::Named { name, .. } = term
            && crate::analyzer::resolution::universe::lookup(
                Language::Go,
                ResolutionNamespace::Type,
                name,
            )
            .is_none()
        {
            return Ok(None);
        }
        self.0.nominal(term, owners)
    }
    fn exact_nominal(&self, term: &TypeRef) -> bool {
        self.0.exact_nominal(term)
    }
    fn pointer_element<'a>(&self, term: &'a TypeRef) -> Option<&'a TypeRef> {
        let element = self.0.pointer_element(term);
        if element.is_some() {
            // The iterative lowerer revisits each pointer after its operand.
            self.1.set(self.1.get().saturating_add(1));
        }
        element
    }
    fn slice_element<'a>(&self, term: &'a TypeRef) -> Option<&'a TypeRef> {
        self.0.slice_element(term)
    }
    fn map_elements<'a>(&self, term: &'a TypeRef) -> Option<(&'a TypeRef, &'a TypeRef)> {
        self.0.map_elements(term)
    }
}

impl SelectedResolutionTypedSource<'_, '_> {
    /// Export scalar identities while this lowering's intern table is alive.
    #[allow(clippy::type_complexity)]
    pub(crate) fn selected_go_callable_result_types(
        &self,
        member: &ModelSymbolRef,
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<(
            Vec<Option<crate::analyzer::resolution::CanonicalTypeIdentity>>,
            usize,
        )>,
    > {
        use crate::analyzer::resolution::local_identity::SharedNameInterner;
        let Some(Some(declaration)) = self.read_model_member_callable_result(
            member,
            ExternalOwnerLanguage::Go,
            cancellation,
        )?
        else {
            return Ok(None);
        };
        let Some(signature) = declaration.signature else {
            return Ok(None);
        };
        let memo = self.external_signatures.borrow();
        let names = self.selection.shared_names();
        let mut results = Vec::new();
        for result in signature.result_types() {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let scalar = crate::analyzer::resolution::canonical_type_identity(
                result.slot(),
                |slot| {
                    use crate::analyzer::resolution::CanonicalTypeNode;
                    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeComponentKind;
                    let frontier = memo.seeds.get(&slot)?.row().frontier();
                    if frontier.completion() != &ResolutionCompletion::Complete {
                        return None;
                    }
                    let [value] = frontier.possible_values() else {
                        return None;
                    };
                    let ty = value.ty();
                    let identity = ty.identity();
                    let indirection = ty.indirection();
                    if let Some(components) = memo.components.get(&identity) {
                        let [first, ..] = components.as_slice() else {
                            return None;
                        };
                        let constructor = first.row().constructor();
                        if components
                            .iter()
                            .any(|row| row.row().constructor() != constructor)
                        {
                            return None;
                        }
                        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind;
                        match constructor {
                            ResolutionTypeConstructorKind::Slice
                                if components.len() == 1
                                    && first.row().kind()
                                        == ResolutionTypeComponentKind::Element =>
                            {
                                Some(CanonicalTypeNode::Sequence {
                                    element: first.row().component(),
                                    indirection,
                                })
                            }
                            ResolutionTypeConstructorKind::Map if components.len() == 2 => {
                                let key = components
                                    .iter()
                                    .find(|row| {
                                        row.row().kind() == ResolutionTypeComponentKind::Key
                                    })?
                                    .row()
                                    .component();
                                let value = components
                                    .iter()
                                    .find(|row| {
                                        row.row().kind() == ResolutionTypeComponentKind::Value
                                    })?
                                    .row()
                                    .component();
                                Some(CanonicalTypeNode::Map {
                                    key,
                                    value,
                                    indirection,
                                })
                            }
                            // Model channels have no typed identity proof here, even when
                            // source components carry a direction.
                            _ => None,
                        }
                    } else if memo.descriptors.contains_key(&identity) {
                        let name = identity.shared_name_id()?;
                        Some(CanonicalTypeNode::Nominal {
                            digest: names.digest_for_id(name)?,
                            indirection,
                        })
                    } else {
                        None
                    }
                },
            );
            assert_eq!(
                results.len(),
                result.ordinal() as usize,
                "model result ordinals are contiguous"
            );
            results.push(scalar);
        }
        Ok(Some((results, declaration.lowering_work)))
    }
}

use crate::analyzer::semantic_model::overlay::{ModelMemberDeclaration, SemanticModelSymbol};

/// What the selected packs say about one name of a Go package.
pub(in crate::analyzer::store) enum GoPackageDeclaration {
    /// One exported type.
    Type(Box<ModelMemberDeclaration>),
    /// One exported function, with the module that owns it.
    Function(Box<ModelMemberDeclaration>, Box<SemanticModelSymbol>),
    /// Every selected pack was read, and none declares the name.
    Undeclared,
    /// The packs disagree about the name, declare it as something else, or
    /// could not all be read.
    Undecided,
}

impl SelectedResolutionTypedSource<'_, '_> {
    /// The one exported type or function `name` of `package` in the selected
    /// packs.
    ///
    /// Go has a single namespace per package, so any other declaration of the
    /// name in any selected pack leaves the member undecided. A type's aliases
    /// are names of that type. Packs own functions by the package module and
    /// variables and constants by its module scope. A variable or constant only
    /// competes here: no reader selects it inside a selector chain, so answering
    /// with it would turn `pkg.Var.Method` into proven absence (#10184).
    ///
    /// `None` is a cancellation.
    pub(in crate::analyzer::store) fn read_go_package_declaration(
        &self,
        package: &str,
        name: &str,
        selection: &ModelProviderSelection,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<GoPackageDeclaration>> {
        use crate::analyzer::semantic_model::overlay::{ModelProvider, ModelTypeOwnerUnknown};
        let Some(authority) = self.model_authority.as_deref() else {
            return Ok(Some(GoPackageDeclaration::Undecided));
        };
        let named = |name: String| TypeRef::Named {
            name,
            arguments: Vec::new(),
            nullable: false,
        };
        // Keep the large model answers on separate frames. This lookup also
        // runs deep in call-result resolution during policy composition.
        let read_type = || -> StoreResult<Option<_>> {
            let owner = authority.model_type_owner(
                "go",
                &named(format!("{package}.{name}")),
                selection,
                cancellation,
            );
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let owner = owner
                .map_err(|error| StoreError::new(format!("Go model type owner: {error:?}")))?;

            Ok(Some(owner.map_declaration(Box::new)))
        };
        let read_members = |module_ref: &ModelSymbolRef| -> StoreResult<Option<_>> {
            let declarations =
                authority.model_member_declarations(module_ref, selection, cancellation);
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let declarations = declarations
                .map_err(|error| StoreError::new(format!("Go model package members: {error:?}")))?;
            let Some(ModelOwnerAnswer::Declared(declarations)) = declarations else {
                return Ok(Some(None));
            };
            Ok(Some(Some(declarations.members)))
        };
        let Some(owner) = read_type()? else {
            return Ok(None);
        };
        let mut modules = Vec::new();
        let mut candidate = None;
        for module_name in [
            package.to_owned(),
            format!(
                "{package}.{}",
                brokk_bifrost_core::analyzer::language_knowledge::GO_MODULE_SCOPE_SEGMENT
            ),
        ] {
            let groups = authority.model_selected_groups(
                "go",
                &named(module_name.clone()),
                selection,
                cancellation,
            );
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let groups =
                groups.map_err(|error| StoreError::new(format!("Go model package: {error:?}")))?;
            for module in groups.iter().flatten().filter(|symbol| {
                symbol.kind == Kind::Module && symbol.qualified_name == module_name
            }) {
                let contributor = ModelSymbolRef {
                    symbol_id: module.id.clone(),
                    provider: ModelProvider::from(&module.provenance),
                };
                let mapping = authority.model_canonical_ref(&contributor, selection, cancellation);
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let mapping = mapping.map_err(|error| {
                    StoreError::new(format!("Go model package mapping: {error:?}"))
                })?;
                // A package whose members cannot be listed may hold a competing one.
                let ModelRefMapping::Mapped(module_ref) = mapping else {
                    return Ok(Some(GoPackageDeclaration::Undecided));
                };
                if modules.contains(&module_ref) {
                    continue;
                }
                let Some(members) = read_members(&module_ref)? else {
                    return Ok(None);
                };
                let Some(members) = members else {
                    return Ok(Some(GoPackageDeclaration::Undecided));
                };
                for member in members
                    .iter()
                    .filter(|member| member.declaration.name == name)
                {
                    if candidate.is_some() {
                        return Ok(Some(GoPackageDeclaration::Undecided));
                    }
                    candidate = Some((Box::new(member.clone()), Box::new(module.clone())));
                }
                modules.push(module_ref);
            }
        }
        Ok(Some(match (owner, candidate) {
            (ModelTypeOwnerAnswer::Unique { owner, declaration }, None) => {
                assert!(declaration.kind.is_type_declaration());
                GoPackageDeclaration::Type(Box::new(ModelMemberDeclaration {
                    member: owner,
                    declaration: *declaration,
                }))
            }
            (
                ModelTypeOwnerAnswer::Unknown {
                    reason: ModelTypeOwnerUnknown::NoDeclaringProvider,
                },
                candidate,
            ) => match candidate {
                None => GoPackageDeclaration::Undeclared,
                Some((member, module))
                    if member.declaration.kind == Kind::Function
                        && !member.declaration.composed_identity().ambiguous
                        && member.declaration.visibility
                            == crate::analyzer::semantic_model::Visibility::Public
                        && !member.declaration.has_receiver() =>
                {
                    GoPackageDeclaration::Function(member, module)
                }
                Some(_) => GoPackageDeclaration::Undecided,
            },
            _ => GoPackageDeclaration::Undecided,
        }))
    }

    pub(super) fn read_unindexed_model_callable_result(
        &self,
        frontier: &crate::analyzer::resolution::UnindexedExternalFrontier,
        cancellation: &CancellationToken,
        session: Option<
            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
        >,
    ) -> StoreResult<Option<Option<ModelCallableResultDeclaration>>> {
        use super::super::resolution_lexical::{
            SelectedLookupRecipeReadOutcome, SelectedLookupRecipeRequest,
            SelectedResolutionLexicalSource,
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let (Some(authority), Some(models), Some((fragment, semantic))) = (
            self.model_authority.as_deref(),
            self.external_models.as_deref(),
            frontier.member,
        ) else {
            return Ok(Some(None));
        };
        if authority
            .modeled_external_package_identity(Language::Go, &frontier.provider_path)
            .is_none()
        {
            return Ok(Some(None));
        }
        let lexical = SelectedResolutionLexicalSource::with_authority(
            self.selection,
            Rc::clone(&self.authority),
        );
        let SelectedLookupRecipeReadOutcome::Ready(recipes) = lexical.lookup_semantic_recipes(
            &[SelectedLookupRecipeRequest { fragment, semantic }],
            cancellation,
            session,
        )?
        else {
            return Ok(None);
        };
        let Some(recipe) = recipes[0].as_ref() else {
            return Ok(Some(None));
        };
        let selection = models.model_provider_selection();
        let Some(declaration) = self.read_go_package_declaration(
            &frontier.provider_path,
            recipe.spelling(),
            &selection,
            cancellation,
        )?
        else {
            return Ok(None);
        };
        let GoPackageDeclaration::Function(member, module) = declaration else {
            return Ok(Some(None));
        };
        let symbol = &member.declaration;
        if !symbol.is_static() || module.qualified_name != *frontier.provider_path {
            return Ok(Some(None));
        }
        self.lower_model_callable_result(
            member.member.clone(),
            selection,
            symbol.clone(),
            module.kind,
            ExternalOwnerIdentity {
                provider_id: module.provenance.pack_digest.clone().into(),
                owner_fqn: module.qualified_name.clone().into(),
            },
            cancellation,
        )
    }

    /// `owner_language` is the family of the callable's owner; it selects the
    /// model family the authority reads the declaration and its owner under.
    pub(super) fn read_model_member_callable_result(
        &self,
        member: &ModelSymbolRef,
        owner_language: ExternalOwnerLanguage,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<ModelCallableResultDeclaration>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let family = owner_language
            .model_family()
            .expect("a callable read names an owner language with one model family");
        let (Some(authority), Some(models)) = (
            self.model_authority.as_deref(),
            self.external_models.as_deref(),
        ) else {
            return Ok(Some(None));
        };
        let selection = models.model_provider_selection();
        let groups = authority.model_selected_groups(
            family,
            &TypeRef::Declared {
                id: member.symbol_id.clone(),
                arguments: Vec::new(),
                nullable: false,
            },
            &selection,
            cancellation,
        );
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let groups = groups
            .map_err(|error| StoreError::new(format!("{family} model callable: {error:?}")))?;
        let Some(declaration) = groups.into_iter().flatten().find(|declaration| {
            declaration.id == member.symbol_id
                && crate::analyzer::semantic_model::overlay::ModelProvider::from(
                    &declaration.provenance,
                ) == member.provider
        }) else {
            return Ok(Some(None));
        };
        let Some(owner_id) = declaration.owner_id.as_ref() else {
            return Ok(Some(None));
        };
        let owner_ref = ModelSymbolRef {
            symbol_id: owner_id.clone(),
            provider: member.provider.clone(),
        };
        let mapping = authority.model_canonical_ref(&owner_ref, &selection, cancellation);
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mapping = mapping.map_err(|error| {
            StoreError::new(format!("{family} callable owner mapping: {error:?}"))
        })?;
        let ModelRefMapping::Mapped(owner_ref) = mapping else {
            return Ok(Some(None));
        };
        let owners = authority.model_selected_groups(
            family,
            &TypeRef::Declared {
                id: owner_ref.symbol_id.clone(),
                arguments: Vec::new(),
                nullable: false,
            },
            &selection,
            cancellation,
        );
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let owners = owners
            .map_err(|error| StoreError::new(format!("{family} callable owner: {error:?}")))?;
        let Some(owner) = owners.into_iter().flatten().find(|owner| {
            owner.id == owner_ref.symbol_id
                && crate::analyzer::semantic_model::overlay::ModelProvider::from(&owner.provenance)
                    == owner_ref.provider
        }) else {
            return Ok(Some(None));
        };
        self.lower_model_callable_result(
            member.clone(),
            selection,
            declaration,
            owner.kind,
            ExternalOwnerIdentity {
                provider_id: owner_ref.provider.pack_digest.into(),
                owner_fqn: owner.qualified_name.into(),
            },
            cancellation,
        )
    }

    fn lower_model_callable_result(
        &self,
        member: ModelSymbolRef,
        selection: ModelProviderSelection,
        declaration: crate::analyzer::semantic_model::overlay::SemanticModelSymbol,
        owner_kind: Kind,
        owner: ExternalOwnerIdentity,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<ModelCallableResultDeclaration>>> {
        use crate::analyzer::resolution::{
            LoweredCallableParameterApplicability, LoweredCallableParameterProperty,
            LoweredCallableResultTypeProperty,
        };
        let authority = self
            .model_authority
            .as_deref()
            .expect("selected callable has model authority");
        let results = authority.model_callable_results(&member, &selection, cancellation);
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let results =
            results.map_err(|error| StoreError::new(format!("Go callable results: {error:?}")))?;
        let definition = self
            .context_identities
            .model_member_semantic(&member, &self.selection.shared_names());
        let mut lowered = None;
        let mut lowering_work = 0usize;
        if let (Some(signature), Some(results)) =
            (declaration.structured_signature.as_ref(), results)
            && !declaration.provenance.ambiguous
            && signature.type_parameters.is_empty()
            && !signature
                .parameters
                .iter()
                .enumerate()
                .any(|(index, parameter)| {
                    parameter.optional
                        || (parameter.variadic && index + 1 != signature.parameters.len())
                })
        {
            let mut memo = self.external_signatures.borrow_mut();
            let mut parameters = Vec::new();
            let mut applicability = Vec::new();
            let mut result_types = Vec::new();
            for (position, parameter) in signature.parameters.iter().enumerate() {
                let mut hooks = GoTypeTermHooks {
                    source: self,
                    owner: &owner,
                    owner_kind,
                    member: &member,
                    selection: &selection,
                    purpose: "callable-parameter",
                    position,
                    next_slot: 0,
                    nominal_name: None,
                    cancellation,
                };
                let (slot, _) = hooks.allocate();
                lowering_work = lowering_work.saturating_add(hooks.next_slot as usize);
                let ordinal = u32::try_from(position).expect("model parameter ordinal fits u32");
                parameters.push(LoweredCallableParameterProperty::new(
                    ordinal,
                    slot,
                    slot,
                    parameter.variadic,
                ));
                applicability.push(LoweredCallableParameterApplicability::new(
                    ordinal, 0, None, false, true,
                ));
            }
            for (position, term) in results.iter().enumerate() {
                let mut hooks = GoCallableResultHooks(
                    GoTypeTermHooks {
                        source: self,
                        owner: &owner,
                        owner_kind,
                        member: &member,
                        selection: &selection,
                        purpose: "callable-result",
                        position,
                        next_slot: 0,
                        nominal_name: None,
                        cancellation,
                    },
                    std::cell::Cell::new(0),
                );
                let Some(slot) = lower_type_term(
                    &mut memo,
                    term.as_ref().unwrap_or(&TypeRef::Unknown),
                    &mut hooks,
                    &self.context_identities,
                    cancellation,
                )?
                else {
                    return Ok(None);
                };
                lowering_work = lowering_work.saturating_add(hooks.1.get());
                result_types.push(LoweredCallableResultTypeProperty::new(
                    u32::try_from(position).expect("model result ordinal fits u32"),
                    slot,
                ));
            }
            let signature = LoweredCallableSignatureProperty::new(
                definition,
                0,
                parameters,
                ResolutionCompletion::Complete,
            )
            .with_result_types(result_types)
            .with_applicability_shape(
                vec![0].into_boxed_slice(),
                applicability.into_boxed_slice(),
                None,
            );
            lowered = Some(signature);
        }
        Ok(Some(Some(ModelCallableResultDeclaration {
            member,
            selection,
            declaration,
            signature: lowered,
            lowering_work,
        })))
    }

    pub(super) fn read_go_model_owner_declarations(
        &self,
        definition: SemanticId,
        identity: &ExternalOwnerIdentity,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<GoModelOwnerDeclarations>>> {
        let source = self;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let (Some(authority), Some(models)) = (
            source.model_authority.as_deref(),
            source.external_models.as_deref(),
        ) else {
            return Ok(Some(None));
        };
        // Composition uses the request's active provider selection. Root owner
        // recovery is additionally pinned to the minted defining provider, just
        // as the qualified import proof was; unrelated providers cannot replace it.
        let selection = models.model_provider_selection();
        let owner_selection = ModelProviderSelection::new(
            models
                .shards()
                .iter()
                .filter(|shard| shard.manifest.semantic_sha256 == identity.provider_id.as_ref())
                .map(
                    |shard| crate::analyzer::semantic_model::overlay::ModelProvider {
                        pack_id: shard.manifest.pack_id.clone(),
                        pack_version: shard.manifest.version.clone(),
                        pack_digest: shard.manifest.semantic_sha256.clone(),
                    },
                ),
        );
        let selected = authority.model_type_owner(
            "go",
            &TypeRef::Named {
                name: identity.owner_fqn.to_string(),
                arguments: Vec::new(),
                nullable: false,
            },
            &owner_selection,
            cancellation,
        );
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let selected =
            selected.map_err(|error| StoreError::new(format!("Go model owner: {error:?}")))?;
        let ModelTypeOwnerAnswer::Unique { owner, declaration } = selected else {
            return Ok(Some(None));
        };
        if owner.provider.pack_digest != identity.provider_id.as_ref()
            || declaration.qualified_name != identity.owner_fqn.as_ref()
        {
            return Ok(Some(None));
        }
        let mapping = authority.model_canonical_ref(&owner, &selection, cancellation);
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mapping = mapping
            .map_err(|error| StoreError::new(format!("Go model owner mapping: {error:?}")))?;
        let ModelRefMapping::Mapped(owner) = mapping else {
            return Ok(Some(None));
        };
        let declarations = authority.model_member_declarations(&owner, &selection, cancellation);
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let declarations = declarations
            .map_err(|error| StoreError::new(format!("Go model members: {error:?}")))?;
        let Some(ModelOwnerAnswer::Declared(declarations)) = declarations else {
            return Ok(Some(None));
        };
        let names = source.selection.shared_names();
        let mut completion = if declarations.joined_member_inventory_complete() {
            ResolutionCompletion::Complete
        } else {
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                definition,
            )])
        };
        let mut fields = Vec::new();
        let mut field_names = Vec::new();
        let mut methods = Vec::new();
        let mut interface_methods = Vec::new();
        let mut memo = source.external_signatures.borrow_mut();
        // The Go artifact producer authors kind (Struct/Interface/Class), Field
        // structured_signature.returns (not value_type), owner.embedded_types,
        // and Method.receiver (ReceiverFact). No source or model field memory
        // slot exists here; field stays None (#7556).
        for member in &declarations.members {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if member.declaration.composed_identity().ambiguous {
                completion = completion.combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(definition),
                ]));
                continue;
            }
            let callable_lookup = ResolutionLookupSemanticRecipe::new(
                Language::Go,
                ResolutionNamespace::Callable,
                &member.declaration.name,
            )
            .semantic(&names);
            match member.declaration.kind {
                Kind::Method => {
                    let token = SemanticId::shared_name(names.intern(
                        member_digest(&member.member, b"bifrost-go-model-member:v1").finish(),
                    ));
                    self.context_identities
                        .record_model_member_identity(token, &member.member);
                    methods.push(GoModelMemberDeclaration {
                        member: member.member.clone(),
                        owner: definition,
                        definition: token,
                        callable_lookup,
                        declaration: member.declaration.clone(),
                    });
                    interface_methods.push(GoInterfaceMethod {
                        callable_lookup,
                        definition: Some(token),
                    });
                }
                Kind::Field => {
                    let term = member
                        .declaration
                        .structured_signature
                        .as_ref()
                        .and_then(|signature| signature.returns.as_ref())
                        .unwrap_or(&TypeRef::Unknown);
                    let mut hooks = GoTypeTermHooks {
                        source,
                        owner: identity,
                        owner_kind: declarations.declaration.kind,
                        member: &member.member,
                        selection: &selection,
                        purpose: "field",
                        position: 0,
                        next_slot: 0,
                        nominal_name: None,
                        cancellation,
                    };
                    let Some(slot) = lower_type_term(
                        &mut memo,
                        term,
                        &mut hooks,
                        &source.context_identities,
                        cancellation,
                    )?
                    else {
                        return Ok(None);
                    };
                    fields.push(GoStructField {
                        callable_lookup,
                        embedded: false,
                        field: None,
                        value_type: Some(slot),
                    });
                    field_names.push(member.declaration.name.clone());
                }
                _ => {}
            }
        }
        let mut embedded = Vec::new();
        for (position, edge) in declarations.declaration.embedded_types.iter().enumerate() {
            let mut hooks = GoTypeTermHooks {
                source,
                owner: identity,
                owner_kind: declarations.declaration.kind,
                member: &owner,
                selection: &selection,
                purpose: "embedded",
                position,
                next_slot: 0,
                nominal_name: None,
                cancellation,
            };
            // The producer's edge pointer bit and a structured pointer are the
            // same embedding layer, not two pointer layers.
            let pointer;
            let term = if edge.pointer && !matches!(edge.target, TypeRef::Pointer { .. }) {
                pointer = TypeRef::Pointer {
                    element: Box::new(edge.target.clone()),
                };
                &pointer
            } else {
                &edge.target
            };
            let Some(slot) = lower_type_term(
                &mut memo,
                term,
                &mut hooks,
                &source.context_identities,
                cancellation,
            )?
            else {
                return Ok(None);
            };
            let frontier = memo.type_frontier(slot);
            completion = completion.combine(frontier.completion());
            let [value] = frontier.possible_values() else {
                continue;
            };
            let ty = value.ty();
            embedded.push(ty);
            let Some(implicit_name) = hooks.nominal_name else {
                continue;
            };
            let matches = fields
                .iter()
                .enumerate()
                .filter(|(index, field)| {
                    field_names[*index] == implicit_name
                        && field.value_type.is_some_and(|slot| {
                            memo.type_frontier(slot)
                                .possible_values()
                                .iter()
                                .any(|value| value.ty().identity() == ty.identity())
                        })
                })
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            if let [index] = matches.as_slice() {
                fields[*index].embedded = true;
                fields[*index].value_type = Some(slot);
            } else {
                // A private embedding can lack a retained Field record. Preserve
                // its authored edge rather than silently closing an empty surface.
                if matches.len() > 1 {
                    let reason = source.context_identities.named_unaudited_semantic(
                        member_digest(&owner, b"bifrost-go-model-embedding-unproven:v1").finish(),
                        brokk_bifrost_store_api::resolution::FrozenLabel::GoModelEmbeddingUnproven,
                        "go-model-embedding-field-join-unproven",
                    );
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(reason),
                    ]));
                }
                fields.push(GoStructField {
                    callable_lookup: ResolutionLookupSemanticRecipe::new(
                        Language::Go,
                        ResolutionNamespace::Callable,
                        &implicit_name,
                    )
                    .semantic(&names),
                    embedded: true,
                    field: None,
                    value_type: Some(slot),
                });
                field_names.push(implicit_name);
            }
        }
        let kind = match declarations.declaration.kind {
            Kind::Struct => GoMemberDeclarationKind::Struct { fields },
            Kind::Interface => GoMemberDeclarationKind::Interface {
                methods: interface_methods,
            },
            Kind::Class => GoMemberDeclarationKind::Defined,
            _ => return Ok(Some(None)),
        };
        Ok(
            (!cancellation.is_cancelled()).then_some(Some(GoModelOwnerDeclarations {
                owner,
                declaration: GoMemberDeclaration { definition, kind },
                members_state: declarations.members_state,
                embedded,
                methods,
                completion,
            })),
        )
    }
}
