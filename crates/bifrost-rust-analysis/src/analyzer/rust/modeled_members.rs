//! Rust selection rules over the shared modeled callable surface.

use crate::analyzer::rust::native_points;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModeledTraitOwnersMemo;

use crate::analyzer::rust::rust_import_binder_visible_at_byte;

use crate::analyzer::semantic_model::{
    SemanticModelCallApplication, SemanticModelCallableDisposition, SemanticModelCallableKey,
    SemanticModelSymbol, SemanticModelSymbolKind, TypeRef, symbol_kind_is_callable,
};
use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperation;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::model::Range;

use crate::analyzer::RustAnalyzer;

use crate::analyzer::RustOverlayCrates;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_rust::declarations::rust_node_text;
use brokk_bifrost_rust::graph_support::RustSource;
use brokk_bifrost_rust::prelude::{
    RustEdition, RustPreludeCrate, RustPreludeNamespace, rust_prelude_name,
};

/// Classify the receiver that selected a member, after any dereference.
/// A trait declaration (including a bound or dyn receiver) cannot close a call.
/// Primitive model aliases are recognized by their selected canonical identity.
pub(crate) fn receiver_dispatch_extensibility(
    kind: SemanticModelSymbolKind,
    model_identity: Option<&str>,
) -> Option<brokk_bifrost_core::analyzer::model::DispatchExtensibility> {
    let primitive_alias = kind == SemanticModelSymbolKind::TypeAlias
        && model_identity
            .is_some_and(|name| super::call_conversion::modeled_primitive(name).is_some());
    (primitive_alias
        || matches!(
            kind,
            SemanticModelSymbolKind::Class
                | SemanticModelSymbolKind::Struct
                | SemanticModelSymbolKind::Enum
                | SemanticModelSymbolKind::Union
        ))
    .then_some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Closed)
}

/// A trait fixed by a UFCS path, with its structurally selected type arguments.
pub(crate) struct UfcsTrait<'tree> {
    pub owner: String,
    pub arguments: Option<Vec<tree_sitter::Node<'tree>>>,
}

/// Declaration identity and the implementation evidence proved at this probe.
/// A trait declaration alone never closes its implementation set.
#[derive(Debug)]
pub(crate) struct SelectedMember {
    /// Type-level dereferences proved by selection, independent of flow admission.
    pub receiver_steps: usize,
    unadmitted_receiver_deref: bool,
    adjustments: Box<[crate::analyzer::semantic_model::ReceiverAdjustment]>,
    pub owner: String,
    extensibility: brokk_bifrost_core::analyzer::model::DispatchExtensibility,
    /// The one declaration selected among same-keyed members of `owner`, when
    /// selection narrowed them (#13916). Model consumers bind this record.
    pub external_member_identity:
        Option<brokk_bifrost_analysis::analyzer::resolution::ExternalMemberIdentity>,
    /// True when a scoped receiverful selection already proved the explicit
    /// first argument's nominal owner matches the requested receiver owner.
    pub explicit_self_verified: bool,
}

impl SelectedMember {
    pub(crate) fn proof(
        &self,
        member: &str,
        parameter_count: u32,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof;
        use brokk_bifrost_core::analyzer::model::DispatchExtensibility;
        let proof = match self.extensibility {
            DispatchExtensibility::Closed => ExactExternalCallProof::rust_bound_external_member(
                &self.owner,
                member,
                parameter_count,
            ),
            DispatchExtensibility::Open => {
                ExactExternalCallProof::rust_trait_declaration(&self.owner, member, parameter_count)
            }
        };
        let mut proof = proof.with_external_member_identity(self.external_member_identity.clone());
        proof.unadmitted_receiver_deref = self.unadmitted_receiver_deref;
        proof.receiver_adjustments = self.adjustments.clone();
        proof
    }
}

/// Return the declaring owner, never the written receiver owner, of one
/// applicable member. All collections belong to this call query only.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    site: &ResolvedReferenceSite,
    owner: &str,
    has_receiver: bool,
    parameter_count: u32,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut SelectedResolutionOperation<'analyzer, '_>,
    named_trait: Option<&UfcsTrait<'_>>,
    receiver_application: Option<&TypeRef>,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Option<SelectedMember> {
    select_with_explicit_self_cache(
        analyzer,
        file,
        source,
        site,
        owner,
        has_receiver,
        parameter_count,
        factory,
        operation,
        named_trait,
        receiver_application,
        cancellation,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn select_with_explicit_self_cache<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    site: &ResolvedReferenceSite,
    owner: &str,
    has_receiver: bool,
    parameter_count: u32,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut SelectedResolutionOperation<'analyzer, '_>,
    named_trait: Option<&UfcsTrait<'_>>,
    receiver_application: Option<&TypeRef>,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    explicit_self_cache: Option<&mut Option<Option<TypeRef>>>,
) -> Option<SelectedMember> {
    use brokk_bifrost_core::analyzer::model::DispatchExtensibility;
    let uncancelled = analyzer.active_query_cancellation().unwrap_or_default();
    let cancellation = cancellation.unwrap_or(&uncancelled);
    if cancellation.is_cancelled() {
        return None;
    }
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let active = analyzer.active_semantic_models()?;
    let owner = RustOverlayCrates::new(Some(&overlay)).referenceable_owner(owner)?;
    let rust = resolve_analyzer::<RustAnalyzer>(analyzer)?;
    let scope = AnalyzerQueryScope::new(analyzer);
    let prepared = rust.prepared_syntax(scope.token(), file)?;
    if prepared.source() != source {
        crate::analyzer::rust::std_types::unavailable_proof_input("source_mismatch");
        return None;
    }
    let tree = prepared.tree();
    let function = crate::analyzer::rust::external_calls::call_path_for_site(tree, site)?;
    let callee = brokk_bifrost_rust::structural::call_function_target(function);
    let method = brokk_bifrost_rust::structural::rust_method_call_parts(function);
    let terminal = method
        .map(|(_, member)| member)
        .or_else(|| callee.child_by_field_name("name"))?;
    let member = rust_node_text(terminal, source);
    let expression = method.map(|(receiver, _)| receiver);
    let application = SemanticModelCallApplication::positional(parameter_count);
    let callable_on = |declaring: &SemanticModelSymbol| {
        overlay.callable_for_application(
            SemanticModelCallableKey::new(
                "rust",
                &declaring.qualified_name,
                member,
                has_receiver,
                parameter_count,
            ),
            &application,
        )
    };
    // Explicit UFCS names its trait; an alias own-member surface cannot
    // replace that declaration or prevent the typed trait search below.
    if named_trait.is_none()
        && owner.kind == SemanticModelSymbolKind::TypeAlias
        && super::call_conversion::modeled_primitive(&owner.qualified_name).is_none()
        && brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
            &active, &owner,
        )?
        .alias_target
        .is_none()
    {
        // The declaration owns this evidence independently of expansion.
        // An alias target contributes nothing: this proof remains OPEN and
        // cannot authorize an exact call or a transfer summary (#7219).
        return callable_is_proven(&callable_on(&owner)).then(|| SelectedMember {
            receiver_steps: 0,
            unadmitted_receiver_deref: false,
            adjustments: Box::new([]),
            owner: owner.qualified_name.clone(),
            extensibility: DispatchExtensibility::Open,
            external_member_identity: None,
            explicit_self_verified: false,
        });
    }
    // Scope must be known before certifying even an inherent family: a
    // by-value trait method can precede an inherent borrowed-self method.
    let mut selected_receiver_extensibility =
        receiver_dispatch_extensibility(owner.kind, Some(&owner.qualified_name));
    let mut unadmitted_receiver_deref = false;
    let mut receiver_steps = 0;
    let mut adjustments = Vec::new();
    let mut explicit_self_verified = false;
    let candidates = if let Some(named) = named_trait {
        overlay
            .callable_owners_on_surface(&active, &owner, member)?
            .into_iter()
            .filter(|candidate| candidate.owner.qualified_name == named.owner)
            .collect::<Vec<_>>()
    } else {
        // #13024 (A3): For associated/static calls (`expression.is_none()`) on
        // non-alias owners, the check below returns `None` whenever `owner` has
        // no callable of the requested receiver form AND no visible modeled
        // trait has a matching callable. Because `visible(c) && !callable_on(c).is_empty()`
        // implies `!callable_on(c).is_empty()`, checking the overlay superset
        // first avoids reading or resolving any file imports when no trait in
        // the active overlay can possibly match.
        let prechecked_owner_members =
            if expression.is_none() && owner.kind != SemanticModelSymbolKind::TypeAlias {
                let direct = overlay.members_of_in_family(&owner.id, "rust");
                let owner_has_requested_form = direct.records.iter().any(|record| {
                    record.name == member
                        && symbol_kind_is_callable(record.kind)
                        && record.has_receiver() == has_receiver
                });
                if !owner_has_requested_form {
                    let memo = rust
                        .inner
                        .active_query_request_memo::<ModeledTraitOwnersMemo>()
                        .unwrap_or_else(|| rust.inner.standalone_request_memo());
                    let has_any_trait_candidate = memo
                        .owners(&overlay, analyzer, member)
                        .ok()
                        .is_some_and(|candidates| {
                            candidates
                                .into_iter()
                                .any(|candidate| !callable_on(&candidate).records.is_empty())
                        });
                    if !has_any_trait_candidate {
                        return None;
                    }
                }
                Some(direct)
            } else {
                None
            };
        let receiver_facts = factory.receiver_facts(file, &prepared);
        let (prelude, imports) =
            cached_file_prelude_and_imports(analyzer, factory, operation, file, cancellation)?;
        let mut visible_indices = Vec::new();
        let mut visible_imports = Vec::new();
        for (index, import) in imports.iter().enumerate() {
            if import.path.as_ref().is_some_and(|path| {
                rust_import_binder_visible_at_byte(path, terminal.start_byte(), tree)
            }) {
                visible_indices.push(index);
                visible_imports.push(import.clone());
            }
        }
        let route_frame = |operation: &SelectedResolutionOperation<'analyzer, '_>| {
            rust.retained_operation_read_frame(operation)
                .map_err(|error| {
                    rust.inner.record_store_error(error);
                    super::std_types::unavailable_proof_input(
                        "modeled_member_route_frame_unavailable",
                    );
                })
                .ok()
        };
        let mut source_traits = {
            let _frame = route_frame(operation)?;
            brokk_bifrost_rust::imports::rust_imported_code_units_with(
                rust.crate_naming_caches(),
                rust,
                file,
                &visible_imports,
            )
        };
        let mut external_imports = Vec::new();
        resolve_visible_imports_batched_memoized(
            analyzer,
            rust,
            file,
            source,
            tree,
            &imports,
            &visible_imports,
            visible_indices,
            factory,
            operation,
            cancellation,
            &mut source_traits,
            &mut external_imports,
        )?;
        let lexical = brokk_bifrost_rust::lexical_scope::rust_lexical_scope_index_with(
            rust.inner.adapter().lexical_caches(),
            source,
        );
        let visible = |candidate: &SemanticModelSymbol| {
            let imported = external_imports.iter().any(|import| {
                let Some(path) = &import.path else {
                    return false;
                };
                if !rust_import_binder_visible_at_byte(path, terminal.start_byte(), tree) {
                    return false;
                }
                let mut segments = path.segments.clone();
                if import.is_wildcard {
                    segments.push(candidate.name.clone());
                }
                RustOverlayCrates::new(Some(&overlay))
                    .referenceable_owner(&segments.join("."))
                    .is_some_and(|symbol| symbol.id == candidate.id)
            });
            if imported {
                return true;
            }
            let (edition, crate_name) = &prelude;
            let Some(edition) = RustEdition::from_crate_row(edition) else {
                return false;
            };
            let prelude_crate = match crate_name.as_str() {
                "std" => RustPreludeCrate::Std,
                "core" => RustPreludeCrate::Core,
                _ => return false,
            };
            let standard_owner =
                brokk_bifrost_rust::prelude::rust_prelude_trait_module(&candidate.name)
                    .and_then(|module| {
                        RustOverlayCrates::new(Some(&overlay)).unique_symbol(&format!(
                            "{}.{}.{}",
                            prelude_crate.name(),
                            module,
                            candidate.name
                        ), brokk_bifrost_analysis::analyzer::semantic_model::overlay::RustReexportNamespace::TypeOrModule)
                    })
                    .is_some_and(|symbol| symbol.id == candidate.id);
            // Method lookup retains prelude traits even when an item or import
            // shadows the trait's name for path lookup. For example, importing
            // OtherClone as Clone does not remove std::clone::Clone as a method
            // candidate; both applicable methods must remain ambiguous.
            standard_owner
                && rust_prelude_name(
                    &candidate.name,
                    RustPreludeNamespace::Type,
                    edition,
                    prelude_crate,
                )
                .is_some()
        };
        // The native source inventory can expose traits that packs do not
        // enumerate. Reuse its exact import/declaration identities, including
        // traits in other files and default methods. Without a complete external
        // implementation inventory, such a source candidate keeps applicability
        // open; it must not be erased by one modeled trait's summary.
        let wildcard_imports = visible_imports
            .iter()
            .filter(|import| import.is_wildcard)
            .cloned()
            .collect::<Vec<_>>();
        let mut source_rivals = Vec::new();
        {
            let _frame = route_frame(operation)?;
            for namespace in brokk_bifrost_rust::imports::rust_imported_code_units_with(
                rust.crate_naming_caches(),
                rust,
                file,
                &wildcard_imports,
            ) {
                source_traits.extend(rust.get_direct_children(&namespace));
            }
            source_traits.extend(rust.declarations(file).into_iter().filter(|unit| {
                rust.ranges_of(unit).iter().any(|range| {
                    lexical.item_declaration_visible_at(
                        unit.identifier(),
                        range.start_byte,
                        terminal.start_byte(),
                    )
                })
            }));
            for candidate in source_traits
                .into_iter()
                .filter(|candidate| candidate.is_class())
            {
                let is_trait = match brokk_bifrost_rust::graph_support::is_rust_trait_declaration(
                    rust, &candidate,
                ) {
                    Ok(is_trait) => is_trait,
                    Err(error) => {
                        eprintln!("reading source trait candidate {candidate:?}: {error:?}");
                        crate::analyzer::rust::std_types::cargo_route_proof_stop(
                            "source_trait_scope_unknown",
                            &error,
                        );
                        return None;
                    }
                };
                if is_trait
                    && rust
                        .get_direct_children(&candidate)
                        .iter()
                        .any(|member_candidate| {
                            member_candidate.is_function()
                                && member_candidate.identifier() == member
                        })
                {
                    source_rivals.push(candidate);
                }
            }
        }
        let resolver = super::std_types::model_proof_resolver(
            analyzer,
            factory,
            operation,
            Some(cancellation),
        )?;
        let mut applicability = super::trait_applicability::ModelApplicability::new(
            analyzer,
            rust,
            &overlay,
            &active,
            resolver.as_ref(),
        );
        let lexical_traits = (owner.kind == SemanticModelSymbolKind::Trait)
            .then(|| {
                let ty = receiver_facts.declared_receiver_type(source, tree, expression?)?;
                super::trait_applicability::lexical_receiver_traits(
                    analyzer,
                    file,
                    source,
                    tree,
                    ty,
                    &applicability,
                )
            })
            .flatten();
        // Static and UFCS paths have no field receiver. Their explicit owner
        // still drives the existing typed trait route (for example From::from).
        let explicit_first_arg = if expression.is_none() {
            function
                .parent()
                .filter(|node| node.kind() == "call_expression")
                .and_then(|call| call.child_by_field_name("arguments"))
                .and_then(|args| args.named_child(0))
        } else {
            None
        };
        let declared_receiver_ty = expression
            .and_then(|expression| receiver_facts.declared_receiver_type(source, tree, expression));
        let mut seeded_lexical_scope = false;
        let mut bare_unparameterized_qualifier = false;
        let mut receiver_type = receiver_application
            .cloned()
            .or_else(|| {
                let ty = declared_receiver_ty?;
                seeded_lexical_scope = true;
                applicability.receiver_type(file, source, tree, ty)
            })
            .or_else(|| resolver.modeled_receiver_type(file, expression?))
            .or_else(|| {
                // Qualified inherent calls have no field receiver. Retain
                // their explicit typed owner just as selected_receiver_type
                // already does, including concrete unit arguments, and merge
                // type arguments from the explicit self argument when present.
                if expression.is_some() {
                    return None;
                }
                let qualifier = callee.child_by_field_name("path")?;
                seeded_lexical_scope = true;
                let (ty, is_bare) = applicability
                    .qualifier_receiver_type_classified(file, source, tree, qualifier)?;
                bare_unparameterized_qualifier = is_bare && !has_receiver && named_trait.is_none();
                Some(ty)
            })
            .unwrap_or_else(|| applicability.abstract_receiver(&owner));
        if !seeded_lexical_scope {
            applicability.seed_lexical_scope(
                file,
                source,
                tree,
                declared_receiver_ty.unwrap_or(callee),
            );
        }
        let written_receiver_ty_node = declared_receiver_ty
            .or_else(|| {
                if expression.is_some() {
                    return None;
                }
                let mut qualifier = callee.child_by_field_name("path")?;
                while qualifier.kind() == "bracketed_type" {
                    qualifier = qualifier
                        .child_by_field_name("type")
                        .or_else(|| qualifier.named_child(0))?;
                }
                if qualifier.kind() == "qualified_type" {
                    qualifier = qualifier.child_by_field_name("type")?;
                }
                matches!(
                    qualifier.kind(),
                    "generic_type" | "generic_type_with_turbofish" | "slice_type" | "array_type"
                )
                .then_some(qualifier)
            })
            .or_else(|| {
                (expression.is_none() && has_receiver)
                    .then(|| {
                        explicit_first_arg.and_then(|arg| {
                            receiver_facts.declared_receiver_type(source, tree, arg)
                        })
                    })
                    .flatten()
            });
        let call_arguments = function
            .parent()
            .filter(|node| node.kind() == "call_expression")
            .and_then(|call| call.child_by_field_name("arguments"))
            .map(|args| {
                let mut cursor = args.walk();
                let mut list: Vec<_> = args.named_children(&mut cursor).collect();
                if has_receiver && callee.kind() != "field_expression" {
                    list = list.into_iter().skip(1).collect();
                }
                list
            });
        receiver_type = super::std_types::normalized_receiver_application(analyzer, receiver_type)?;
        // An alias's member set is empty. Probe the canonical application,
        // retaining the shared cursor's fully bound arguments above.
        let owner = if owner.kind == SemanticModelSymbolKind::TypeAlias
            && super::call_conversion::modeled_primitive(&owner.qualified_name).is_none()
        {
            let fallback_owner_ty;
            let mut nominal = if expression.is_some() {
                &receiver_type
            } else {
                fallback_owner_ty = super::std_types::normalized_receiver_application(
                    analyzer,
                    applicability.abstract_receiver(&owner),
                )?;
                &fallback_owner_ty
            };
            while let TypeRef::ByRef { element, .. } = nominal {
                nominal = element;
            }
            applicability.owner(nominal)?
        } else {
            owner
        };
        let owner_members = if expression.is_none() {
            prechecked_owner_members
                .or_else(|| Some(overlay.members_of_in_family(&owner.id, "rust")))
        } else {
            None
        };
        let owner_has_requested_form = owner_members.as_ref().is_some_and(|direct| {
            direct.records.iter().any(|record| {
                record.name == member
                    && symbol_kind_is_callable(record.kind)
                    && record.has_receiver() == has_receiver
            })
        });
        let owner_has_receiverful_member = owner_members.as_ref().is_some_and(|direct| {
            direct.records.iter().any(|record| {
                record.name == member
                    && symbol_kind_is_callable(record.kind)
                    && record.has_receiver()
            })
        });
        if expression.is_none() && !owner_has_requested_form {
            let memo = rust
                .inner
                .active_query_request_memo::<ModeledTraitOwnersMemo>()
                .unwrap_or_else(|| rust.inner.standalone_request_memo());
            let has_visible_trait_candidate = memo
                .owners(&overlay, analyzer, member)
                .ok()
                .is_some_and(|candidates| {
                    candidates.into_iter().any(|candidate| {
                        visible(&candidate) && !callable_on(&candidate).records.is_empty()
                    })
                });
            if !has_visible_trait_candidate {
                return None;
            }
        }
        let need_explicit_self = expression.is_none()
            && receiver_application.is_none()
            && explicit_first_arg.is_some()
            && (has_receiver || owner_has_receiverful_member);
        let mut explicit_self_type = if need_explicit_self {
            if let Some(Some(cached)) = explicit_self_cache.as_deref() {
                cached.clone()
            } else {
                let computed = explicit_first_arg.and_then(|actual| {
                    if cancellation.is_cancelled() {
                        return None;
                    }
                    let declared_self_ty =
                        receiver_facts.declared_receiver_type(source, tree, actual);
                    let mut self_ty = if let Some(ty) = declared_self_ty {
                        applicability.receiver_type(file, source, tree, ty)
                    } else {
                        let mut inner = actual;
                        let mut ref_layers = 0usize;
                        loop {
                            if inner.kind() == "parenthesized_expression"
                                && let Some(child) = inner.named_child(0)
                            {
                                inner = child;
                                continue;
                            }
                            if inner.kind() == "reference_expression"
                                && let Some(child) =
                                    brokk_bifrost_rust::ownership::rust_reference_expression_value(
                                        inner,
                                    )
                            {
                                ref_layers += 1;
                                inner = child;
                                continue;
                            }
                            break;
                        }
                        let mut modeled = resolver.modeled_receiver_type(file, inner)?;
                        for _ in 0..ref_layers {
                            modeled = crate::analyzer::semantic_model::TypeRef::ByRef {
                                element: Box::new(modeled),
                                reference_kind:
                                    crate::analyzer::semantic_model::TypeRefReferenceKind::Lvalue,
                            };
                        }
                        Some(modeled)
                    }?;
                    self_ty = super::std_types::normalized_receiver_application(analyzer, self_ty)?;
                    if declared_self_ty.is_some() {
                        let mut unwrapped = actual;
                        while unwrapped.kind() == "parenthesized_expression" {
                            let Some(child) = unwrapped.named_child(0) else {
                                break;
                            };
                            unwrapped = child;
                        }
                        if unwrapped.kind() == "reference_expression"
                            || receiver_facts.implicit_receiver_is_borrowed(tree, unwrapped)
                        {
                            self_ty = crate::analyzer::semantic_model::TypeRef::ByRef {
                                element: Box::new(self_ty),
                                reference_kind:
                                    crate::analyzer::semantic_model::TypeRefReferenceKind::Lvalue,
                            };
                        }
                    }
                    Some(self_ty)
                });
                if let Some(slot) = explicit_self_cache {
                    *slot = Some(computed.clone());
                }
                computed
            }
        } else {
            None
        };
        if expression.is_none() && receiver_application.is_none() {
            if let Some(self_ty) = &explicit_self_type {
                let mut self_nominal = self_ty;
                while let TypeRef::ByRef { element, .. } = self_nominal {
                    self_nominal = element;
                }
                let self_matches_owner = applicability
                    .owner(self_nominal)
                    .is_some_and(|self_owner| self_owner.id == owner.id);
                if has_receiver {
                    if applicability
                        .owner(self_nominal)
                        .is_some_and(|self_owner| self_owner.id != owner.id)
                    {
                        return None;
                    }
                    if self_matches_owner {
                        explicit_self_verified = true;
                        let mut qual_nominal = &receiver_type;
                        while let TypeRef::ByRef { element, .. } = qual_nominal {
                            qual_nominal = element;
                        }
                        if applicability
                            .owner(qual_nominal)
                            .is_some_and(|q_owner| q_owner.id == owner.id)
                        {
                            receiver_type = applicability
                                .merge_receiver_applications(&receiver_type, self_ty)?;
                        } else {
                            receiver_type = self_ty.clone();
                        }
                    }
                } else if !self_matches_owner {
                    explicit_self_type = None;
                }
            } else if has_receiver {
                let mut qual_nominal = &receiver_type;
                while let TypeRef::ByRef { element, .. } = qual_nominal {
                    qual_nominal = element;
                }
                if applicability
                    .owner(qual_nominal)
                    .is_none_or(|q_owner| q_owner.id != owner.id)
                {
                    receiver_type = super::std_types::normalized_receiver_application(
                        analyzer,
                        applicability.abstract_receiver(&owner),
                    )?;
                }
            }
        }
        let borrowed = expression.and_then(|mut expression| {
            while expression.kind() == "parenthesized_expression" {
                expression = expression.named_child(0)?;
            }
            Some(
                expression.kind() == "reference_expression"
                    || receiver_facts.implicit_receiver_is_borrowed(tree, expression),
            )
        });
        if borrowed == Some(true) {
            receiver_type = crate::analyzer::semantic_model::TypeRef::ByRef {
                element: Box::new(receiver_type),
                reference_kind: crate::analyzer::semantic_model::TypeRefReferenceKind::Lvalue,
            };
        }
        if expression.is_some()
            && owner.kind == SemanticModelSymbolKind::Trait
            && lexical_traits.is_none()
        {
            return None;
        }
        let mut receiver = owner;
        let mut visited = std::collections::HashSet::new();
        let candidates = loop {
            if cancellation.is_cancelled() {
                return None;
            }
            selected_receiver_extensibility =
                receiver_dispatch_extensibility(receiver.kind, Some(&receiver.qualified_name));
            if !visited.insert(receiver.id.clone()) {
                return None;
            }
            let direct = overlay.members_of_in_family(&receiver.id, "rust");
            let family = direct
                .records
                .iter()
                .filter(|record| {
                    lexical_traits.is_none()
                        && record.name == member
                        && symbol_kind_is_callable(record.kind)
                })
                .cloned()
                .collect::<Vec<_>>();
            for candidate in &source_rivals {
                if lexical_traits.is_some()
                    || super::trait_applicability::workspace_trait_may_apply(
                        analyzer,
                        rust,
                        candidate,
                        &receiver,
                        &applicability,
                    )?
                {
                    return None;
                }
            }
            let memo = rust
                .inner
                .active_query_request_memo::<ModeledTraitOwnersMemo>()
                .unwrap_or_else(|| rust.inner.standalone_request_memo());
            // Include external imported and edition-prelude traits, not just
            // source_rivals. Declaration completeness (including the inherent
            // E0592 exemption) never bypasses this call-site competition check.
            let in_scope = memo
                .owners(&overlay, analyzer, member)
                .ok()?
                .into_iter()
                .filter(|candidate| {
                    visible(candidate)
                        || lexical_traits.as_ref().is_some_and(|traits| {
                            traits.iter().any(|bound| bound.id == candidate.id)
                        })
                })
                .collect::<Vec<_>>();
            if expression.is_none()
                && !family
                    .iter()
                    .any(|record| record.has_receiver() == has_receiver)
                && source_rivals.is_empty()
                && in_scope
                    .iter()
                    .all(|candidate| callable_on(candidate).records.is_empty())
            {
                break Vec::new();
            }
            let mut has_inherent = false;
            let mut applicable_inherent_count = 0usize;
            let mut has_trait = false;
            let mut has_any_trait_in_family = false;
            let mut skipped_inapplicable_inherent = false;
            let mut applicable_records = Vec::new();
            let receiver_declaration =
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
                    &active, &receiver,
                );
            for method in &family {
                let fact = applicability.member(method)?;
                match fact.implemented_trait.as_ref() {
                    None => {
                        if receiver.kind != SemanticModelSymbolKind::Trait {
                            let Some(declaration) = receiver_declaration.as_deref() else {
                                super::std_types::incomplete_proof(
                                    "external_receiver_type_arguments_unknown",
                                );
                                return None;
                            };
                            let method_receiver_type =
                                if expression.is_none() && !has_receiver && method.has_receiver() {
                                    explicit_self_type.as_ref().unwrap_or(&receiver_type)
                                } else {
                                    &receiver_type
                                };
                            let opaque_or_generic_receiver = method_receiver_type
                                .contains_unknown()
                                || super::std_types::type_ref_mentions_type_parameter(
                                    method_receiver_type,
                                );
                            let use_bare_qualifier = bare_unparameterized_qualifier
                                && receiver_steps == 0
                                && method.has_receiver() == has_receiver;
                            let call_ctx = super::trait_applicability::InherentCallContext {
                                file,
                                source,
                                tree,
                                receiver_type_node: if receiver_steps == 0 {
                                    written_receiver_ty_node
                                } else {
                                    None
                                },
                                call_arguments: call_arguments.as_deref(),
                                bare_unparameterized_qualifier: use_bare_qualifier,
                            };
                            match applicability.inherent_member_applicability_with_context(
                                &receiver,
                                declaration,
                                method_receiver_type,
                                method,
                                &fact,
                                Some(&call_ctx),
                            ) {
                                super::trait_applicability::InherentMemberApplicability::Applicable => {
                                    if !declaration.type_parameters.is_empty()
                                        && opaque_or_generic_receiver
                                        && !method.callable_family_complete
                                    {
                                        super::std_types::incomplete_proof(
                                            "external_receiver_type_arguments_unknown",
                                        );
                                        return None;
                                    }
                                    has_inherent = true;
                                    applicable_inherent_count += 1;
                                    applicable_records.push((
                                        method.provenance.pack_digest.as_str(),
                                        method.provenance.record_id.as_str(),
                                    ));
                                }
                                super::trait_applicability::InherentMemberApplicability::Inapplicable => {
                                    // Skipping an inapplicable inherent member requires knowing
                                    // no unmodeled inherent sibling on this owner could apply.
                                    if !method.callable_family_complete {
                                        super::std_types::incomplete_proof(
                                            "external_receiver_type_arguments_unknown",
                                        );
                                        return None;
                                    }
                                    skipped_inapplicable_inherent = true;
                                }
                                super::trait_applicability::InherentMemberApplicability::Unknown {
                                    stop_reason,
                                    gap_detail,
                                } => {
                                    super::std_types::incomplete_proof_with_gap(
                                        stop_reason,
                                        gap_detail,
                                    );
                                    return None;
                                }
                            }
                        } else {
                            has_inherent = true;
                            applicable_inherent_count += 1;
                            applicable_records.push((
                                method.provenance.pack_digest.as_str(),
                                method.provenance.record_id.as_str(),
                            ));
                        }
                    }
                    Some(trait_type) => {
                        has_any_trait_in_family = true;
                        let trait_owner = applicability.owner(trait_type)?;
                        if in_scope
                            .iter()
                            .any(|candidate| candidate.id == trait_owner.id)
                        {
                            has_trait = true;
                            applicable_records.push((
                                method.provenance.pack_digest.as_str(),
                                method.provenance.record_id.as_str(),
                            ));
                        }
                    }
                }
            }
            if has_inherent && has_trait {
                return None;
            }
            if bare_unparameterized_qualifier
                && receiver_steps == 0
                && receiver_declaration
                    .as_deref()
                    .is_some_and(|decl| !decl.type_parameters.is_empty())
                && applicable_inherent_count > 1
            {
                super::std_types::incomplete_proof("external_receiver_type_arguments_unknown");
                return None;
            }
            if skipped_inapplicable_inherent && !has_inherent {
                // `callable_family_complete` on a skipped inherent member only certifies
                // that member's receiver form and arity. Advancing past `receiver` (to
                // traits or Deref) for a call of a different arity or receiver form
                // requires either whole-owner completeness or a certified inherent record
                // matching this call's own `(has_receiver, parameter_count)` key.
                let owner_complete = receiver.provenance.completeness
                    == crate::analyzer::semantic_model::SemanticModelCompleteness::Complete;
                let call_key_covered = owner_complete
                    || callable_on(&receiver).records.iter().any(|record| {
                        record.callable_family_complete
                            && applicability
                                .member(record)
                                .is_some_and(|fact| fact.implemented_trait.is_none())
                    });
                if !call_key_covered {
                    super::std_types::incomplete_proof("external_receiver_type_arguments_unknown");
                    return None;
                }
            }
            let active_family_empty = !has_inherent && !has_trait && !has_any_trait_in_family;
            use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::call_applicability::{
                CandidateAssessment, adapter, select_candidate_indices,
            };
            use brokk_bifrost_analysis::analyzer::resolution::{SemanticId, SharedNameId};
            use brokk_bifrost_core::analyzer::structural::callable::CallableRejectionReason;
            let mut assessments = Vec::new();
            for (index, candidate) in in_scope.iter().enumerate() {
                let in_family = family.iter().any(|method| {
                    applicability
                        .member(method)
                        .and_then(|fact| fact.implemented_trait.clone())
                        .and_then(|trait_type| applicability.owner(&trait_type))
                        .is_some_and(|trait_owner| trait_owner.id == candidate.id)
                });
                // Even a trait already represented in the artifact family can
                // acquire a distinct downstream impl with a local argument.
                let possible = if lexical_traits.is_some() {
                    true
                } else {
                    applicability.additional_implementation_may_apply(
                        &receiver,
                        candidate,
                        &receiver_type,
                        || in_family || applicability.provably_absent(&receiver, candidate),
                    )?
                };
                let id =
                    SemanticId::shared_name(SharedNameId::per_request(u32::try_from(index).ok()?));
                assessments.push(if !possible {
                    CandidateAssessment::inapplicable(
                        id,
                        CallableRejectionReason::ReceiverContractMismatch,
                    )
                } else {
                    CandidateAssessment::unknown(id)
                });
            }
            let possible = select_candidate_indices(
                adapter(brokk_bifrost_core::analyzer::model::Language::Rust),
                &assessments,
                &Default::default(),
            );
            if !possible.is_empty() {
                if active_family_empty && possible.len() == 1 {
                    let trait_ = in_scope[possible[0]].clone();
                    let matched = callable_on(&trait_);
                    if receiver_steps > 0 && !adjustment_target_is_shared(&active, &matched) {
                        unadmitted_receiver_deref = true;
                        adjustments.clear();
                    }
                    // Preserve the existing exact implementation route before
                    // falling back to declaration-only evidence. Its complete
                    // callable contract and positive hierarchy path are a
                    // stronger claim than a trait's closed declaration list.
                    if lexical_traits.is_none()
                        && (!has_receiver
                            || (callable_is_proven(&matched)
                                && implementation_is_proven(&trait_, &matched)))
                        && let Some(surface) =
                            overlay.callable_owners_on_surface(&active, &receiver, member)
                    {
                        let reachable = surface
                            .into_iter()
                            .filter(|candidate| candidate.owner.id == trait_.id)
                            .collect::<Vec<_>>();
                        if !reachable.is_empty() {
                            break reachable;
                        }
                    }
                    if has_receiver {
                        let self_forms_known = matched.records.iter().all(|method| {
                            applicability.member(method).is_some_and(|fact| {
                                matches!(fact.self_form,
                                Some(crate::analyzer::semantic_model::RustSelfForm::Value
                                    | crate::analyzer::semantic_model::RustSelfForm::Shared
                                    | crate::analyzer::semantic_model::RustSelfForm::Mutable))
                            })
                        });
                        return (self_forms_known && callable_is_proven(&matched)).then(|| {
                            SelectedMember {
                                receiver_steps,
                                unadmitted_receiver_deref,
                                adjustments: adjustments.clone().into_boxed_slice(),
                                owner: trait_.qualified_name.clone(),
                                extensibility: DispatchExtensibility::Open,
                                external_member_identity: None,
                                explicit_self_verified,
                            }
                        });
                    }
                }
                return None;
            }
            if !active_family_empty {
                if !has_inherent && !has_trait {
                    return None;
                }
                let matched = callable_on(&receiver);
                // The same key can match an inherent item and same-named
                // trait-impl members of this owner. An inherent associated item
                // shadows trait items, and a trait item applies only with its
                // trait in scope; an inherent item beside an in-scope trait item
                // was refused above. When exactly one full-family record applies,
                // select it, so that every model consumer binds that declaration
                // rather than the whole key (#13916). The narrowed match must
                // still prove itself: selection never certifies a record.
                let selected = {
                    let mut applicable = family.iter().filter(|record| {
                        applicable_records.contains(&(
                            record.provenance.pack_digest.as_str(),
                            record.provenance.record_id.as_str(),
                        ))
                    });
                    applicable
                        .next()
                        .filter(|_| family.len() > 1 && applicable.next().is_none())
                }
                .map(|record| {
                    (
                        record.provenance.pack_digest.clone(),
                        record.provenance.record_id.clone(),
                    )
                });
                let identity = selected.as_ref().and_then(|(pack_digest, record_id)| {
                    // An owner whose rows may be missing cannot prove the
                    // identity; without one no consumer could bind the
                    // selected record, so the whole key is kept.
                    brokk_bifrost_analysis::analyzer::store::active_models::external_member_identity_of_record(
                        &active,
                        &receiver.qualified_name,
                        pack_digest,
                        record_id,
                    )
                    .ok()
                    .flatten()
                });
                let (matched, external_member_identity) = match (selected, identity) {
                    (Some((pack_digest, record_id)), Some(identity)) => (
                        overlay.callable_for_selected_application(
                            SemanticModelCallableKey::new(
                                "rust",
                                &receiver.qualified_name,
                                member,
                                has_receiver,
                                parameter_count,
                            ),
                            &application,
                            Some((pack_digest.as_str(), record_id.as_str())),
                        ),
                        Some(identity),
                    ),
                    _ => (matched, None),
                };
                if receiver_steps > 0 && !adjustment_target_is_shared(&active, &matched) {
                    unadmitted_receiver_deref = true;
                    adjustments.clear();
                }
                let extensibility =
                    selected_receiver_extensibility.unwrap_or(DispatchExtensibility::Open);
                return callable_is_proven(&matched).then(|| SelectedMember {
                    receiver_steps,
                    unadmitted_receiver_deref,
                    adjustments: adjustments.clone().into_boxed_slice(),
                    owner: receiver.qualified_name.clone(),
                    extensibility,
                    external_member_identity,
                    explicit_self_verified,
                });
            }
            if !has_receiver || expression.is_none() {
                break Vec::new();
            }
            let mut dereferenced = &receiver_type;
            while let crate::analyzer::semantic_model::TypeRef::ByRef { element, .. } = dereferenced
            {
                dereferenced = element;
            }
            if receiver_steps == brokk_bifrost_analysis::analyzer::store::language_support::MAX_EXPLICIT_RECEIVER_STEPS {
                return None;
            }
            let Some(target) = applicability.deref_target(&receiver, dereferenced) else {
                break Vec::new();
            };
            receiver_steps += 1;
            if let Some(adjustment) = applicability.deref_adjustment(&receiver) {
                adjustments.push(adjustment);
            } else {
                unadmitted_receiver_deref = true;
            }
            receiver = applicability.owner(&target)?;
            receiver_type = target;
        };
        candidates
            .into_iter()
            .filter(|candidate| visible(&candidate.owner))
            .collect::<Vec<_>>()
    };
    let call = function
        .parent()
        .filter(|node| node.kind() == "call_expression")?;
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut arguments = arguments.named_children(&mut cursor).collect::<Vec<_>>();
    if has_receiver && callee.kind() != "field_expression" {
        arguments = arguments.into_iter().skip(1).collect();
    }
    let mut selected = None;
    for candidate in candidates {
        if candidate.hierarchy.is_empty() || candidate.owner.kind != SemanticModelSymbolKind::Trait
        {
            continue;
        }
        let matched = callable_on(&candidate.owner);
        if receiver_steps > 0 && !adjustment_target_is_shared(&active, &matched) {
            unadmitted_receiver_deref = true;
            adjustments.clear();
        }
        if !callable_is_proven(&matched) {
            return None;
        }
        let edge = candidate.hierarchy.last()?;
        let trait_arguments = match &edge.target {
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => arguments,
            _ => return None,
        };
        if let Some(written) = named_trait.and_then(|named| named.arguments.as_ref()) {
            if written.len() != trait_arguments.len() {
                continue;
            }
            let mut applicable = true;
            for (actual, model) in written.iter().zip(trait_arguments) {
                let actual = crate::analyzer::rust::call_conversion::type_conversion_type(
                    analyzer, file, source, *actual,
                )
                .ok()?;
                applicable &=
                    crate::analyzer::rust::call_conversion::matches_model_type(&actual, model)?;
            }
            if !applicable {
                continue;
            }
        }
        if !trait_arguments.is_empty() {
            let declaration =
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
                    &active,
                    &candidate.owner,
                )?;
            if declaration.type_parameters.len() != trait_arguments.len() {
                return None;
            }
            let mut applicable = true;
            for record in &matched.records {
                let signature = record.structured_signature.as_ref()?;
                for (formal, actual) in signature.parameters.iter().zip(&arguments) {
                    let TypeRef::TypeParameter { name } = &formal.r#type else {
                        return None;
                    };
                    let index = declaration
                        .type_parameters
                        .iter()
                        .position(|parameter| parameter == name)?;
                    let actual =
                        crate::analyzer::rust::call_conversion::expression_conversion_type(
                            analyzer, file, source, *actual,
                        )
                        .ok()?;
                    applicable &= crate::analyzer::rust::call_conversion::matches_model_type(
                        &actual,
                        &trait_arguments[index],
                    )?;
                }
            }
            if !applicable {
                continue;
            }
        }
        match &selected {
            Some(_) => return None, // More than one applicable typed impl remains ambiguous.
            None => {
                selected = Some(SelectedMember {
                    receiver_steps,
                    unadmitted_receiver_deref,
                    adjustments: adjustments.clone().into_boxed_slice(),
                    owner: candidate.owner.qualified_name.clone(),
                    extensibility: if implementation_is_proven(&candidate.owner, &matched) {
                        selected_receiver_extensibility.unwrap_or(DispatchExtensibility::Open)
                    } else {
                        DispatchExtensibility::Open
                    },
                    external_member_identity: None,
                    explicit_self_verified,
                })
            }
        }
    }
    selected
}

fn callable_is_proven(
    matched: &crate::analyzer::semantic_model::SemanticModelCallableMatch,
) -> bool {
    matched
        .records
        .iter()
        .all(|record| record.externally_visible())
        && match matched.disposition {
            SemanticModelCallableDisposition::Unique => true,
            SemanticModelCallableDisposition::CompatibleLayout => {
                matched.callable_family_id().is_some()
            }
            _ => false,
        }
}

fn implementation_is_proven(
    owner: &SemanticModelSymbol,
    matched: &crate::analyzer::semantic_model::SemanticModelCallableMatch,
) -> bool {
    use crate::analyzer::semantic_model::SemanticModelCompleteness;
    debug_assert!(!matched.records.is_empty());
    matched
        .records
        .iter()
        .all(|record| record.callable_family_complete)
        || (owner.provenance.completeness == SemanticModelCompleteness::Complete
            && matched.records.iter().all(|record| {
                record.provenance.completeness == SemanticModelCompleteness::Complete
            }))
}

/// A mutable target would require a separate DerefMut call. A shared Deref
/// summary never authorizes that adjustment, even when the Target is identical.
fn adjustment_target_is_shared(
    active: &brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels,
    matched: &crate::analyzer::semantic_model::SemanticModelCallableMatch,
) -> bool {
    !matched.records.is_empty()
        && matched.records.iter().all(|symbol| {
            let records = active.all_member_records_with_id(&symbol.id);
            if let Some(open) = records.open_for_language("rust") {
                let _cause = brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlay::record_open_proof(
                    open,
                    "model_shared_receiver_adjustment",
                );
                return false;
            }
            records
                .rows
                .filter(|record| {
                    record.shard.manifest.semantic_sha256 == symbol.provenance.pack_digest
                })
                .any(|record| {
                    matches!(
                        record.record.self_form,
                        Some(crate::analyzer::semantic_model::RustSelfForm::Shared)
                    )
                })
        })
}

type FilePreludeAndImports = (
    (String, String),
    std::sync::Arc<Vec<brokk_bifrost_core::analyzer::model::ImportInfo>>,
);

fn cached_file_prelude_and_imports<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &SelectedResolutionOperation<'analyzer, '_>,
    file: &ProjectFile,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Option<FilePreludeAndImports> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_core::path_utils::rel_path_string;
    use std::sync::Arc;

    let rel_path = rel_path_string(file);
    let key_before = native_points::ModeledOperationFileKey::from_operation(operation, &rel_path);
    if let Some(cached) = factory
        .modeled_import_scope_memo()
        .lock()
        .expect("modeled import scope memo poisoned")
        .file_imports
        .get(&key_before)
        .cloned()
    {
        cached.receipt.replay(analyzer);
        return Some((cached.prelude.clone(), Arc::clone(&cached.imports)));
    }

    let (result, receipt) = QueryReadReceipt::capture(analyzer, || {
        let prelude = operation
            .rust_prelude_for_caller(file.rel_path(), cancellation)
            .unwrap_or_else(|error| {
                eprintln!("reading selected Rust trait prelude: {error}");
                analyzer.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(error),
                );
                crate::analyzer::rust::std_types::operational_proof_stop(
                    "store_error",
                    brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider,
                );
                None
            })?;
        let imports = crate::analyzer::rust::std_types::selected_import_infos(
            analyzer,
            operation,
            file,
            cancellation,
        )?;
        Some((prelude, Arc::new(imports)))
    });

    let (prelude, imports) = result?;
    let key_after = native_points::ModeledOperationFileKey::from_operation(operation, &rel_path);
    if !cancellation.is_cancelled()
        && !receipt
            .incomplete_reasons()
            .iter()
            .any(|reason| reason.is_execution_dependent())
        && key_after.inventory_fingerprint == key_before.inventory_fingerprint
        && key_after.scope_identity == key_before.scope_identity
    {
        factory
            .modeled_import_scope_memo()
            .lock()
            .expect("modeled import scope memo poisoned")
            .file_imports
            .insert(
                key_after,
                Arc::new(native_points::CachedFilePreludeAndImports {
                    prelude: prelude.clone(),
                    imports: Arc::clone(&imports),
                    receipt,
                }),
            );
    }
    Some((prelude, imports))
}

#[allow(clippy::too_many_arguments)]
fn resolve_visible_imports_batched_memoized<'analyzer, 'imports, S: std::hash::BuildHasher>(
    analyzer: &'analyzer dyn IAnalyzer,
    rust: &RustAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
    visible_imports: &'imports [brokk_bifrost_core::analyzer::model::ImportInfo],
    visible_indices: Vec<usize>,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut SelectedResolutionOperation<'analyzer, '_>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    source_traits: &mut std::collections::HashSet<brokk_bifrost_core::analyzer::model::CodeUnit, S>,
    external_imports: &mut Vec<&'imports brokk_bifrost_core::analyzer::model::ImportInfo>,
) -> Option<()> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_core::path_utils::rel_path_string;
    use std::sync::Arc;

    if visible_imports.is_empty() {
        return Some(());
    }

    let rel_path = rel_path_string(file);
    let key_before = (
        native_points::ModeledOperationFileKey::from_operation(operation, &rel_path),
        visible_indices,
    );
    let cached = {
        let mut memo = factory
            .modeled_import_scope_memo()
            .lock()
            .expect("modeled import scope memo poisoned");
        memo.get_visible_import_resolutions(&key_before)
    };
    if let Some(cached) = cached {
        cached.receipt.replay(analyzer);
        for entry in &cached.entries {
            let import = &visible_imports[entry.visible_index];
            crate::analyzer::rust::std_types::observe_complete_proof_resolution(
                &entry.import_outcome,
            );
            for definition in &entry.import_outcome.definitions {
                if import.is_wildcard {
                    source_traits.extend(rust.get_direct_children(definition));
                }
                source_traits.insert(definition.clone());
            }
            if let Some((root_name, root_outcome)) = &entry.root_outcome {
                crate::analyzer::rust::std_types::observe_complete_proof_resolution(root_outcome);
                if crate::analyzer::rust::external_calls::classify_native_external_root_outcome(
                    analyzer,
                    root_name,
                    root_outcome,
                ) {
                    external_imports.push(import);
                }
            }
        }
        return Some(());
    }

    struct ImportBatchPlan {
        visible_index: usize,
        import_query_pos: usize,
        root_plan: Option<(String, usize)>,
    }

    let mut sites: Vec<ResolvedReferenceSite> = Vec::with_capacity(visible_imports.len() * 2);
    let mut plan: Vec<ImportBatchPlan> = Vec::with_capacity(visible_imports.len());
    for (visible_index, import) in visible_imports.iter().enumerate() {
        let Some((written, focused)) =
            crate::analyzer::rust::external_calls::import_path_in_tree(import, tree, source)
        else {
            continue;
        };
        let text = rust_node_text(focused, source);
        let import_query_pos = sites.len();
        sites.push(ResolvedReferenceSite {
            path: text.to_owned(),
            text: text.to_owned(),
            range: Range {
                start_byte: focused.start_byte(),
                end_byte: focused.end_byte(),
                start_line: focused.start_position().row + 1,
                end_line: focused.end_position().row + 1,
            },
            focus_start_byte: focused.start_byte(),
            focus_end_byte: focused.end_byte(),
        });

        let root_name = rust_node_text(written.root, source);
        let root_plan = if !cancellation.is_cancelled()
            && crate::analyzer::rust::external_calls::native_external_root_precheck(
                root_name,
                written.root.start_byte(),
                tree,
                imports,
            ) {
            let root_query_pos = sites.len();
            sites.push(ResolvedReferenceSite {
                path: root_name.to_owned(),
                text: root_name.to_owned(),
                range: Range {
                    start_byte: written.root.start_byte(),
                    end_byte: written.root.end_byte(),
                    start_line: written.root.start_position().row + 1,
                    end_line: written.root.end_position().row + 1,
                },
                focus_start_byte: written.root.start_byte(),
                focus_end_byte: written.root.end_byte(),
            });
            Some((root_name.to_owned(), root_query_pos))
        } else {
            None
        };

        plan.push(ImportBatchPlan {
            visible_index,
            import_query_pos,
            root_plan,
        });
    }

    if plan.is_empty() {
        return Some(());
    }

    let queries = sites
        .iter()
        .map(|site| BoundedReceiverQuery {
            analyzer,
            file,
            source,
            tree: Some(tree),
            site,
            budget: INTERACTIVE_TYPE_LOOKUP_BUDGET,
            cancellation: Some(cancellation),
        })
        .collect::<Vec<_>>();

    let (resolutions, receipt) = QueryReadReceipt::capture(analyzer, || {
        factory.resolve_points_batched(operation, &queries, cancellation)
    });

    let all_admissible = resolutions.iter().all(|resolution| {
        matches!(
            resolution,
            BoundedResolution::Complete { value, .. }
                if outcome_admissible_for_operation_memo(value)
        )
    });
    let key_after = (
        native_points::ModeledOperationFileKey::from_operation(operation, &rel_path),
        key_before.1,
    );
    if all_admissible
        && !cancellation.is_cancelled()
        && !receipt
            .incomplete_reasons()
            .iter()
            .any(|reason| reason.is_execution_dependent())
        && key_after.0.inventory_fingerprint == key_before.0.inventory_fingerprint
        && key_after.0.scope_identity == key_before.0.scope_identity
    {
        let entries = plan
            .iter()
            .map(|item| {
                let BoundedResolution::Complete {
                    value: import_outcome,
                    ..
                } = &resolutions[item.import_query_pos]
                else {
                    unreachable!("all_admissible verified");
                };
                let root_outcome = item.root_plan.as_ref().map(|(root_name, root_pos)| {
                    let BoundedResolution::Complete { value, .. } = &resolutions[*root_pos] else {
                        unreachable!("all_admissible verified");
                    };
                    (root_name.clone(), value.clone())
                });
                native_points::CachedVisibleImportEntry {
                    visible_index: item.visible_index,
                    import_outcome: import_outcome.clone(),
                    root_outcome,
                }
            })
            .collect();
        factory
            .modeled_import_scope_memo()
            .lock()
            .expect("modeled import scope memo poisoned")
            .visible_import_resolutions
            .insert(
                key_after,
                Arc::new(native_points::CachedVisibleImportResolutions { entries, receipt }),
            );
    }

    for item in &plan {
        let import = &visible_imports[item.visible_index];
        let import_resolution = &resolutions[item.import_query_pos];
        crate::analyzer::rust::std_types::observe_proof_resolution(import_resolution);
        let BoundedResolution::Complete { value, .. } = import_resolution else {
            return None;
        };
        for definition in &value.definitions {
            if import.is_wildcard {
                source_traits.extend(rust.get_direct_children(definition));
            }
            source_traits.insert(definition.clone());
        }
        if let Some((root_name, root_pos)) = &item.root_plan {
            let root_resolution = &resolutions[*root_pos];
            crate::analyzer::rust::std_types::observe_proof_resolution(root_resolution);
            if let BoundedResolution::Complete {
                value: root_value, ..
            } = root_resolution
                && crate::analyzer::rust::external_calls::classify_native_external_root_outcome(
                    analyzer, root_name, root_value,
                )
            {
                external_imports.push(import);
            }
        }
    }
    Some(())
}

/// Reject transient/operational outcomes (provider unavailability, cancellation,
/// budget exhaustion, execution stops, or missing incomplete evidence) from the
/// per-operation visible-import memo while still admitting structural,
/// selection-pinned boundaries (e.g., `OpenBoundary` for external Cargo crates)
/// within the same `(inventory_fingerprint, scope_identity, staged_read_epoch)`.
fn outcome_admissible_for_operation_memo(
    value: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome,
) -> bool {
    use brokk_bifrost_analysis::analyzer::resolution::{
        ResolutionCompletion, ResolutionIncompleteReason,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupReason, DefinitionLookupStatus,
    };

    match value.status {
        DefinitionLookupStatus::Resolved
        | DefinitionLookupStatus::NotAReference
        | DefinitionLookupStatus::NoDefinition
        | DefinitionLookupStatus::UnresolvableImportBoundary
        | DefinitionLookupStatus::Ambiguous
        | DefinitionLookupStatus::UnsupportedLanguage
        | DefinitionLookupStatus::InvalidLocation
        | DefinitionLookupStatus::NotFound => true,
        DefinitionLookupStatus::Unavailable
        | DefinitionLookupStatus::Cancelled
        | DefinitionLookupStatus::ExceededBudget(_) => false,
        DefinitionLookupStatus::Incomplete => {
            let Some(evidence) = &value.incomplete_evidence else {
                return false;
            };
            let native_ok = match &evidence.completion {
                ResolutionCompletion::Complete => true,
                ResolutionCompletion::Incomplete(reasons) => reasons.iter().all(|reason| {
                    !matches!(
                        reason,
                        ResolutionIncompleteReason::Cancelled
                            | ResolutionIncompleteReason::CyclicPrefixDependency(_)
                            | ResolutionIncompleteReason::ReceiverBudgetExhausted(_)
                            | ResolutionIncompleteReason::TimeBudgetExceeded(_)
                            | ResolutionIncompleteReason::Unclassified(_)
                    )
                }),
            };
            let reasons_ok = evidence.reasons.iter().all(|reason| match reason {
                DefinitionLookupReason::Execution(_) => false,
                DefinitionLookupReason::QueryRead { cause, .. } => !cause.is_execution_dependent(),
                _ => true,
            });
            native_ok && reasons_ok
        }
    }
}

#[cfg(test)]
mod operation_memo_admission_tests {
    use super::outcome_admissible_for_operation_memo;
    use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
    use brokk_bifrost_analysis::analyzer::resolution::{
        ResolutionCompletion, ResolutionIncompleteReason, SemanticId,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupEvidence, DefinitionLookupOutcome, DefinitionLookupReason,
        DefinitionLookupStatus,
    };
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;

    fn outcome(
        status: DefinitionLookupStatus,
        incomplete_evidence: Option<DefinitionLookupEvidence>,
    ) -> DefinitionLookupOutcome {
        DefinitionLookupOutcome {
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence,
            modeled_definitions: Vec::new(),
            status,
            reference: None,
            definitions: Vec::new(),
            lexical_definition: None,
            diagnostics: Vec::new(),
        }
    }

    #[test]
    fn rejects_operational_failures_and_admits_structural_boundaries() {
        assert!(outcome_admissible_for_operation_memo(&outcome(
            DefinitionLookupStatus::Resolved,
            None,
        )));
        assert!(!outcome_admissible_for_operation_memo(&outcome(
            DefinitionLookupStatus::Unavailable,
            None,
        )));
        assert!(!outcome_admissible_for_operation_memo(&outcome(
            DefinitionLookupStatus::Cancelled,
            None,
        )));
        assert!(!outcome_admissible_for_operation_memo(&outcome(
            DefinitionLookupStatus::ExceededBudget(ReceiverBudgetLimit::TotalWork),
            None,
        )));
        assert!(!outcome_admissible_for_operation_memo(&outcome(
            DefinitionLookupStatus::Incomplete,
            None,
        )));
        assert!(!outcome_admissible_for_operation_memo(&outcome(
            DefinitionLookupStatus::Incomplete,
            Some(DefinitionLookupEvidence {
                completion: ResolutionCompletion::Incomplete(
                    vec![ResolutionIncompleteReason::Cancelled].into(),
                ),
                reasons: Vec::new(),
                snapshot_stops: Vec::new(),
            }),
        )));
        assert!(!outcome_admissible_for_operation_memo(&outcome(
            DefinitionLookupStatus::Incomplete,
            Some(DefinitionLookupEvidence {
                completion: ResolutionCompletion::Complete,
                reasons: vec![DefinitionLookupReason::Execution(
                    DerivationExecutionCause::Provider,
                )],
                snapshot_stops: Vec::new(),
            }),
        )));
        assert!(outcome_admissible_for_operation_memo(&outcome(
            DefinitionLookupStatus::Incomplete,
            Some(DefinitionLookupEvidence {
                completion: ResolutionCompletion::Incomplete(
                    vec![ResolutionIncompleteReason::UnsupportedSemantic(
                        SemanticId::operation_local(1),
                    )]
                    .into(),
                ),
                reasons: Vec::new(),
                snapshot_stops: Vec::new(),
            }),
        )));
    }
}
