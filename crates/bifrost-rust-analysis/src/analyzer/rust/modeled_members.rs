//! Rust selection rules over the shared modeled callable surface.

use crate::analyzer::rust::native_points;
use brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModeledTraitOwnersMemo;

use crate::analyzer::rust::rust_import_binder_visible_at_byte;

use crate::analyzer::semantic_model::{
    SemanticModelCallApplication, SemanticModelCallableDisposition, SemanticModelCallableKey,
    SemanticModelSymbol, SemanticModelSymbolKind, TypeRef, symbol_kind_is_callable,
};
use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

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
    /// An unjoined generic or primitive impl selected its trait item only.
    trait_item_fallback: bool,
    /// The one declaration selected among same-keyed members of `owner`, when
    /// selection narrowed them (#13916). Model consumers bind this record.
    pub external_member_identity:
        Option<brokk_bifrost_resolution::resolution::ExternalMemberIdentity>,
    receiver_passing_record: Option<brokk_bifrost_analysis::analyzer::semantic::ReceiverOnlyRecord>,
    /// True when a scoped receiverful selection already proved the explicit
    /// first argument's nominal owner matches the requested receiver owner.
    pub explicit_self_verified: bool,
}

impl SelectedMember {
    /// Selection stopped at an open trait item (#16311): the call names a
    /// declaration, never a selected implementation.
    pub(crate) fn is_trait_item_fallback(&self) -> bool {
        self.trait_item_fallback
    }

    pub(crate) fn static_proof(
        &self,
        member: &str,
        parameter_count: u32,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof;
        use brokk_bifrost_core::analyzer::model::DispatchExtensibility;
        let mut proof = ExactExternalCallProof::rust_external_call(
            format!("{}::{member}", self.owner.replace('.', "::")),
            parameter_count,
        )
        .with_external_member_identity(self.external_member_identity.clone());
        if self.trait_item_fallback {
            proof.dispatch_extensibility = Some(DispatchExtensibility::Open);
            proof.declaration_only = true;
        }
        proof
    }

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
        proof.receiver_passing_record = self.receiver_passing_record.clone();
        proof.unadmitted_receiver_deref = self.unadmitted_receiver_deref;
        proof.receiver_adjustments = self.adjustments.clone();
        proof.declaration_only = self.trait_item_fallback;
        proof
    }
}

/// The type a positive implementation fact is checked against. At the first
/// probe step of `(&x).m()`, a `&self` trait method implemented for `x`'s type
/// is found through the by-value step (`Self = typeof(x)`), so the fact is
/// checked against the referent. A plain local declared `&X` or a `&self`
/// receiver names the same referent once `exact_shared_reference` proves it is
/// one shared borrow. By-value, `&mut` and nested-reference receivers keep the
/// receiver itself, which then fails to match (#16311, #16903).
fn positive_fact_actual<'a>(
    applicability: &super::trait_applicability::ModelApplicability<'_, '_>,
    receiver_type: &'a TypeRef,
    receiver_steps: usize,
    shared_borrow_referent: Option<&'a TypeRef>,
    matched: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelCallableMatch,
) -> &'a TypeRef {
    let Some(referent) = shared_borrow_referent else {
        return receiver_type;
    };
    let TypeRef::ByRef { element, .. } = receiver_type else {
        return receiver_type;
    };
    let shared_self = !matched.records.is_empty()
        && matched.records.iter().all(|method| {
            applicability.member(method).is_some_and(|fact| {
                matches!(
                    fact.self_form,
                    Some(crate::analyzer::semantic_model::RustSelfForm::Shared)
                )
            })
        });
    if receiver_steps == 0 && shared_self && **element == *referent {
        referent
    } else {
        receiver_type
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
    operation: &mut dyn RustSelectedOperation<'_>,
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
        super::external_calls::MethodSite::Primary,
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
    operation: &mut dyn RustSelectedOperation<'_>,
    named_trait: Option<&UfcsTrait<'_>>,
    receiver_application: Option<&TypeRef>,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    explicit_self_cache: Option<&mut Option<Option<TypeRef>>>,
    syntax: super::external_calls::MethodSite<'_>,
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
    // Look up any enclosing request's sealed memo BEFORE opening the local
    // AnalyzerQueryScope below, so standalone calls outside a request keep using
    // the per-factory memo rather than allocating a one-shot request registry.
    let request_memo = rust
        .inner
        .active_query_request_registry()
        .and_then(|registry| registry.memo::<native_points::ModeledImportScopeRequestMemo>());
    let scope = AnalyzerQueryScope::new(analyzer);
    let prepared = rust.prepared_syntax(scope.token(), file)?;
    if prepared.source() != source {
        crate::analyzer::rust::std_types::unavailable_proof_input(
            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SourceMismatch,
        );
        return None;
    }
    let source_oid: [u8; 20] = prepared
        .source_oid()
        .as_bytes()
        .try_into()
        .expect("git2::Oid is 20 bytes");
    let tree = prepared.tree();
    let function = syntax.function(tree, site)?;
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
            trait_item_fallback: false,
            external_member_identity: None,
            receiver_passing_record: None,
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
    let mut named_trait_item_fallback = false;
    let mut proven_trait_owner = None;
    let candidates = if let Some(named) = named_trait {
        let declaration =
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
                &active, &owner,
            )?;
        // A generic or primitive owner's erased hierarchy cannot say which
        // instantiation implements the named trait, and a missing member row
        // in a possibly partial inventory does not prove the trait's default
        // body. Its concrete self type must prove the positive fact, and even
        // then the call selects only the open trait item. Exactness comes only
        // from an impl header or a trusted complete inventory.
        if matches!(
            super::trait_applicability::trait_member_applicability(
                &owner,
                &declaration,
                &TypeRef::Unknown,
                None
            ),
            super::trait_applicability::InherentMemberApplicability::Unknown { .. }
        ) {
            let trait_owner =
                RustOverlayCrates::new(Some(&overlay)).referenceable_owner(&named.owner)?;
            // The caller probes a receiverless then a receiver shape. A shape the
            // trait has no callable for is no candidate and records no stop.
            if callable_on(&trait_owner).records.is_empty() {
                return None;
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
            // A bracketed `<Self as Trait>::f` writes the implementing type
            // itself. Lower it as the method-call route lowers a declared
            // receiver type; any argument it leaves unknown stays unproven
            // in `positive_direct_trait_implementation`.
            let written_self = if receiver_application.is_none()
                && expression.is_none()
                && let Some(qualifier) = callee
                    .child_by_field_name("path")
                    .filter(|path| path.kind() == "bracketed_type")
            {
                applicability
                    .qualifier_receiver_type_classified(file, source, tree, qualifier)
                    .map(|(ty, _)| ty)
                    .and_then(|ty| super::std_types::normalized_receiver_application(analyzer, ty))
            } else {
                None
            };
            // `Trait::f(x)` / `Trait::f(&x)` infers `Self` from its first
            // argument: a plain binding whose written type is not a reference,
            // passed by value to a `self` method or by one shared borrow to a
            // `&self` method.
            let argument_self = if receiver_application.is_none()
                && written_self.is_none()
                && expression.is_none()
                && has_receiver
            {
                let receiver_facts = factory.receiver_facts(file, &prepared, Some(cancellation));
                function
                    .parent()
                    .filter(|node| node.kind() == "call_expression")
                    .and_then(|call| call.child_by_field_name("arguments"))
                    .and_then(|arguments| arguments.named_child(0))
                    .and_then(|mut argument| {
                        while argument.kind() == "parenthesized_expression" {
                            argument = argument.named_child(0)?;
                        }
                        let borrowed =
                            brokk_bifrost_rust::ownership::rust_reference_expression_value(
                                argument,
                            );
                        let mut value = borrowed.unwrap_or(argument);
                        while value.kind() == "parenthesized_expression" {
                            value = value.named_child(0)?;
                        }
                        if borrowed.is_some()
                            && brokk_bifrost_rust::ownership::rust_reference_is_mutable(argument)
                            || !matches!(value.kind(), "identifier" | "self")
                        {
                            return None;
                        }
                        let declared =
                            receiver_facts.declared_receiver_type(source, tree, value)?;
                        if declared.kind() == "reference_type" {
                            return None;
                        }
                        let expected = if borrowed.is_some() {
                            crate::analyzer::semantic_model::RustSelfForm::Shared
                        } else {
                            crate::analyzer::semantic_model::RustSelfForm::Value
                        };
                        let matched = callable_on(&trait_owner);
                        if matched.records.is_empty()
                            || !matched.records.iter().all(|record| {
                                applicability
                                    .member(record)
                                    .is_some_and(|fact| fact.self_form.as_ref() == Some(&expected))
                            })
                        {
                            return None;
                        }
                        applicability.receiver_type(file, source, tree, declared)
                    })
                    .and_then(|ty| super::std_types::normalized_receiver_application(analyzer, ty))
            } else {
                None
            };
            let Some(actual) = receiver_application
                .or(written_self.as_ref())
                .or(argument_self.as_ref())
            else {
                super::std_types::incomplete_proof("external_receiver_type_arguments_unknown");
                return None;
            };
            if !applicability.positive_direct_trait_implementation(&owner, actual, &trait_owner) {
                super::std_types::incomplete_proof("external_receiver_type_arguments_unknown");
                return None;
            }
            selected_receiver_extensibility = Some(DispatchExtensibility::Open);
            named_trait_item_fallback = true;
            proven_trait_owner = Some(trait_owner);
        }
        // The proven positive fact names the trait even when no hierarchy edge
        // joins the owner to it (a cross-document impl), and an owner surface
        // the hierarchy cannot fully walk does not weaken that fact. The
        // trait's own declaration is the candidate, never an impl record.
        let hierarchy = overlay.callable_owners_on_surface(&active, &owner, member);
        let mut candidates = if proven_trait_owner.is_some() {
            hierarchy.unwrap_or_default()
        } else {
            hierarchy?
        }
        .into_iter()
        .filter(|candidate| candidate.owner.qualified_name == named.owner)
        .collect::<Vec<_>>();
        if candidates.is_empty()
            && let Some(trait_owner) = &proven_trait_owner
        {
            candidates = overlay
                .callable_owners_on_surface(&active, trait_owner, member)?
                .into_iter()
                .filter(|candidate| candidate.owner.id == trait_owner.id)
                .collect();
        }
        candidates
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
        let receiver_facts = factory.receiver_facts(file, &prepared, Some(cancellation));
        let active_model_set_hash = active.active_model_set_hash();
        let file_scope = cached_file_prelude_and_imports(
            analyzer,
            factory,
            operation,
            file,
            source_oid,
            active_model_set_hash,
            request_memo.as_deref(),
            cancellation,
        )?;
        let prelude = file_scope.prelude();
        let imports = file_scope.imports();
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
        // The selected rows list module-level imports only. A trait imported in
        // an enclosing block is a method candidate too (#22820).
        let (block_indices, block_imports) = visible_block_imports(
            analyzer,
            rust,
            file,
            source,
            tree,
            terminal.start_byte(),
            cancellation,
        )?;
        fn route_frame<'input>(
            rust: &RustAnalyzer,
            operation: &dyn RustSelectedOperation<'input>,
        ) -> Option<super::RetainedOperationReadFrame<'input>> {
            rust.retained_operation_read_frame(operation)
                .map_err(|error| {
                    rust.inner.record_store_error(error);
                    super::std_types::unavailable_proof_input(
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModeledMemberRouteFrameUnavailable,
                    );
                })
                .ok()
        }
        let mut source_traits = {
            let _frame = route_frame(rust, operation)?;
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
            source_oid,
            active_model_set_hash,
            imports,
            &[],
            &visible_imports,
            visible_indices,
            factory,
            operation,
            request_memo.as_deref(),
            cancellation,
            &mut source_traits,
            &mut external_imports,
        )?;
        // A batch of their own lets calls in different blocks share the
        // module-level batch above. It also expands their globs, from the module
        // each one resolves to. Only workspace traits are taken from it: they
        // can block a modeled answer, never supply one. Supplying them (#11423)
        // waits for #22862, or correct `std::io::Write` findings are lost.
        if !block_imports.is_empty() {
            let mut modeled_block_imports = Vec::new();
            resolve_visible_imports_batched_memoized(
                analyzer,
                rust,
                file,
                source,
                tree,
                source_oid,
                active_model_set_hash,
                imports,
                &block_imports,
                &block_imports,
                block_indices
                    .into_iter()
                    .map(|index| imports.len() + index)
                    .collect(),
                factory,
                operation,
                request_memo.as_deref(),
                cancellation,
                &mut source_traits,
                &mut modeled_block_imports,
            )?;
        }
        let lexical = brokk_bifrost_rust::lexical_scope::rust_lexical_scope_index_for_prepared_with(
            rust.inner.adapter().lexical_caches(),
            &prepared,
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
            let (edition, crate_name) = prelude;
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
            let _frame = route_frame(rust, operation)?;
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
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SourceTraitScopeUnknown,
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
        // `(&x).m()` with a plain binding `x` of a non-reference type is one
        // shared borrow of `x`'s type. `ByRef` records no mutability and the
        // declared type can omit reference layers, so this syntactic shape
        // names its referent; `exact_shared_reference` below covers a plain
        // local declared `&X` and a `&self` receiver.
        let shared_borrow_referent = expression.and_then(|mut expression| {
            while expression.kind() == "parenthesized_expression" {
                expression = expression.named_child(0)?;
            }
            let mut value =
                brokk_bifrost_rust::ownership::rust_reference_expression_value(expression)?;
            while value.kind() == "parenthesized_expression" {
                value = value.named_child(0)?;
            }
            (!brokk_bifrost_rust::ownership::rust_reference_is_mutable(expression)
                && matches!(value.kind(), "identifier" | "self")
                && !matches!(receiver_type, TypeRef::ByRef { .. }))
            .then(|| receiver_type.clone())
        });
        // `Type::m(&x)` infers `Self` from its first argument, which is the
        // same single shared borrow of a plain binding.
        let shared_borrow_referent = shared_borrow_referent.or_else(|| {
            if !has_receiver {
                return None;
            }
            let mut argument = explicit_first_arg?;
            while argument.kind() == "parenthesized_expression" {
                argument = argument.named_child(0)?;
            }
            let mut value =
                brokk_bifrost_rust::ownership::rust_reference_expression_value(argument)?;
            while value.kind() == "parenthesized_expression" {
                value = value.named_child(0)?;
            }
            if brokk_bifrost_rust::ownership::rust_reference_is_mutable(argument)
                || !matches!(value.kind(), "identifier" | "self")
            {
                return None;
            }
            match &explicit_self_type {
                Some(TypeRef::ByRef { element, .. })
                    if !matches!(**element, TypeRef::ByRef { .. }) =>
                {
                    Some((**element).clone())
                }
                _ => None,
            }
        });
        if borrowed == Some(true) {
            receiver_type = crate::analyzer::semantic_model::TypeRef::ByRef {
                element: Box::new(receiver_type),
                reference_kind: crate::analyzer::semantic_model::TypeRefReferenceKind::Lvalue,
            };
        }
        // The lowered type does not say whether a reference is shared. A
        // `&self`-only family may certify its member only when the receiver
        // is exactly one shared reference to the nominal owner, so a call
        // that is not provably that falls back to the reference-rule rival.
        let exact_shared_reference = expression.is_some_and(|mut expression| {
            if !matches!(
                &receiver_type,
                TypeRef::ByRef { element, .. } if !matches!(**element, TypeRef::ByRef { .. })
            ) {
                return false;
            }
            while expression.kind() == "parenthesized_expression" {
                let Some(child) = expression.named_child(0) else {
                    return false;
                };
                expression = child;
            }
            match expression.kind() {
                "reference_expression" => !brokk_bifrost_rust::ownership::rust_reference_is_mutable(expression),
                "self" => {
                    let mut node = expression.parent();
                    while let Some(current) = node
                        && current.kind() != "function_item"
                    {
                        node = current.parent();
                    }
                    node.and_then(|function| function.child_by_field_name("parameters"))
                        .and_then(|parameters| {
                            let mut cursor = parameters.walk();
                            parameters
                                .children(&mut cursor)
                                .find(|child| child.kind() == "self_parameter")
                        })
                        .is_some_and(|parameter| {
                            super::semantic::rust_declared_receiver_mode(parameter)
                                == brokk_bifrost_analysis::analyzer::semantic::ReceiverMode::SharedBorrow
                        })
                }
                "identifier" => declared_receiver_ty.is_some_and(|ty| {
                    ty.kind() == "reference_type"
                        && !brokk_bifrost_rust::ownership::rust_reference_is_mutable(ty)
                        && ty
                            .child_by_field_name("type")
                            .is_some_and(|inner| inner.kind() != "reference_type")
                }),
                _ => false,
            }
        });
        // `exact_shared_reference` proves the two gaps the syntactic `(&x)` case
        // could not read from `ByRef`: the borrow is shared and exactly one layer.
        // A plain local declared `&X` or a `&self` receiver therefore names the
        // same nominal referent for the by-value Self fact check (#16903).
        let shared_borrow_referent = shared_borrow_referent.or_else(|| {
            if !exact_shared_reference {
                return None;
            }
            match &receiver_type {
                TypeRef::ByRef { element, .. } if !matches!(**element, TypeRef::ByRef { .. }) => {
                    Some((**element).clone())
                }
                _ => None,
            }
        });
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
            let mut skipped_uncertified_inherent = false;
            let mut applicable_records = Vec::new();
            let mut unknown_trait_owners = Vec::new();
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
                                    skipped_uncertified_inherent |= !method.callable_family_complete;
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
                            let declaration = receiver_declaration.as_deref()?;
                            match super::trait_applicability::trait_member_applicability(
                                &receiver, declaration, &receiver_type, Some(&fact),
                            ) {
                                super::trait_applicability::InherentMemberApplicability::Applicable => {
                                    has_trait = true;
                                    applicable_records.push((method.provenance.pack_digest.as_str(), method.provenance.record_id.as_str()));
                                }
                                super::trait_applicability::InherentMemberApplicability::Inapplicable => {}
                                super::trait_applicability::InherentMemberApplicability::Unknown { .. } => {
                                    unknown_trait_owners.push(trait_owner.id.clone());
                                }
                            }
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
                if skipped_uncertified_inherent {
                    super::std_types::incomplete_proof("external_receiver_type_arguments_unknown");
                    return None;
                }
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
            use brokk_bifrost_core::analyzer::structural::callable::CallableRejectionReason;
            use brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::{
                CandidateAssessment, adapter, select_candidate_indices,
            };
            use brokk_bifrost_resolution::resolution::{SemanticId, SharedNameId};
            // On an unborrowed receiver, inherent value and shared members win
            // before or at the first probe a reference impl can reach.
            let mut matched = callable_on(&receiver);
            let previously_earlier_inherent = receiver_steps == 0
                && !matches!(receiver_type, TypeRef::ByRef { .. })
                && has_inherent
                && callable_is_proven(&matched)
                && matched.records.iter().any(|method| {
                    applicable_records.contains(&(
                        method.provenance.pack_digest.as_str(),
                        method.provenance.record_id.as_str(),
                    )) && applicability.member(method).is_some_and(|fact| {
                        fact.implemented_trait.is_none()
                            && matches!(
                                fact.self_form,
                                Some(
                                    crate::analyzer::semantic_model::RustSelfForm::Value
                                        | crate::analyzer::semantic_model::RustSelfForm::Shared
                                )
                            )
                    })
                });
            let mut selected_identity = None;
            if family.len() > 1 {
                let mut applicable = family.iter().filter(|record| {
                    applicable_records.contains(&(
                        record.provenance.pack_digest.as_str(),
                        record.provenance.record_id.as_str(),
                    ))
                });
                if let Some(record) = applicable.next().filter(|_| applicable.next().is_none())
                    && let Some(identity) = brokk_bifrost_analysis::analyzer::store::active_models::external_member_identity_of_record(
                        &active,
                        &receiver.qualified_name,
                        &record.provenance.pack_digest,
                        &record.provenance.record_id,
                        "rust",
                    ).ok().flatten()
                {
                    selected_identity = Some(identity);
                    matched = overlay.callable_for_selected_application(
                        SemanticModelCallableKey::new(
                            "rust", &receiver.qualified_name, member, has_receiver, parameter_count,
                        ),
                        &application,
                        Some((&record.provenance.pack_digest, &record.provenance.record_id)),
                    );
                }
            }
            let inherent_proven = |matched: &_| {
                callable_is_proven(matched)
                    || inherent_callable_is_proven(
                        matched,
                        &receiver,
                        &active,
                        &applicability,
                        &applicable_records,
                        applicable_inherent_count,
                        (
                            if expression.is_none()
                                && !has_receiver
                                && matched
                                    .records
                                    .first()
                                    .is_some_and(|record| record.has_receiver())
                            {
                                explicit_self_type.as_ref().unwrap_or(&receiver_type)
                            } else {
                                &receiver_type
                            },
                            bare_unparameterized_qualifier,
                        ),
                    )
            };
            let inherent_form = (has_inherent
                && matched.records.len() == 1
                && inherent_proven(&matched)
                && applicable_records.contains(&(
                    matched.records[0].provenance.pack_digest.as_str(),
                    matched.records[0].provenance.record_id.as_str(),
                )))
            .then(|| applicability.member(&matched.records[0]))
            .flatten()
            .filter(|fact| fact.implemented_trait.is_none())
            .and_then(|fact| match fact.self_form {
                Some(crate::analyzer::semantic_model::RustSelfForm::Value) => Some(0),
                Some(crate::analyzer::semantic_model::RustSelfForm::Shared) => Some(1),
                Some(crate::analyzer::semantic_model::RustSelfForm::Mutable) => Some(2),
                _ => None,
            });
            let earlier_inherent = previously_earlier_inherent
                || receiver_steps == 0
                    && if matches!(receiver_type, TypeRef::ByRef { .. }) {
                        exact_shared_reference && inherent_form == Some(1)
                    } else {
                        inherent_form.is_some_and(|pass| pass <= 1)
                    };
            let mut assessments = Vec::new();
            for (index, candidate) in in_scope.iter().enumerate() {
                // Only a proven inherent form can shadow a trait candidate, so
                // the trait's member inventory is read only in that case.
                let shadowed = inherent_form.is_some_and(|inherent_pass| {
                    let named = overlay.members_named_for(&candidate.id, member, "rust");
                    let mut trait_callables = named
                        .records
                        .iter()
                        .filter(|record| symbol_kind_is_callable(record.kind))
                        .peekable();
                    !matches!(
                        named.disposition,
                        crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
                    ) && trait_callables.peek().is_some()
                        && trait_callables
                            .filter(|record| {
                                crate::analyzer::semantic_model::member_has_receiver(record)
                            })
                            .all(|record| {
                                applicability.member(record).is_some_and(|fact| {
                                    let trait_pass = match fact.self_form {
                                        Some(
                                            crate::analyzer::semantic_model::RustSelfForm::Value,
                                        ) => 0,
                                        Some(
                                            crate::analyzer::semantic_model::RustSelfForm::Shared,
                                        ) => 1,
                                        Some(
                                            crate::analyzer::semantic_model::RustSelfForm::Mutable,
                                        ) => 2,
                                        _ => return false,
                                    };
                                    if expression.is_none() {
                                        true
                                    } else if !matches!(receiver_type, TypeRef::ByRef { .. }) {
                                        inherent_pass <= trait_pass
                                    } else {
                                        exact_shared_reference
                                            && receiver_steps == 0
                                            && inherent_pass == 1
                                    }
                                })
                            })
                        && (expression.is_none()
                            || !matches!(receiver_type, TypeRef::ByRef { .. })
                            || (exact_shared_reference
                                && receiver_steps == 0
                                && inherent_pass == 1))
                });
                let in_family = family.iter().any(|method| {
                    if !applicable_records.contains(&(
                        method.provenance.pack_digest.as_str(),
                        method.provenance.record_id.as_str(),
                    )) {
                        return false;
                    }
                    applicability
                        .member(method)
                        .and_then(|fact| fact.implemented_trait.clone())
                        .and_then(|trait_type| applicability.owner(&trait_type))
                        .is_some_and(|trait_owner| trait_owner.id == candidate.id)
                });
                let reference_rival = expression.is_some()
                    && !earlier_inherent
                    && applicability.reference_rule_may_match(
                        &receiver,
                        candidate,
                        receiver_steps == 0 && !matches!(receiver_type, TypeRef::ByRef { .. }),
                    );
                let family_shared = family
                    .iter()
                    .filter(|method| {
                        applicability
                            .member(method)
                            .and_then(|fact| fact.implemented_trait.clone())
                            .and_then(|trait_type| applicability.owner(&trait_type))
                            .is_some_and(|trait_owner| trait_owner.id == candidate.id)
                    })
                    .all(|method| {
                        applicability.member(method).is_some_and(|fact| {
                            matches!(
                                fact.self_form,
                                Some(crate::analyzer::semantic_model::RustSelfForm::Shared)
                            )
                        })
                    });
                // Do not turn this uncertainty into a declaration-only selection
                // or advance to Deref: neither identifies the missing impl member.
                // A trait-declared member has no receiver-owned record, so
                // `in_family` is false although nothing on the receiver
                // competes with it. When the receiver owns no member at all
                // and is exactly one shared reference at its own probe, the
                // in-scope trait's own member is the only selectable
                // declaration. A receiver-owned member can still lose to a
                // reference impl, and `&mut` or nested references can reach
                // one before the nominal member (#16297), so only this shape
                // is exempt.
                let trait_declared_shared_member =
                    active_family_empty && receiver_steps == 0 && exact_shared_reference;
                if reference_rival
                    && !trait_declared_shared_member
                    && (!in_family
                        || (matches!(receiver_type, TypeRef::ByRef { .. })
                            && !(family_shared && receiver_steps == 0 && exact_shared_reference)))
                {
                    super::std_types::incomplete_proof("rust_reference_method_rival_unresolved");
                    return None;
                }
                // Even a trait already represented in the artifact family can
                // acquire a distinct downstream impl with a local argument.
                let possible = if shadowed {
                    false
                } else if lexical_traits.is_some() {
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
            if !unknown_trait_owners.is_empty() {
                // Unknown member rows remain rivals. A positive impl fact can
                // establish the trait declaration, never the identity of a row.
                if !has_inherent && !has_trait {
                    let candidate = in_scope.iter().find(|candidate| {
                        unknown_trait_owners.iter().all(|id| *id == candidate.id)
                    });
                    if let Some(trait_) = candidate
                        && possible
                            .iter()
                            .all(|index| in_scope[*index].id == trait_.id)
                        && applicability.positive_defaulted_trait_implementation(
                            &receiver,
                            positive_fact_actual(
                                &applicability,
                                &receiver_type,
                                receiver_steps,
                                shared_borrow_referent.as_ref(),
                                &callable_on(trait_),
                            ),
                            trait_,
                        )
                    {
                        let matched = callable_on(trait_);
                        let self_forms_known = matched.records.iter().all(|method| {
                            applicability.member(method).is_some_and(|fact| {
                                matches!(fact.self_form,
                                    Some(crate::analyzer::semantic_model::RustSelfForm::Value
                                        | crate::analyzer::semantic_model::RustSelfForm::Shared
                                        | crate::analyzer::semantic_model::RustSelfForm::Mutable))
                            })
                        });
                        if (!has_receiver || self_forms_known) && callable_is_proven(&matched) {
                            if receiver_steps > 0 && !adjustment_target_is_shared(&active, &matched)
                            {
                                unadmitted_receiver_deref = true;
                                adjustments.clear();
                            }
                            return Some(SelectedMember {
                                receiver_steps,
                                unadmitted_receiver_deref,
                                adjustments: adjustments.clone().into_boxed_slice(),
                                owner: trait_.qualified_name.clone(),
                                extensibility: DispatchExtensibility::Open,
                                trait_item_fallback: true,
                                external_member_identity: None,
                                receiver_passing_record: None,
                                explicit_self_verified,
                            });
                        }
                    }
                }
                super::std_types::incomplete_proof("external_receiver_type_arguments_unknown");
                return None;
            }
            if !possible.is_empty() {
                if active_family_empty && possible.len() == 1 {
                    let trait_ = in_scope[possible[0]].clone();
                    let matched = callable_on(&trait_);
                    // An impl may use the provided trait method and have no
                    // member row at all. On an unjoined generic/primitive
                    // owner, possibility alone cannot select that method.
                    let unjoined_owner = lexical_traits.is_none()
                        && matches!(
                            super::trait_applicability::trait_member_applicability(
                                &receiver,
                                receiver_declaration.as_deref()?,
                                &receiver_type,
                                None,
                            ),
                            super::trait_applicability::InherentMemberApplicability::Unknown { .. }
                        );
                    if unjoined_owner
                        && !applicability.positive_defaulted_trait_implementation(
                            &receiver,
                            positive_fact_actual(
                                &applicability,
                                &receiver_type,
                                receiver_steps,
                                shared_borrow_referent.as_ref(),
                                &matched,
                            ),
                            &trait_,
                        )
                    {
                        super::std_types::incomplete_proof(
                            "external_receiver_type_arguments_unknown",
                        );
                        return None;
                    }
                    if receiver_steps > 0 && !adjustment_target_is_shared(&active, &matched) {
                        unadmitted_receiver_deref = true;
                        adjustments.clear();
                    }
                    // Preserve the existing exact implementation route before
                    // falling back to declaration-only evidence. Its complete
                    // callable contract and positive hierarchy path are a
                    // stronger claim than a trait's closed declaration list.
                    if lexical_traits.is_none()
                        && !unjoined_owner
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
                    if has_receiver || unjoined_owner {
                        let self_forms_known = matched.records.iter().all(|method| {
                            applicability.member(method).is_some_and(|fact| {
                                matches!(fact.self_form,
                                Some(crate::analyzer::semantic_model::RustSelfForm::Value
                                    | crate::analyzer::semantic_model::RustSelfForm::Shared
                                    | crate::analyzer::semantic_model::RustSelfForm::Mutable))
                            })
                        });
                        return ((!has_receiver || self_forms_known)
                            && callable_is_proven(&matched))
                        .then(|| SelectedMember {
                            receiver_steps,
                            unadmitted_receiver_deref,
                            adjustments: adjustments.clone().into_boxed_slice(),
                            owner: trait_.qualified_name.clone(),
                            extensibility: DispatchExtensibility::Open,
                            trait_item_fallback: unjoined_owner,
                            external_member_identity: None,
                            receiver_passing_record: None,
                            explicit_self_verified,
                        });
                    }
                }
                return None;
            }
            if !active_family_empty {
                if !has_inherent && !has_trait {
                    return None;
                }
                // The same key can match an inherent item and same-named
                // trait-impl members of this owner. An inherent associated item
                // shadows trait items, and a trait item applies only with its
                // trait in scope; an inherent item beside an in-scope trait item
                // was refused above. When exactly one full-family record applies,
                // select it, so that every model consumer binds that declaration
                // rather than the whole key (#13916). The narrowed match must
                // still prove itself: selection never certifies a record.
                // A singleton accepted family is exact receiver-form evidence,
                // but does not change the descriptor used by model binding.
                let receiver_passing_record = if has_receiver
                    && family.len() == 1
                    && applicable_records.contains(&(
                        family[0].provenance.pack_digest.as_str(),
                        family[0].provenance.record_id.as_str(),
                    )) {
                    use brokk_bifrost_analysis::analyzer::semantic::ReceiverPassingMode;
                    applicability
                        .member(&family[0])
                        .and_then(|fact| match &fact.self_form {
                            Some(crate::analyzer::semantic_model::RustSelfForm::Shared) => {
                                Some(ReceiverPassingMode::Shared)
                            }
                            Some(crate::analyzer::semantic_model::RustSelfForm::Mutable) => {
                                Some(ReceiverPassingMode::Mutable)
                            }
                            Some(crate::analyzer::semantic_model::RustSelfForm::Value) => {
                                Some(ReceiverPassingMode::Owned)
                            }
                            _ => None,
                        })
                        .map(|mode| {
                            brokk_bifrost_analysis::analyzer::semantic::ReceiverOnlyRecord {
                                pack_digest: family[0].provenance.pack_digest.as_str().into(),
                                record_id: family[0].provenance.record_id.as_str().into(),
                                mode,
                            }
                        })
                } else {
                    None
                };
                let external_member_identity = selected_identity;
                if has_inherent
                    && !callable_is_proven(&matched)
                    && matched.records.len() == 1
                    && matched.records[0].has_receiver()
                    && !applicability
                        .member(&matched.records[0])
                        .is_some_and(|fact| {
                            matches!(
                                fact.self_form,
                                Some(
                                    crate::analyzer::semantic_model::RustSelfForm::Value
                                        | crate::analyzer::semantic_model::RustSelfForm::Shared
                                        | crate::analyzer::semantic_model::RustSelfForm::Mutable
                                )
                            )
                        })
                {
                    return None;
                }
                if receiver_steps > 0 && !adjustment_target_is_shared(&active, &matched) {
                    unadmitted_receiver_deref = true;
                    adjustments.clear();
                }
                let extensibility =
                    selected_receiver_extensibility.unwrap_or(DispatchExtensibility::Open);
                return inherent_proven(&matched).then(|| SelectedMember {
                    receiver_steps,
                    unadmitted_receiver_deref,
                    adjustments: adjustments.clone().into_boxed_slice(),
                    owner: receiver.qualified_name.clone(),
                    extensibility,
                    trait_item_fallback: false,
                    external_member_identity,
                    receiver_passing_record,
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
        // A candidate without a hierarchy edge is acceptable only as the trait
        // a positive fact proved: that trait has no type parameters, so no
        // edge is needed to supply its arguments.
        let proven_without_edge = candidate.hierarchy.is_empty()
            && proven_trait_owner
                .as_ref()
                .is_some_and(|proven| proven.id == candidate.owner.id);
        if (candidate.hierarchy.is_empty() && !proven_without_edge)
            || candidate.owner.kind != SemanticModelSymbolKind::Trait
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
        let trait_arguments: &[TypeRef] = match candidate.hierarchy.last() {
            Some(edge) => match &edge.target {
                TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => arguments,
                _ => return None,
            },
            None => &[],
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
                    trait_item_fallback: named_trait_item_fallback,
                    external_member_identity: None,
                    receiver_passing_record: None,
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

/// A rustdoc inherent declaration can close a partial generic owner only for
/// the concrete receiver whose applicability was proved at this call site.
fn inherent_callable_is_proven(
    matched: &crate::analyzer::semantic_model::SemanticModelCallableMatch,
    receiver: &SemanticModelSymbol,
    active: &brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels,
    applicability: &super::trait_applicability::ModelApplicability<'_, '_>,
    applicable_records: &[(&str, &str)],
    applicable_inherent_count: usize,
    actual: (&TypeRef, bool),
) -> bool {
    use crate::analyzer::semantic_model::{
        ArtifactExtractionKind, MemberKind, SemanticModelCallableIncompleteReason,
    };
    if matched.disposition
        != SemanticModelCallableDisposition::Incomplete(
            SemanticModelCallableIncompleteReason::PartialModel,
        )
        || matched.possible != Some(SemanticModelCallableDisposition::Unique)
        || matched.records.len() != 1
        || applicable_inherent_count != 1
        || receiver.language != "rust"
        || receiver_dispatch_extensibility(receiver.kind, Some(&receiver.qualified_name)).is_none()
        || actual.1
    {
        return false;
    }
    let nominal = match actual.0 {
        TypeRef::ByRef { element, .. } => element.as_ref(),
        other => other,
    };
    if nominal.contains_unknown()
        || super::std_types::type_ref_mentions_type_parameter(nominal)
        || nominal.contains_erased_rust_type_equality()
    {
        return false;
    }
    let record = &matched.records[0];
    if !record.externally_visible()
        || record.language != "rust"
        || record.owner_id.as_deref() != Some(receiver.id.as_str())
        || !applicable_records.contains(&(
            record.provenance.pack_digest.as_str(),
            record.provenance.record_id.as_str(),
        ))
        || !applicability.member(record).is_some_and(|fact| {
            fact.implemented_trait.is_none() && fact.inherent_impl_bounds.is_some()
        })
        || !receiver
            .provenance
            .extraction
            .as_ref()
            .is_some_and(|extraction| {
                extraction.kind == ArtifactExtractionKind::RustdocJsonSet
                    && record.provenance.extraction.as_ref() == Some(extraction)
            })
    {
        return false;
    }
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::{
        rust_has_unconditional_member_record, rust_unconditional_owner_declaration,
    };
    rust_unconditional_owner_declaration(active, receiver).is_some()
        && rust_has_unconditional_member_record(active, record, |row| {
            row.owner == receiver.id
                && row.implemented_trait.is_none()
                && matches!(
                    row.member_kind,
                    MemberKind::Method | MemberKind::Function | MemberKind::Constructor
                )
        })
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
                    brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelSharedReceiverAdjustment,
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

/// The closed-census input for [`owner_inventory_complete_for_name`]: whether
/// the workspace and dependency trait impls whose `Self` is the owner are
/// enumerated for one method name among the in-scope traits. The caller
/// supplies it per owner and name. No census exists yet (#16121 supplies one),
/// so production callers pass `NotAvailable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TraitImplCensus {
    NotAvailable,
    #[allow(dead_code, reason = "constructed by the #16121 trait-impl census")]
    Closed,
}

/// Whether probing past `owner` may skip it: the owner's member inventory is
/// complete for the method name being probed. Both parts are required:
///
/// 1. `TypeFact.callable_surface_complete` on every active record for the
///    owner, read through the activated readers (it certifies the pinned std
///    source set only, and an owner's methods can span packs), and
/// 2. a closed trait-impl census, because a workspace trait implemented for
///    the owner can add a method of the same name that probing selects first.
///
/// `Ok` means neither adds a method; `Err` carries the typed reason. This
/// states the contract that inherent-before-trait selection (#16121) reuses.
/// It does not change modeled selection.
pub(super) fn owner_inventory_complete_for_name(
    active: &brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels,
    owner_id: &str,
    census: TraitImplCensus,
) -> Result<(), brokk_bifrost_analysis::analyzer::semantic::UnknownReceiverPassing> {
    use brokk_bifrost_analysis::analyzer::semantic::UnknownReceiverPassing::SkippedOwnerInventoryIncomplete;
    let records = active.all_type_records_with_id(owner_id);
    if let Some(open) = records.open_for_language("rust") {
        let _cause = brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlay::record_open_proof(
            open,
            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelOwnerInventory,
        );
        return Err(SkippedOwnerInventoryIncomplete);
    }
    // An owner's inherent methods can span packs (`slice` in core and alloc),
    // so every active shard's record for the owner must close its surface.
    let mut seen = false;
    for record in records.rows {
        seen = true;
        if !record.record.callable_surface_complete {
            return Err(SkippedOwnerInventoryIncomplete);
        }
    }
    if !seen {
        return Err(SkippedOwnerInventoryIncomplete);
    }
    require_closed_trait_census(census)
}

pub(super) fn require_closed_trait_census(
    census: TraitImplCensus,
) -> Result<(), brokk_bifrost_analysis::analyzer::semantic::UnknownReceiverPassing> {
    match census {
        TraitImplCensus::Closed => Ok(()),
        TraitImplCensus::NotAvailable => Err(
            brokk_bifrost_analysis::analyzer::semantic::UnknownReceiverPassing::CensusNotAvailable,
        ),
    }
}

enum CachedPreludeAndImports {
    Request(
        brokk_bifrost_core::retention_budget::BudgetedValue<
            native_points::RetainedFilePreludeAndImports,
        >,
    ),
    Factory(std::sync::Arc<native_points::CachedFilePreludeAndImports>),
    Uncached {
        prelude: (String, String),
        imports: Vec<brokk_bifrost_core::analyzer::model::ImportInfo>,
    },
}

impl CachedPreludeAndImports {
    fn prelude(&self) -> &(String, String) {
        match self {
            Self::Request(entry) => &entry.prelude,
            Self::Factory(entry) => &entry.prelude,
            Self::Uncached { prelude, .. } => prelude,
        }
    }

    fn imports(&self) -> &[brokk_bifrost_core::analyzer::model::ImportInfo] {
        match self {
            Self::Request(entry) => &entry.imports,
            Self::Factory(entry) => &entry.imports,
            Self::Uncached { imports, .. } => imports,
        }
    }
}

/// The `use` leaves of the blocks around `byte` in its own module, each with its
/// position in the file's canonical import projection. A leaf is left out only
/// when its `cfg` is proven inactive.
fn visible_block_imports(
    analyzer: &dyn IAnalyzer,
    rust: &RustAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    byte: usize,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Option<(
    Vec<usize>,
    Vec<brokk_bifrost_core::analyzer::model::ImportInfo>,
)> {
    use brokk_bifrost_rust::imports::{RustImportOwner, rust_module_extent_at};
    use brokk_bifrost_rust::selected_context::RustSelectedActivation;
    let Ok(projection) = brokk_bifrost_rust::lexical_scope::rust_import_projection_with(
        rust.inner.adapter().lexical_caches(),
        tree,
        source,
        &|| !cancellation.is_cancelled(),
    ) else {
        note_cancelled_proof_stop();
        return None;
    };
    let module = rust_module_extent_at(tree.root_node(), source, byte);
    let visible = projection
        .iter()
        .enumerate()
        .filter(|(_, projected)| {
            matches!(projected.owner, RustImportOwner::LocalOnly { .. })
                && projected.owner.visible_at(module, byte)
        })
        .collect::<Vec<_>>();
    let conditions = visible
        .iter()
        .map(|(_, projected)| projected.cfg_condition.clone())
        .collect::<Vec<_>>();
    let activations = crate::analyzer::rust::std_types::selected_cfg_activations(
        analyzer,
        file,
        &conditions,
        cancellation,
    )
    .activations;
    if cancellation.is_cancelled() {
        note_cancelled_proof_stop();
        return None;
    }
    Some(
        visible
            .into_iter()
            .zip(activations)
            .filter(|(_, activation)| *activation != RustSelectedActivation::Inactive)
            .map(|((index, projected), _)| (index, projected.import.info.clone()))
            .unzip(),
    )
}

fn note_cancelled_proof_stop() {
    crate::analyzer::rust::std_types::operational_proof_stop(
        brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled("cancelled"),
    );
}

#[allow(clippy::too_many_arguments)]
fn cached_file_prelude_and_imports<'analyzer>(
    analyzer: &'analyzer dyn IAnalyzer,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    source_oid: [u8; 20],
    active_model_set_hash: &str,
    request_memo: Option<&native_points::ModeledImportScopeRequestMemo>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Option<CachedPreludeAndImports> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_core::path_utils::{rel_path_string, workspace_relative_slash_path};
    use brokk_bifrost_core::retention_budget::BudgetedValue;
    use std::sync::Arc;

    if cancellation.is_cancelled() {
        note_cancelled_proof_stop();
        return None;
    }

    let rel_path = rel_path_string(file);
    let canonical_caller_path = workspace_relative_slash_path(file.rel_path());
    let input_epoch_before = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
    let project_gen_before = analyzer.project().analysis_generation();
    let inventory_fingerprint_before = operation.inventory().fingerprint();
    let scope_identity_before = operation.inventory().scope_identity();
    let local_key_before = native_points::ModeledOperationFileKey::from_operation(
        operation,
        project_gen_before,
        input_epoch_before,
        active_model_set_hash,
        &rel_path,
    );
    // Preserve the zero-SQLite operation-local fast path for repeated modeled
    // calls on the same unchanged selected operation before consulting the
    // cross-operation request memo (which runs SQLite freshness witnesses).
    if let Some(local_key) = &local_key_before {
        let cached = factory
            .modeled_import_scope_memo()
            .lock()
            .expect("modeled import scope memo poisoned")
            .file_imports
            .get(local_key)
            .cloned();
        if let Some(cached) = cached {
            match cached {
                native_points::FactoryFileImportsEntry::Factory { entry, .. } => {
                    brokk_bifrost_core::profile_count!("rust.modeled_file_imports.factory_hits", 1);
                    entry.receipt.replay(analyzer);
                    return Some(CachedPreludeAndImports::Factory(entry));
                }
                native_points::FactoryFileImportsEntry::Request {
                    retained,
                    main_data_version,
                    read_snapshot_epochs,
                    ..
                } => {
                    let current_snapshots = operation.read_snapshot_epochs();
                    let still_current = operation.promoted_publication_remains_current(
                        main_data_version,
                        read_snapshot_epochs,
                    );
                    if cancellation.is_cancelled() {
                        note_cancelled_proof_stop();
                        return None;
                    }
                    if still_current
                        && brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
                            == input_epoch_before
                        && analyzer.project().analysis_generation() == project_gen_before
                    {
                        if current_snapshots != read_snapshot_epochs
                            && let Some(native_points::FactoryFileImportsEntry::Request {
                                read_snapshot_epochs: slot,
                                ..
                            }) = factory
                                .modeled_import_scope_memo()
                                .lock()
                                .expect("modeled import scope memo poisoned")
                                .file_imports
                                .get_mut(local_key)
                        {
                            *slot = current_snapshots;
                        }
                        brokk_bifrost_core::profile_count!(
                            "rust.modeled_file_imports.factory_hits",
                            1
                        );
                        retained.receipt.replay(analyzer);
                        return Some(CachedPreludeAndImports::Request(BudgetedValue::Retained(
                            retained,
                        )));
                    }
                }
            }
        }
    }

    let stage_state_before =
        request_memo.and_then(|_| operation.request_memo_caller_macro_stage_state(file.rel_path()));
    if let (Some(req_memo), Some(stage_before)) = (request_memo, stage_state_before) {
        let req_key = native_points::RequestModeledFileKey {
            inventory_fingerprint: inventory_fingerprint_before,
            routing_digest: stage_before.routing_digest,
            overlay_oids_digest: stage_before.overlay_oids_digest,
            scope_identity: scope_identity_before,
            store_identity: stage_before.store_identity,
            reader_serial: stage_before.reader_serial,
            main_data_version: stage_before.main_data_version,
            analyzer_input_epoch: input_epoch_before,
            operation_analysis_generation: stage_before.operation_analysis_generation,
            project_analysis_generation: project_gen_before,
            canonical_caller_path: canonical_caller_path.clone(),
            source_oid,
            active_model_set_hash: active_model_set_hash.to_owned(),
            caller_macro_staged: stage_before.caller_macro_staged,
        };
        if let Some(hit) = req_memo.file_imports.peek(&req_key) {
            // Revalidate publication state first (SQLite probe) and then recheck
            // live in-memory inputs (cancellation, analyzer_input_epoch, project
            // generation) immediately before replaying the cached receipt.
            let stage_still_matches = operation
                .request_memo_caller_macro_stage_state(file.rel_path())
                == Some(stage_before);
            if cancellation.is_cancelled() {
                note_cancelled_proof_stop();
                return None;
            }
            if stage_still_matches
                && brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
                    == input_epoch_before
                && analyzer.project().analysis_generation() == project_gen_before
            {
                hit.receipt.replay(analyzer);
                req_memo
                    .file_import_hits
                    .0
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                brokk_bifrost_core::profile_count!("rust.modeled_file_imports.request_hits", 1);
                if let Some(local_key) = local_key_before {
                    factory
                        .modeled_import_scope_memo()
                        .lock()
                        .expect("modeled import scope memo poisoned")
                        .insert_promoted_file_imports(
                            factory.retention_budget(),
                            local_key,
                            hit.clone(),
                            stage_before.main_data_version,
                            operation.read_snapshot_epochs(),
                        );
                }
                return Some(CachedPreludeAndImports::Request(BudgetedValue::Retained(
                    hit,
                )));
            }
        }
        req_memo
            .file_import_misses
            .0
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        brokk_bifrost_core::profile_count!("rust.modeled_file_imports.request_misses", 1);
    } else {
        if request_memo.is_none() {
            brokk_bifrost_core::profile_count!("rust.modeled_file_imports.bypass_no_registry", 1);
        } else {
            brokk_bifrost_core::profile_count!("rust.modeled_file_imports.bypass_staged_before", 1);
        }
        brokk_bifrost_core::profile_count!("rust.modeled_file_imports.factory_misses", 1);
    }

    let (result, mut receipt) = QueryReadReceipt::capture(analyzer, || {
        let prelude = operation
            .rust_prelude_for_caller(file.rel_path(), cancellation)
            .unwrap_or_else(|error| {
                eprintln!("reading selected Rust trait prelude: {error}");
                analyzer.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(error),
                );
                crate::analyzer::rust::std_types::operational_proof_stop(
                    brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StoreError));
                None
            })?;
        let imports = crate::analyzer::rust::std_types::selected_import_infos(
            analyzer,
            operation,
            file,
            cancellation,
        )?;
        Some((prelude, imports))
    });

    let (prelude, imports) = result?;
    let input_epoch_after = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
    let project_gen_after = analyzer.project().analysis_generation();
    let inventory_fingerprint_after = operation.inventory().fingerprint();
    let scope_identity_after = operation.inventory().scope_identity();
    let local_key_after = native_points::ModeledOperationFileKey::from_operation(
        operation,
        project_gen_after,
        input_epoch_after,
        active_model_set_hash,
        &rel_path,
    );
    let admissible = !cancellation.is_cancelled()
        && receipt.reads_allow_request_replay()
        && !receipt
            .incomplete_reasons()
            .iter()
            .any(|reason| reason.is_execution_dependent())
        && inventory_fingerprint_after == inventory_fingerprint_before
        && scope_identity_after == scope_identity_before
        && input_epoch_after == input_epoch_before
        && project_gen_after == project_gen_before;
    if admissible {
        if let (Some(req_memo), Some(stage_before)) = (request_memo, stage_state_before) {
            let stage_state_after =
                operation.request_memo_caller_macro_stage_state(file.rel_path());
            if stage_state_after == Some(stage_before)
                && !cancellation.is_cancelled()
                && brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
                    == input_epoch_before
                && analyzer.project().analysis_generation() == project_gen_before
            {
                receipt.retain_root();
                let req_key = native_points::RequestModeledFileKey {
                    inventory_fingerprint: inventory_fingerprint_after,
                    routing_digest: stage_before.routing_digest,
                    overlay_oids_digest: stage_before.overlay_oids_digest,
                    scope_identity: scope_identity_after,
                    store_identity: stage_before.store_identity,
                    reader_serial: stage_before.reader_serial,
                    main_data_version: stage_before.main_data_version,
                    analyzer_input_epoch: input_epoch_after,
                    operation_analysis_generation: stage_before.operation_analysis_generation,
                    project_analysis_generation: project_gen_after,
                    canonical_caller_path,
                    source_oid,
                    active_model_set_hash: active_model_set_hash.to_owned(),
                    caller_macro_staged: stage_before.caller_macro_staged,
                };
                let inserted = req_memo.file_imports.insert(
                    req_key,
                    native_points::RetainedFilePreludeAndImports {
                        prelude,
                        imports,
                        receipt,
                    },
                );
                if let (BudgetedValue::Retained(retained), Some(local_key)) =
                    (&inserted, local_key_after)
                {
                    factory
                        .modeled_import_scope_memo()
                        .lock()
                        .expect("modeled import scope memo poisoned")
                        .insert_promoted_file_imports(
                            factory.retention_budget(),
                            local_key,
                            retained.clone(),
                            stage_before.main_data_version,
                            operation.read_snapshot_epochs(),
                        );
                }
                return Some(CachedPreludeAndImports::Request(inserted));
            }
            // Mixed snapshot: do not admit into request or per-factory memo.
            return Some(CachedPreludeAndImports::Uncached { prelude, imports });
        }
        if let Some(local_key) = local_key_after {
            if request_memo.is_some() {
                receipt.retain_root();
            }
            let entry = Arc::new(native_points::CachedFilePreludeAndImports {
                prelude,
                imports: Arc::new(imports),
                receipt,
            });
            factory
                .modeled_import_scope_memo()
                .lock()
                .expect("modeled import scope memo poisoned")
                .insert_factory_file_imports(
                    request_memo.map(|_| factory.retention_budget()),
                    local_key,
                    Arc::clone(&entry),
                );
            return Some(CachedPreludeAndImports::Factory(entry));
        }
    }
    Some(CachedPreludeAndImports::Uncached { prelude, imports })
}

fn apply_cached_visible_import_entries<'imports, S: std::hash::BuildHasher>(
    analyzer: &dyn IAnalyzer,
    rust: &RustAnalyzer,
    visible_imports: &'imports [brokk_bifrost_core::analyzer::model::ImportInfo],
    entries: &[native_points::CachedVisibleImportEntry],
    source_traits: &mut std::collections::HashSet<brokk_bifrost_core::analyzer::model::CodeUnit, S>,
    external_imports: &mut Vec<&'imports brokk_bifrost_core::analyzer::model::ImportInfo>,
) {
    for entry in entries {
        let import = &visible_imports[entry.visible_index];
        crate::analyzer::rust::std_types::observe_complete_proof_resolution(&entry.import_outcome);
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
}

#[allow(clippy::too_many_arguments)]
fn resolve_visible_imports_batched_memoized<'analyzer, 'imports, S: std::hash::BuildHasher>(
    analyzer: &'analyzer dyn IAnalyzer,
    rust: &RustAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    source_oid: [u8; 20],
    active_model_set_hash: &str,
    imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
    // Imports the selected rows do not list. Joined to `imports` only when a
    // memo miss needs them, so a hit allocates nothing for them.
    extra_imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
    visible_imports: &'imports [brokk_bifrost_core::analyzer::model::ImportInfo],
    visible_indices: Vec<usize>,
    factory: &native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
    request_memo: Option<&native_points::ModeledImportScopeRequestMemo>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    source_traits: &mut std::collections::HashSet<brokk_bifrost_core::analyzer::model::CodeUnit, S>,
    external_imports: &mut Vec<&'imports brokk_bifrost_core::analyzer::model::ImportInfo>,
) -> Option<()> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_core::path_utils::{rel_path_string, workspace_relative_slash_path};
    use std::sync::Arc;

    if visible_imports.is_empty() {
        return Some(());
    }
    if cancellation.is_cancelled() {
        note_cancelled_proof_stop();
        return None;
    }

    let rel_path = rel_path_string(file);
    let canonical_caller_path = workspace_relative_slash_path(file.rel_path());
    let initial_input_epoch = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
    let initial_project_gen = analyzer.project().analysis_generation();
    // Preserve the zero-SQLite operation-local fast path for repeated modeled
    // calls on the same unchanged selected operation before running SQLite
    // freshness probes or eager macro preparation.
    if let Some(initial_local_key) = native_points::ModeledOperationFileKey::from_operation(
        operation,
        initial_project_gen,
        initial_input_epoch,
        active_model_set_hash,
        &rel_path,
    ) {
        let lookup_key = (initial_local_key, visible_indices.clone());
        let cached = factory
            .modeled_import_scope_memo()
            .lock()
            .expect("modeled import scope memo poisoned")
            .visible_import_resolutions
            .get(&lookup_key)
            .cloned();
        if let Some(cached) = cached {
            match cached {
                native_points::FactoryVisibleImportsEntry::Factory { entry, .. } => {
                    factory
                        .modeled_import_scope_memo()
                        .lock()
                        .expect("modeled import scope memo poisoned")
                        .note_visible_import_hit();
                    brokk_bifrost_core::profile_count!(
                        "rust.modeled_visible_imports.factory_hits",
                        1
                    );
                    entry.receipt.replay(analyzer);
                    apply_cached_visible_import_entries(
                        analyzer,
                        rust,
                        visible_imports,
                        &entry.entries,
                        source_traits,
                        external_imports,
                    );
                    return Some(());
                }
                native_points::FactoryVisibleImportsEntry::Request {
                    retained,
                    prep_receipt,
                    main_data_version,
                    read_snapshot_epochs,
                    ..
                } => {
                    let current_snapshots = operation.read_snapshot_epochs();
                    let still_current = operation.promoted_publication_remains_current(
                        main_data_version,
                        read_snapshot_epochs,
                    );
                    if cancellation.is_cancelled() {
                        note_cancelled_proof_stop();
                        return None;
                    }
                    if still_current
                        && brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
                            == initial_input_epoch
                        && analyzer.project().analysis_generation() == initial_project_gen
                    {
                        {
                            let mut memo = factory
                                .modeled_import_scope_memo()
                                .lock()
                                .expect("modeled import scope memo poisoned");
                            memo.note_visible_import_hit();
                            if current_snapshots != read_snapshot_epochs
                                && let Some(native_points::FactoryVisibleImportsEntry::Request {
                                    read_snapshot_epochs: slot,
                                    ..
                                }) = memo.visible_import_resolutions.get_mut(&lookup_key)
                            {
                                *slot = current_snapshots;
                            }
                        }
                        brokk_bifrost_core::profile_count!(
                            "rust.modeled_visible_imports.factory_hits",
                            1
                        );
                        if let Some(prep_receipt) = &prep_receipt {
                            prep_receipt.replay(analyzer);
                        }
                        retained.receipt.replay(analyzer);
                        apply_cached_visible_import_entries(
                            analyzer,
                            rust,
                            visible_imports,
                            &retained.entries,
                            source_traits,
                            external_imports,
                        );
                        return Some(());
                    }
                }
            }
        }
    }

    // Skip SQLite probes and eager macro staging when no visible import maps to
    // a point query (for example, bare `use *;` with no resolvable path token).
    if !visible_imports.iter().any(|import| {
        crate::analyzer::rust::external_calls::import_path_in_tree(import, tree, source).is_some()
    }) {
        return Some(());
    }

    // Gate the request-memo stage probe strictly on `request_memo.is_some()` so
    // standalone factory-only callers pay zero SQLite witness or overlay-hash
    // overhead. When a pristine operation enters under an active request, stage
    // `file`'s own macro frontiers up front (capturing its read receipt so both
    // request-memo misses and promoted factory hits replay the macro inputs) so
    // misses and hits enter at `caller_macro_staged: true` while still honoring
    // cancellation / failures.
    let mut stage_state_before =
        request_memo.and_then(|_| operation.request_memo_caller_macro_stage_state(file.rel_path()));
    let mut allow_factory_memo = true;
    let mut prep_receipt: Option<QueryReadReceipt> = None;
    if stage_state_before.is_some_and(|stage| !stage.caller_macro_staged) {
        use brokk_bifrost_resolution::operation::rust::SelectedResolutionStageOutcome;
        let (prep_outcome, captured_prep) = QueryReadReceipt::capture(analyzer, || {
            operation.prepare_selected_macro_frontiers_for_files(&[file.rel_path()], cancellation)
        });
        match prep_outcome {
            Ok(SelectedResolutionStageOutcome::Ready) => {
                if cancellation.is_cancelled() {
                    note_cancelled_proof_stop();
                    return None;
                }
                prep_receipt = Some(captured_prep);
                stage_state_before =
                    operation.request_memo_caller_macro_stage_state(file.rel_path());
            }
            Ok(SelectedResolutionStageOutcome::Cancelled) => {
                note_cancelled_proof_stop();
                return None;
            }
            Ok(SelectedResolutionStageOutcome::Unavailable(_))
            | Ok(SelectedResolutionStageOutcome::Stale(_))
            | Err(_) => {
                // Do not fall through to the factory memo (whose key has no
                // analysis-generation field) after a stale/unavailable/error
                // preparation outcome; let `resolve_points_batched` observe it.
                stage_state_before = None;
                allow_factory_memo = false;
            }
        }
    }
    if cancellation.is_cancelled() {
        note_cancelled_proof_stop();
        return None;
    }

    let input_epoch_before = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
    let project_gen_before = analyzer.project().analysis_generation();
    let inventory_fingerprint_before = operation.inventory().fingerprint();
    let scope_identity_before = operation.inventory().scope_identity();
    let local_key_before = native_points::ModeledOperationFileKey::from_operation(
        operation,
        project_gen_before,
        input_epoch_before,
        active_model_set_hash,
        &rel_path,
    );
    if let (Some(req_memo), Some(stage_before)) = (request_memo, stage_state_before) {
        let req_key = native_points::RequestVisibleImportsKey {
            file: native_points::RequestModeledFileKey {
                inventory_fingerprint: inventory_fingerprint_before,
                routing_digest: stage_before.routing_digest,
                overlay_oids_digest: stage_before.overlay_oids_digest,
                scope_identity: scope_identity_before,
                store_identity: stage_before.store_identity,
                reader_serial: stage_before.reader_serial,
                main_data_version: stage_before.main_data_version,
                analyzer_input_epoch: input_epoch_before,
                operation_analysis_generation: stage_before.operation_analysis_generation,
                project_analysis_generation: project_gen_before,
                canonical_caller_path: canonical_caller_path.clone(),
                source_oid,
                active_model_set_hash: active_model_set_hash.to_owned(),
                caller_macro_staged: stage_before.caller_macro_staged,
            },
            visible_indices: visible_indices.clone(),
        };
        if let Some(hit) = req_memo.visible_imports.peek(&req_key) {
            // Revalidate publication state first (SQLite probe) and then recheck
            // live in-memory inputs (cancellation, analyzer_input_epoch, project
            // generation) immediately before replaying the cached receipt.
            let stage_still_matches = operation
                .request_memo_caller_macro_stage_state(file.rel_path())
                == Some(stage_before);
            if cancellation.is_cancelled() {
                note_cancelled_proof_stop();
                return None;
            }
            if stage_still_matches
                && brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
                    == input_epoch_before
                && analyzer.project().analysis_generation() == project_gen_before
            {
                hit.receipt.replay(analyzer);
                req_memo
                    .visible_import_hits
                    .0
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                brokk_bifrost_core::profile_count!("rust.modeled_visible_imports.request_hits", 1);
                if let Some(local_key) = local_key_before
                    && prep_receipt.as_ref().is_none_or(|receipt| {
                        receipt.reads_allow_request_replay()
                            && !receipt
                                .incomplete_reasons()
                                .iter()
                                .any(|reason| reason.is_execution_dependent())
                    })
                {
                    let retained_prep = prep_receipt.map(|mut receipt| {
                        receipt.retain_root();
                        Arc::new(receipt)
                    });
                    factory
                        .modeled_import_scope_memo()
                        .lock()
                        .expect("modeled import scope memo poisoned")
                        .insert_promoted_visible_imports(
                            factory.retention_budget(),
                            (local_key, visible_indices),
                            hit.clone(),
                            retained_prep,
                            stage_before.main_data_version,
                            operation.read_snapshot_epochs(),
                        );
                }
                apply_cached_visible_import_entries(
                    analyzer,
                    rust,
                    visible_imports,
                    &hit.entries,
                    source_traits,
                    external_imports,
                );
                return Some(());
            }
        }
        req_memo
            .visible_import_misses
            .0
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        brokk_bifrost_core::profile_count!("rust.modeled_visible_imports.request_misses", 1);
    } else {
        if request_memo.is_none() {
            brokk_bifrost_core::profile_count!(
                "rust.modeled_visible_imports.bypass_no_registry",
                1
            );
        } else {
            brokk_bifrost_core::profile_count!(
                "rust.modeled_visible_imports.bypass_staged_before",
                1
            );
        }
        if allow_factory_memo {
            factory
                .modeled_import_scope_memo()
                .lock()
                .expect("modeled import scope memo poisoned")
                .note_visible_import_miss();
            brokk_bifrost_core::profile_count!("rust.modeled_visible_imports.factory_misses", 1);
        }
    }

    struct ImportBatchPlan {
        visible_index: usize,
        import_query_pos: usize,
        root_plan: Option<(String, usize)>,
    }

    let imports = if extra_imports.is_empty() {
        std::borrow::Cow::Borrowed(imports)
    } else {
        std::borrow::Cow::Owned([imports, extra_imports].concat())
    };
    let ((sites, plan), plan_receipt) = QueryReadReceipt::capture(analyzer, || {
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
                &imports,
            )
            && crate::analyzer::rust::external_calls::selected_relative_extern_root_survives_globs(
                analyzer,
                operation,
                file,
                tree,
                source,
                written.root,
                root_name,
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
        (sites, plan)
    });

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

    let (resolutions, mut receipt) = QueryReadReceipt::capture(analyzer, || {
        factory.resolve_points_batched(operation, &queries, cancellation)
    });
    receipt.extend(&plan_receipt);
    if let Some(prep_receipt) = &prep_receipt {
        receipt.extend(prep_receipt);
    }

    let all_admissible = resolutions.iter().all(|resolution| {
        matches!(
            resolution,
            BoundedResolution::Complete { value, .. }
                if outcome_admissible_for_operation_memo(value)
        )
    });
    let input_epoch_after = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
    let project_gen_after = analyzer.project().analysis_generation();
    let inventory_fingerprint_after = operation.inventory().fingerprint();
    let scope_identity_after = operation.inventory().scope_identity();
    let local_key_after = native_points::ModeledOperationFileKey::from_operation(
        operation,
        project_gen_after,
        input_epoch_after,
        active_model_set_hash,
        &rel_path,
    );
    let admissible = all_admissible
        && !cancellation.is_cancelled()
        && receipt.reads_allow_request_replay()
        && !receipt
            .incomplete_reasons()
            .iter()
            .any(|reason| reason.is_execution_dependent())
        && inventory_fingerprint_after == inventory_fingerprint_before
        && scope_identity_after == scope_identity_before
        && input_epoch_after == input_epoch_before
        && project_gen_after == project_gen_before;
    if admissible {
        let entries: Vec<_> = plan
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
        if let (Some(req_memo), Some(stage_before)) = (request_memo, stage_state_before) {
            let stage_state_after =
                operation.request_memo_caller_macro_stage_state(file.rel_path());
            if stage_state_after == Some(stage_before)
                && !cancellation.is_cancelled()
                && brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
                    == input_epoch_before
                && analyzer.project().analysis_generation() == project_gen_before
            {
                receipt.retain_root();
                let req_key = native_points::RequestVisibleImportsKey {
                    file: native_points::RequestModeledFileKey {
                        inventory_fingerprint: inventory_fingerprint_after,
                        routing_digest: stage_before.routing_digest,
                        overlay_oids_digest: stage_before.overlay_oids_digest,
                        scope_identity: scope_identity_after,
                        store_identity: stage_before.store_identity,
                        reader_serial: stage_before.reader_serial,
                        main_data_version: stage_before.main_data_version,
                        analyzer_input_epoch: input_epoch_after,
                        operation_analysis_generation: stage_before.operation_analysis_generation,
                        project_analysis_generation: project_gen_after,
                        canonical_caller_path,
                        source_oid,
                        active_model_set_hash: active_model_set_hash.to_owned(),
                        caller_macro_staged: stage_before.caller_macro_staged,
                    },
                    visible_indices: visible_indices.clone(),
                };
                if let (
                    brokk_bifrost_core::retention_budget::BudgetedValue::Retained(retained),
                    Some(local_key),
                ) = (
                    req_memo.visible_imports.insert(
                        req_key,
                        native_points::RetainedVisibleImportResolutions { entries, receipt },
                    ),
                    local_key_after,
                ) {
                    factory
                        .modeled_import_scope_memo()
                        .lock()
                        .expect("modeled import scope memo poisoned")
                        .insert_promoted_visible_imports(
                            factory.retention_budget(),
                            (local_key, visible_indices),
                            retained,
                            None,
                            stage_before.main_data_version,
                            operation.read_snapshot_epochs(),
                        );
                }
            } else {
                // Mixed snapshot: refuse admission into both request and per-factory memos.
                brokk_bifrost_core::profile_count!(
                    "rust.modeled_visible_imports.request_skip_staged_after",
                    1
                );
            }
        } else if allow_factory_memo && let Some(local_key) = local_key_after {
            if request_memo.is_some() {
                receipt.retain_root();
            }
            factory
                .modeled_import_scope_memo()
                .lock()
                .expect("modeled import scope memo poisoned")
                .insert_factory_visible_imports(
                    request_memo.map(|_| factory.retention_budget()),
                    (local_key, visible_indices),
                    Arc::new(native_points::CachedVisibleImportResolutions { entries, receipt }),
                );
        }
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
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupReason, DefinitionLookupStatus,
    };
    use brokk_bifrost_resolution::resolution::ResolutionCompletion;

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
                ResolutionCompletion::Incomplete(reasons) => {
                    reasons.iter().all(|reason| !reason.is_execution_stop())
                }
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
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupEvidence, DefinitionLookupOutcome, DefinitionLookupReason,
        DefinitionLookupStatus,
    };
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    use brokk_bifrost_resolution::resolution::{
        ResolutionCompletion, ResolutionIncompleteReason, SemanticId,
    };

    fn outcome(
        status: DefinitionLookupStatus,
        incomplete_evidence: Option<DefinitionLookupEvidence>,
    ) -> DefinitionLookupOutcome {
        DefinitionLookupOutcome {
            selection_reason: None,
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
                frozen_reasons: Vec::new(),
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
                frozen_reasons: Vec::new(),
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
                frozen_reasons: Vec::new(),
            }),
        )));
    }
}
