use brokk_bifrost_analysis::analyzer::i_analyzer::*;
use brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
    SelectedOperationOpenOutcome, SelectedResolutionOperationInput,
};
use brokk_bifrost_analysis::analyzer::structural::identity::wrapper_content;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::SelectedSourceMembership;
use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, ReadKey};
use brokk_bifrost_analysis::{
    delegate_inner_methods, delegate_inner_procedure_fact_methods,
    forward_file_identity_invalidation, forward_relational_definition_batch,
    impl_forward_query_provider,
};
use brokk_bifrost_core::analyzer::query_read_incomplete::RustRouteEvidenceGap;
use brokk_bifrost_core::cancellation::CancellationToken;

#[cfg(any(test, feature = "test-support"))]
pub use semantic::{recursion_stability_scans_for_test, reset_recursion_stability_scans_for_test};

#[doc(hidden)]
pub mod adapter;
mod call_conversion;
mod candidate_macro_admission;
mod cargo_configuration_acquisition;
mod cargo_routes;
mod clones;
mod closure_captures;
mod configuration_kinds;
#[doc(hidden)]
pub mod crate_identity;
mod dead_code_vetoes;
mod dependency_discovery;
pub(crate) mod diagnostics;
mod external;
pub(crate) mod external_calls;
#[doc(hidden)]
pub mod fact_catch_up;
pub mod failure_handlers;
mod file_dependency_evidence;
mod format_macro_dispatch;
#[doc(hidden)]
pub mod generated_model;
mod graph_support;
mod header_evidence;
mod hierarchy;
mod impl_trait_header;
mod imports;
mod lock_syntax;
pub mod macro_binding_access;
mod modeled_members;
pub(crate) mod native_call_projection;
#[doc(hidden)]
pub mod native_graph;
mod native_outgoing;
#[doc(hidden)]
pub mod native_points;
#[doc(hidden)]
pub mod native_rename;
#[doc(hidden)]
pub mod native_usages;
mod pattern_admission;
#[doc(hidden)]
pub mod qualified_macro_root;
mod receiver_passing;
#[doc(hidden)]
pub mod route_kinds;
pub mod toolchain;
mod toolchain_evidence;
#[doc(hidden)]
pub mod trait_applicability;
mod type_proof_source;
mod value_type_barriers;
mod walk_completion;

pub use crate::analyzer::rust::native_usages::RustNativeUsageStrategy;
pub(crate) mod prefetch;
mod rustdoc_artifact;
mod rustdoc_sysroot;
pub use rustdoc_sysroot::VerifiedSysrootDocuments;
#[cfg(any(test, feature = "test-support"))]
mod external_macro_package;
pub(crate) mod selected_projection;
#[doc(hidden)]
pub mod selected_reverse;
#[doc(hidden)]
pub mod selected_shadow;
#[doc(hidden)]
pub mod semantic;
mod site_activation;
mod topology;

pub(crate) use crate::analyzer::rust::semantic::RustReceiverTypeFacts;

/// Identify the Rust hierarchy inventory gap. The Deref reader discharges it
/// after proving the canonical standard identity. An impl trait path instead
/// relies on an external route: its prefixes are modules, never associated
/// items, so this gap denotes inventory or a generic argument, neither of
/// which changes the identity named by the trait path.
fn rust_impl_trait_inventory_gap(
    origin: brokk_bifrost_resolution::resolution::LoweringGapOrigin,
) -> bool {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
    use brokk_bifrost_resolution::resolution::LoweringGapOrigin;
    origin == LoweringGapOrigin::Extracted(ResolutionGapKind::UnsupportedHierarchyTraversal)
}

pub(crate) fn rust_call_reference_candidate(node: tree_sitter::Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "macro_invocation" if parent.child_by_field_name("macro") == Some(current) => {
                return true;
            }
            "call_expression" if parent.child_by_field_name("function") == Some(current) => {
                return true;
            }
            "scoped_identifier" | "field_expression" => current = parent,
            "generic_function" if parent.child_by_field_name("function") == Some(current) => {
                current = parent;
            }
            _ => return false,
        }
    }
    false
}

/// One identity predicate for selected evaluation and analysis owner proofs.
pub(crate) struct SelectedTypeHeadEvidence<'a> {
    prelude_item: Option<(&'a str, &'a str, &'a str)>,
    external_path: &'a [String],
}

/// Owned selected inputs, so the bounded source is free for subsequent reads.
struct SelectedTypeHeadInputs {
    prelude_item: Option<(String, String, String)>,
    import_paths: Vec<Vec<String>>,
    // Only cached routes can supply a proven wrapper path. A fallback route
    // remains evidence to classify, not a new canonical proof.
    cached_path_count: usize,
    coverage:
        brokk_bifrost_analysis::analyzer::store::language_support::SelectedExternalRouteCoverage,
}

fn read_selected_type_head(
    semantic: brokk_bifrost_resolution::resolution::SemanticId,
    source: &mut dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedTypeHeadSource,
) -> brokk_bifrost_analysis::analyzer::store::Result<Option<SelectedTypeHeadInputs>> {
    let named = source.named_reason(semantic);
    let prelude = named
        .as_ref()
        .filter(|(name, _)| *name == "rust_prelude_item")
        .map(|(_, json)| {
            serde_json::from_str::<serde_json::Value>(json)
                .expect("selected prelude evidence is JSON")
        });
    let prelude_item = prelude.as_ref().and_then(|item| {
        Some((
            item["crate"].as_str()?.to_owned(),
            item["name"].as_str()?.to_owned(),
            item["namespace"].as_str()?.to_owned(),
        ))
    });
    let routes = source.external_type_import_routes(semantic);
    let coverage = routes.coverage;
    let mut import_paths = routes.paths;
    let cached_path_count = import_paths.len();
    // An explicit partial row is a completed metadata read, not cancellation.
    // Do not ask a single-path certifier which must refuse this authority.
    if import_paths.is_empty()
        && coverage != brokk_bifrost_analysis::analyzer::store::language_support::SelectedExternalRouteCoverage::Incomplete
    {
        let Some(path) = source.external_type_import_path(semantic)? else {
            return Ok(None);
        };
        if !path.is_empty() {
            import_paths.push(path);
        }
    }
    Ok(Some(SelectedTypeHeadInputs {
        prelude_item,
        import_paths,
        cached_path_count,
        coverage,
    }))
}

pub(crate) fn standard_unwrap_payload_name(name: &str) -> bool {
    matches!(
        name,
        "std.option.Option"
            | "core.option.Option"
            | "alloc.option.Option"
            | "std.result.Result"
            | "core.result.Result"
            | "alloc.result.Result"
            | "std.io.Result"
            | "std.thread.Result"
    )
}

fn standard_wrapper_payload(
    evidence: &SelectedTypeHeadEvidence<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::store::language_support::WrapperPayloadProjection> {
    use brokk_bifrost_analysis::analyzer::store::language_support::WrapperPayloadProjection;
    let delta = if let Some((root, name, namespace)) = evidence.prelude_item {
        if !matches!(root, "std" | "core" | "alloc") || namespace != "type" {
            return None;
        }
        match name {
            "Box" | "Arc" | "Rc" => 0,
            "Option" | "Result"
                if standard_unwrap_payload_name(&format!(
                    "{root}.{}.{}",
                    if name == "Option" { "option" } else { "result" },
                    name
                )) =>
            {
                1
            }
            _ => return None,
        }
    } else {
        let [root, module, name] = evidence.external_path else {
            return None;
        };
        if !matches!(root.as_str(), "std" | "core" | "alloc") {
            return None;
        }
        match (module.as_str(), name.as_str()) {
            ("boxed", "Box") | ("sync", "Arc") | ("rc", "Rc") => 0,
            _ if standard_unwrap_payload_name(&format!("{root}.{module}.{name}")) => 1,
            _ => return None,
        }
    };
    Some(WrapperPayloadProjection {
        ordinal: 0,
        indirection_delta: delta,
    })
}

/// Classify selected identity evidence, never the impl header's spelling.
fn standard_deref_trait(evidence: &SelectedTypeHeadEvidence<'_>) -> bool {
    if let Some((root, name, namespace)) = evidence.prelude_item {
        return matches!(root, "core" | "std") && name == "Deref" && namespace == "type";
    }
    matches!(evidence.external_path, [root, module, name]
        if matches!(root.as_str(), "core" | "std") && module == "ops" && name == "Deref")
}

/// The standard iteration identities a certified head can name. Every arm is
/// decided from selected identity evidence: a prelude item's crate, name and
/// namespace, or a canonical `std`/`core`/`alloc` route. A workspace
/// declaration named `Vec`, `Option`, `HashMap`, `HashSet`, `IntoIterator` or
/// `Iterator` resolves to itself and never reaches one of these arms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StandardIterationHead {
    Vec,
    HashSet,
    HashMap,
    Option,
    IntoIterator,
    Iterator,
}

/// Classify one selected head's evidence as a standard iteration identity.
fn standard_iteration_head(
    evidence: &SelectedTypeHeadEvidence<'_>,
) -> Option<StandardIterationHead> {
    if let Some((root, name, namespace)) = evidence.prelude_item {
        if namespace != "type" {
            return None;
        }
        return match (root, name) {
            ("std" | "alloc", "Vec") => Some(StandardIterationHead::Vec),
            ("std", "HashSet") => Some(StandardIterationHead::HashSet),
            ("std", "HashMap") => Some(StandardIterationHead::HashMap),
            ("std" | "core", "Option") => Some(StandardIterationHead::Option),
            ("std" | "core", "IntoIterator") => Some(StandardIterationHead::IntoIterator),
            ("std" | "core", "Iterator") => Some(StandardIterationHead::Iterator),
            _ => None,
        };
    }
    let [root, module, name] = evidence.external_path else {
        return None;
    };
    match (root.as_str(), module.as_str(), name.as_str()) {
        ("std" | "alloc", "vec", "Vec") => Some(StandardIterationHead::Vec),
        ("std", "collections", "HashSet") => Some(StandardIterationHead::HashSet),
        ("std", "collections", "HashMap") => Some(StandardIterationHead::HashMap),
        ("std" | "core", "option", "Option") => Some(StandardIterationHead::Option),
        ("std" | "core", "iter", "IntoIterator") => Some(StandardIterationHead::IntoIterator),
        ("std" | "core", "iter", "Iterator") => Some(StandardIterationHead::Iterator),
        _ => None,
    }
}

/// The one standard iteration identity every selected boundary proves. A
/// terminal route may keep its path prefixes as separate boundaries; they are
/// provenance, not competing identities, when each is a strict prefix of a
/// proved terminal route.
fn certified_standard_iteration_head(
    boundaries: &[brokk_bifrost_resolution::resolution::SemanticId],
    source: &mut dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedTypeHeadSource,
) -> brokk_bifrost_analysis::analyzer::store::Result<Option<StandardIterationHead>> {
    // This mirrors `include_wrapper_evidence`: a boundary proves the head when
    // its selected prelude item names it, or when every route it records
    // classifies to it; a boundary that proves nothing is tolerated only when
    // it is a route prefix of a proved canonical route. A boundary with no
    // evidence at all (for example an unresolved external glob that could
    // name the type) is not a prefix and fails closed.
    struct Boundary {
        head: Option<StandardIterationHead>,
        paths: Vec<Vec<String>>,
        proven_paths: Vec<Vec<String>>,
        complete: bool,
    }
    let mut evidence = Vec::with_capacity(boundaries.len());
    for &semantic in boundaries {
        let Some(inputs) = read_selected_type_head(semantic, source)? else {
            return Ok(None);
        };
        let prelude_item = inputs
            .prelude_item
            .as_ref()
            .map(|(root, name, namespace)| (root.as_str(), name.as_str(), namespace.as_str()));
        let complete = inputs.coverage
            != brokk_bifrost_analysis::analyzer::store::language_support::SelectedExternalRouteCoverage::Incomplete;
        let mut classified = standard_iteration_head(&SelectedTypeHeadEvidence {
            prelude_item,
            external_path: &[],
        });
        let mut proven_paths = Vec::new();
        if classified.is_none() && complete && !inputs.import_paths.is_empty() {
            // Every route the boundary records must classify, and all must
            // agree. An unrecognized route is not evidence for a later one: a
            // written `use other::Vec; use std::vec::Vec;` names two types.
            let mut from_paths = None;
            for path in &inputs.import_paths {
                let Some(candidate) = standard_iteration_head(&SelectedTypeHeadEvidence {
                    prelude_item,
                    external_path: path,
                }) else {
                    from_paths = None;
                    break;
                };
                match from_paths {
                    None => from_paths = Some(candidate),
                    Some(class) if class == candidate => {}
                    Some(_) => {
                        from_paths = None;
                        break;
                    }
                }
            }
            classified = from_paths;
        }
        // Only the cached routes a boundary itself proved are canonical
        // provenance for another boundary's prefix.
        if classified.is_some() && complete {
            proven_paths.extend(
                inputs
                    .import_paths
                    .iter()
                    .take(inputs.cached_path_count)
                    .filter(|path| {
                        standard_iteration_head(&SelectedTypeHeadEvidence {
                            prelude_item,
                            external_path: path,
                        })
                        .is_some()
                    })
                    .cloned(),
            );
        }
        evidence.push(Boundary {
            head: classified,
            paths: inputs.import_paths,
            proven_paths,
            complete,
        });
    }
    let mut classes = evidence.iter().filter_map(|boundary| boundary.head);
    let Some(class) = classes.next() else {
        return Ok(None);
    };
    if classes.any(|other| other != class) {
        return Ok(None);
    }
    let proven_paths = evidence
        .iter()
        .flat_map(|boundary| boundary.proven_paths.iter())
        .collect::<Vec<_>>();
    for boundary in &evidence {
        if boundary.head.is_some() {
            continue;
        }
        let provenance = boundary.complete
            && !boundary.paths.is_empty()
            && boundary.paths.iter().all(|prefix| {
                !prefix.is_empty()
                    && proven_paths
                        .iter()
                        .any(|path| path.len() > prefix.len() && path.starts_with(prefix))
            });
        if !provenance {
            return Ok(None);
        }
    }
    Ok(Some(class))
}

/// Classify selected identity evidence as the standard `Fn`, `FnMut` or
/// `FnOnce` trait, never the written spelling.
fn standard_function_trait(evidence: &SelectedTypeHeadEvidence<'_>) -> bool {
    let family = |name: &str| matches!(name, "Fn" | "FnMut" | "FnOnce");
    if let Some((root, name, namespace)) = evidence.prelude_item {
        return matches!(root, "core" | "std") && family(name) && namespace == "type";
    }
    matches!(evidence.external_path, [root, module, name]
        if matches!(root.as_str(), "core" | "std") && module == "ops" && family(name))
}

/// Model-only Deref step. This bridge never reenters native point resolution.
fn rust_catalog_receiver_step(
    request: &brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverStepRequest<'_>,
    source: &mut dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverStepSource,
) -> brokk_bifrost_analysis::analyzer::store::Result<
    Option<brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverStepRead>,
> {
    use crate::analyzer::semantic_model::{ModelProvider, ModelSymbolRef, TypeRef};
    use brokk_bifrost_analysis::analyzer::store::language_support::{
        SelectedReceiverArguments, SelectedReceiverInstantiation, SelectedReceiverSlotRead,
        SelectedReceiverStep, SelectedReceiverStepRead, SelectedTypeOwner,
    };
    use brokk_bifrost_resolution::resolution::{
        ResolutionCompletion, ResolutionIncompleteReason, ResolutionSlotValue, ResolutionTypeRef,
    };
    use trait_applicability::{CatalogDerefAnswer, CatalogDerefBounds};
    let cancellation = source.cancellation().clone();
    if source
        .type_head_source()
        .is_model_token(request.value.ty().identity())
        == Some(false)
    {
        return Ok(None);
    }
    let Some(SelectedTypeOwner::Model(model)) = source
        .type_head_source()
        .selected_owner(request.value.ty().identity(), &cancellation)?
    else {
        return Ok(None);
    };
    let stop = |reason| {
        Some(SelectedReceiverStepRead::ReadyStep(SelectedReceiverStep {
            values: Vec::new(),
            instantiation: request.instantiation.clone(),
            completion: ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(request.reference),
            ]),
            stop_reason: Some(reason),
            certificate: None,
        }))
    };
    if cancellation.is_cancelled() {
        return Ok(Some(SelectedReceiverStepRead::Cancelled));
    }
    let Some((authority, active)) = source.type_head_source().rust_deref_models() else {
        return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefModelAuthorityUnavailable));
    };
    let Some(owner) = authority.rust_deref_type_id(&model.symbol_id) else {
        return Ok(stop(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefOwnerUnavailable,
        ));
    };
    if ModelProvider::from(&owner.provenance) != model.provider {
        return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefOwnerProviderMismatch));
    }
    let Some(declaration) =
        brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
            &active, &owner,
        )
    else {
        return Ok(stop(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefOwnerUnavailable,
        ));
    };
    let mut slots = Vec::new();
    if !declaration.type_parameters.is_empty() {
        let mut carried = Vec::new();
        for ordinal in 0..declaration.type_parameters.len() {
            let Some(formal) = source.model_formal(request.value.ty().identity(), ordinal)? else {
                return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefFormalUnavailable));
            };
            carried.push(
                request
                    .instantiation
                    .substitutions
                    .iter()
                    .find_map(|(key, slot)| (*key == formal).then_some(*slot)),
            );
        }
        if carried.iter().all(Option::is_some) {
            slots = carried.into_iter().flatten().collect();
        } else if carried.iter().any(Option::is_some) {
            return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefArgumentsIncomplete));
        } else {
            slots = match source.model_arguments(request.instantiation.application_slot)? {
                SelectedReceiverArguments::Ready(slots) => slots,
                SelectedReceiverArguments::Incomplete => {
                    return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefArgumentsIncomplete));
                }
                SelectedReceiverArguments::Cancelled => {
                    return Ok(Some(SelectedReceiverStepRead::Cancelled));
                }
            };
        }
        if slots.len() != declaration.type_parameters.len() {
            return Ok(stop(
                brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefArgumentArity,
            ));
        }
        for &slot in &slots {
            match source.slot(slot)? {
                SelectedReceiverSlotRead::Ready(state)
                    if state.completion() == &ResolutionCompletion::Complete
                        && state.possible_values().len() == 1 => {}
                SelectedReceiverSlotRead::Ready(_) => {
                    return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefArgumentIncomplete));
                }
                SelectedReceiverSlotRead::Pending => {
                    return Ok(Some(SelectedReceiverStepRead::Pending));
                }
                SelectedReceiverSlotRead::Cancelled => {
                    return Ok(Some(SelectedReceiverStepRead::Cancelled));
                }
            }
        }
    }
    let args = declaration
        .type_parameters
        .iter()
        .map(|name| TypeRef::TypeParameter { name: name.clone() })
        .collect();
    let subject = TypeRef::Declared {
        id: owner.id.clone(),
        arguments: args,
        nullable: false,
    };
    let (target, bounds, certificate) = match trait_applicability::catalog_deref_step(
        &*authority,
        &active,
        &owner,
        &subject,
        &cancellation,
    ) {
        CatalogDerefAnswer::Proved {
            target,
            bounds_class,
            certificate,
        } => (target, bounds_class, certificate),
        CatalogDerefAnswer::NoImpl => return Ok(stop(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefAbsenceUnproved,
        )),
        CatalogDerefAnswer::Incomplete(reason) => return Ok(stop(reason)),
        CatalogDerefAnswer::Cancelled => return Ok(Some(SelectedReceiverStepRead::Cancelled)),
    };
    let placeholder = |ty: &TypeRef| -> Option<usize> {
        let TypeRef::TypeParameter { name } = ty else {
            return None;
        };
        declaration
            .type_parameters
            .iter()
            .position(|formal| formal == name)
    };
    if let CatalogDerefBounds::NeedsDeref(_) = bounds {
        return Ok(stop(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefBoundUnproved,
        ));
    }
    if let Some(index) = placeholder(&target) {
        let slot = slots[index];
        let state = match source.slot(slot)? {
            SelectedReceiverSlotRead::Ready(state) => state,
            SelectedReceiverSlotRead::Pending => {
                return Ok(Some(SelectedReceiverStepRead::Pending));
            }
            SelectedReceiverSlotRead::Cancelled => {
                return Ok(Some(SelectedReceiverStepRead::Cancelled));
            }
        };
        let [value] = state.possible_values() else {
            return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTargetAmbiguous));
        };
        return Ok(Some(SelectedReceiverStepRead::ReadyStep(
            SelectedReceiverStep {
                values: vec![ResolutionSlotValue::runtime(value.ty(), true)],
                instantiation: SelectedReceiverInstantiation {
                    application_slot: slot,
                    substitutions: Vec::new(),
                },
                completion: state.completion().clone(),
                stop_reason: None,
                certificate: certificate.map(Box::new),
            },
        )));
    }
    let target_args: &[TypeRef] = match &target {
        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => arguments,
        TypeRef::Slice { element } => std::slice::from_ref(element.as_ref()),
        _ => return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTargetUnrepresentable)),
    };
    let Some(target_owner) = trait_applicability::catalog_owner(&*authority, &target) else {
        return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTargetOwnerUnavailable));
    };
    let Some(target_declaration) =
        brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
            &active,
            &target_owner,
        )
    else {
        return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTargetDeclarationUnavailable));
    };
    if target_declaration.type_parameters.len() != target_args.len() {
        return Ok(stop(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTargetArity,
        ));
    }
    let target_ref = ModelSymbolRef {
        symbol_id: target_owner.id.clone(),
        provider: ModelProvider::from(&target_owner.provenance),
    };
    let Some(token) = source
        .type_head_source()
        .intern_owner(&SelectedTypeOwner::Model(target_ref), &cancellation)?
    else {
        return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTargetTokenUnavailable));
    };
    let mut substitutions = Vec::new();
    for (ordinal, arg) in target_args.iter().enumerate() {
        let Some(index) = placeholder(arg) else {
            return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTargetArgumentUnrepresentable));
        };
        let Some(formal) = source.model_formal(token, ordinal)? else {
            return Ok(stop(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefFormalUnavailable));
        };
        substitutions.push((formal, slots[index]));
    }
    Ok(Some(SelectedReceiverStepRead::ReadyStep(
        SelectedReceiverStep {
            values: vec![ResolutionSlotValue::runtime(
                ResolutionTypeRef::new(token, 0),
                true,
            )],
            instantiation: SelectedReceiverInstantiation {
                application_slot: request.instantiation.application_slot,
                substitutions,
            },
            completion: ResolutionCompletion::Complete,
            stop_reason: None,
            certificate: certificate.map(Box::new),
        },
    )))
}

fn certified_standard_function_trait(
    boundaries: &[brokk_bifrost_resolution::resolution::SemanticId],
    source: &mut dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedTypeHeadSource,
) -> brokk_bifrost_analysis::analyzer::store::Result<Option<bool>> {
    let mut heads = Vec::with_capacity(boundaries.len());
    for &semantic in boundaries {
        let Some(head) = read_selected_type_head(semantic, source)? else {
            return Ok(None);
        };
        heads.push(head);
    }
    // Known paths beside Incomplete coverage are only some of the routes:
    // an unowned route may name another trait, so they prove nothing.
    let complete = |head: &SelectedTypeHeadInputs| {
        head.coverage
                != brokk_bifrost_analysis::analyzer::store::language_support::SelectedExternalRouteCoverage::Incomplete
    };
    let is_function_trait = |head: &SelectedTypeHeadInputs| {
        let prelude_item = head
            .prelude_item
            .as_ref()
            .map(|(root, name, namespace)| (root.as_str(), name.as_str(), namespace.as_str()));
        if prelude_item.is_some() {
            return standard_function_trait(&SelectedTypeHeadEvidence {
                prelude_item,
                external_path: &[],
            });
        }
        complete(head)
            && !head.import_paths.is_empty()
            && head.import_paths.iter().all(|path| {
                standard_function_trait(&SelectedTypeHeadEvidence {
                    prelude_item: None,
                    external_path: path,
                })
            })
    };
    // A qualified head also carries the boundaries of its path prefixes
    // (`std`, `std::ops`). They are provenance of the one terminal
    // boundary, not other heads, when each is a strict prefix of its path.
    let terminals = heads
        .iter()
        .enumerate()
        .filter(|(_, head)| is_function_trait(head))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    let [terminal] = terminals[..] else {
        return Ok(Some(false));
    };
    Ok(Some(heads.iter().enumerate().all(|(index, head)| {
        index == terminal
            || (complete(head)
                && !head.import_paths.is_empty()
                && head.import_paths.iter().all(|prefix| {
                    heads[terminal]
                        .import_paths
                        .iter()
                        .any(|path| path.len() > prefix.len() && path.starts_with(prefix))
                }))
    })))
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for RustSupport {
    fn publishes_closure_literals(&self) -> bool {
        true
    }

    fn declaration_placement_provider(
        &self,
    ) -> Option<
        &'static dyn brokk_bifrost_analysis::analyzer::store::declaration_placements::DeclarationPlacementProvider,
    >{
        Some(
            brokk_bifrost_analysis::analyzer::store::store_backend()
                .rust_declaration_placement_provider(),
        )
    }

    fn contextual_function_type(
        &self,
        request: brokk_bifrost_resolution::resolution::language_hooks::ContextualFunctionTypeRequest<'_>,
        source: &mut dyn brokk_bifrost_resolution::resolution::language_hooks::ContextualFunctionTypeSource,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_resolution::resolution::language_hooks::ContextualFunctionTypeRead,
    > {
        use brokk_bifrost_resolution::resolution::language_hooks::ContextualFunctionTypeRead;
        let Some(shapes) = source.shapes(request.owners)? else {
            return Ok(ContextualFunctionTypeRead::Cancelled);
        };
        let [shape] = shapes.as_slice() else {
            return Ok(ContextualFunctionTypeRead::Unknown);
        };
        let Some(boundaries) = source.trait_boundaries(shape)? else {
            return Ok(ContextualFunctionTypeRead::Cancelled);
        };
        if boundaries.is_empty() {
            return Ok(ContextualFunctionTypeRead::Unknown);
        }
        match certified_standard_function_trait(&boundaries, source.head_source())? {
            None => Ok(ContextualFunctionTypeRead::Cancelled),
            Some(false) => Ok(ContextualFunctionTypeRead::Unknown),
            Some(true) => Ok(ContextualFunctionTypeRead::Shape(shape.parameters.clone())),
        }
    }

    fn contextual_external_identities(
        &self,
        boundary: brokk_bifrost_resolution::resolution::SemanticId,
        source: &mut dyn brokk_bifrost_resolution::resolution::language_hooks::ContextualFunctionTypeSource,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<Option<Vec<brokk_bifrost_resolution::resolution::SemanticId>>>,
    > {
        Ok(source.external_identities(boundary)?.map(Some))
    }

    fn demand_installer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::language_support::NativeDemandInstaller>
    {
        Some(brokk_bifrost_analysis::analyzer::store::store_backend().rust_demand_installer())
    }

    fn precedence_rules(
        &self,
    ) -> &'static dyn brokk_bifrost_resolution::resolution::precedence::PrecedenceRules {
        use brokk_bifrost_resolution::resolution::precedence;
        &precedence::RustPrecedenceRules
    }

    fn selected_receiver_model_members(
        &self,
        _request: brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverStepRequest<'_>,
        _site: brokk_bifrost_resolution::resolution::FactReferenceSiteMetadata,
        _context: Option<
            &brokk_bifrost_resolution::resolution::selected_type_reads::SelectedLanguageCallContext,
        >,
        _source: &mut dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverStepSource,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverModelMemberRead,
    > {
        Ok(brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverModelMemberRead::Incomplete)
    }

    fn selected_receiver_step(
        &self,
        request: brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverStepRequest<'_>,
        source: &mut dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverStepSource,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::language_support::SelectedReceiverStepRead,
    > {
        use brokk_bifrost_analysis::analyzer::store::language_support::{
            SelectedReceiverSlotRead, SelectedReceiverStep, SelectedReceiverStepRead,
        };
        use brokk_bifrost_resolution::resolution::fact_source::DeclarationAccessDecision;
        use brokk_bifrost_resolution::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason, ResolutionSlotValue,
        };
        if source.poll_cancelled() {
            return Ok(SelectedReceiverStepRead::Cancelled);
        }
        // Rust autoderef applies to value receivers with ordinary references.
        let ty = request.value.ty();
        if !matches!(request.value, ResolutionSlotValue::Runtime { .. })
            || ty.indirection() != ty.reference_indirection()
        {
            return Ok(SelectedReceiverStepRead::ReadyNone);
        }
        if let Some(answer) = rust_catalog_receiver_step(&request, source)? {
            return Ok(answer);
        }
        let mut active = Vec::new();
        let mut unknown = Vec::new();
        for target in source.rust_impl_targets(request.value.ty().identity())? {
            let activation = source.activation(request.reference, target)?;
            if activation == DeclarationAccessDecision::InactiveActivation {
                continue;
            }
            let Some(owner) = source.impl_owner(target)? else {
                continue;
            };
            let Some(applicability) = source.applicability(owner, &request)? else {
                continue;
            };
            let Some(trait_slot) = owner.hierarchy_frontier() else {
                continue;
            };
            let state = match source.slot(trait_slot)? {
                SelectedReceiverSlotRead::Ready(state) => state,
                SelectedReceiverSlotRead::Pending => return Ok(SelectedReceiverStepRead::Pending),
                SelectedReceiverSlotRead::Cancelled => {
                    return Ok(SelectedReceiverStepRead::Cancelled);
                }
            };
            let mut identities = state
                .possible_values()
                .iter()
                .map(|value| value.ty().identity())
                .collect::<Vec<_>>();
            if let ResolutionCompletion::Incomplete(reasons) = state.completion() {
                identities.extend(reasons.iter().filter_map(|reason| match reason {
                    ResolutionIncompleteReason::OpenBoundary { semantic, .. } => Some(*semantic),
                    _ => None,
                }));
            }
            identities.sort_unstable();
            identities.dedup();
            let mut paths = Vec::new();
            let mut missing = identities.is_empty();
            for identity in identities {
                let Some(head) = read_selected_type_head(identity, source.type_head_source())?
                else {
                    return Ok(SelectedReceiverStepRead::Cancelled);
                };
                missing |= head.coverage == brokk_bifrost_analysis::analyzer::store::language_support::SelectedExternalRouteCoverage::Incomplete;
                let prelude_item = head.prelude_item.as_ref().map(|(root, name, namespace)| {
                    (root.as_str(), name.as_str(), namespace.as_str())
                });
                let mut identity_paths = head.import_paths;
                if standard_deref_trait(&SelectedTypeHeadEvidence {
                    prelude_item,
                    external_path: &[],
                }) {
                    identity_paths.push(vec![
                        prelude_item.unwrap().0.to_owned(),
                        "ops".to_owned(),
                        "Deref".to_owned(),
                    ]);
                }
                missing |= identity_paths.is_empty()
                    || (prelude_item.is_some()
                        && !standard_deref_trait(&SelectedTypeHeadEvidence {
                            prelude_item,
                            external_path: &[],
                        }));
                paths.extend(identity_paths);
            }
            // A qualified route can retain both its prefix boundary and its
            // terminal boundary. Only a proved canonical terminal discharges
            // those prefixes; an unrelated external route remains uncertain.
            let canonical = paths
                .iter()
                .filter(|path| {
                    standard_deref_trait(&SelectedTypeHeadEvidence {
                        prelude_item: None,
                        external_path: path,
                    })
                })
                .collect::<Vec<_>>();
            let mut proved = applicability == ResolutionCompletion::Complete
                && !missing
                && !canonical.is_empty()
                && paths
                    .iter()
                    .all(|path| canonical.iter().any(|terminal| terminal.starts_with(path)));
            if proved && let ResolutionCompletion::Incomplete(reasons) = state.completion() {
                proved &= reasons.iter().all(|reason| {
                    matches!(
                        reason,
                        ResolutionIncompleteReason::OpenBoundary { .. }
                            | ResolutionIncompleteReason::UnsupportedSemantic(_)
                    )
                });
                let unsupported = reasons
                    .iter()
                    .filter_map(|reason| match reason {
                        ResolutionIncompleteReason::UnsupportedSemantic(reason) => Some(*reason),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if proved && !unsupported.is_empty() {
                    let Some(origins) = source.gap_origins(&unsupported)? else {
                        return Ok(SelectedReceiverStepRead::Cancelled);
                    };
                    // The producer leaves trait inventory open even when its
                    // standard identity is known. Other unresolved obligations
                    // cannot be discharged by the canonical spelling route.
                    proved &= unsupported.iter().all(|reason| {
                        origins.iter().any(|origin| {
                            origin.reason() == *reason
                                && rust_impl_trait_inventory_gap(origin.origin())
                        })
                    });
                }
            }
            let candidate = (target, proved, state.completion().clone());
            if matches!(
                activation,
                DeclarationAccessDecision::Allowed | DeclarationAccessDecision::Denied
            ) {
                active.push(candidate);
            } else {
                unknown.push(candidate);
            }
        }
        // Coherence permits at most one Deref impl in a valid configuration.
        // An impl known active under this call's premise therefore wins over
        // unknown alternatives, which only add incompleteness. Target equality
        // and generic ambiguity checks apply to the alternatives that remain.
        let uncertain = !unknown.is_empty() || active.len() > 1;
        let candidates = if active.is_empty() { &unknown } else { &active };
        if candidates.is_empty() {
            return Ok(SelectedReceiverStepRead::ReadyNone);
        }
        let mut values = Vec::new();
        let mut completion = ResolutionCompletion::Complete;
        let mut instantiation = request.instantiation.clone();
        let mut generic_target = false;
        for (target, proved, trait_completion) in candidates {
            let target = *target;
            let proved = *proved;
            let state = match source.target(target, &request)? {
                SelectedReceiverSlotRead::Ready(state) => state,
                SelectedReceiverSlotRead::Pending => return Ok(SelectedReceiverStepRead::Pending),
                SelectedReceiverSlotRead::Cancelled => {
                    return Ok(SelectedReceiverStepRead::Cancelled);
                }
            };
            if candidates.len() > 1
                && let [value] = state.possible_values()
            {
                let Some(has_arguments) =
                    source.has_type_arguments(state.slot(), value.ty().identity())?
                else {
                    return Ok(SelectedReceiverStepRead::Cancelled);
                };
                generic_target |= has_arguments;
            }
            instantiation.application_slot = state.slot();
            completion = completion.combine(state.completion());
            if !proved {
                completion = completion.combine(trait_completion);
            }
            if uncertain || !proved {
                completion = completion.combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(target),
                ]));
            }
            values.extend(
                state
                    .possible_values()
                    .iter()
                    .map(|value| ResolutionSlotValue::runtime(value.ty(), true)),
            );
        }
        values.sort_unstable();
        values.dedup();
        // Nominal dedup cannot prove equality between generic applications.
        // Even identical written arguments must not silently select one slot.
        let stop_reason = (values.len() == 1 && generic_target)
            .then_some(brokk_bifrost_resolution::resolution::model::FrozenLabel::ReceiverStepAmbiguousGenericTarget);
        Ok(SelectedReceiverStepRead::ReadyStep(SelectedReceiverStep {
            values,
            instantiation,
            completion,
            stop_reason,
            certificate: None,
        }))
    }

    fn callable_results_instantiate_nested_generic_projections(&self) -> bool {
        true
    }

    /// The element one Rust iteration adapter projects, decided from selected
    /// identity evidence. A container's own `IntoIterator` item is borrowed as
    /// the source value is; `.iter()` and a standard
    /// map's tuple item add the borrow; `Option`'s payload adapters name the
    /// payload directly. A constructed sequence (a Rust array or slice type)
    /// is engine-produced evidence and needs no external boundary.
    fn standard_iteration_element(
        &self,
        request: brokk_bifrost_analysis::analyzer::store::language_support::StandardIterationElementRequest<
            '_,
        >,
        source: &mut dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedTypeHeadSource,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_analysis::analyzer::store::language_support::StandardIterationElement>,
    > {
        use brokk_bifrost_analysis::analyzer::store::language_support::StandardIterationElement;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind as Kind;
        use brokk_bifrost_core::analyzer::type_layers::TypeLayers;
        let argument =
            |ordinal, layers| Some(StandardIterationElement::Argument { ordinal, layers });
        if request.kind == Kind::IterationElement && request.has_sequence_element {
            return Ok(Some(StandardIterationElement::SequenceElement));
        }
        // `[..].into_iter()` iterates the array by value only from Rust 2021.
        // Rust 2015 and 2018 resolve it through the array's reference
        // (`IntoIterator for &[T; N]`), where an in-scope workspace trait
        // implemented for `[T; N]` wins method resolution before the reference
        // implementation is considered and the array literal's receiver has no
        // type this selection can read. The array route also has to be the
        // standard one: the crate edition is proof only when every compiling
        // unit uses 2021 or later with an implicit prelude, no glob in the
        // file can supply `IntoIterator`/`Iterator`, and no crate-root
        // attribute suppresses the prelude. Both checks fail closed, so an
        // uncertified edition contributes no element.
        if request.kind == Kind::SequenceLiteralIntoIter {
            let Some(edition) = source.array_into_iter_edition(request.slot)? else {
                return Ok(None);
            };
            assert!(
                edition.array_literal_into_iter_is_by_value(),
                "the certified array route is 2021 or later"
            );
            return Ok(Some(StandardIterationElement::SequenceLiteralIntoIter {
                layers: TypeLayers::NONE,
            }));
        }
        let Some(head) = certified_standard_iteration_head(request.boundaries, source)? else {
            return Ok(None);
        };
        let has = |ordinal: u32| request.argument_ordinals.contains(&ordinal);
        // `C`, `&C` and `&mut C` can each implement `IntoIterator`, and the
        // item is borrowed the same way. `&&C` never does. A synthetic wrapper
        // layer on the value is not a borrow.
        let source_borrow = request.source_layers.and_then(|layers| {
            let references = layers.references();
            TypeLayers::from_counts(references, references, layers.mutable_references())
                .filter(|_| references <= 1)
        });
        Ok(match (request.kind, head) {
            (Kind::IterationElement, StandardIterationHead::IntoIterator)
            | (Kind::IterationElement, StandardIterationHead::Iterator)
                if request.has_item_binding =>
            {
                Some(StandardIterationElement::ItemBinding)
            }
            (
                Kind::IterationElement,
                StandardIterationHead::Vec | StandardIterationHead::Option,
            ) if has(0) => source_borrow.and_then(|borrow| argument(0, borrow)),
            // There is no `IntoIterator for &mut HashSet<T>`.
            (Kind::IterationElement, StandardIterationHead::HashSet) if has(0) => source_borrow
                .filter(|&borrow| borrow != TypeLayers::MUTABLE_REFERENCE)
                .and_then(|borrow| argument(0, borrow)),
            (Kind::IteratorReferenceItem, StandardIterationHead::Option) if has(0) => {
                argument(0, TypeLayers::SHARED_REFERENCE)
            }
            (
                Kind::IteratorReferenceItem,
                StandardIterationHead::Vec | StandardIterationHead::HashSet,
            ) if has(0) => argument(0, TypeLayers::SHARED_REFERENCE),
            (Kind::IteratorTupleItemFirst, StandardIterationHead::HashMap) if has(0) => {
                argument(0, TypeLayers::SHARED_REFERENCE)
            }
            (Kind::IteratorTupleItemSecond, StandardIterationHead::HashMap) if has(1) => {
                argument(1, TypeLayers::SHARED_REFERENCE)
            }
            (Kind::IteratorOptionPayload, StandardIterationHead::Option) if has(0) => {
                argument(0, TypeLayers::NONE)
            }
            (Kind::IteratorOptionRefPayload, StandardIterationHead::Option) if has(0) => {
                argument(0, TypeLayers::SHARED_REFERENCE)
            }
            _ => None,
        })
    }

    fn selected_wrapper_payload(
        &self,
        boundaries: &[brokk_bifrost_resolution::resolution::SemanticId],
        source: &mut dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedTypeHeadSource,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<
            Vec<brokk_bifrost_analysis::analyzer::store::language_support::SelectedWrapperBoundary>,
        >,
    > {
        use brokk_bifrost_analysis::analyzer::store::language_support::{
            SelectedWrapperBoundary, SelectedWrapperPath,
        };
        let mut evidence = Vec::new();
        for &semantic in boundaries {
            let Some(head) = read_selected_type_head(semantic, source)? else {
                return Ok(None);
            };
            let prelude_item = head
                .prelude_item
                .as_ref()
                .map(|(root, name, namespace)| (root.as_str(), name.as_str(), namespace.as_str()));
            let coverage = head.coverage;
            let mut paths = head.import_paths;
            let canonical_proven_paths = paths
                .iter()
                .take(head.cached_path_count)
                .filter(|_| coverage != brokk_bifrost_analysis::analyzer::store::language_support::SelectedExternalRouteCoverage::Incomplete)
                .filter(|path| {
                    standard_wrapper_payload(&SelectedTypeHeadEvidence {
                        prelude_item: None,
                        external_path: path,
                    })
                    .is_some()
                })
                .cloned()
                .collect();
            if paths.is_empty() {
                paths.push(Vec::new());
            }
            let paths = paths
                .into_iter()
                .map(|path| {
                    let projection = standard_wrapper_payload(&SelectedTypeHeadEvidence {
                        prelude_item,
                        external_path: &path,
                    });
                    SelectedWrapperPath { path, projection }
                })
                .collect();
            evidence.push(SelectedWrapperBoundary {
                coverage,
                semantic,
                canonical_proven_paths,
                paths,
            });
        }
        Ok(Some(evidence))
    }

    fn module_definition_provider(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::language_support::ModuleDefinitionProvider>
    {
        Some(|source, definitions, cancellation| {
            source.rust_module_definitions(definitions, cancellation)
        })
    }

    fn is_configuration_input_path(&self, path: &Path) -> bool {
        file_dependency_evidence::cargo_input(path)
            || toolchain_evidence::rust_toolchain_input(path)
    }
    fn captures_unavailable_configuration_inputs(&self) -> bool {
        true
    }
    fn configuration_input_max_bytes(&self, path: &Path) -> Option<usize> {
        if toolchain_evidence::rust_toolchain_input(path) {
            Some(256 * 1024)
        } else if path.ends_with("Cargo.lock") {
            Some(32 * 1024 * 1024)
        } else if file_dependency_evidence::cargo_input(path)
            || brokk_bifrost_core::analyzer::project::is_rust_target_layout_main(path)
        {
            Some(4 * 1024 * 1024)
        } else {
            None
        }
    }
    fn include_native_metadata_paths_capturing_unavailable(
        &self,
        project: &dyn Project,
        files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
        unavailable: &mut std::collections::BTreeMap<
            ProjectFile,
            brokk_bifrost_analysis::analyzer::store::UnavailableConfigurationCause,
        >,
    ) -> std::io::Result<()> {
        brokk_bifrost_analysis::analyzer::store::include_rust_metadata_paths_capturing_unavailable(
            project,
            files,
            inputs,
            unavailable,
        )
    }
    fn selected_macro_source_rows(
        &self,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::store::language_support::SelectedMacroSourceRowsHandle,
    > {
        Some(brokk_bifrost_analysis::analyzer::store::store_backend().rust_macro_source_rows())
    }
    fn intrinsic_sequence_type(
        &self,
        element: brokk_bifrost_resolution::resolution::universe::UniverseEntry,
        constructor: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind,
        length: Option<&str>,
    ) -> Option<(
        brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind,
        String,
    )> {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            IntrinsicTypeKind, ResolutionTypeConstructorKind,
        };
        use brokk_bifrost_resolution::resolution::universe::UniverseIdentityKind;
        if element.language != Language::Rust
            || element.identity_kind != UniverseIdentityKind::Type(IntrinsicTypeKind::Primitive)
        {
            return None;
        }
        let name = element.identity_spelling;
        match (constructor, length) {
            (ResolutionTypeConstructorKind::Slice, None) => {
                Some((IntrinsicTypeKind::Slice, format!("[{name}]")))
            }
            (ResolutionTypeConstructorKind::Array, Some(length)) => {
                Some((IntrinsicTypeKind::Array, format!("[{name}; {length}]")))
            }
            _ => None,
        }
    }
    fn acquire_configuration_inputs(
        &self,
        project: &dyn Project,
        inputs: &mut Vec<brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput>,
    ) -> std::io::Result<()> {
        use brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput;
        // Lossy local input is not supplied as exact text. Acquisition reads
        // its snapshot and records Unknown; ignored legacy-masked files do not
        // poison otherwise complete configuration.
        let selected = inputs
            .iter()
            .filter(|input| input.file_present)
            .filter_map(|input| {
                std::str::from_utf8(input.source_bytes())
                    .ok()
                    .map(|source| {
                        (
                            ProjectFile::new(project.root(), input.relative_path()),
                            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot::disk(source),
                        )
                    })
            })
            .collect::<Vec<_>>();
        let acquired =
            cargo_configuration_acquisition::acquire(project, &selected, &Default::default());
        let mut merged = inputs
            .drain(..)
            .filter(|input| {
                !brokk_bifrost_rust::cargo_config::is_cargo_configuration_path(
                    std::path::Path::new(input.relative_path()),
                ) || acquired
                    .local
                    .contains_key(std::path::Path::new(input.relative_path()))
            })
            .map(|input| (input.relative_path().to_owned(), input))
            .collect::<std::collections::BTreeMap<_, _>>();
        for (path, (source, present)) in acquired.local {
            let path = brokk_bifrost_core::path_utils::exact_rel_path_key(&path)
                .expect("local acquired Cargo configuration path must be exact");
            merged.insert(
                path.clone(),
                if present {
                    WorkspaceConfigurationInput::new(path, source.source().as_bytes().into())
                } else {
                    WorkspaceConfigurationInput::absent(path)
                },
            );
        }
        inputs.extend(merged.into_values());
        WorkspaceConfigurationInput::attach_rust_cargo_external_reads(
            inputs,
            acquired.external_reads,
        );
        WorkspaceConfigurationInput::attach_rust_cargo_acquisition(inputs, acquired.view);
        Ok(())
    }

    fn acquire_configuration_inputs_for_capture(
        &self,
        project: &dyn Project,
        capture: &mut brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationCapture,
    ) -> std::io::Result<()> {
        use brokk_bifrost_analysis::analyzer::store::RustCargoConfigurationCapture;
        use brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput;
        // Rust does not retain input absences; reject pre-acquired captures (#22308).
        if capture.rust_cargo.is_some() || capture.inputs.iter().any(|input| !input.file_present) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Rust configuration capture was already acquired or contains an input absence",
            ));
        }
        let gaps: std::collections::BTreeSet<_> = capture
            .unavailable
            .iter()
            .map(|gap| gap.rel_path.as_str())
            .collect();
        let selected: Vec<_> = capture
            .inputs
            .iter()
            .filter(|input| input.file_present && !gaps.contains(input.relative_path()))
            .filter_map(|input| {
                std::str::from_utf8(input.source_bytes())
                    .ok()
                    .map(|source| {
                        (
                            ProjectFile::new(project.root(), input.relative_path()),
                            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot::disk(source),
                        )
                    })
            })
            .collect();
        let unavailable: Vec<_> = capture
            .unavailable
            .iter()
            .map(|gap| gap.rel_path.clone())
            .collect();
        let acquired = cargo_configuration_acquisition::acquire_for_capture(
            project,
            &selected,
            &Default::default(),
            &unavailable,
        );
        let mut merged = capture
            .inputs
            .drain(..)
            .filter(|input| {
                !brokk_bifrost_rust::cargo_config::is_cargo_configuration_path(
                    std::path::Path::new(input.relative_path()),
                ) || acquired
                    .local
                    .contains_key(std::path::Path::new(input.relative_path()))
            })
            .map(|input| (input.relative_path().to_owned(), input))
            .collect::<std::collections::BTreeMap<_, _>>();
        for (path, (source, present)) in acquired.local {
            let key = brokk_bifrost_core::path_utils::exact_rel_path_key(&path)
                .expect("local acquired Cargo configuration path must be exact");
            debug_assert!(
                !gaps.contains(key.as_str()),
                "acquired local path must be disjoint from unavailable gaps"
            );
            merged.insert(
                key.clone(),
                if present {
                    WorkspaceConfigurationInput::new(key, source.source().as_bytes().into())
                } else {
                    WorkspaceConfigurationInput::absent(key)
                },
            );
        }
        merged.retain(|key, _| !gaps.contains(key.as_str()));
        capture.inputs.extend(merged.into_values());
        capture.rust_cargo = Some(RustCargoConfigurationCapture {
            view: std::sync::Arc::new(acquired.view),
            external_reads: acquired.external_reads.into(),
        });
        Ok(())
    }

    fn tracks_dependency_evidence_unavailable_path(&self, path: &std::path::Path) -> bool {
        toolchain_evidence::rust_toolchain_input(path)
            || path.file_name().is_some_and(|name| name == "Cargo.toml")
    }

    fn selected_dependency_file_evidence_with_rust_config(
        &self,
        root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
        unavailable: brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs<
            '_,
        >,
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        let configuration = acquired
            .map(|view| {
                brokk_bifrost_rust::cargo_config::RustCargoConfiguration::from_acquired_view(
                    view,
                    selected.iter().map(|(file, source, present)| {
                        (
                            file.rel_path(),
                            source.oid(),
                            *present,
                            source.source().as_bytes(),
                        )
                    }),
                )
            })
            .unwrap_or_default();
        let present = selected
            .iter()
            .filter(|(_, _, present)| *present != Some(false))
            .map(|(file, source, _)| (file.clone(), source.clone()))
            .collect::<Vec<_>>();
        file_dependency_evidence::rust_file_dependency_evidence_with_config_view(
            root,
            &present,
            &configuration,
            unavailable,
            limits,
            None,
        )
    }

    fn selected_dependency_file_evidence(
        &self,
        root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        let selected = selected
            .iter()
            .filter(|(_, _, present)| *present != Some(false))
            .map(|(file, source, _)| (file.clone(), source.clone()))
            .collect::<Vec<_>>();
        rust_file_dependency_evidence(root, &selected, limits, None)
    }
}

#[cfg(test)]
mod cognitive_complexity_tests;
#[cfg(test)]
mod declaration_projection_tests;
#[cfg(test)]
mod enum_variant_tests;
#[cfg(test)]
mod hit_path_read_parity_tests;
#[doc(hidden)]
#[doc(hidden)]
pub mod source_storage;
pub(crate) mod std_types;

#[doc(hidden)]
pub use std_types::normalize_std_model_type;

pub use crate::analyzer::rust::std_types::RustNativeObligationProof;

pub use crate::analyzer::rust::std_types::rust_call_is_standard_drop;

pub use crate::analyzer::rust::std_types::rust_native_result_obligation;
#[cfg(any(test, feature = "test-support"))]
pub use crate::analyzer::rust::std_types::with_rust_native_proof_round_cap_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use crate::analyzer::rust::std_types::with_rust_native_result_obligation_limits_for_test;

#[cfg(test)]
mod module_export_resolution_tests;
mod structural;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod usage_queries_tests;
#[cfg(test)]
mod usage_tests;
#[cfg(test)]
mod usage_walks_tests;

use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_analysis::analyzer::clone_detection::detect_language_structural_clone_smells;

use brokk_bifrost_core::analyzer::common::language_for_file as file_language;

use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeSupport;

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite;

use brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee;

use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;

use brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver;

use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress;

use brokk_bifrost_core::analyzer::model::CloneSmell;

use brokk_bifrost_core::analyzer::model::CloneSmellWeights;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::CodeUnitType;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_core::analyzer::model::SignatureMetadata;

use brokk_bifrost_core::analyzer::model::{StructuredImportPath, StructuredImportPathKind};

use brokk_bifrost_core::analyzer::model::TestAssertionSmell;

use brokk_bifrost_core::analyzer::model::TestAssertionWeights;

use brokk_bifrost_core::analyzer::capabilities::TestDetectionProvider;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::hash::HashSet;

use crate::analyzer::rust::external_calls::rust_import_binder_external_callee;
use crate::analyzer::usages::get_definition::rust::{RustExactProof, RustExternalBasis};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use brokk_bifrost_core::retention_budget::BudgetRegion;

use brokk_bifrost_core::retention_budget::{Accounted, SharedAllocation};

pub(crate) use crate::analyzer::rust::adapter::RustAdapter;
use brokk_bifrost_core::analyzer::rust_facts::RustUsageFacts;
use brokk_bifrost_rust::cache::{
    weight_declaration_facts, weight_declaration_source_properties, weight_rust_usage_facts,
};
use brokk_bifrost_rust::declaration_rows::RustDeclarationFacts;
use brokk_bifrost_rust::graph_support::{
    RustCargoRouteError, RustDeclarationSourceProperties, RustFactSource, RustLiveBlobs,
    RustPlacedDeclaration, RustProofAnswer, RustTraitImplRow, RustUnresolvedImpl,
};
use brokk_bifrost_rust::hierarchy::RustHierarchySourceFacts;
use brokk_bifrost_rust::route_cache::RustWalkCaches;
pub use brokk_bifrost_rust::structural::{RustCallResultUseIndex, rust_call_result_use};

/// The key of the per-blob fact cache: the rows are content-addressed, and the
/// generation component retires the whole cache when extraction semantics move.
type RustFactCacheKey = (
    Option<brokk_bifrost_analysis::analyzer::store::GenerationId>,
    git2::Oid,
);
type RustHierarchySourceFactsCacheKey = (
    brokk_bifrost_analysis::analyzer::store::GenerationId,
    brokk_bifrost_core::gitblob::BlobKey,
    ProjectFile,
);

#[cfg(test)]
thread_local! {
    static STANDALONE_DECLARATION_PARENTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DECLARATION_FACT_DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The route and package-file indexes built from the live summary rows, held
/// for one query. They scale with the workspace, so they live in the query
/// scope's request memos and are dropped with the outermost scope; no analyzer
/// field holds them.
struct RustRouteReplayRecipe {
    content: Vec<
        brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedContentComparison,
    >,
}

#[cfg(test)]
thread_local! {
    static ROUTE_TOPOLOGY_BLOB_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

brokk_bifrost_core::domain_memo_set! {
struct RustRouteRequestMemo {
    // The OIDs compared for this operation, re-read before each route replay.
    route_replay_recipe: CertifyingSlot<RouteRecipeAuthority, RustRouteReplayRecipe>,
    /// (Main blob OID, overlay blob OID) pairs whose published route topology
    /// is proven equal. Published facts of a blob never change, so a proven
    /// pair stays proven; only successes are kept.
    route_topology_kept: CertifyingRegion<(String, String), bool, TopologyAuthority>,
    declaration_facts: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<String, RustRouteMemoEntry<Arc<RustDeclarationFacts>>>>,
    /// The per-question route answers that replace the two whole-index memos
    /// above. A file's `RustFileRoutes`, by workspace-relative path.
    ///
    /// Each entry holds the answer and the whole receipt of the demand that
    /// built it, so a hit replays the reads and the stable incompleteness
    /// reasons the demand recorded. The map lives in the domain memo registry, which
    /// `reset_request_caches` retires at each outermost scope transition: an
    /// answer is never served to another request. An entry holds no read frame,
    /// no inventory. Its key binds the publication and, for a selected fill,
    /// the selection fingerprint. A later consumer uses its own frame.
    file_routes: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<(RustRouteQuestionKey, Option<[u8; 32]>), RustRouteMemoEntry<RustFileRoutes>>>,
    /// Per-unit routes share the same authority and request lifetime as file routes.
    unit_routes: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<(RustUnitRouteMemoKey, Option<[u8; 32]>), RustRouteMemoEntry<(Arc<brokk_bifrost_rust::cargo_routes::RustCargoRouteIndex>, bool)>>>,
    /// Declaration facts by workspace-relative path, including incomplete fills.
    /// The whole receipt replays reads and stable gaps on hits, and entries die
    /// with the request just like `file_routes`.
    /// The package questions of [`RustPackageView`], by package name.
    package_files_of: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<String, RustRouteMemoEntry<RustRoutedAnswer<Vec<ProjectFile>>>>>,
    package_membership: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<String, RustRouteMemoEntry<RustRoutedAnswer<bool>>>>,
    /// Strict Main proofs have separate memos from selected, possibly partial answers.
    certified_package_files_of: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<
        RustRouteQuestionKey,
        RustRouteMemoEntry<RustRoutedAnswer<Vec<ProjectFile>>>>,
    >,
    /// Whether a file is a member of any package, by workspace-relative path.
    certified_package_membership: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<RustRouteQuestionKey, RustRouteMemoEntry<RustRoutedAnswer<bool>>>>,
    /// The packages a crate name's library and binary roots sit in, by
    /// normalized crate name.
    crate_package_names: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<String, RustRouteMemoEntry<RustRoutedAnswer<Vec<String>>>>>,
    /// The library roots under a normalized crate name, for a file in no
    /// target (the whole index's unscoped-library fallback).
    unscoped_libraries: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<String, RustRouteMemoEntry<RustRoutedAnswer<Vec<RustLibraryRoot>>>>>,
    /// The files that can reference the target roots of one file, by
    /// workspace-relative path.
    reaching_files: brokk_bifrost_core::domain_memo::ReplayingStore<KeyedPoolSafeMemo<String, RustRouteMemoEntry<RustRoutedAnswer<Vec<ProjectFile>>>>>,
}
}

impl<T> brokk_bifrost_core::domain_memo::ReplayEntry for RustRouteMemoEntry<T> {}

/// The authority of the replay recipe: the selection, scope and staged-read
/// epoch the caller's selected inventory fixed.
#[derive(Clone, PartialEq, Eq)]
struct RouteRecipeAuthority {
    selection: [u8; 32],
    scope: [u8; 32],
    stage: (u64, u64),
}
impl CertifiedAuthority for RouteRecipeAuthority {
    fn covers(&self, fill: &Self) -> bool {
        self == fill
    }
}
struct RouteRecipeWitness<'a>(
    &'a dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
);
impl CertificationWitness for RouteRecipeWitness<'_> {
    type Authority = RouteRecipeAuthority;
    fn authority(&self) -> RouteRecipeAuthority {
        RouteRecipeAuthority {
            selection: self.0.fingerprint(),
            scope: self.0.scope_identity(),
            stage: self.0.staged_read_epoch(),
        }
    }
}

/// Published facts of a blob never change inside one scope, so a proven
/// topology pair is authorized by the scope the inventory selected.
#[derive(Clone, PartialEq, Eq)]
struct TopologyAuthority([u8; 32]);
impl CertifiedAuthority for TopologyAuthority {
    fn covers(&self, fill: &Self) -> bool {
        self == fill
    }
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for TopologyAuthority {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
struct TopologyWitness<'a>(
    &'a dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
);
impl CertificationWitness for TopologyWitness<'_> {
    type Authority = TopologyAuthority;
    fn authority(&self) -> TopologyAuthority {
        TopologyAuthority(self.0.scope_identity())
    }
}

/// The package questions of the workspace over the per-unit kinds
/// `RustFileUnits`, `RustPackageUnits`, `RustCrateNameUnits` and
/// `RustUnitPackageRows`, composed as the whole `RustPackageFileIndex` answers
/// them. Each question demands only the units it names, and a request scope
/// memoizes the answer by package, path or crate name. Values are owned.
///
/// The view borrows its analyzer. `RustAnalyzer::clone` opens a fresh
/// `QueryReadCache`, so an owned clone would not see the open request scope,
/// its request memos or its cancellation token; an owner that must outlive the
/// borrow holds the analyzer it was given the borrow of.
///
/// An incomplete answer may omit members: the view records one
/// `SemanticEvidenceGap` for it (inside the memoized build, so a hit replays
/// it), and the caller must treat a negative or universal claim from it as
/// unknown.
pub struct RustPackageView<'a> {
    source: &'a RustAnalyzer,
}

impl RustPackageView<'_> {
    /// The member files whose package is `package`.
    pub fn files_in_package(
        &self,
        package: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        let source = self.source;
        source.package_question(
            |memo| &memo.package_files_of,
            package.to_owned(),
            progress,
            |derivations, inventory, incomplete| {
                self.compose_package_files(package, derivations, inventory, incomplete)
            },
        )
    }

    /// A closed Main proof of the package file inventory.
    pub fn certified_files_in_package(
        &self,
        package: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        let source = self.source;
        source.certified_package_question(
            |memo| &memo.certified_package_files_of,
            package.to_owned(),
            progress,
            |derivations, inventory, incomplete| {
                self.compose_package_files(package, derivations, inventory, incomplete)
            },
        )
    }

    fn compose_package_files(
        &self,
        package: &str,
        derivations: &brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations,
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        incomplete: &mut Vec<[u8; 32]>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, UnavailableCause> {
        let source = self.source;
        {
            let (units, mut complete) = source.demanded::<route_kinds::RustPackageUnits>(
                derivations,
                inventory,
                &package.to_owned(),
            )?;
            if !complete {
                route_kinds::record_route_evidence_gap(
                    source,
                    RustRouteEvidenceGap::PackageUnitListing(package.into()),
                );
            }
            let root = source.inner.project().root().to_path_buf();
            let mut files = Vec::new();
            for (unit, _) in units.iter() {
                let (rows, rows_complete) = source.demanded::<route_kinds::RustUnitPackageRows>(
                    derivations,
                    inventory,
                    unit,
                )?;
                complete &= source.note_incomplete_unit(unit, rows_complete, incomplete);
                files.extend(
                    rows.iter()
                        .filter(|row| row.package_components.join(".") == package)
                        .map(|row| ProjectFile::new(root.clone(), &row.rel_path)),
                );
            }
            files.sort();
            files.dedup();
            Ok(RustRoutedAnswer {
                value: files,
                complete,
            })
        }
    }

    /// Whether `file` is a member of some unit's package listing. `false` is
    /// only a proof of absence when the answer is complete.
    pub fn contains(
        &self,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError> {
        let source = self.source;
        let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
        source.package_question(
            |memo| &memo.package_membership,
            path.clone(),
            progress,
            |derivations, inventory, incomplete| {
                let (units, mut complete) =
                    source.demanded::<route_kinds::RustFileUnits>(derivations, inventory, &path)?;
                if !complete {
                    route_kinds::record_route_evidence_gap(
                        source,
                        RustRouteEvidenceGap::FileUnitListing(path.clone().into()),
                    );
                }
                let mut found = false;
                let mut compiled = false;
                for unit in units.iter() {
                    let (rows, rows_complete) = source
                        .demanded::<route_kinds::RustUnitPackageRows>(
                            derivations,
                            inventory,
                            unit,
                        )?;
                    complete &= source.note_incomplete_unit(unit, rows_complete, incomplete);
                    for row in rows.iter().filter(|row| row.rel_path == path) {
                        found = true;
                        // A file no target compiles gets a synthetic detached
                        // unit that holds only it. That unit does not compile
                        // it either.
                        compiled |= row.target_kind != "detached";
                    }
                }
                // Only a detached unit lists the file. When a real unit places
                // it solely under an inactive or unknown `cfg`, no build
                // compiles it, so the listing does not prove it a member
                // (#11639).
                if found && !compiled {
                    let (placed, placed_complete) = source
                        .demanded::<route_kinds::RustBroadFileUnits>(
                            derivations,
                            inventory,
                            &path,
                        )?;
                    if !placed_complete {
                        route_kinds::record_route_evidence_gap(
                            source,
                            RustRouteEvidenceGap::BroadFileUnitListing(path.clone().into()),
                        );
                    }
                    complete &= placed_complete;
                    for unit in placed.iter() {
                        let (fragment, fragment_complete) = source
                            .demanded::<route_kinds::RustUnitRoutes>(
                                derivations,
                                inventory,
                                unit,
                            )?;
                        complete &=
                            source.note_incomplete_unit(unit, fragment_complete, incomplete);
                        if fragment.inactive.contains(file) {
                            complete = false;
                            incomplete.push(*unit.key());
                        }
                    }
                }
                if !found
                    && inventory
                        .rust_added_edge_targets_path(&path)
                        .map_err(|error| {
                            source.store_failure(
                                error.context("reading selected Rust added-edge targets"),
                            )
                        })?
                {
                    complete = false;
                    route_kinds::record_route_evidence_gap(
                        source,
                        RustRouteEvidenceGap::AddedEdgeMembership(path.clone().into()),
                    );
                }
                Ok(RustRoutedAnswer {
                    value: found,
                    complete,
                })
            },
        )
    }

    /// Whether `file` is a member of some unit's package listing. `false` is
    /// only a proof of absence when the answer is complete.
    /// Strict Main membership; detached-only listings cannot close this proof.
    pub fn certified_contains(
        &self,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError> {
        let source = self.source;
        let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
        source.certified_package_question(
            |memo| &memo.certified_package_membership,
            path.clone(),
            progress,
            |derivations, inventory, incomplete| {
                let (units, mut complete) =
                    source.demanded::<route_kinds::RustFileUnits>(derivations, inventory, &path)?;
                let mut found = false;
                let mut compiled = false;
                for unit in units.iter() {
                    let (rows, rows_complete) = source
                        .demanded::<route_kinds::RustUnitPackageRows>(
                            derivations,
                            inventory,
                            unit,
                        )?;
                    complete &= source.note_incomplete_unit(unit, rows_complete, incomplete);
                    for row in rows.iter().filter(|row| row.rel_path == path) {
                        found = true;
                        // A file no target compiles gets a synthetic detached
                        // unit that holds only it. That unit does not compile
                        // it either.
                        compiled |= row.target_kind != "detached";
                    }
                }
                // Detached-only membership needs broader route demands. It is
                // available to general queries, but cannot certify this proof.
                complete &= !found || compiled;
                if !found
                    && inventory
                        .rust_added_edge_targets_path(&path)
                        .map_err(|error| {
                            source.store_failure(
                                error.context("reading selected Rust added-edge targets"),
                            )
                        })?
                {
                    complete = false;
                }
                Ok(RustRoutedAnswer {
                    value: found,
                    complete,
                })
            },
        )
    }

    /// The packages that hold the library and binary roots named `import_name`.
    /// The name is normalized, so `dep-crate` and `dep_crate` are one question.
    pub fn crate_packages(
        &self,
        import_name: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<String>>, RustCargoRouteError> {
        let source = self.source;
        let name = brokk_bifrost_rust::cargo_manifest::normalize_crate_name(import_name);
        source.package_question(
            |memo| &memo.crate_package_names,
            name.clone(),
            progress,
            |derivations, inventory, incomplete| {
                let (roots, mut complete) = source.demanded::<route_kinds::RustCrateNameUnits>(
                    derivations,
                    inventory,
                    &name,
                )?;
                if !complete {
                    route_kinds::record_route_evidence_gap(
                        source,
                        RustRouteEvidenceGap::CrateNameUnitListing(name.clone().into()),
                    );
                }
                let mut packages = Vec::new();
                for (unit, _, root) in roots.iter() {
                    let (rows, rows_complete) = source
                        .demanded::<route_kinds::RustUnitPackageRows>(
                            derivations,
                            inventory,
                            unit,
                        )?;
                    complete &= source.note_incomplete_unit(unit, rows_complete, incomplete);
                    packages.extend(
                        rows.iter()
                            .filter(|row| &row.rel_path == root && row.is_root_member)
                            .map(|row| row.package_components.join(".")),
                    );
                }
                packages.sort();
                packages.dedup();
                Ok(RustRoutedAnswer {
                    value: packages,
                    complete,
                })
            },
        )
    }
}

/// An index with the whole receipt of the build that filled it. A later
/// consumer in the same outer scope (another policy unit) replays the receipt,
/// so its ledger holds every read the fill recorded, such as the file key of a
/// refused member, and not only the stable incompleteness reasons.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RustRouteQuestionKey {
    nonce: [u8; 16],
    snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    subject: String,
}
impl std::hash::Hash for RustRouteQuestionKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.nonce, state);
        std::hash::Hash::hash(&self.snapshot.revision, state);
        std::hash::Hash::hash(&self.subject, state);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RustUnitRouteMemoKey {
    nonce: [u8; 16],
    snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    unit_key: [u8; 32],
}
impl std::hash::Hash for RustUnitRouteMemoKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.nonce, state);
        std::hash::Hash::hash(&self.snapshot.revision, state);
        std::hash::Hash::hash(&self.unit_key, state);
    }
}

struct RustRouteMemoEntry<T> {
    value: Arc<T>,
    receipt: brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
}

/// Query occurrences and their immutable fact product share one selected blob.
#[cfg(test)]
pub(crate) struct RustPrimarySourceAt {
    pub(crate) occurrences: Vec<brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId>,
    pub(crate) facts:
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustHierarchySourceFacts>>,
}

fn weight_rust_hierarchy_source_facts<K>(_key: &K, value: &Arc<RustHierarchySourceFacts>) -> u32 {
    let bytes = value.estimated_retained_bytes();
    bytes.clamp(1, u32::MAX as usize) as u32
}
use brokk_bifrost_core::analyzer::pool_memo::KeyedPoolSafeMemo;
use brokk_bifrost_core::domain_memo::{
    CertificationProof, CertificationWitness, CertifiedAuthority, CertifyingRegion, CertifyingSlot,
};
use brokk_bifrost_rust::cargo_routes::{RustFileRoutes, RustLibraryRoot, RustUnscopedLibraries};
use brokk_bifrost_rust::crate_naming;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{IncompleteReason, UnavailableCause};

pub use brokk_bifrost_rust::cargo_config::{builtin_target_platform, host_target_triple};
pub(crate) use brokk_bifrost_rust::declarations::rust_type_identifiers;
pub use brokk_bifrost_rust::field_roles::rust_is_field_declaration_name;
pub use brokk_bifrost_rust::graph_support::{rust_path_segments, rust_reference_namespace};
pub(crate) use brokk_bifrost_rust::imports::rust_import_binding_name;
use brokk_bifrost_rust::test_detection::detect_rust_test_assertion_smells;

use crate::analyzer::rust::clones::build_rust_clone_candidate_data;

pub use crate::analyzer::rust::dependency_discovery::build_disjoint_rustdoc_activation_ranges;
pub use crate::analyzer::rust::dependency_discovery::choose_nearest_compatible_rustdoc_version;
pub use crate::analyzer::rust::dependency_discovery::resolve_rust_semantic_pack_dependencies;
pub use crate::analyzer::rust::dependency_discovery::{
    DocsRsArtifactInput, DocsRsAuthority, DocsRsBindingOutcome, DocsRsBindingRow,
    ExactRustDependencyEvidence, bind_docsrs_artifacts, resolve_exact_rust_dependency_evidence,
};

pub use crate::analyzer::rust::external::RustDependencyPackAdapter;

pub use crate::analyzer::rust::file_dependency_evidence::CARGO_LOCK_ASSOCIATIONS;
pub use crate::analyzer::rust::file_dependency_evidence::acquire_rust_file_dependency_evidence;

pub use crate::analyzer::rust::file_dependency_evidence::rust_file_dependency_evidence;

pub use crate::analyzer::rust::toolchain_evidence::RUST_TOOLCHAIN_ECOSYSTEM;

pub use crate::analyzer::rust::rustdoc_artifact::RustdocJsonPackProducer;

pub use brokk_bifrost_rust::graph_support::RustReferenceContext;
use brokk_bifrost_rust::graph_support::is_rust_enum_variant_declaration;
use brokk_bifrost_rust::graph_support::{
    ReferenceContextError, ReferenceContextResult, RustRoutedAnswer,
};
pub use brokk_bifrost_rust::lexical_scope::{RustPatternName, rust_pattern_name_bounded};
#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_rust::lexical_scope::{
    reset_rust_tree_parse_counters_for_test, rust_scope_index_build_count_for_test,
    rust_tree_parse_count_for_test, rust_tree_parse_request_count_for_test,
    rust_tree_parsed_bytes_for_test,
};
pub use brokk_bifrost_rust::rust_paths::RustReferenceNamespace;
use brokk_bifrost_rust::rust_paths::RustSymbolNamespace;

/// Classify the crate root of a canonical declaration path against retained
/// discovery. Both the boundary oracle and diagnostics use the shared symbol
/// path parser, because Rust paths can mix dots and `::` (#13869). Standard
/// roots are implicit declarations; Cargo declarations use the same root.
pub(crate) fn is_declared_crate_path(
    evidence: &crate::analyzer::semantic_model::DependencyBoundaryEvidence,
    name: &str,
) -> bool {
    if evidence.truncated() {
        return true;
    }
    let segments = brokk_bifrost_core::analyzer::symbol_path::symbol_path_segments(
        brokk_bifrost_core::analyzer::model::Language::Rust,
        name,
    );
    segments.first().is_some_and(|root| {
        let root = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(root);
        matches!(root, "std" | "core" | "alloc") || evidence.declares_module_path(root)
    })
}

pub fn rust_declaration_matches_reference_namespace(
    declaration: &CodeUnit,
    reference: RustReferenceNamespace,
) -> bool {
    RustSymbolNamespace::of(declaration)
        .is_some_and(|symbol_namespace| symbol_namespace.accepts(reference))
}

pub fn rust_declaration_is_enum_variant(
    rust: &RustAnalyzer,
    declaration: &CodeUnit,
) -> Result<bool, RustCargoRouteError> {
    if declaration.kind() != CodeUnitType::Field {
        return Ok(false);
    }
    // Enum variants are distinguished on their own canonical source property;
    // their class owner need not be present in that property's unit map.
    is_rust_enum_variant_declaration(rust, declaration)
}

struct RustDeclarationFactsEntry {
    value: brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<
        Result<SharedAllocation<RustDeclarationFacts>, RustCargoRouteError>,
    >,
}

// The facts allocation keeps its own accounting: an allocation the budget could
// not charge reports `usize::MAX`, which keeps it out of cross-request
// retention, and a charged one weighs its bytes for eviction. An error is not
// retained across requests, as before receipts were cached with the facts.
impl brokk_bifrost_core::retention_budget::RetainedBytes for RustDeclarationFactsEntry {
    fn retained_bytes(&self) -> usize {
        let facts = match self.value.value() {
            Ok(facts) => facts.retained_bytes(),
            Err(_) => usize::MAX,
        };
        std::mem::size_of::<Self>()
            .saturating_add(facts)
            .saturating_add(self.value.allocated_receipt_bytes())
    }

    fn eviction_bytes(&self) -> usize {
        let facts = match self.value.value() {
            Ok(facts) => facts.eviction_bytes(),
            Err(_) => usize::MAX,
        };
        std::mem::size_of::<Self>()
            .saturating_add(facts)
            .saturating_add(self.value.allocated_receipt_bytes())
    }

    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<std::sync::atomic::AtomicU64>,
    ) -> Option<(u64, bool)> {
        self.value
            .value()
            .as_ref()
            .ok()?
            .reclaimable_bytes_as_resident(
                entry_charge,
                backing,
                already_selected_shared,
                owner_accounted,
            )
    }

    fn residency_charge(&self) -> Option<&brokk_bifrost_core::retention_budget::AllocationCharge> {
        self.value.value().as_ref().ok()?.residency_charge()
    }
}

/// Headers a golden forces for the impls it names, consulted by every
/// [`HierarchyReadContext`](brokk_bifrost_rust::graph_support::HierarchyReadContext)
/// the analyzer creates (a request context carries it, no thread-local), and
/// the impls whose read consumed one.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Default)]
pub struct ForcedImplHeaders {
    entries: std::collections::BTreeMap<
        (ProjectFile, u32),
        brokk_bifrost_rust::graph_support::RustImplTraitHeader,
    >,
    consumed: std::collections::BTreeSet<(ProjectFile, u32)>,
}

/// Clears the analyzer's forced headers when dropped.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ForcedImplHeadersGuard(Arc<std::sync::Mutex<ForcedImplHeaders>>);

#[cfg(any(test, feature = "test-support"))]
impl ForcedImplHeadersGuard {
    /// The forced impls whose header a consumer read, in order.
    pub fn consumed(&self) -> Vec<(ProjectFile, u32)> {
        self.0
            .lock()
            .expect("forced header lock")
            .consumed
            .iter()
            .cloned()
            .collect()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for ForcedImplHeadersGuard {
    fn drop(&mut self) {
        *self.0.lock().expect("forced header lock") = ForcedImplHeaders::default();
    }
}

#[derive(Clone)]
pub struct RustAnalyzer {
    toolchain_observation: toolchain::ToolchainAuthority,
    #[doc(hidden)]
    pub inner: TreeSitterAnalyzer<RustAdapter>,
    _retention_budget: brokk_bifrost_core::retention_budget::RetentionBudget,
    /// Test-only reader override (see [`ForcedImplHeaders`]); shared by clones.
    #[cfg(any(test, feature = "test-support"))]
    forced_impl_headers: Arc<std::sync::Mutex<ForcedImplHeaders>>,
    dependency_evidence_overlay: brokk_bifrost_analysis::analyzer::store::Result<
        Option<Arc<dyn brokk_bifrost_analysis::analyzer::store::ScopedDependencyEvidenceGuard>>,
    >,
    imported_code_units: BudgetRegion<ProjectFile, SharedAllocation<Accounted<HashSet<CodeUnit>>>>,
    referencing_files: BudgetRegion<ProjectFile, HashSet<ProjectFile>>,
    export_indexes: BudgetRegion<
        ProjectFile,
        SharedAllocation<Accounted<brokk_bifrost_core::analyzer::usages::model::ExportIndex>>,
    >,
    /// `resolve_module_files` calls. A use-path's module files are invariant in
    /// the export name being resolved, so this count is what proves the
    /// per-export-name recomputation is gone (#1230 item 4).
    module_file_resolution_count: Arc<AtomicUsize>,
    export_name_canonicalization_count: Arc<AtomicUsize>,
    /// Files the Cargo-route build had to parse because their blob carried no
    /// persisted module-route rows (#1793).
    module_route_fact_fallback_count: Arc<AtomicUsize>,
    /// One blob's persisted per-file Rust usage facts. Keyed by
    /// `(generation, blob)` rather than by file, because the rows are
    /// content-addressed and two byte-identical files share them; the
    /// generation component retires the whole cache when extraction semantics
    /// move. Retained on the analyzer store's budget, never by workspace size.
    rust_usage_facts: BudgetRegion<RustFactCacheKey, SharedAllocation<Accounted<RustUsageFacts>>>,
    /// One file's declaration identities and their visibility domains. Keyed by
    /// file rather than by blob because the derivation consults analyzer state
    /// (structural parents, visibility) and not only the file's bytes; the
    /// analyzer is replaced wholesale on `update`, so the cache retires with it.
    declaration_facts: BudgetRegion<ProjectFile, RustDeclarationFactsEntry>,
    declaration_source_properties: BudgetRegion<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            brokk_bifrost_core::gitblob::BlobKey,
            ProjectFile,
        ),
        SharedAllocation<Accounted<RustDeclarationSourceProperties>>,
    >,
    /// One mounted file's canonical hierarchy inputs. The generation, blob,
    /// and mounted file all participate in the key: source rows are
    /// content-owned, while CodeUnit links are placement-dependent.
    rust_hierarchy_source_facts: BudgetRegion<
        RustHierarchySourceFactsCacheKey,
        SharedAllocation<Accounted<RustHierarchySourceFacts>>,
    >,
    /// The fact catch-up state for this generation: whether the live blobs
    /// without persisted Rust facts have been found and repaired.
    fact_catch_up: Arc<fact_catch_up::RustFactCatchUp>,
    // Write guards protect only short in-memory updates, never store or filesystem work.
    resolution_context: Arc<std::sync::RwLock<RustResolutionContext>>,
    verified_rust_write_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// The cross-file usage walks' bounded memos. Behind one `Arc` so the
    /// analyzer stays small: nine `Cache` handles inline would make this struct
    /// the outsized variant of `AnalyzerDelegate`.
    walk_caches: Arc<RustWalkCaches>,
}

const MAX_IDLE_STAMP_FAILURES: usize = 8;

fn quiescent_publication_stamp(
    store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
    cancellation: &brokk_bifrost_core::CancellationToken,
    expected_rust_epoch: u64,
    workspace_id: &brokk_bifrost_analysis::analyzer::store::WorkspaceId,
) -> Option<(u64, i64)> {
    let mut failures = 0;
    loop {
        let epoch = store.wait_for_rust_resolution_idle(workspace_id, cancellation)?;
        if epoch != expected_rust_epoch {
            return None;
        }
        if let Some(stamp) = store.witness_data_version() {
            return (!cancellation.is_cancelled()
                && store.rust_resolution_write_epoch_for_workspace(workspace_id) == Some(epoch))
            .then_some(stamp);
        }
        if store.rust_resolution_write_epoch_for_workspace(workspace_id) == Some(epoch) {
            failures += 1;
            if failures >= MAX_IDLE_STAMP_FAILURES {
                return None;
            }
        }
    }
}

type RustReadinessProof = ((u64, i64), u64);

fn verify_quiescent_rust_proof(
    store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
    cancellation: &brokk_bifrost_core::CancellationToken,
    workspace_id: &brokk_bifrost_analysis::analyzer::store::WorkspaceId,
    mut verify_durable: impl FnMut()
        -> Result<bool, brokk_bifrost_analysis::analyzer::store::StoreError>,
) -> Result<Option<RustReadinessProof>, brokk_bifrost_analysis::analyzer::store::StoreError> {
    loop {
        let Some(epoch) = store.wait_for_rust_resolution_idle(workspace_id, cancellation) else {
            return Ok(None);
        };
        let Some(d) = quiescent_publication_stamp(store, cancellation, epoch, workspace_id) else {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if store.rust_resolution_write_epoch_for_workspace(workspace_id) == Some(epoch) {
                return Ok(None);
            }
            continue;
        };
        // Read D, take the revision lease, evaluate in a snapshot, and read D
        // again. If D is unchanged, retain the verdict under the first D. If it
        // changed, evaluate once more in a fresh snapshot and retain that verdict
        // under the D read before it. Never make a third evaluation for D in one
        // check; E movement still restarts the proof. D is connection-local, so
        // witness incarnation makes it comparable across connection replacement.
        // D is read on a dedicated, asserted read-only witness; a database change
        // committed on another connection moves its data_version. E detects an in-process
        // Rust writer that has not committed yet.
        let mut ready = verify_durable()?;
        let after = store.witness_data_version();
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if store.rust_resolution_write_epoch_for_workspace(workspace_id) != Some(epoch) {
            continue;
        }
        let Some(after) = after else {
            return Ok(None);
        };
        let verdict_stamp = if after != d {
            ready = verify_durable()?;
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if store.rust_resolution_write_epoch_for_workspace(workspace_id) != Some(epoch) {
                continue;
            }
            after
        } else {
            d
        };
        return Ok(ready.then_some((verdict_stamp, epoch)));
    }
}

const RUST_NON_HEAD_RECEIPT_LIMIT: usize = 64;
const RUST_PENDING_NON_RS_CHANGE_LIMIT: usize = 256;
const UNVERIFIED_RUST_WRITE_EPOCH: u64 = u64::MAX;
const INVALIDATED_RUST_WRITE_EPOCH: u64 = u64::MAX - 1;

#[cfg(test)]
thread_local! {
    static RUST_READINESS_PROBE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    static RUST_READINESS_FS_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static RUST_ENSURE_BEFORE_RECONCILE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    static RUST_ENSURE_BEFORE_READINESS_VIEW: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    static RUST_ENSURE_BEFORE_PROOF_VIEW: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

#[cfg(test)]
static RUST_RECONCILE_BRANCHES: std::sync::Mutex<Option<(String, usize, usize)>> =
    std::sync::Mutex::new(None);

#[derive(Clone, Default)]
struct RustResolutionContext {
    pending_non_rs_changes: BTreeSet<String>,
    pending_non_rs_overflow: bool,
    cold_non_rs_probes_verified:
        Option<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId>,
    verified: Option<RustReadinessWitness>,
    receipts: Vec<RustResolutionReceipt>,
    readiness_derivation: Option<([u8; 32], u64)>,
}

#[derive(Clone)]
struct RustReadinessWitness {
    snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    epoch: String,
    publication_stamp: (u64, i64),
    rust_write_epoch: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct RustResolutionReceipt {
    snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    derivation: [u8; 32],
    epoch: &'static str,
    scope: RustResolutionReceiptScope,
}

#[derive(Clone, PartialEq, Eq)]
enum RustResolutionReceiptScope {
    NonHead {
        publication_stamp: (u64, i64),
        rust_write_epoch: u64,
    },
    StagedCandidate {
        fence: String,
    },
}

struct RustDeclarationPlacementReadiness {
    resolution_context: Arc<std::sync::RwLock<RustResolutionContext>>,
    verified_rust_write_epoch: Arc<std::sync::atomic::AtomicU64>,
    epoch: &'static str,
    derivation: [u8; 32],
    derivation_generation: u64,
}

fn current_readiness_derivation(
    store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
) -> Option<([u8; 32], u64)> {
    let generation = store.rust_derivation_override_generation();
    let identity = brokk_bifrost_resolution::backend::store_backend()
        .identities()
        .rust_unit_summary_derivation_identity();
    (store.rust_derivation_override_generation() == generation).then_some((identity, generation))
}

impl brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationPlacementReadiness
    for RustDeclarationPlacementReadiness
{
    fn is_ready(
        &self,
        store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
        snapshots: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
    ) -> bool {
        use std::sync::atomic::Ordering;
        let Some(snapshot) = snapshots.get("rust") else {
            return false;
        };
        let Some(write_epoch) =
            store.try_rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
        else {
            return false;
        };
        let Ok(state) = self.resolution_context.try_read() else {
            return false;
        };
        if state.pending_non_rs_overflow
            || !state.pending_non_rs_changes.is_empty()
            || state.cold_non_rs_probes_verified.as_ref() != Some(snapshot)
        {
            return false;
        }
        let (derivation, generation) = state
            .readiness_derivation
            .unwrap_or((self.derivation, self.derivation_generation));
        if store.rust_derivation_override_generation() != generation {
            return false;
        }
        // Staged readiness is an optimistic claim that the holding flight finished,
        // not a certificate. Within one process, foreign-workspace publication
        // waits behind the fence; across processes correctness rests on read-time
        // stops: placement Gap/None -> rust_placement_unpublished, the roster-checked
        // selection fill (RustRosterState), and route point reads -> RustRouteUnavailable.
        if brokk_bifrost_core::analyzer::carried_context::has_candidate_publication()
            && let Some(fence) = store.try_building_candidate_fence_id(&snapshot.workspace_id)
            && state.receipts.iter().any(|receipt| receipt.snapshot == *snapshot && receipt.epoch == self.epoch && receipt.derivation == derivation && matches!(&receipt.scope, RustResolutionReceiptScope::StagedCandidate { fence: actual } if *actual == fence))
        {
            return store.rust_derivation_override_generation() == generation;
        }
        if self.verified_rust_write_epoch.load(Ordering::Acquire) != write_epoch {
            return false;
        }
        (state.verified.as_ref().is_some_and(|witness| witness.snapshot == *snapshot && witness.epoch == self.epoch && witness.rust_write_epoch == write_epoch)
            || state.receipts.iter().any(|receipt| receipt.snapshot == *snapshot && receipt.epoch == self.epoch && receipt.derivation == derivation && matches!(receipt.scope, RustResolutionReceiptScope::NonHead { rust_write_epoch, .. } if rust_write_epoch == write_epoch)))
            && store.rust_derivation_override_generation() == generation
    }

    fn invalidate_verified(&self) {
        self.verified_rust_write_epoch.store(
            INVALIDATED_RUST_WRITE_EPOCH,
            std::sync::atomic::Ordering::Release,
        );
    }
}

impl_forward_query_provider!(RustAnalyzer);

/// One-shot selected opening plus attempt progress, including failed store opens.
pub(crate) struct RustSelectedOperationOpenReport<'analyzer> {
    pub(crate) outcome:
        brokk_bifrost_analysis::analyzer::store::Result<SelectedOperationOpenOutcome<'analyzer>>,
    pub(crate) store_open_attempted: bool,
}

/// A persisted unit key and its route-input token.
#[cfg(any(test, feature = "test-support"))]
pub type RustUnitInputToken = ([u8; 32], [u8; 32]);

pub(crate) struct RetainedOperationReadFrame<'input> {
    _frame:
        brokk_bifrost_analysis::analyzer::derivation_host::read_frame::OperationReadFrame<'input>,
    _activity: Box<dyn brokk_bifrost_analysis::analyzer::operation::OperationScope>,
}

pub use brokk_bifrost_analysis::analyzer::i_analyzer::RustDispatchTopologyCoverage;

impl RustAnalyzer {
    /// Returns `Ok(true)` if any suspect file belongs to, or cannot be proven
    /// disjoint from, the Cargo units owning the targets or their workspace
    /// reverse dependents.
    ///
    /// Missing derivations, detached targets, and incomplete unit topology
    /// fail closed as `Ok(true)`.
    pub fn any_file_in_reverse_dependency_cone(
        &self,
        target_files: &[ProjectFile],
        suspect_files: &[ProjectFile],
    ) -> Result<bool, String> {
        if target_files.is_empty() || suspect_files.is_empty() {
            return Ok(false);
        }
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        let Some(derivations) = self.inner.derivations() else {
            return Ok(true);
        };
        let Some(snapshot) = self
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
        else {
            return Ok(true);
        };
        let answer = self.with_rust_route_inventory(snapshot, |inventory| {
            let check = || -> Result<bool, ()> {
                let mut cone = std::collections::HashSet::new();
                let mut queue = std::collections::VecDeque::new();
                for target in target_files {
                    let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                        target.rel_path(),
                    );
                    let Demanded::Available {
                        value: units,
                        complete: true,
                        ..
                    } = derivations
                        .demand::<route_kinds::RustBroadFileUnits>(self, inventory, &path)
                    else {
                        return Err(());
                    };
                    if units.is_empty() {
                        return Err(());
                    }
                    for unit in units.iter() {
                        if cone.insert(unit.clone()) {
                            queue.push_back(unit.clone());
                        }
                    }
                }
                while let Some(unit) = queue.pop_front() {
                    let Demanded::Available {
                        value: dependents,
                        complete: true,
                        ..
                    } = derivations.demand::<route_kinds::RustUnitDependents>(
                        self,
                        inventory,
                        unit.key(),
                    )
                    else {
                        return Err(());
                    };
                    for (dependent, _) in dependents.iter() {
                        if cone.insert(dependent.clone()) {
                            queue.push_back(dependent.clone());
                        }
                    }
                }
                for unit in &cone {
                    let Demanded::Available {
                        value: routes,
                        complete: true,
                        ..
                    } = derivations.demand::<route_kinds::RustUnitRoutes>(self, inventory, unit)
                    else {
                        return Err(());
                    };
                    if !routes.unproven_candidates().is_empty()
                        || !routes.inactive.undecided.is_empty()
                        || routes.facts.values().any(|facts| {
                            facts.routes.iter().any(|route| {
                                route.gates.iter().any(|gate| gate.macro_name == "include")
                            })
                        })
                    {
                        return Err(());
                    }
                }
                for suspect in suspect_files {
                    let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                        suspect.rel_path(),
                    );
                    let Demanded::Available {
                        value: units,
                        complete: true,
                        ..
                    } = derivations
                        .demand::<route_kinds::RustBroadFileUnits>(self, inventory, &path)
                    else {
                        return Err(());
                    };
                    if units.iter().any(|unit| cone.contains(unit)) {
                        return Ok(true);
                    }
                }
                Ok(false)
            };
            Ok(check().unwrap_or(true))
        });
        Ok(answer.unwrap_or(true))
    }

    pub fn prepared_toolchain_observation(&self) -> Option<Arc<toolchain::PreparedToolchain>> {
        self.toolchain_observation.prepared()
    }
    // Keep language services on the shared input path for every Rust surface.
    pub(crate) fn selected_resolution_operation_input<'project: 'selection, 'selection>(
        &'project self,
        snapshots: &'selection brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
        languages: &'selection [brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage],
        masks: &'selection [brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionOverlayMask],
    ) -> SelectedResolutionOperationInput<'project, 'selection> {
        self.with_selected_rust_services(SelectedResolutionOperationInput::new(
            self.inner.project(),
            self.inner.workspace_id(),
            snapshots,
            languages,
            masks,
        ))
    }

    pub(crate) fn with_selected_rust_services<'project, 'selection>(
        &'project self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
    ) -> SelectedResolutionOperationInput<'project, 'selection> {
        input
            .with_rust_read_attribution(Arc::new(
                brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self),
            ))
            .with_binary_operation_type_provider(Arc::new(
                call_conversion::RustBinaryOperationTypeProvider {
                    analyzer: self,
                    cache: Default::default(),
                },
            ))
    }

    pub(crate) fn update_all_with_progress(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let inner = self.inner.update_all_with_progress(progress);
            let mut updated = Self::from_inner(inner);
            updated.toolchain_observation = self
                .toolchain_observation
                .clone_for_project(updated.inner.shared_project());
            updated
        })
    }

    fn capture_dependency_overlay(
        inner: &TreeSitterAnalyzer<RustAdapter>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<Arc<dyn brokk_bifrost_analysis::analyzer::store::ScopedDependencyEvidenceGuard>>,
    > {
        // Membership proof gates the no-change update shortcut. A changed
        // source does not require another dependency-evidence publication:
        // refresh only for changed external configuration inputs.
        let refresh = !inner.configuration_external_inputs_unchanged();
        brokk_bifrost_analysis::analyzer::store::AnalyzerStoreDependencyEvidenceApi::publish_dependency_evidence_overlay_with_rust_refresh(
            inner.analyzer_store().clone(),
            &inner.selected_workspace_snapshots(),
            inner.project(),
            Language::Rust,
            refresh,
        )
    }

    /// Force the header every consumer reads for each named impl (file and
    /// source declaration index) until the guard drops. The override applies to
    /// the final answer of a read, so the early returns (no operation, stale
    /// source, multi-mounted) are exercised with real fixtures instead, and it
    /// never bypasses a consumer's own scope or spelling filter.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn force_impl_headers_for_test(
        &self,
        entries: impl IntoIterator<
            Item = (
                (ProjectFile, u32),
                brokk_bifrost_rust::graph_support::RustImplTraitHeader,
            ),
        >,
    ) -> ForcedImplHeadersGuard {
        let mut forced = self.forced_impl_headers.lock().expect("forced header lock");
        assert!(forced.entries.is_empty(), "headers are already forced");
        forced.entries = entries.into_iter().collect();
        forced.consumed.clear();
        ForcedImplHeadersGuard(Arc::clone(&self.forced_impl_headers))
    }

    fn from_inner(inner: TreeSitterAnalyzer<RustAdapter>) -> Self {
        let budget = inner.analyzer_store().retention_budget().clone();
        let mut result = Self {
            toolchain_observation: toolchain::ToolchainAuthority::new(inner.shared_project()),
            dependency_evidence_overlay: Self::capture_dependency_overlay(&inner),
            _retention_budget: budget.clone(),
            #[cfg(any(test, feature = "test-support"))]
            forced_impl_headers: Arc::default(),
            inner,
            imported_code_units: budget.region("rust.imported_code_units", None),
            referencing_files: budget.region("rust.referencing_files", None),
            export_indexes: budget.region("rust.export_indexes", None),
            module_file_resolution_count: Arc::new(AtomicUsize::new(0)),
            export_name_canonicalization_count: Arc::new(AtomicUsize::new(0)),
            module_route_fact_fallback_count: Arc::new(AtomicUsize::new(0)),
            rust_usage_facts: budget.region("rust.usage_facts", None),
            declaration_facts: budget.region("rust.declaration_facts", None),
            declaration_source_properties: budget
                .region("rust.declaration_source_properties", None),
            rust_hierarchy_source_facts: budget.region("rust.hierarchy_source_facts", None),
            fact_catch_up: Arc::new(fact_catch_up::RustFactCatchUp::new()),
            resolution_context: Arc::new(std::sync::RwLock::new(RustResolutionContext::default())),
            verified_rust_write_epoch: Arc::new(std::sync::atomic::AtomicU64::new(
                UNVERIFIED_RUST_WRITE_EPOCH,
            )),
            walk_caches: Arc::new(RustWalkCaches::new(&budget)),
        };
        result.install_declaration_placement_readiness();
        result
    }

    /// Keep an intentional historical test view available to lower-level
    /// owner-admission probes after a newer Rust publication.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn sync_historical_placement_witness_for_test(&self) {
        let snapshots = self.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("rust").expect("Rust fixture snapshot");
        let epoch = self
            .inner
            .analyzer_store()
            .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
            .expect("Rust publication must be idle");
        let mut state = self.resolution_context.write().unwrap();
        state
            .verified
            .as_mut()
            .expect("fixture has a verified placement")
            .rust_write_epoch = epoch;
        self.verified_rust_write_epoch
            .store(epoch, std::sync::atomic::Ordering::Release);
    }

    fn install_declaration_placement_readiness(&mut self) {
        let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&self.inner);
        let store = self.inner.analyzer_store();
        let (derivation, derivation_generation) = loop {
            if let Some(value) = current_readiness_derivation(store.as_ref()) {
                break value;
            }
            std::thread::yield_now();
        };
        self.inner.set_declaration_placement_readiness(Arc::new(
            RustDeclarationPlacementReadiness {
                resolution_context: Arc::clone(&self.resolution_context),
                verified_rust_write_epoch: Arc::clone(&self.verified_rust_write_epoch),
                epoch,
                derivation,
                derivation_generation,
            },
        ));
    }

    fn store_failure(
        &self,
        error: impl Into<brokk_bifrost_analysis::analyzer::store::StoreError>,
    ) -> UnavailableCause {
        let error = error.into();
        if error.is_cancelled()
            || (error.is_sqlite_interrupted()
                && self
                    .active_query_cancellation()
                    .is_some_and(|t| t.is_cancelled()))
        {
            return UnavailableCause::Cancelled;
        }
        self.inner.record_store_error(error);
        UnavailableCause::StoreFailure
    }

    fn store_result_or_unavailable<T>(
        &self,
        result: brokk_bifrost_analysis::analyzer::store::Result<T>,
        context: impl FnOnce() -> String,
    ) -> Result<T, RustCargoRouteError> {
        result.map_err(|error| {
            self.inner.record_store_error(error.context(context()));
            RustCargoRouteError::Unavailable
        })
    }

    pub(crate) fn open_selected_rust_inventory(
        &self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome<'_>,
    >{
        let snapshots = self.inner.selected_workspace_snapshots();
        self.open_selected_rust_inventory_for_snapshots(snapshots.as_ref(), cancellation)
    }

    pub(crate) fn open_selected_rust_inventory_for_snapshots(
        &self,
        snapshots: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome<'_>,
    >{
        self.open_selected_rust_inventory_for_frame(snapshots, cancellation, None)
    }

    fn open_selected_rust_inventory_for_frame(
        &self,
        snapshots: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        frame: Option<&dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::RetainedRustOperationFrame>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome<'_>,
    >{
        use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
            SelectedMountInventoryOpenOutcome, SelectedResolutionLanguage,
        };
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        match self
            .inner
            .selected_rust_resolution_overlay_inputs_for_frame(snapshots, cancellation, frame)?
        {
            SelectedResolutionOverlayInputsOutcome::Ready {
                masks,
                content_mounts,
            } => {
                let outcome = self
                    .analyzer_store()
                    .open_selected_mount_inventory_with_content_mounts(
                        self.inner.workspace_id(),
                        snapshots,
                        &languages,
                        &masks,
                        &content_mounts,
                        cancellation,
                    )?;
                if let SelectedMountInventoryOpenOutcome::Ready(inventory) = &outcome {
                    inventory.stamp_declared_rust_route_recipe();
                }
                Ok(outcome)
            }
            SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
                Ok(SelectedMountInventoryOpenOutcome::Unavailable(reason))
            }
            SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
                Ok(SelectedMountInventoryOpenOutcome::Stale(reason))
            }
            SelectedResolutionOverlayInputsOutcome::Cancelled => {
                Ok(SelectedMountInventoryOpenOutcome::Cancelled)
            }
        }
    }

    /// The read frame a route question needs while this thread owns `operation`.
    ///
    /// A route question asked inside a selected operation must borrow that
    /// operation's selection (`with_read_frame` answers `MissingOperationReadFrame`
    /// otherwise, and nothing falls back to opening another one). Every site
    /// that opens a Rust selected operation and runs analyzer code under it holds
    /// this frame while it does. The frame owns a clone of the operation's
    /// inventory handle and no borrow of `operation`, so the operation stays
    /// mutable; drop the frame before the operation.
    pub(crate) fn operation_read_frame<'input>(
        &self,
        operation: &dyn brokk_bifrost_analysis::analyzer::operation::SelectedOperation<'input>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::derivation_host::read_frame::OperationReadFrame<'input>,
    > {
        use brokk_bifrost_analysis::analyzer::derivation_host::read_frame::OperationReadFrame;
        let identity = self.operation_route_identity(operation)?;
        OperationReadFrame::enter_selected(identity, operation).map_err(|cause| {
            brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                "Rust operation read frame unavailable: {cause:?}"
            ))
        })
    }

    fn operation_route_identity<'input>(
        &self,
        operation: &dyn brokk_bifrost_analysis::analyzer::operation::SelectedOperation<'input>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::derivation_host::read_frame::ReadFrameIdentity,
    > {
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            rust_route_question_identity, selected_rust_snapshot,
        };
        let inventory = operation.inventory();
        let snapshot = selected_rust_snapshot(inventory)
            .map_err(brokk_bifrost_analysis::analyzer::store::StoreError::new)?;
        let mut identity =
            rust_route_question_identity(self, self.analyzer_store().as_ref(), snapshot);
        identity.selection = Some(inventory.fingerprint());
        identity.operation = Some(
            operation
                as *const dyn brokk_bifrost_analysis::analyzer::operation::SelectedOperation<'input>
                as *const () as usize,
        );
        // This frame is entered after the caller has selected its unit scope.
        // Certify configuration reads against that scope and its exact OIDs.
        inventory.stamp_declared_rust_route_recipe();
        Ok(identity)
    }

    fn retained_operation_read_frame<'input>(
        &self,
        operation: &dyn RustSelectedOperation<'input>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<RetainedOperationReadFrame<'input>> {
        let frame = self.operation_read_frame(operation)?;
        let activity = operation.enter_retained_rust_operation_frame();
        Ok(RetainedOperationReadFrame {
            _frame: frame,
            _activity: activity,
        })
    }

    pub(crate) fn selected_dependency_package(
        &self,
        file: &ProjectFile,
        exposed: &str,
    ) -> Result<String, String> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        let derivations = self
            .inner
            .derivations()
            .ok_or_else(|| "dependency derivations unavailable".to_owned())?;
        let snapshot = self
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .ok_or_else(|| "selected Rust snapshot unavailable".to_owned())?
            .clone();
        self.with_rust_route_inventory(snapshot, |inventory| {
            Ok((|| {
                let path =
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
                let unit_answer =
                    derivations.demand::<route_kinds::RustFileUnits>(self, inventory, &path);
                let Demanded::Available {
                    value: units,
                    complete: true,
                    ..
                } = unit_answer
                else {
                    return Err("selected file units unavailable or incomplete".to_owned());
                };
                let mut selected = None;
                for unit in units.iter() {
                    let Demanded::Available {
                        value: identities,
                        complete: true,
                        ..
                    } = derivations.demand::<route_kinds::RustUnitDependencyIdentities>(
                        self,
                        inventory,
                        unit.key(),
                    )
                    else {
                        return Err("selected dependency identities unavailable or incomplete".to_owned());
                    };
                    let nearest = identities
                        .iter()
                        .filter(|(_, name, _)| name == exposed)
                        .collect::<Vec<_>>();
                    if nearest.is_empty() {
                        return Err(format!("selected dependency {exposed:?} unavailable"));
                    }
                    for (_, _, package) in nearest {
                        let package = package.0.as_ref().map_err(Clone::clone)?;
                        if selected
                            .as_ref()
                            .is_some_and(|previous| previous != package)
                        {
                            return Err(format!("selected dependency identity ambiguous: {selected:?} and {package:?}"));
                        }
                        selected = Some(package.clone());
                    }
                }
                selected.ok_or_else(|| "selected file has no package identity".to_owned())
            })())
        })
        .map_err(|cause| format!("selected dependency inventory unavailable: {cause:?}"))?
    }

    pub(crate) fn selected_declares_non_standard_dependency(
        &self,
        file: &ProjectFile,
        exposed: &str,
    ) -> Result<bool, RustCargoRouteError> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        let Some(derivations) = self.inner.derivations() else {
            return Err(RustCargoRouteError::Unavailable);
        };
        let Some(snapshot) = self
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
        else {
            return Err(RustCargoRouteError::Unavailable);
        };
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        self.with_rust_route_inventory_cancellable(snapshot, &cancellation, |inventory| {
            let path =
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
            let Demanded::Available {
                value: units,
                complete: true,
                ..
            } = derivations.demand::<route_kinds::RustFileUnits>(self, inventory, &path)
            else {
                return Ok(Err(RustCargoRouteError::Unavailable));
            };
            let mut any_present = false;
            let mut any_absent = false;
            let mut uncertain = false;
            for unit in units.iter() {
                let Demanded::Available {
                    value: identities,
                    complete: true,
                    ..
                } = derivations.demand::<route_kinds::RustUnitDependencyIdentities>(
                    self,
                    inventory,
                    unit.key(),
                )
                else {
                    return Ok(Err(RustCargoRouteError::Unavailable));
                };
                let mut identity_ok = false;
                let mut unit_uncertain = false;
                for (_, name, package) in identities.iter() {
                    if name == exposed {
                        if package.0.is_ok() {
                            identity_ok = true;
                        } else {
                            unit_uncertain = true;
                        }
                    }
                }
                // Selected unit routes carry Cargo's effective extern names (accounting
                // for `[lib] name` on unrenamed workspace path dependencies):
                // - `fake = { path = "fake" }` with `[lib] name = "core"` exposes `core`
                //   even though the manifest key is `fake`.
                // - `std = { path = "std" }` with `[lib] name = "custom_std"` exposes
                //   `custom_std`, not `std`, so it does not shadow sysroot `std`.
                let mut unit_present = false;
                if !unit_uncertain {
                    let Demanded::Available {
                        value: unit_routes,
                        complete: true,
                        ..
                    } = derivations.demand::<route_kinds::RustUnitRoutes>(self, inventory, unit)
                    else {
                        return Ok(Err(RustCargoRouteError::Unavailable));
                    };
                    let mut route_has_workspace = false;
                    let mut route_has_external = false;
                    for row in &unit_routes.rows {
                        if row.dependency_extern_name.as_deref() == Some(exposed) {
                            match row.dependency_boundary.as_deref() {
                                Some("workspace") => route_has_workspace = true,
                                Some("external") => route_has_external = true,
                                _ => {}
                            }
                        }
                    }
                    unit_present = route_has_workspace || (identity_ok && route_has_external);
                }
                if unit_uncertain {
                    uncertain = true;
                } else if unit_present {
                    any_present = true;
                } else {
                    any_absent = true;
                }
            }
            if uncertain || (any_present && any_absent) {
                return Ok(Err(RustCargoRouteError::Unavailable));
            }
            Ok(Ok(any_present))
        })
        .map_err(|cause| {
            if matches!(
                cause,
                brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause::Cancelled
            ) {
                RustCargoRouteError::Cancelled
            } else {
                RustCargoRouteError::Unavailable
            }
        })?
    }

    /// Read and attribute the owning topologies and unavailable target claims for one dispatch source.
    #[doc(hidden)]
    pub fn selected_dispatch_topology_coverage(
        &self,
        file: &ProjectFile,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<RustDispatchTopologyCoverage, UnavailableCause> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        let host = self
            .inner
            .derivations()
            .ok_or(UnavailableCause::ValidationFailed)?;
        let snapshot = self
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
            .ok_or(UnavailableCause::Incomplete(
                IncompleteReason::InventoryUnavailable,
            ))?;
        let path =
            brokk_bifrost_analysis::analyzer::store::rust_crates::stable_path(file.rel_path());
        self.with_rust_route_inventory_cancellable(snapshot, cancellation, |inventory| {
            match host.demand::<route_kinds::RustFileTopologyCoverage>(self, inventory, &path) {
                Demanded::Available { value, .. } => {
                    use RustDispatchTopologyCoverage::*;
                    Ok(if value.owners.is_empty() {
                        NoOwner
                    } else if !value.unavailable_claims.is_empty() {
                        UnavailableClaim
                    } else if value
                        .owners
                        .iter()
                        .any(|(_, broad_complete)| !broad_complete)
                    {
                        BroadIncomplete
                    } else {
                        Complete
                    })
                }
                Demanded::Unavailable(cause) => Err(cause),
            }
        })
    }

    /// Run `f` on the selected Rust inventory of `snapshot`: the active read
    /// frame's inventory when one matches, otherwise a freshly opened one.
    fn with_rust_route_inventory<T>(
        &self,
        snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        f: impl FnOnce(
            &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        ) -> Result<
            T,
            brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause,
        >,
    ) -> Result<T, brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause> {
        self.with_rust_route_inventory_cancellable(
            snapshot,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            f,
        )
    }

    /// [`Self::with_rust_route_inventory`], opening a fresh inventory under
    /// the caller's `cancellation`: a cancelled request stops before overlay
    /// preparation and selected-mount setup, as `UnavailableCause::Cancelled`.
    pub(super) fn with_rust_route_inventory_cancellable<T>(
        &self,
        snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        f: impl FnOnce(
            &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        ) -> Result<T, UnavailableCause>,
    ) -> Result<T, UnavailableCause> {
        if cancellation.is_cancelled() {
            return Err(UnavailableCause::Cancelled);
        }
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        let identity = rust_route_question_identity(self, self.analyzer_store().as_ref(), snapshot);
        read_frame::with_read_frame(
            &identity,
            || self.require_selected_rust_route_inventory(cancellation),
            f,
        )
        .and_then(|answer| answer)
    }

    fn selected_source_membership_answer(
        &self,
        path: &str,
    ) -> Result<
        brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
        brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause,
    > {
        use brokk_bifrost_analysis::analyzer::derivation_host::read_frame::binding_unavailable;
        use brokk_bifrost_semantic::analyzer::semantic::{
            derivation::UnavailableCause, read_ledger::selected_source_membership_digest,
        };
        let snapshots = self
            .inner
            .request_workspace_snapshots()
            .map_err(|_| UnavailableCause::ValidationFailed)?;
        let snapshot = snapshots
            .get("rust")
            .cloned()
            .ok_or(UnavailableCause::ValidationFailed)?;
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
            SelectedMountInventoryOpenOutcome, SelectedResolutionLanguage,
        };
        let identity = rust_route_question_identity(self, self.analyzer_store().as_ref(), snapshot);
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            read_frame::with_read_frame(
                &identity,
                || {
                    // A matching frame owns its already-admitted overlays. Without
                    // one, replay can open only published main state; it never builds
                    // or publishes a missing overlay just to verify an old receipt.
                    if self.inner.selected_membership_needs_live_source() {
                        return Err(UnavailableCause::ValidationFailed);
                    }
                    #[cfg(test)]
                    tests::observe_selected_membership_open();
                    let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
                    match self
                        .analyzer_store()
                        .open_selected_mount_inventory_with_content_mounts(
                            self.inner.workspace_id(),
                            snapshots.as_ref(),
                            &languages,
                            &[],
                            &[],
                            &cancellation,
                        )
                        .map_err(binding_unavailable)?
                    {
                        SelectedMountInventoryOpenOutcome::Ready(inventory) => Ok(inventory),
                        SelectedMountInventoryOpenOutcome::Cancelled => {
                            Err(UnavailableCause::Cancelled)
                        }
                        SelectedMountInventoryOpenOutcome::Unavailable(reason) => {
                            Err(UnavailableCause::Failed(
                                format!("selected membership unavailable: {reason:?}").into(),
                            ))
                        }
                        SelectedMountInventoryOpenOutcome::Stale(reason) => {
                            Err(UnavailableCause::Failed(
                                format!("selected membership stale: {reason:?}").into(),
                            ))
                        }
                    }
                },
                |inventory| {
                    inventory
                        .selected_source_membership(Language::Rust, path)
                        .map(selected_source_membership_digest)
                        .map_err(binding_unavailable)
                },
            )
            .and_then(|answer| answer)
        })
    }

    fn require_selected_rust_route_inventory(
        &self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        Box<dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory + '_>,
        UnavailableCause,
    > {
        self.require_rust_inventory_for_frame(cancellation, None)
    }

    fn require_rust_inventory_for_frame(
        &self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        frame: Option<&dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::RetainedRustOperationFrame>,
    ) -> Result<
        Box<dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory + '_>,
        UnavailableCause,
    > {
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome;
        let snapshots = self.inner.selected_workspace_snapshots();
        match self.open_selected_rust_inventory_for_frame(&snapshots, cancellation, frame) {
            Ok(SelectedMountInventoryOpenOutcome::Ready(inventory)) => Ok(inventory),
            Ok(SelectedMountInventoryOpenOutcome::Cancelled) => Err(UnavailableCause::Cancelled),
            Ok(SelectedMountInventoryOpenOutcome::Unavailable(_)) => Err(
                UnavailableCause::Incomplete(IncompleteReason::InventoryUnavailable),
            ),
            Ok(SelectedMountInventoryOpenOutcome::Stale(_)) => Err(UnavailableCause::Incomplete(
                IncompleteReason::InventoryStale,
            )),
            Err(error) => Err(self.store_failure(error)),
        }
    }

    /// Record, as read keys, the unit summaries a forward resolution of the
    /// references in `file` can consult.
    ///
    /// A reference in a crate binds only inside that crate's workspace
    /// dependency closure, and a re-export or glob hop through a module of the
    /// closure is resolved from its unit's summary rows, so no file key names
    /// the module that carries the `pub use`. Each closure unit's summary
    /// output digest covers what a dependent reads of it (exports with their
    /// origin and alias target, route provenance, completeness) and nothing of
    /// member blobs, bodies or comments, so an edit that keeps a unit's
    /// surface keeps its key. The set is the whole closure, not the units the
    /// resolver actually read: the summary joins do not report which rows they
    /// met.
    ///
    /// A closure that cannot be read leaves the answer unattributed, so no
    /// consumer reuses it.
    pub(crate) fn record_forward_scope_reads(&self, file: &ProjectFile) {
        use brokk_bifrost_analysis::analyzer::derivation_host::UnitSummaryKind;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, UnavailableCause};
        if !brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
            self.read_ledger_attached()
        }) {
            return;
        }
        let read = || {
            let derivations = self
                .inner
                .derivations()
                .ok_or(UnavailableCause::ValidationFailed)?;
            let snapshot = self
                .inner
                .selected_workspace_snapshots()
                .get("rust")
                .cloned()
                .ok_or(UnavailableCause::ValidationFailed)?;
            self.with_rust_route_inventory(snapshot, |inventory| {
                let path = file.rel_path().to_string_lossy().replace('\\', "/");
                let roots = match derivations
                    .demand::<route_kinds::RustBroadFileUnits>(self, inventory, &path)
                {
                    Demanded::Available {
                        value, complete, ..
                    } => {
                        if !complete {
                            route_kinds::record_route_evidence_gap(
                                self,
                                RustRouteEvidenceGap::BroadFileUnitListing(path.clone().into()),
                            );
                        }
                        value
                    }
                    Demanded::Unavailable(cause) => return Err(cause),
                };
                let services =
                    brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(
                        self,
                    );
                let closure = self
                    .analyzer_store()
                    .recorded_rust_unit_closure(
                        inventory,
                        &services,
                        &path,
                        &roots.iter().map(|unit| *unit.key()).collect::<Vec<_>>(),
                    )
                    .map_err(|error| self.store_failure(error))?;
                for unit in &closure {
                    if let Demanded::Unavailable(cause) =
                        derivations.demand::<UnitSummaryKind>(self, inventory, unit)
                    {
                        return Err(cause);
                    }
                }
                Ok(())
            })
        };
        if read().is_err() {
            self.record_unattributed_read();
        }
    }

    pub(crate) fn open_selected_rust_operation(
        &self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> RustSelectedOperationOpenReport<'_> {
        use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

        let snapshots = self.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        // Every returned report follows an overlay attempt. Identity admission
        // belongs to callers; cancellation is handled by overlay preparation.
        let (outcome, store_open_attempted) = match self
            .inner
            .selected_rust_resolution_overlay_inputs(snapshots.as_ref(), cancellation)
        {
            Ok(SelectedResolutionOverlayInputsOutcome::Ready {
                masks,
                content_mounts,
            }) => {
                let input = self
                    .selected_resolution_operation_input(snapshots.as_ref(), &languages, &masks)
                    .with_content_mounts(content_mounts);
                (
                    self.inner
                        .analyzer_store()
                        .open_selected_operation(input, cancellation),
                    true,
                )
            }
            Ok(SelectedResolutionOverlayInputsOutcome::Unavailable(reason)) => {
                (Ok(SelectedOperationOpenOutcome::Unavailable(reason)), false)
            }
            Ok(SelectedResolutionOverlayInputsOutcome::Stale(reason)) => {
                (Ok(SelectedOperationOpenOutcome::Stale(reason)), false)
            }
            Ok(SelectedResolutionOverlayInputsOutcome::Cancelled) => {
                (Ok(SelectedOperationOpenOutcome::Cancelled), false)
            }
            Err(error) => (Err(error), false),
        };
        RustSelectedOperationOpenReport {
            outcome,
            store_open_attempted,
        }
    }

    pub(crate) fn structural_parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        self.inner.structural_parent_of(code_unit)
    }

    pub(crate) fn prepared_syntax(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        self.inner.prepared_syntax(token, file)
    }

    #[doc(hidden)]
    pub fn analyzer_store(&self) -> &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore> {
        self.inner.analyzer_store()
    }

    #[doc(hidden)]
    pub fn live_path_snapshot(
        &self,
    ) -> Arc<brokk_bifrost_analysis::analyzer::store::liveness::LiveSnapshot> {
        self.inner.live_path_snapshot()
    }

    /// One blob's persisted per-file usage facts, read once per
    /// `(generation, blob)` and then served from the bounded cache.
    fn rust_usage_facts_of_blob(
        &self,
        oid: git2::Oid,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustUsageFacts>>,
        RustCargoRouteError,
    > {
        let cache_fill = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);

        let key: RustFactCacheKey = (self.inner.language_generation("rust"), oid);
        if let Some(cached) = self.rust_usage_facts.get(&key) {
            return Ok(Arc::clone(cached.arc()));
        }
        let facts = self
            .analyzer_store()
            .rust_usage_facts(&brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"))
            .map_err(|error| {
                self.inner.record_store_error(
                    error.context(format!("reading canonical Rust usage facts for blob {oid}")),
                );
                RustCargoRouteError::Unavailable
            })?;
        if !facts
            .modules
            .first()
            .is_some_and(|root| root.module_name.is_empty() && root.is_inline)
        {
            self.inner.record_store_error(
                brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                    "canonical Rust usage publication has no root module for blob {oid}: {:?}",
                    facts.modules
                )),
            );
            return Err(RustCargoRouteError::Unavailable);
        }
        let facts = Arc::new(facts);
        let bytes = weight_rust_usage_facts(&key, &facts) as usize;
        let facts = Arc::try_unwrap(facts).expect("new Rust usage facts have no other holder");
        let facts = Arc::new(if cache_fill.is_complete() {
            Accounted::charged_with_bytes(&self._retention_budget, facts, bytes)
        } else {
            Accounted::uncharged(facts)
        });
        if cache_fill.is_complete() {
            drop(
                self.rust_usage_facts
                    .insert(key, SharedAllocation::new(Arc::clone(&facts))),
            );
        }
        Ok(facts)
    }

    /// One file's declaration identities and their visibility domains, derived
    /// once per file and then served from the bounded cache when complete.
    /// Incomplete fills live only in the request memo, whose hits replay their
    /// reads and stable gaps so enclosing fills remain incomplete.
    fn rust_declaration_facts_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Arc<RustDeclarationFacts>, RustCargoRouteError> {
        if let Some(cached) = self.declaration_facts.get(file) {
            return Ok(Arc::clone(
                cached.value.replay().as_ref().map_err(Clone::clone)?.arc(),
            ));
        }
        let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
        self.request_memoized(
            |memo| &memo.declaration_facts,
            path,
            &|| true,
            || {
                let mut complete = false;
                let entry =
                    brokk_bifrost_analysis::analyzer::common::complete_replayable_query_cache_value_labeled(
                        self,
                        "rust_declaration_facts",
                        || brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path()),
                        || {
                            #[cfg(test)]
                            DECLARATION_FACT_DERIVATIONS.with(|count| count.set(count.get() + 1));
                            let cache_fill =
                                brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                            self.selected_rust_source(file)?;
                            let mut facts = Arc::new(
                                brokk_bifrost_rust::declaration_rows::rust_declaration_facts(
                                    self,
                                    file,
                                    &self.declarations(file),
                                    &|| true,
                                )?
                                .expect("uninterrupted Rust declaration-fact derivation"),
                            );
                            complete = cache_fill.is_complete();
                            let bytes = weight_declaration_facts(file, &facts) as usize;
                            Arc::get_mut(&mut facts)
                                .expect("new Rust declaration facts have no other holder")
                                .charge =
                                brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                                    &self._retention_budget,
                                    bytes,
                                );
                            Ok::<_, RustCargoRouteError>(SharedAllocation::new(facts))
                        },
                    );
                match entry {
                    Ok(value) if complete => {
                        let facts =
                            Arc::clone(value.replay().as_ref().map_err(Clone::clone)?.arc());
                        drop(
                            self.declaration_facts
                                .insert(file.clone(), RustDeclarationFactsEntry { value }),
                        );
                        Ok(facts)
                    }
                    Ok(value) | Err(value) => Ok(Arc::clone(
                        value.replay().as_ref().map_err(Clone::clone)?.arc(),
                    )),
                }
            },
        )
        .map(|(value, _memo_hit)| value)
    }

    fn selected_rust_source(
        &self,
        file: &ProjectFile,
    ) -> Result<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            brokk_bifrost_core::gitblob::BlobKey,
        ),
        RustCargoRouteError,
    > {
        let generation = self
            .inner
            .language_generation("rust")
            .expect("Rust analyzer has a Rust storage generation");
        // Mixed-language fan-outs can ask this provider about foreign files.
        if brokk_bifrost_core::analyzer::common::language_for_file(file) != Language::Rust {
            return Err(RustCargoRouteError::Unavailable);
        }
        let oid = match self.inner.selected_source_membership(file) {
            SelectedSourceMembership::Selected(oid) => oid,
            SelectedSourceMembership::Absent => {
                self.record_absent_rust_source(file);
                self.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    format!(
                        "Rust source {:?} is outside the selected inventory",
                        file.rel_path()
                    )
                    .into_boxed_str()
                    .into(),
                ));
                return Err(RustCargoRouteError::Unavailable);
            }
            SelectedSourceMembership::Unavailable => {
                self.record_query_incomplete(QueryReadIncomplete::StructureUnavailable(
                    file.clone(),
                ));
                return Err(RustCargoRouteError::Unavailable);
            }
        };
        Ok((
            generation,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
        ))
    }

    fn record_absent_rust_source(&self, file: &ProjectFile) {
        self.inner.record_reads(|sink| {
            sink.push(ReadKey::path_absent(
                Language::Rust,
                crate::path_utils::rel_path_string(file),
            ));
        });
    }

    fn selected_rust_source_while(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            brokk_bifrost_core::gitblob::BlobKey,
        ),
        RustCargoRouteError,
    > {
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        self.selected_rust_source(file)
    }

    fn declaration_source_properties(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustDeclarationSourceProperties>>,
        RustCargoRouteError,
    > {
        let cache_fill = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);

        let (generation, oid) = self.selected_rust_source_while(file, keep_going)?;
        let key = (generation, oid.clone(), file.clone());
        if let Some(cached) = self.declaration_source_properties.get(&key) {
            return Ok(Arc::clone(cached.arc()));
        }
        let load = || {
            self.analyzer_store().rust_declaration_properties(
                &oid,
                generation,
                self.inner.adapter(),
                file,
                keep_going,
            )
        };
        let rows = match load() {
            Ok(rows) => rows,
            Err(error) if error.is_missing_required_source_facts() => {
                self.ensure_rust_declaration_facts_published(file, generation, &oid)?;
                load().map_err(|error| {
                    self.inner.record_store_error(error.context(format!(
                        "reading canonical Rust declaration properties after catch-up for {file:?} ({oid:?})"
                    )));
                    RustCargoRouteError::Unavailable
                })?
            }
            Err(error) => {
                self.inner.record_store_error(error.context(format!(
                    "reading canonical Rust declaration properties for {file:?} ({oid:?})"
                )));
                return Err(RustCargoRouteError::Unavailable);
            }
        }
        .ok_or(RustCargoRouteError::Cancelled)?;
        let mut properties = RustDeclarationSourceProperties::default();
        for (unit, property) in rows {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            properties
                .entry(unit.physical_declaration_key())
                .or_default()
                .push(property);
        }
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let properties = Arc::new(properties);
        let bytes = weight_declaration_source_properties(&key, &properties) as usize;
        let properties = Arc::try_unwrap(properties)
            .expect("new Rust declaration properties have no other holder");
        let properties = Arc::new(if cache_fill.is_complete() {
            Accounted::charged_with_bytes(&self._retention_budget, properties, bytes)
        } else {
            Accounted::uncharged(properties)
        });
        if cache_fill.is_complete() {
            drop(
                self.declaration_source_properties
                    .insert(key, SharedAllocation::new(Arc::clone(&properties))),
            );
        }
        Ok(properties)
    }

    /// One mounted file's complete canonical hierarchy input. Publication is
    /// read from the current generation and failures are never inserted into
    /// the budget region; the store's `None` result is cancellation.
    pub(crate) fn canonical_rust_hierarchy_source_facts(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustHierarchySourceFacts>>,
        RustCargoRouteError,
    > {
        let (generation, oid) = self.selected_rust_source_while(file, keep_going)?;
        self.rust_hierarchy_source_facts_for_key((generation, oid, file.clone()), keep_going)
    }

    /// The hierarchy facts of `file` for a reader whose answer depends on them,
    /// even when that answer is negative. The read of the exact blob is
    /// recorded before the load, so a cached unit that consulted this file's
    /// signatures is invalidated when the file changes, whatever it found.
    pub(crate) fn recorded_rust_hierarchy_source_facts(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustHierarchySourceFacts>>,
        RustCargoRouteError,
    > {
        let (generation, oid) = self.selected_rust_source_while(file, keep_going)?;
        self.inner.record_read(ReadKey::file(
            Language::Rust,
            crate::path_utils::rel_path_string(file),
            oid.oid,
            brokk_bifrost_core::gitblob::ParseVariant::Empty,
        ));
        self.rust_hierarchy_source_facts_for_key((generation, oid, file.clone()), keep_going)
    }

    /// Project a blob-local declaration only through its proved source bytes.
    pub(crate) fn canonical_rust_hierarchy_source_facts_at_oid(
        &self,
        file: &ProjectFile,
        expected: git2::Oid,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustHierarchySourceFacts>>,
        RustCargoRouteError,
    > {
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let generation = self
            .inner
            .language_generation("rust")
            .expect("Rust analyzer has a Rust storage generation");
        // A selected declaration can outlive a publication that removes its
        // file. That is an ordinary incomplete proof, not a store failure.
        if self.live_path_snapshot().oid_for_path(file) != Some(expected) {
            return Err(RustCargoRouteError::Unavailable);
        }
        // Do not resolve the live path again after checking it: publication can
        // advance concurrently, but the immutable fact key must remain pinned.
        self.rust_hierarchy_source_facts_for_key(
            (
                generation,
                brokk_bifrost_core::gitblob::BlobKey::unvaried(expected, "rust"),
                file.clone(),
            ),
            keep_going,
        )
    }

    fn rust_hierarchy_source_facts_for_key(
        &self,
        key: RustHierarchySourceFactsCacheKey,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustHierarchySourceFacts>>,
        RustCargoRouteError,
    > {
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let (generation, oid, file) = &key;
        if let Some(cached) = self.rust_hierarchy_source_facts.get(&key) {
            return Ok(Arc::clone(cached.arc()));
        }
        let facts = source_storage::RustSourceStorage::rust_hierarchy_source_facts(
            self.analyzer_store().as_ref(),
            oid.oid,
            *generation,
            self.inner.adapter(),
            file,
            keep_going,
        )
        .map_err(|error| {
            self.inner.record_store_error(error.context(format!(
                "reading canonical Rust hierarchy source facts for {file:?} ({oid:?})"
            )));
            RustCargoRouteError::Unavailable
        })?
        .ok_or(RustCargoRouteError::Cancelled)?;
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let facts = Arc::new(facts);
        let bytes = weight_rust_hierarchy_source_facts(&key, &facts) as usize;
        let facts = Arc::try_unwrap(facts).expect("new Rust hierarchy facts have no other holder");
        let facts = Arc::new(Accounted::charged_with_bytes(
            &self._retention_budget,
            facts,
            bytes,
        ));
        drop(
            self.rust_hierarchy_source_facts
                .insert(key, SharedAllocation::new(Arc::clone(&facts))),
        );
        Ok(facts)
    }

    #[cfg(test)]
    pub(crate) fn canonical_rust_primary_source_at(
        &self,
        file: &ProjectFile,
        range: std::ops::Range<usize>,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<RustPrimarySourceAt, RustCargoRouteError> {
        let (generation, oid) = self.selected_rust_source_while(file, keep_going)?;
        let occurrences = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            self.analyzer_store().as_ref(),
        )
        .rust_primary_occurrences_at(&oid, generation, range, keep_going)
        .map_err(|error| {
            self.inner.record_store_error(error.context(format!(
                "reading canonical Rust primary query occurrences for {file:?} ({oid:?})"
            )));
            RustCargoRouteError::Unavailable
        })?
        .ok_or(RustCargoRouteError::Cancelled)?;
        // Occurrence IDs are blob-local. Never recapture live identity between
        // point selection and hierarchy loading if a mount changes during I/O.
        let facts =
            self.rust_hierarchy_source_facts_for_key((generation, oid, file.clone()), keep_going)?;
        Ok(RustPrimarySourceAt { occurrences, facts })
    }

    #[track_caller]
    pub(crate) fn declaration_candidates_by_fqn_limited(
        &self,
        fqn: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_declarations_by_fqn_limited(fqn, limit, continue_query)
    }

    delegate_inner_methods! {
        pub(crate) fn signature_metadata_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<SignatureMetadata>;
    }

    delegate_inner_methods! {
        pub(crate) fn signatures_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<String>;
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn reset_full_hydration_count_for_test(&self);
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn full_hydration_count_for_test(&self) -> usize;
    }

    pub(crate) fn ranges_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<Range> {
        self.inner.ranges_limited(code_unit, limit)
    }

    /// Per-instance counters behind the #1230 complexity pins. Each is shared by
    /// `Clone` (so a cloned analyzer keeps counting into the same cell) and
    /// reset by the analyzer that owns it, never process-globally, so suites
    /// running in parallel cannot bleed into one another.
    pub(crate) fn note_module_file_resolution(&self) {
        self.module_file_resolution_count
            .fetch_add(1, Ordering::Relaxed);
    }

    #[doc(hidden)]
    pub fn reset_module_file_resolution_count_for_test(&self) {
        self.module_file_resolution_count
            .store(0, Ordering::Relaxed);
    }

    #[doc(hidden)]
    pub fn module_file_resolution_count_for_test(&self) -> usize {
        self.module_file_resolution_count.load(Ordering::Relaxed)
    }

    pub(crate) fn note_export_name_canonicalization(&self) {
        self.export_name_canonicalization_count
            .fetch_add(1, Ordering::Relaxed);
    }

    #[doc(hidden)]
    pub fn reset_export_name_canonicalization_count_for_test(&self) {
        self.export_name_canonicalization_count
            .store(0, Ordering::Relaxed);
    }

    #[doc(hidden)]
    pub fn export_name_canonicalization_count_for_test(&self) -> usize {
        self.export_name_canonicalization_count
            .load(Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn reset_analyzed_file_listing_count_for_test(&self) {
        self.inner.reset_analyzed_file_listing_count_for_test();
    }

    #[doc(hidden)]
    pub fn analyzed_file_listing_count_for_test(&self) -> usize {
        self.inner.analyzed_file_listing_count_for_test()
    }

    // A membership-only clone keeps the same selected Rust revision; its
    // pending changes still gate readiness until their probes are checked.
    fn fork_resolution_context(&mut self) {
        let state = self.resolution_context.read().unwrap().clone();
        let epoch = self
            .verified_rust_write_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        self.resolution_context = Arc::new(std::sync::RwLock::new(state));
        self.verified_rust_write_epoch = Arc::new(std::sync::atomic::AtomicU64::new(epoch));
        self.install_declaration_placement_readiness();
    }

    fn inherit_request_preparation(&self, owner: &Self) {
        let snapshots = self.inner.selected_workspace_snapshots();
        let owner_snapshots = owner.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("rust") else {
            return;
        };
        if owner_snapshots.get("rust") != Some(snapshot) {
            return;
        }
        let Some(derivation) = current_readiness_derivation(self.inner.analyzer_store().as_ref())
        else {
            return;
        };
        // Read the owner's evidence under its own lock and release it before
        // taking the view's, so the two locks are never held together.
        let owner_verified = {
            let state = owner.resolution_context.read().unwrap();
            state.cold_non_rs_probes_verified.as_ref() == Some(snapshot)
                && state.pending_non_rs_changes.is_empty()
                && !state.pending_non_rs_overflow
                && state.readiness_derivation == Some(derivation)
        };
        if !owner_verified {
            return;
        }
        let mut view = self.resolution_context.write().unwrap();
        if view
            .readiness_derivation
            .is_some_and(|existing| existing != derivation)
        {
            return;
        }
        // The caller pairs this view with the exact owner it was detached
        // from. Only a new context can add pending paths, so the owner's empty
        // set proves it discharged the view's inherited work.
        view.pending_non_rs_changes.clear();
        view.pending_non_rs_overflow = false;
        view.cold_non_rs_probes_verified = Some(snapshot.clone());
        view.readiness_derivation = Some(derivation);
    }

    // Activation detaches snapshot cells because another language can advance
    // its selection. It does not move the Rust selection, and installation is
    // fenced against the source session snapshot, so both views are the same
    // generation. The old copy isolated readiness for divergent selections;
    // sharing preserves a proof published on the source during activation.
    fn share_resolution_context_for_pack_activation(&mut self) {
        self.install_declaration_placement_readiness();
    }

    fn detach_resolution_context(&mut self) {
        let mut state = self.resolution_context.read().unwrap().clone();
        state.receipts.clear();
        state.verified = None;
        self.resolution_context = Arc::new(std::sync::RwLock::new(state));
        self.verified_rust_write_epoch = Arc::new(std::sync::atomic::AtomicU64::new(
            UNVERIFIED_RUST_WRITE_EPOCH,
        ));
        self.install_declaration_placement_readiness();
    }

    fn carry_pending_non_rs_changes(&self, next: &mut Self, changed_files: &BTreeSet<ProjectFile>) {
        let same_snapshot = self.inner.selected_workspace_snapshots().get("rust")
            == next.inner.selected_workspace_snapshots().get("rust");
        let mut state = self.resolution_context.read().unwrap().clone();
        state.receipts.clear();
        if !same_snapshot {
            state.verified = None;
        }
        if !state.pending_non_rs_overflow {
            state
                .pending_non_rs_changes
                .extend(changed_files.iter().filter_map(|file| {
                    let path = file.rel_path();
                    if brokk_bifrost_rust::cargo_routes::is_rust_listing_path(path)
                        || path
                            .file_name()
                            .is_some_and(|name| name.eq_ignore_ascii_case("Cargo.lock"))
                        || brokk_bifrost_rust::cargo_config::is_cargo_configuration_path(path)
                    {
                        None
                    } else {
                        Some(brokk_bifrost_core::path_utils::rel_path_string(file))
                    }
                }));
            if state.pending_non_rs_changes.len() > RUST_PENDING_NON_RS_CHANGE_LIMIT {
                state.pending_non_rs_changes.clear();
                state.pending_non_rs_overflow = true;
                state.cold_non_rs_probes_verified = None;
                state.verified = None;
            }
        }
        let verified_epoch = if same_snapshot && !state.pending_non_rs_overflow {
            self.verified_rust_write_epoch
                .load(std::sync::atomic::Ordering::Acquire)
        } else {
            u64::MAX
        };
        next.resolution_context = Arc::new(std::sync::RwLock::new(state));
        next.verified_rust_write_epoch =
            Arc::new(std::sync::atomic::AtomicU64::new(verified_epoch));
        next.install_declaration_placement_readiness();
    }

    /// Fill or hit one request memo. A fill captures its whole receipt and
    /// stores it with the index; any other consumer replays it: the read keys,
    /// the stable gaps, the unattributed-read count and any reuse refusal, so a
    /// hit leaves the same evidence as rebuilding would within the request. A
    /// fill with execution dependences depends on this execution, not on the
    /// snapshot, so it returns its index to its own caller and publishes
    /// nothing.
    fn memoized_index<T>(
        &self,
        memo: &brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo<RustRouteMemoEntry<T>>,
        keep_going: &dyn Fn() -> bool,
        build: impl FnOnce() -> Result<T, RustCargoRouteError>,
    ) -> Result<(Arc<T>, bool), RustCargoRouteError> {
        let uncached = std::sync::Mutex::new(None);
        let built_here = std::sync::atomic::AtomicBool::new(false);
        let entry = memo.get_or_try_build_pool_independent_while(&|| keep_going(), || {
            built_here.store(true, std::sync::atomic::Ordering::Relaxed);
            let (built, receipt) =
                brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(self, build);
            match built {
                Ok(value) => {
                    let value = Arc::new(value);
                    if receipt.has_execution_dependences() {
                        *uncached.lock().expect("Rust route result mutex poisoned") =
                            Some(Arc::clone(&value));
                        return Ok(None);
                    }
                    Ok(Some(RustRouteMemoEntry { value, receipt }))
                }
                Err(RustCargoRouteError::Cancelled) => Ok(None),
                Err(error) => Err(error),
            }
        })?;
        match entry {
            Some(entry) => {
                let memo_hit = !built_here.load(std::sync::atomic::Ordering::Relaxed);
                if memo_hit {
                    self.walk_caches.note_route_memo_hit();
                    entry.receipt.replay();
                }
                Ok((Arc::clone(&entry.value), memo_hit))
            }
            None => uncached
                .into_inner()
                .expect("Rust route result mutex poisoned")
                .ok_or_else(|| {
                    // The pool can stop before running the producer, so its
                    // cancellation boundary must record the typed cause too.
                    self.record_query_incomplete(QueryReadIncomplete::Cancelled);
                    RustCargoRouteError::Cancelled
                })
                .map(|value| (value, false)),
        }
    }

    /// Fill or hit one keyed request memo. Outside a query scope nothing is
    /// retained and every call builds. [`Self::memoized_index`] explains
    /// the fill and the replay.
    fn request_memoized<K, T>(
        &self,
        memo_of: fn(&RustRouteRequestMemo) -> &KeyedPoolSafeMemo<K, RustRouteMemoEntry<T>>,
        key: K,
        keep_going: &dyn Fn() -> bool,
        build: impl FnOnce() -> Result<T, RustCargoRouteError>,
    ) -> Result<(T, bool), RustCargoRouteError>
    where
        K: Eq + std::hash::Hash + Clone,
        T: Clone,
    {
        match self
            .inner
            .active_query_request_memo::<RustRouteRequestMemo>()
        {
            Some(memo) => {
                let cell = memo_of(&memo).cell(&key);
                let (value, memo_hit) = self.memoized_index(&cell, keep_going, build)?;
                Ok((T::clone(&value), memo_hit))
            }
            None => build().map(|value| (value, false)),
        }
    }

    fn request_route_memoized<K, T>(
        &self,
        memo_of: fn(&RustRouteRequestMemo) -> &KeyedPoolSafeMemo<K, RustRouteMemoEntry<T>>,
        key: K,
        keep_going: &dyn Fn() -> bool,
        build: impl FnOnce() -> Result<T, RustCargoRouteError>,
    ) -> Result<T, RustCargoRouteError>
    where
        K: Eq + std::hash::Hash + Clone,
        T: Clone,
    {
        let (value, memo_hit) = self.request_memoized(memo_of, key, keep_going, build)?;
        if memo_hit {
            brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::RouteMemoHits,
                1,
            );
        }
        Ok(value)
    }

    /// A preparation probe has no effect on the consumer's completeness.
    fn main_route_content(
        &self,
        recorded: &[brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedContentComparison],
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
    ) -> Result<Vec<brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedContentComparison>, UnavailableCause>{
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedContentComparison;
        let content = inventory
            .selected_content_comparisons(recorded, &|path| {
                brokk_bifrost_rust::cargo_routes::is_rust_source_path(path)
                    || RustSupport.is_configuration_input_path(path)
            })
            .map_err(|error| self.store_failure(error))?;
        for compared in &content {
            if !SelectedContentComparison::unchanged(compared) {
                return Err(
                    if compared.path.as_ref().is_some_and(|path| {
                        RustSupport.is_configuration_input_path(Path::new(path))
                    }) {
                        UnavailableCause::ConfigurationOverlaid
                    } else {
                        UnavailableCause::RustMembershipOverlaid
                    },
                );
            }
        }
        Ok(content)
    }

    /// Persisted broad-file placements remain authoritative only when every
    /// changed source retains its published route topology. Configuration
    /// stays an OID-level gate: no configuration edit is route-irrelevant.
    fn selected_route_content(
        &self,
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<(), UnavailableCause> {
        let configuration = inventory
            .selected_content_comparisons(&[], &|path| {
                RustSupport.is_configuration_input_path(path)
            })
            .map_err(|error| self.store_failure(error))?;
        let cause = if configuration.iter().any(|row| !row.unchanged()) {
            UnavailableCause::ConfigurationOverlaid
        } else if self.selected_route_topology_kept(inventory, progress)? {
            return Ok(());
        } else {
            UnavailableCause::RustMembershipOverlaid
        };
        self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(if cause == UnavailableCause::ConfigurationOverlaid { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ConfigurationOverlaid } else { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustMembershipOverlaid }),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        });
        Err(cause)
    }

    /// Whether every changed Rust source keeps its published route topology.
    /// Each changed file is proven at most once per request, so N route reads
    /// over N changed files hydrate facts O(N) times in total.
    fn selected_route_topology_kept(
        &self,
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<bool, UnavailableCause> {
        let failed =
            |error: brokk_bifrost_analysis::analyzer::store::StoreError| self.store_failure(error);
        let memo = self
            .inner
            .active_query_request_memo::<RustRouteRequestMemo>();
        let content = inventory
            .selected_content_comparisons(
                &[],
                &brokk_bifrost_rust::cargo_routes::is_rust_source_path,
            )
            .map_err(failed)?;
        for compared in content.iter().filter(|row| !row.unchanged()) {
            if progress.is_some_and(|keep_going| !keep_going()) {
                return Err(UnavailableCause::Cancelled);
            }
            if compared.path.is_none() || compared.removed {
                return Ok(false);
            }
            let (Some(main), Some(selected)) = (&compared.main_oid, &compared.selected_oid) else {
                return Ok(false);
            };
            let pair = (main.clone(), selected.clone());
            let witness = TopologyWitness(inventory);
            let proof = CertificationProof::from_witness(&witness);
            let proven =
                |memo: &RustRouteRequestMemo| memo.route_topology_kept.get(&pair, &proof).is_some();
            if memo.as_deref().is_some_and(proven) {
                continue;
            }
            if !Self::blob_route_topology_equal(inventory, main, selected).map_err(failed)? {
                return Ok(false);
            }
            if let Some(memo) = memo.as_deref() {
                // A refused or closed region just leaves the pair unproven.
                drop(memo.route_topology_kept.insert(pair, true, &proof));
            }
        }
        Ok(true)
    }

    /// Compare the published route topology of two blobs: module list, module
    /// route scopes, include edges and inner attributes. Source ranges stay in
    /// the comparison (conservatively refusing shifted module declarations),
    /// except the file root's extent, which necessarily moves on a body edit.
    fn blob_route_topology_equal(
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        main: &str,
        selected: &str,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<bool> {
        let (Ok(main), Ok(selected)) = (git2::Oid::from_str(main), git2::Oid::from_str(selected))
        else {
            return Ok(false);
        };
        let mut facts = Vec::new();
        let mut attributes = Vec::new();
        for oid in [main, selected] {
            #[cfg(test)]
            ROUTE_TOPOLOGY_BLOB_READS.with(|reads| reads.set(reads.get() + 1));
            // An empty DTO without a publication witness proves nothing.
            let published = inventory.rust_fact_blob_published(oid)?;
            if !published {
                return Ok(false);
            }
            let mut fact = inventory.read_rust_usage_facts(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
            )?;
            let Some(root) = fact.module_routes.scopes.first_mut() else {
                return Ok(false);
            };
            root.body_end = 0;
            let Some(module) = fact.modules.first_mut() else {
                return Ok(false);
            };
            if !module.module_name.is_empty() {
                return Ok(false);
            }
            module.end_byte = 0;
            facts.push((fact.modules, fact.module_routes, fact.include_edges));
            // Inner attributes can change crate configuration without
            // introducing a module declaration (for example cfg_attr).
            let rows = inventory.rust_inner_attributes(oid)?;
            attributes.push(rows);
        }
        Ok(facts[0] == facts[1] && attributes[0] == attributes[1])
    }

    /// Check both content classes before replaying any Main route receipt.
    /// Consumers share this gate, including external absolute-root lookup.
    pub fn route_replay_content(
        &self,
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
    ) -> Result<Vec<brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedContentComparison>, UnavailableCause>{
        let checked = if let Some(memo) = self
            .inner
            .active_query_request_memo::<RustRouteRequestMemo>()
        {
            // Serialize proof updates so concurrent consumers retain every path
            // already certified for the same selection, scope and stage epochs.
            let witness = RouteRecipeWitness(inventory);
            let proof = CertificationProof::from_witness(&witness);
            let content_of = |recorded: &[brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedContentComparison]| {
                self.main_route_content(recorded, inventory)
            };
            let covered = memo.route_replay_recipe.with(
                &proof,
                || RustRouteReplayRecipe {
                    content: Vec::new(),
                },
                |recipe| {
                    let checked = content_of(&recipe.content);
                    if let Ok(content) = &checked {
                        recipe.content = content.clone();
                    }
                    checked
                },
            );
            match covered {
                Some(checked) => checked,
                // Another selection, or a retired memo: nothing recorded applies.
                None => {
                    let checked = content_of(&[]);
                    if let Ok(content) = &checked {
                        memo.route_replay_recipe.replace(
                            &proof,
                            RustRouteReplayRecipe {
                                content: content.clone(),
                            },
                        );
                    }
                    checked
                }
            }
        } else {
            self.main_route_content(&[], inventory)
        };
        match checked {
            Err(
                cause @ (UnavailableCause::ConfigurationOverlaid
                | UnavailableCause::RustMembershipOverlaid),
            ) => {
                self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(if cause == UnavailableCause::ConfigurationOverlaid { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ConfigurationOverlaid } else { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustMembershipOverlaid }), scope: QueryReadIncomplete::GLOBAL_STOP,
                });
                Err(cause)
            }
            other => other,
        }
    }

    /// The routes of the units that hold `file`: one `RustFileRoutes` composed
    /// from the per-unit kinds, memoized per file for the open query scope.
    fn file_routes(
        &self,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustFileRoutes, RustCargoRouteError> {
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::RouteQuestions,
            1,
        );
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
            retained_rust_operation_frame_active, rust_selected_operation_active,
        };
        let operation_active = rust_selected_operation_active();
        let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
        self.with_selected_route_demands(progress, |inventory| {
            // A retained callback on a full workspace selection can check
            // topology and read routes on the inventory it already borrows.
            // Scoped or staged operations still need the private Main bridge.
            let bridge_main = operation_active && !(retained_rust_operation_frame_active()
                && inventory.has_unstaged_workspace_scope());
            brokk_bifrost_core::profile_count!("probe.selected_content_comparison", 1);
            if bridge_main {
                self.route_replay_content(inventory)?;
            } else {
                self.selected_route_content(inventory, progress)?;
            }
            let _classifier = brokk_bifrost_core::attribution::classifier_statements();
            let nonce = inventory.require_publication_nonce()
                .map_err(|error| self.store_failure(error))?;
            let snapshots = inventory.languages()
                .map_err(|error| self.store_failure(error))?
                .iter().map(|language| (language.snapshot_id().lang.clone(), language.snapshot_id()))
                .collect::<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>();
            let key = RustRouteQuestionKey {
                nonce,
                snapshot: snapshots.get("rust").expect("Rust operation pins Rust").clone(),
                subject: path,
            };
            // The language-level route error cannot hold UnavailableCause:
            // bifrost-semantic depends on bifrost-rust. Failed fills are not
            // memoized, so the Main bridge and the selected fill both retain
            // their typed cause here through this invocation.
            let mut selected_cause = None;
            self.request_route_memoized(
                |memo| &memo.file_routes,
                (key.clone(), (!bridge_main).then(|| inventory.fingerprint())),
                progress.unwrap_or(&|| true),
                || {
                    let cancellation = self.active_query_cancellation().unwrap_or_default();
                    let routes = if bridge_main {
                        let (result, receipt) = brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(self, || {
                            self.compute_main_file_routes(&key, &snapshots, file, progress, &cancellation)
                        });
                        receipt.replay(self);
                        result
                    } else {
                        // Match the Main bridge's build-start check. The callback
                        // records structure gaps, and a memo hit must replay them
                        // before later listing gaps.
                        if cancellation.is_cancelled()
                            || progress.is_some_and(|keep_going| !keep_going())
                        {
                            return Err(RustCargoRouteError::Cancelled);
                        }
                        self.compute_selected_file_routes(inventory, &key, file, progress, &cancellation, Some(inventory.fingerprint()))
                    };
                    routes.map_err(|cause| {
                        if cause == UnavailableCause::Cancelled {
                            RustCargoRouteError::Cancelled
                        } else {
                            selected_cause = Some(cause);
                            RustCargoRouteError::Unavailable
                        }
                    })
                },
            ).map_err(|error| match error {
                RustCargoRouteError::Cancelled => UnavailableCause::Cancelled,
                RustCargoRouteError::Unavailable => {
                    selected_cause.expect("an unavailable route fill retains its cause")
                }
            })
        })
    }

    /// Open the identical pinned Main revision for the three named bridges.
    /// Selection checks happen before this call; this never changes the
    /// operation's TEMP scope or grants authority beyond the named question.
    fn open_main_route_inventory(
        &self,
        expected_nonce: [u8; 16],
        snapshots: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        Box<dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory + '_>,
        UnavailableCause,
    > {
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
            SelectedMountInventoryOpenOutcome, SelectedResolutionLanguage,
        };
        let snapshot = snapshots.get("rust").expect("Rust bridge pins Rust");
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let inventory = match self
            .analyzer_store()
            .open_selected_mount_inventory_with_content_mounts(
                &snapshot.workspace_id,
                snapshots,
                &languages,
                &[],
                &[],
                cancellation,
            )
            .map_err(|error| self.store_failure(error))?
        {
            SelectedMountInventoryOpenOutcome::Ready(inventory) => inventory,
            SelectedMountInventoryOpenOutcome::Cancelled => {
                return Err(UnavailableCause::Cancelled);
            }
            SelectedMountInventoryOpenOutcome::Unavailable(_) => {
                return Err(UnavailableCause::Incomplete(
                    IncompleteReason::InventoryUnavailable,
                ));
            }
            SelectedMountInventoryOpenOutcome::Stale(_) => {
                return Err(UnavailableCause::Incomplete(
                    IncompleteReason::InventoryStale,
                ));
            }
        };
        inventory.stamp_declared_rust_route_recipe();
        let nonce = inventory
            .require_publication_nonce()
            .map_err(|error| self.store_failure(error))?;
        assert_eq!(
            nonce, expected_nonce,
            "Main bridge must retain operation store lineage"
        );
        Ok(inventory)
    }

    fn compute_main_file_routes(
        &self,
        key: &RustRouteQuestionKey,
        snapshots: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<RustFileRoutes, UnavailableCause> {
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        let compute = || -> Result<RustFileRoutes, UnavailableCause> {
            if cancellation.is_cancelled() || progress.is_some_and(|keep_going| !keep_going()) {
                return Err(UnavailableCause::Cancelled);
            }
            let inventory = self.open_main_route_inventory(key.nonce, snapshots, cancellation)?;
            let identity = rust_route_question_identity(
                self,
                self.analyzer_store().as_ref(),
                key.snapshot.clone(),
            );
            read_frame::with_file_routes_main_bridge(identity, &*inventory, || {
                self.compute_selected_file_routes(
                    &*inventory,
                    key,
                    file,
                    progress,
                    cancellation,
                    None,
                )
            })?
        };
        compute().map_err(|cause| {
            // Store failures were recorded at their propagation point. A
            // refused proof only marks this query incomplete.
            self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: if cause == UnavailableCause::Cancelled { brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled("Cancelled") } else { brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustMainRouteBridgeUnavailable) }, scope: QueryReadIncomplete::GLOBAL_STOP,
            });
            cause
        })
    }

    fn compute_selected_file_routes(
        &self,
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        route_key: &RustRouteQuestionKey,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        selection_fingerprint: Option<[u8; 32]>,
    ) -> Result<RustFileRoutes, UnavailableCause> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        let path = &route_key.subject;
        let derivations = self
            .inner
            .derivations()
            .expect("Rust owns a derivation host");

        let (units, mut complete) =
            match derivations.demand::<route_kinds::RustBroadFileUnits>(self, inventory, path) {
                Demanded::Available {
                    value, complete, ..
                } => (value, complete),
                Demanded::Unavailable(cause) => {
                    return Err(cause);
                }
            };
        if !complete {
            route_kinds::record_route_evidence_gap(
                self,
                RustRouteEvidenceGap::BroadFileUnitListing(path.clone().into()),
            );
        }
        // The persisted units hold no route to this file. Under an
        // overlay a declaration the persisted units do not carry may
        // place it in a unit, so the absence is not a proof.
        if units.is_empty()
            && complete
            && inventory
                .rust_selection_has_overlay()
                .map_err(|error| self.store_failure(error))?
        {
            complete = false;
            route_kinds::record_route_evidence_gap(
                self,
                RustRouteEvidenceGap::OverlayFileOwnership(path.clone().into()),
            );
        }
        let mut indexes = Vec::with_capacity(units.len());
        let mut incomplete = Vec::new();
        let keep_going = || !cancellation.is_cancelled() && progress.is_none_or(|p| p());
        for unit in units.iter() {
            if !keep_going() {
                return Err(UnavailableCause::Cancelled);
            }
            let key = RustUnitRouteMemoKey {
                nonce: route_key.nonce,
                snapshot: route_key.snapshot.clone(),
                unit_key: *unit.key(),
            };
            let mut selected_cause = None;
            let ((index, unit_complete), _) = self
                .request_memoized(
                    |memo| &memo.unit_routes,
                    (key, selection_fingerprint),
                    &keep_going,
                    || match derivations
                        .demand::<route_kinds::RustUnitRoutes>(self, inventory, unit)
                    {
                        Demanded::Available {
                            value, complete, ..
                        } => Ok((Arc::clone(&value.index), complete)),
                        Demanded::Unavailable(UnavailableCause::Cancelled) => {
                            Err(RustCargoRouteError::Cancelled)
                        }
                        Demanded::Unavailable(cause) => {
                            selected_cause = Some(cause);
                            Err(RustCargoRouteError::Unavailable)
                        }
                    },
                )
                .map_err(|error| match error {
                    RustCargoRouteError::Cancelled => UnavailableCause::Cancelled,
                    RustCargoRouteError::Unavailable => {
                        selected_cause.expect("an unavailable unit route fill retains its cause")
                    }
                })?;
            if !keep_going() {
                return Err(UnavailableCause::Cancelled);
            }
            complete &= self.note_incomplete_unit(unit, unit_complete, &mut incomplete);
            indexes.push(index);
        }
        // Recorded inside the memoized build, so a hit replays it
        // and every consumer of a partial answer marks its result
        // incomplete. An incomplete listing makes every unit it
        // names incomplete, so they are all named here.
        if !incomplete.is_empty() {
            route_kinds::record_route_evidence_gap(self, RustRouteEvidenceGap::units(&incomplete));
        }
        if cancellation.is_cancelled() || progress.is_some_and(|keep_going| !keep_going()) {
            return Err(UnavailableCause::Cancelled);
        }
        let mut routes = RustFileRoutes::with_completeness(indexes, complete);
        // Only a closed Cargo answer with no owning unit permits detached
        // ownership. Keep its evidence separate from Cargo route consumers.
        if complete && units.is_empty() {
            let (detached, detached_complete) =
                self.demanded::<route_kinds::RustDetachedFileUnits>(derivations, inventory, path)?;
            let root = self.project().root();
            let owners = detached
                .iter()
                .map(|(path, active)| (ProjectFile::new(root.to_path_buf(), path), *active))
                .collect();
            routes = routes.with_detached_owners(owners, detached_complete);
        }
        // No selected build compiles a file whose every placement is
        // inactive or unknown, so its routes name no definite
        // target (#11639).
        if routes.file_is_inactive(file) {
            route_kinds::record_inactive_placement_gap(self, file);
            return Ok(routes.into_incomplete());
        }
        Ok(routes)
    }

    /// An inverse query may find no sites in a detached file without asking
    /// any forward route question. That negative still depends on knowing
    /// every selected unit's membership, including units with partial routes.
    fn check_route_membership_completeness(
        &self,
        progress: &dyn Fn() -> bool,
    ) -> Result<(), RustCargoRouteError> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        // Without derivations the whole index answers routes, as file_routes
        // does, until step d removes it.
        let Some(derivations) = self.inner.derivations() else {
            return Ok(());
        };
        self.with_selected_route_demands(Some(progress), |inventory| {
            match derivations.demand::<route_kinds::RustSelectedUnitsKnown>(self, inventory, &0) {
                Demanded::Available { complete, .. } => {
                    if !complete {
                        route_kinds::record_route_evidence_gap(
                            self,
                            RustRouteEvidenceGap::SelectedUnitInventory,
                        );
                    }
                    Ok(())
                }
                Demanded::Unavailable(cause) => Err(cause),
            }
        })
    }

    /// Run `demands` in the read frame of this request's selected Rust
    /// snapshot, opening the selection when no frame is open, and map an
    /// unavailable demand to the route error the consumers know.
    fn with_selected_route_demands<T>(
        &self,
        progress: Option<&dyn Fn() -> bool>,
        demands: impl FnOnce(
            &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        ) -> Result<T, UnavailableCause>,
    ) -> Result<T, RustCargoRouteError> {
        if progress.is_some_and(|p| !p()) {
            self.record_query_incomplete(QueryReadIncomplete::Cancelled);
            return Err(RustCargoRouteError::Cancelled);
        }
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("rust").cloned() else {
            self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustRouteAuthorityUnavailable), scope: QueryReadIncomplete::GLOBAL_STOP,
            });
            return Err(RustCargoRouteError::Unavailable);
        };
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let result = self.with_rust_route_inventory_cancellable(snapshot, &cancellation, demands);
        if result.is_ok() {
            // A route reader
            // answered from the selected live publication, which verifies an
            // initially unverified generation without starting repair.
            self.note_rust_publication_verified();
        }
        result.map_err(|cause| {
            if cause == UnavailableCause::Cancelled {
                self.record_query_incomplete(QueryReadIncomplete::Cancelled);
                return RustCargoRouteError::Cancelled;
            }
            // An incomplete route proof is a scoped operational Unknown, not
            // a store failure (#12928).
            self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(match &cause { UnavailableCause::Incomplete(IncompleteReason::InventoryStale) => brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustSelectedInventoryStale, UnavailableCause::Incomplete(IncompleteReason::InventoryUnavailable) => brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustSelectedInventoryUnavailable, _ => brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustRouteUnavailable }), scope: QueryReadIncomplete::GLOBAL_STOP,
            });
            RustCargoRouteError::Unavailable
        })
    }

    /// The package and member-file questions, answered lazily from the per-unit
    /// kinds instead of from the whole package index.
    pub fn package_view(&self) -> RustPackageView<'_> {
        RustPackageView { source: self }
    }

    /// The library roots named `normalized_name`, for a file that no unit's
    /// target holds: the crate-name question, with each library's package from
    /// its unit's package rows. The whole index's unscoped-library fallback.
    fn unscoped_libraries_of(
        &self,
        normalized_name: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<RustLibraryRoot>>, RustCargoRouteError> {
        let name = brokk_bifrost_rust::cargo_manifest::normalize_crate_name(normalized_name);
        self.package_question(
            |memo| &memo.unscoped_libraries,
            name.clone(),
            progress,
            |derivations, inventory, incomplete| {
                let (roots, mut complete) = self.demanded::<route_kinds::RustCrateNameUnits>(
                    derivations,
                    inventory,
                    &name,
                )?;
                if !complete {
                    route_kinds::record_route_evidence_gap(
                        self,
                        RustRouteEvidenceGap::CrateNameUnitListing(name.clone().into()),
                    );
                }
                let project_root = self.inner.project().root().to_path_buf();
                let mut libraries = Vec::new();
                for (unit, _, root) in roots.iter().filter(|(_, kind, _)| kind == "lib") {
                    let (rows, rows_complete) = self.demanded::<route_kinds::RustUnitPackageRows>(
                        derivations,
                        inventory,
                        unit,
                    )?;
                    complete &= self.note_incomplete_unit(unit, rows_complete, incomplete);
                    libraries.extend(
                        rows.iter()
                            .filter(|row| &row.rel_path == root && row.is_root_member)
                            .map(|row| RustLibraryRoot {
                                root_file: ProjectFile::new(project_root.clone(), &row.rel_path),
                                package: row.package_components.join("."),
                            }),
                    );
                }
                libraries.sort_by(|left, right| {
                    left.root_file
                        .cmp(&right.root_file)
                        .then_with(|| left.package.cmp(&right.package))
                });
                libraries.dedup();
                Ok(RustRoutedAnswer {
                    value: libraries,
                    complete,
                })
            },
        )
    }

    /// The files that can name something in the target roots of `file`: for
    /// each root of `file`, the union of that root's entry in the reachability
    /// of every unit that holds the root. A root's reachability through one
    /// unit can be a strict subset of the whole index's answer, because
    /// targets of different units can share a root file.
    ///
    /// A file with no Cargo target roots (detached or unattached) has an
    /// unknown reference domain, not a proven closed empty one (#14968): it
    /// returns `RustRoutedAnswer::incomplete(Vec::new())` and records a typed
    /// unrooted-reachability gap inside the memoized build so both cold calls
    /// and warm memo hits replay the omitted-domain cause.
    fn reaching_files_of(
        &self,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::RouteQuestions,
            1,
        );
        let routes = self.file_routes(file, progress)?;
        let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
        let roots = routes.target_roots(file);
        let routes_complete = routes.is_complete();
        let Some(derivations) = self.inner.derivations() else {
            self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustRouteAuthorityUnavailable), scope: QueryReadIncomplete::GLOBAL_STOP,
            });
            return Err(RustCargoRouteError::Unavailable);
        };
        self.request_route_memoized(
            |memo| &memo.reaching_files,
            path,
            progress.unwrap_or(&|| true),
            || {
                self.with_selected_route_demands(progress, |inventory| {
                    if roots.is_empty() {
                        // When `routes_complete` is false, `self.file_routes`
                        // above already recorded (and replays on every call)
                        // the exact route or inactive-placement gap; avoid
                        // emitting a redundant empty-units gap.
                        if routes_complete {
                            route_kinds::record_unrooted_reachability_gap(self, file);
                        }
                        return Ok(RustRoutedAnswer::incomplete(Vec::new()));
                    }
                    let project_root = self.inner.project().root().to_path_buf();
                    let mut complete = routes_complete;
                    let mut incomplete = Vec::new();
                    let mut files = Vec::new();
                    for root in &roots {
                        let root_path =
                            brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                                root.rel_path(),
                            );
                        let (units, units_complete) = self
                            .demanded::<route_kinds::RustBroadFileUnits>(
                                derivations,
                                inventory,
                                &root_path,
                            )?;
                        if !units_complete {
                            route_kinds::record_route_evidence_gap(
                                self,
                                RustRouteEvidenceGap::RootUnitListing(root_path.clone().into()),
                            );
                        }
                        complete &= units_complete;
                        for unit in units.iter() {
                            let (reachable, reachable_complete) =
                                self.demanded::<route_kinds::RustTargetReachability>(
                                    derivations,
                                    inventory,
                                    unit,
                                )?;
                            complete &= self.note_incomplete_unit(
                                unit,
                                reachable_complete,
                                &mut incomplete,
                            );
                            files.extend(
                                reachable
                                    .roots
                                    .iter()
                                    .filter(|entry| entry.root == root_path)
                                    .flat_map(|entry| &entry.files)
                                    .map(|path| ProjectFile::new(project_root.clone(), path)),
                            );
                        }
                    }
                    if !incomplete.is_empty() {
                        route_kinds::record_route_evidence_gap(
                            self,
                            RustRouteEvidenceGap::units(&incomplete),
                        );
                    }
                    files.sort();
                    files.dedup();
                    Ok(RustRoutedAnswer {
                        value: files,
                        complete,
                    })
                })
            },
        )
    }

    /// Admit only package membership/rows through the second named Main
    /// bridge. The content gate is outside the memo so every hit rechecks it.
    /// The Main bridge has exactly three named entries: file routes, this one
    /// and the local-glob name-absence question. This one admits only
    /// RustPackageUnits, RustFileUnits and RustUnitPackageRows. It refuses
    /// changed Rust selection inputs of any path shape and incomplete package
    /// answers. Source parsing, macro identity and other non-route reads never
    /// run with Main authority.
    fn certified_package_question<T>(
        &self,
        memo_of: fn(
            &RustRouteRequestMemo,
        ) -> &KeyedPoolSafeMemo<
            RustRouteQuestionKey,
            RustRouteMemoEntry<RustRoutedAnswer<T>>,
        >,
        key: String,
        progress: Option<&dyn Fn() -> bool>,
        compose: impl FnOnce(
            &brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations,
            &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
            &mut Vec<[u8; 32]>,
        ) -> Result<RustRoutedAnswer<T>, UnavailableCause>,
    ) -> Result<RustRoutedAnswer<T>, RustCargoRouteError>
    where
        T: Clone,
    {
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::RouteQuestions,
            1,
        );
        let (nonce, snapshots) = self.with_selected_route_demands(progress, |inventory| {
            // selected_route_content proves module topology, not the member
            // blob translation required by these package questions. Their
            // attachment joins also require the selected OID, parse variant
            // and generation (surface_relations.rs::member_blob_translation_sql).
            // Keep exact content equality instead of assuming route topology
            // alone proves those joins remain available after a body edit.
            self.route_replay_content(inventory)?;
            // The source-listing predicate covers .rs paths. Package topology
            // must also refuse changed selected inputs outside that class,
            // such as a non-.rs target root or an as-yet unclassified input.
            if inventory
                .selected_content_comparisons(&[], &|_| true)
                .map_err(|error| self.store_failure(error))?
                .iter()
                .any(|input| !input.unchanged())
            {
                return Err(UnavailableCause::RustMembershipOverlaid);
            }
            let _classifier = brokk_bifrost_core::attribution::classifier_statements();
            let nonce = inventory
                .require_publication_nonce()
                .map_err(|error| self.store_failure(error))?;
            let snapshots = inventory
                .languages()
                .map_err(|error| self.store_failure(error))?
                .iter()
                .map(|language| {
                    let snapshot = language.snapshot_id();
                    (snapshot.lang.clone(), snapshot)
                })
                .collect::<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>();
            Ok((nonce, snapshots))
        })?;
        let key = RustRouteQuestionKey {
            nonce,
            snapshot: snapshots
                .get("rust")
                .expect("Rust package bridge pins Rust")
                .clone(),
            subject: key,
        };
        self.request_route_memoized(memo_of, key, progress.unwrap_or(&|| true), || {
            let cancellation = self.active_query_cancellation().unwrap_or_default();
            let (answer, receipt) =
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                    self,
                    || {
                        if cancellation.is_cancelled()
                            || progress.is_some_and(|keep_going| !keep_going())
                        {
                            return Err(UnavailableCause::Cancelled);
                        }
                        let inventory =
                            self.open_main_route_inventory(nonce, &snapshots, &cancellation)?;
                        let identity = rust_route_question_identity(
                            self,
                            self.analyzer_store().as_ref(),
                            snapshots
                                .get("rust")
                                .expect("Rust package bridge pins Rust")
                                .clone(),
                        );
                        read_frame::with_package_topology_main_bridge(identity, &*inventory, || {
                            let derivations =
                                self.inner.derivations().expect("Rust owns derivations");
                            let mut incomplete = Vec::new();
                            let answer = compose(derivations, &*inventory, &mut incomplete)?;
                            if !answer.complete {
                                // Unknown workspace membership, an uncertified source
                                // listing or an unadmitted target is not a closed input.
                                return Err(UnavailableCause::Incomplete(IncompleteReason::Answer));
                            }
                            if cancellation.is_cancelled()
                                || progress.is_some_and(|keep_going| !keep_going())
                            {
                                return Err(UnavailableCause::Cancelled);
                            }
                            Ok(answer)
                        })?
                    },
                );
            // Restore the operation frame before attributing the certified
            // topology reads to the primitive proof's own consumer ledger.
            receipt.replay(self);
            answer.map_err(|cause| {
                self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPackageTopologyBridgeUnavailable, if cause == UnavailableCause::Cancelled { brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Cancelled } else { brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider }), scope: QueryReadIncomplete::GLOBAL_STOP,
                });
                if cause == UnavailableCause::Cancelled {
                    RustCargoRouteError::Cancelled
                } else {
                    RustCargoRouteError::Unavailable
                }
            })
        })
    }

    /// One local-glob question, with exact selected-content authority.
    ///
    /// Unlike file_routes, a body-only edit is not sufficient: it can add a
    /// module export, macro invocation or include. Every changed selected input
    /// that the glob's dependency closure lists (all target/reexport-hop files,
    /// cycles included, their cfg, macro/include facts and generated inputs),
    /// every changed Cargo manifest or configuration input, and any change
    /// without a known identity refuse before Main. A change to a file outside
    /// that closure cannot move the answer, so the answer is read from Main as
    /// a fresh analysis of the same files would read it. Derived rows then
    /// come only from the identical pinned, producer-certified publications of
    /// those inputs.
    fn local_glob_name_absence_question(
        &self,
        key: &(String, String),
    ) -> Result<brokk_bifrost_rust::graph_support::RustGlobNameAbsence, RustCargoRouteError> {
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::RouteQuestions,
            1,
        );
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity, selected_rust_snapshot_store,
        };
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let check_progress = || !cancellation.is_cancelled();
        let (nonce, snapshots, changed_paths) = self.with_selected_route_demands(Some(&check_progress), |inventory| {
            // The answer is read from Main's published rows, so it stands for
            // the selection exactly when no changed input can move it. A
            // changed Cargo or other configuration input, or one whose
            // identity is unknown, can move any answer. A changed source
            // moves it only when the glob's dependency closure lists the
            // file; the closure files' identities are the recorded unit
            // inputs, so a later edit to them invalidates the answer.
            let changed = inventory
                .selected_content_comparisons(&[], &|_| true)
                .map_err(|error| self.store_failure(error))?
                .into_iter()
                .filter(|input| !input.unchanged())
                .collect::<Vec<_>>();
            let changed_paths = changed
                .iter()
                .filter_map(|input| input.path.clone())
                .collect::<Vec<_>>();
            let refusal = if changed.iter().any(|input| {
                input.path.as_deref().is_none_or(|path| {
                    RustSupport.is_configuration_input_path(Path::new(path))
                })
            }) {
                Some(UnavailableCause::ConfigurationOverlaid)
            } else if !changed_paths.is_empty() {
                inventory.rust_local_glob_closure_reads_paths(&key.0, &changed_paths)
                    .map_err(|error| self.store_failure(error))?
                    .then_some(UnavailableCause::RustMembershipOverlaid)
            } else {
                None
            };
            if let Some(cause) = refusal {
                self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(if cause == UnavailableCause::ConfigurationOverlaid { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ConfigurationOverlaid } else { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustMembershipOverlaid }), scope: QueryReadIncomplete::GLOBAL_STOP,
                });
                return Err(cause);
            }
            let _classifier = brokk_bifrost_core::attribution::classifier_statements();
            let nonce =
                inventory.require_publication_nonce()
                .map_err(|error| self.store_failure(error))?;
            let snapshots = inventory
                .languages()
                .map_err(|error| self.store_failure(error))?
                .iter()
                .map(|language| {
                    let snapshot = language.snapshot_id();
                    (snapshot.lang.clone(), snapshot)
                })
                .collect::<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>();
            Ok((nonce, snapshots, changed_paths))
        })?;
        let (answer, receipt) = QueryReadReceipt::capture_deferred(self, || {
            if cancellation.is_cancelled() {
                return Err(UnavailableCause::Cancelled);
            }
            let inventory = self.open_main_route_inventory(nonce, &snapshots, &cancellation)?;
            let identity = rust_route_question_identity(
                self,
                self.analyzer_store().as_ref(),
                snapshots
                    .get("rust")
                    .expect("local-glob bridge pins Rust")
                    .clone(),
            );
            read_frame::with_local_glob_name_absence_main_bridge(identity, &*inventory, || {
                let host = self.inner.derivations().expect("Rust owns derivations");
                let (answer, complete) =
                    self.demanded::<route_kinds::RustLocalGlobNameAbsence>(host, &*inventory, key)?;
                #[cfg(test)]
                let complete = match test_support::LOCAL_GLOB_DEMAND_FAULT
                    .with(|slot| slot.borrow().clone())
                {
                    Some(Ok(())) => false,
                    Some(Err(error)) => return Err(self.store_failure(error)),
                    None => complete,
                };
                if !complete {
                    return Err(UnavailableCause::Incomplete(IncompleteReason::Answer));
                }
                if cancellation.is_cancelled() {
                    return Err(UnavailableCause::Cancelled);
                }
                Ok((*answer).clone())
            })?
        });
        // Restore the consumer's operation frame before replay. A failed
        // bridge cannot attribute an uncertified Main receipt to that consumer.
        let answer = answer.and_then(|answer| {
            if !changed_paths.is_empty() && !answer.consulted_units.is_empty() {
                let intersects =
                    self.with_selected_route_demands(Some(&check_progress), |inventory| {
                        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
                        let snapshot = selected_rust_snapshot_store(inventory)
                            .map_err(|error| self.store_failure(error))?;
                        inventory
                            .rust_units_read_paths(
                                &snapshot,
                                &answer.consulted_units,
                                &changed_paths,
                            )
                            .map_err(|error| self.store_failure(error))
                    });
                match intersects {
                    Ok(false) => {}
                    Ok(true) => return Err(UnavailableCause::RustMembershipOverlaid),
                    Err(RustCargoRouteError::Cancelled) => return Err(UnavailableCause::Cancelled),
                    Err(RustCargoRouteError::Unavailable) => {
                        return Err(UnavailableCause::StoreFailure);
                    }
                }
            }
            Ok(answer)
        });
        if cancellation.is_cancelled() || matches!(answer, Err(UnavailableCause::Cancelled)) {
            self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                    "RustLocalGlobNameAbsenceBridgeUnavailable",
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            });
            return Err(RustCargoRouteError::Cancelled);
        }

        match answer {
            Ok(answer) => {
                receipt.replay(self);
                Ok(answer.absence)
            }
            Err(cause) => {
                // The deferred Main reads cannot certify the operation.
                for reason in receipt.incomplete_reasons() {
                    if let QueryReadIncomplete::StoreFailure(error) = reason.base_cause() {
                        self.inner.record_store_error(error.clone());
                    }
                }
                self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(if cause == UnavailableCause::RustMembershipOverlaid { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustMembershipOverlaid } else if local_glob_bridge_stop_scope(&cause) == brokk_bifrost_analysis::analyzer::ProofStopScope::GlobalRequestStableGlobAbsence { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CertifiedRustLocalGlobNameAbsenceBridgeUnavailable } else { brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustLocalGlobNameAbsenceBridgeUnavailable }),
                    // Only the incomplete answer is fixed by the selected
                    // view. Acquisition failures and overlays must retry.
                    scope: local_glob_bridge_stop_scope(&cause),
                });
                if cause == UnavailableCause::Cancelled {
                    Err(RustCargoRouteError::Cancelled)
                } else {
                    // A partial selected membership or other unavailable cause
                    // cannot certify absence. Keep the proof gap above without
                    // turning an unavailable answer into an operational store
                    // failure.
                    Err(RustCargoRouteError::Unavailable)
                }
            }
        }
    }

    /// One package question: demand the units it names in the read frame,
    /// record the route evidence gap when the answer is incomplete, and
    /// memoize the answer for the open query scope. Recording happens inside
    /// the build, so a memo hit replays it with the rest of the receipt.
    fn package_question<K, T>(
        &self,
        memo_of: fn(
            &RustRouteRequestMemo,
        ) -> &KeyedPoolSafeMemo<K, RustRouteMemoEntry<RustRoutedAnswer<T>>>,
        key: K,
        progress: Option<&dyn Fn() -> bool>,
        compose: impl FnOnce(
            &brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations,
            &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
            &mut Vec<[u8; 32]>,
        ) -> Result<RustRoutedAnswer<T>, UnavailableCause>,
    ) -> Result<RustRoutedAnswer<T>, RustCargoRouteError>
    where
        K: Eq + std::hash::Hash + Clone,
        T: Clone,
    {
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::RouteQuestions,
            1,
        );
        let Some(derivations) = self.inner.derivations() else {
            self.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustRouteAuthorityUnavailable), scope: QueryReadIncomplete::GLOBAL_STOP,
            });
            return Err(RustCargoRouteError::Unavailable);
        };
        self.request_route_memoized(memo_of, key, progress.unwrap_or(&|| true), || {
            self.with_selected_route_demands(progress, |inventory| {
                let mut incomplete = Vec::new();
                let answer = compose(derivations, inventory, &mut incomplete)?;
                if !incomplete.is_empty() {
                    route_kinds::record_route_evidence_gap(
                        self,
                        RustRouteEvidenceGap::units(&incomplete),
                    );
                }
                Ok(answer)
            })
        })
    }

    fn demanded<K: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKind>(
        &self,
        derivations: &brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations,
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        key: &K::Key,
    ) -> Result<
        (
            brokk_bifrost_semantic::analyzer::semantic::derivation::Handle<K::Output>,
            bool,
        ),
        UnavailableCause,
    > {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        match derivations.demand::<K>(self, inventory, key) {
            Demanded::Available {
                value, complete, ..
            } => Ok((value, complete)),
            Demanded::Unavailable(cause) => Err(cause),
        }
    }

    /// The completeness of an answer about `unit`, remembering the unit when
    /// the answer is not complete.
    fn note_incomplete_unit(
        &self,
        unit: &route_kinds::SelectedRustUnit,
        answer_complete: bool,
        incomplete: &mut Vec<[u8; 32]>,
    ) -> bool {
        let complete = answer_complete;
        if !complete {
            incomplete.push(*unit.key());
        }
        complete
    }

    #[cfg(test)]
    /// Files the Cargo-route build recovered by parsing. The structural claim of
    /// #1793 is that this reads zero on a warm workspace: the index composes
    /// from rows and never from a workspace parse.
    #[doc(hidden)]
    pub fn module_route_fact_fallback_count_for_test(&self) -> usize {
        self.module_route_fact_fallback_count
            .load(Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn reset_module_route_fact_fallback_count_for_test(&self) {
        self.module_route_fact_fallback_count
            .store(0, Ordering::Relaxed);
    }

    /// The route-input token of each persisted unit that holds `path` at this
    /// analyzer's selection: the content key under which the unit's route
    /// derivations are cached.
    #[cfg(any(test, feature = "test-support"))]
    pub fn route_unit_input_tokens_for_test(
        &self,
        path: &str,
    ) -> Result<Vec<RustUnitInputToken>, String> {
        use brokk_bifrost_analysis::analyzer::derivation_host::selected_rust_snapshot;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        let snapshot = self
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
            .ok_or("no selected Rust snapshot")?;
        self.with_rust_route_inventory(snapshot, |inventory| {
            let failed = |error: String| UnavailableCause::Failed(error.into());
            let selected = selected_rust_snapshot(inventory).map_err(failed)?;
            inventory
                .rust_broad_file_units(&selected, path)
                .map_err(|error| failed(error.to_string()))?
                .into_iter()
                .map(|unit| {
                    let (token, _) = inventory
                        .rust_unit_inputs(&selected, &unit)
                        .map_err(|error| failed(error.to_string()))?
                        .ok_or_else(|| failed(format!("unit {unit:02x?} is not live")))?;
                    Ok((unit, token))
                })
                .collect()
        })
        .map_err(|cause| format!("{cause:?}"))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        let adapter = RustAdapter::for_tests();
        let inner = TreeSitterAnalyzer::new_with_config(project, adapter, config);
        Self::from_inner(inner)
    }

    #[doc(hidden)]
    pub fn new_with_config_store_context(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: AnalyzerStoreContext,
        progress: Option<BuildProgress>,
    ) -> Result<Self, brokk_bifrost_analysis::analyzer::store::StoreError> {
        let budget = store_context.store.retention_budget();
        let adapter = RustAdapter::new(
            Arc::new(crate_naming::RustCrateNamingCaches::with_source(
                budget,
                Arc::new(adapter::SelectedManifestSource(Arc::clone(&project))),
            )),
            brokk_bifrost_rust::lexical_scope::RustLexicalCaches::shared_for_budget(budget),
        );
        let inner = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
            project,
            adapter,
            config,
            store_context,
            progress,
        )?;
        Ok(Self::from_inner(inner))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_project<P>(project: P) -> Self
    where
        P: Project + 'static,
    {
        Self::new(Arc::new(project))
    }

    pub fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
        self.inner.is_type_alias(code_unit)
    }

    pub fn extract_type_identifiers(&self, source: &str) -> BTreeSet<String> {
        rust_type_identifiers(source)
    }
}

/// Whether `file` is a Cargo input the workspace analyzer routes to the Rust
/// delegate by name, because none maps to a language: a manifest, a lockfile
/// or a configuration file (`RustSupport::is_configuration_input_path`). Cargo
/// file changes refresh static file evidence independently of packs; crate
/// rows read the subset `is_cargo_topology_input` names.
pub(crate) fn is_cargo_evidence_input(file: &ProjectFile) -> bool {
    RustSupport.is_configuration_input_path(file.rel_path())
}

/// Whether `file` is a Cargo input that crate rows read, and so a workspace
/// package identity input with a topology digest
/// (`RustAdapter::workspace_package_identity_digest`):
/// - a manifest, `Cargo.toml`, which names crates, their targets and their
///   dependency routes;
/// - a Cargo configuration file, `.cargo/config.toml` or the legacy
///   `.cargo/config`, whose `[patch]`, `build.target` and `--cfg` rustflags
///   change crate cfg sets and routes (#3768,
///   `brokk_bifrost_rust::cargo_config`).
///
/// `Cargo.lock` is routed but crate rows do not read it, so it has no digest
/// and an edit to it rebuilds.
pub(crate) fn is_cargo_topology_input(path: &std::path::Path) -> bool {
    path.file_name().is_some_and(|name| name == "Cargo.toml")
        || brokk_bifrost_rust::cargo_config::is_cargo_configuration_path(path)
}

/// Whether every changed file the Rust analyzer would reindex still hashes to
/// what the store holds, so `update` can hand back a clone instead of
/// rebuilding.
///
/// A changed Cargo input is never "unchanged": a manifest or configuration
/// file moves crate membership, cfg sets and dependency routes, and any of
/// them moves dependency evidence, without touching a Rust source. Only the
/// underlying analyzer's update re-derives those rows.
fn rust_indexed_sources_unchanged(
    index: &dyn CodeUnitIndex,
    changed_files: &BTreeSet<ProjectFile>,
) -> bool {
    if changed_files.iter().any(is_cargo_evidence_input) {
        return false;
    }
    changed_files
        .iter()
        .filter(|file| file_language(file) == Language::Rust || index.is_analyzed(file))
        .all(|file| {
            index
                .project()
                .read_source(file)
                .ok()
                .is_some_and(|source| index.indexed_source_matches(file, &source))
        })
}

fn reference_context_with_progress<'a>(
    progress: &'a dyn Fn() -> bool,
    build: impl FnOnce() -> brokk_bifrost_rust::graph_support::RustReferenceContext<'a>,
) -> Option<brokk_bifrost_rust::graph_support::RustReferenceContext<'a>> {
    progress().then(build)
}

impl TypeAliasProvider for RustAnalyzer {
    fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
        self.inner.is_type_alias(code_unit)
    }
}

/// The analyzer owns the retained bounded indexes, so it is the only implementor
/// of the source traits the Rust language logic is written against. Reference
/// contexts themselves are query-scoped views over these indexes.
/// Every method here forwards to an inherent accessor; inherent methods win
/// name resolution, so these bodies do not recurse.
impl brokk_bifrost_rust::graph_support::RustSource for RustAnalyzer {
    fn workspace_file_exists(&self, file: &ProjectFile) -> bool {
        let project = self.inner.project();
        matches!(
            project.lookup_literal(file.rel_path()).1,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File
                | brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Directory
                | brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Other
                | brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Refused
        )
    }

    fn selected_source_membership(&self, file: &ProjectFile) -> SelectedSourceMembership {
        let membership = self.inner.selected_source_membership(file);
        if membership == SelectedSourceMembership::Absent {
            self.record_absent_rust_source(file);
        }
        membership
    }

    fn with_usage_read_frame(&self, f: &mut dyn FnMut()) {
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity, selected_rust_snapshot,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;

        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("rust").cloned() else {
            f();
            return;
        };
        let identity =
            rust_route_question_identity(self, self.analyzer_store().as_ref(), snapshot.clone());
        // The frame opens lazily inside the question that needs it, so it
        // stops with that question's token (a proof installs its own).
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        read_frame::with_query_read_frame(
            identity,
            || match self.open_selected_rust_inventory(&cancellation) {
                Ok(SelectedMountInventoryOpenOutcome::Ready(inventory)) => {
                    match selected_rust_snapshot(&*inventory) {
                        Ok(opened) if opened == snapshot => Ok(inventory),
                        opened => Err(UnavailableCause::Failed(
                            format!("Rust usage inventory moved: {snapshot:?} to {opened:?}")
                                .into(),
                        )),
                    }
                }
                Ok(SelectedMountInventoryOpenOutcome::Cancelled) => {
                    Err(UnavailableCause::Cancelled)
                }
                Ok(SelectedMountInventoryOpenOutcome::Unavailable(reason)) => {
                    Err(UnavailableCause::Failed(
                        format!("Rust usage inventory unavailable: {reason:?}").into(),
                    ))
                }
                Ok(SelectedMountInventoryOpenOutcome::Stale(reason)) => {
                    Err(UnavailableCause::Failed(
                        format!("Rust usage inventory stale: {reason:?}").into(),
                    ))
                }
                Err(error) => Err(self.store_failure(error)),
            },
            f,
        );
    }
    fn crate_naming_caches(&self) -> &crate_naming::RustCrateNamingCaches {
        &self.inner.adapter().naming
    }

    fn lexical_caches(&self) -> &brokk_bifrost_rust::lexical_scope::RustLexicalCaches {
        self.inner.adapter().lexical_caches()
    }

    fn code_units(&self) -> &dyn CodeUnitIndex {
        self
    }

    fn structural_parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        self.structural_parent_of(code_unit)
    }

    #[track_caller]
    fn declaration_candidates_by_fqn_while(
        &self,
        fq_name: &str,
        keep_going: &dyn Fn() -> bool,
    ) -> ReferenceContextResult<brokk_bifrost_rust::graph_support::RustRoutedAnswer<Vec<CodeUnit>>>
    {
        if !keep_going() {
            return Err(ReferenceContextError::Interrupted);
        }
        if !self.inner.workspace_declaration_identities_authoritative() {
            return Err(RustCargoRouteError::Unavailable.into());
        }
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&self.inner);
        let mut interrupted = false;
        let candidates = self.declaration_candidates_by_fqn_limited(fq_name, usize::MAX, || {
            let proceed = keep_going();
            interrupted |= !proceed;
            proceed
        });
        if interrupted || !keep_going() {
            return Err(ReferenceContextError::Interrupted);
        }
        if !candidates.complete {
            let captured = scope.captured_read_incompleteness();
            if !captured.is_empty()
                && captured.iter().all(|gap| {
                    matches!(
                        gap.base_cause(),
                        QueryReadIncomplete::SemanticEvidenceGap(_)
                            | QueryReadIncomplete::RouteEvidenceGap(_)
                    )
                })
            {
                return Ok(
                    brokk_bifrost_rust::graph_support::RustRoutedAnswer::incomplete(Vec::new()),
                );
            }
            return Err(RustCargoRouteError::Unavailable.into());
        }
        Ok(brokk_bifrost_rust::graph_support::RustRoutedAnswer::complete(candidates.rows))
    }

    fn declaration_source_properties(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustDeclarationSourceProperties>>,
        RustCargoRouteError,
    > {
        self.declaration_source_properties(file, keep_going)
    }

    fn direct_ancestors(&self, code_unit: &CodeUnit) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
        self.direct_ancestors(code_unit)
    }

    fn prepared_syntax(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        self.prepared_syntax(token, file)
    }

    fn file_routes(
        &self,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustFileRoutes, RustCargoRouteError> {
        self.file_routes(file, progress)
    }

    fn unscoped_libraries(
        &self,
        normalized_name: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustUnscopedLibraries, RustCargoRouteError> {
        self.unscoped_libraries_of(normalized_name, progress)
    }

    fn files_that_can_reference_target_of(
        &self,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        self.reaching_files_of(file, progress)
    }

    // The package questions are answered by the per-unit kinds. A tree-sitter
    // analyzer always has a derivation host; the view reports Unavailable if
    // it did not.

    fn package_files_of(
        &self,
        _token: QueryToken<'_>,
        package: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        self.package_view().files_in_package(package, progress)
    }

    fn package_contains(
        &self,
        _token: QueryToken<'_>,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError> {
        self.package_view().contains(file, progress)
    }

    fn certified_package_files_of(
        &self,
        _token: QueryToken<'_>,
        package: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        self.package_view()
            .certified_files_in_package(package, progress)
    }

    fn certified_package_contains(
        &self,
        _token: QueryToken<'_>,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError> {
        self.package_view().certified_contains(file, progress)
    }

    fn crate_package_names(
        &self,
        _token: QueryToken<'_>,
        import_name: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<String>>, RustCargoRouteError> {
        self.package_view().crate_packages(import_name, progress)
    }

    fn import_binder_of(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_core::analyzer::usages::model::ImportBinder {
        brokk_bifrost_analysis::analyzer::i_analyzer::with_query_scope(self, |token| {
            self.import_binder_of(token, file)
        })
    }

    fn export_index_of(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_rust::graph_support::ReferenceContextResult<
        Arc<Accounted<brokk_bifrost_core::analyzer::usages::model::ExportIndex>>,
    > {
        self.export_index_of(file)
    }

    fn export_index_of_while(
        &self,
        file: &ProjectFile,
        progress: &dyn Fn() -> bool,
    ) -> brokk_bifrost_rust::graph_support::ReferenceContextResult<
        Arc<Accounted<brokk_bifrost_core::analyzer::usages::model::ExportIndex>>,
    > {
        self.export_index_of_while(file, progress)
    }

    fn note_module_file_resolution(&self) {
        self.note_module_file_resolution();
    }

    fn note_export_name_canonicalization(&self) {
        self.note_export_name_canonicalization();
    }
}

/// The live file-to-blob mapping, handed to `brokk-bifrost-rust` as an
/// object-safe view because `LiveSnapshot` is an analysis-side type.
struct LiveSnapshotBlobs(Arc<brokk_bifrost_analysis::analyzer::store::liveness::LiveSnapshot>);

impl RustLiveBlobs for LiveSnapshotBlobs {
    fn oid_for_path(&self, file: &ProjectFile) -> Option<git2::Oid> {
        self.0.oid_for_path(file)
    }

    fn paths_for_oid(&self, oid: git2::Oid) -> Vec<ProjectFile> {
        self.0.paths_for_oid(oid).to_vec()
    }
}

fn placed_declarations(rows: Vec<(git2::Oid, u32, String)>) -> Vec<RustPlacedDeclaration> {
    rows.into_iter()
        .map(|(blob, declaration, rel_path)| RustPlacedDeclaration {
            rel_path,
            blob,
            declaration,
        })
        .collect()
}

impl RustAnalyzer {
    pub(crate) fn standard_macro_root_prelude(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        expected: git2::Oid,
    ) -> Result<
        brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
        brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
    > {
        use brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedAnalyzerServices;
        use brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown as Unknown;
        let services = AnalyzerSelectedServices(self);
        services.record_source_read(file);
        let Some(prepared) = self.prepared_syntax(token, file) else {
            services.refuse_read_reuse();
            brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ConversionSelectionUnavailable), scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                },
            );
            return Err(Unknown::Route(RustCargoRouteError::Unavailable));
        };
        if prepared.source_oid() != expected {
            services.refuse_read_reuse();
            brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ConversionSelectionUnavailable), scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                },
            );
            return Err(Unknown::Route(RustCargoRouteError::Unavailable));
        }
        if brokk_bifrost_rust::imports::rust_crate_root_macro_use_is_open(
            prepared.tree().root_node(),
            prepared.source(),
        ) {
            return Err(Unknown::Unresolved);
        }
        let root = prepared.tree().root_node();
        let [
            conditional_no_std,
            conditional_no_core,
            conditional_no_implicit_prelude,
        ] = brokk_bifrost_rust::syntax::rust_conditional_macro_prelude_controls(
            root,
            prepared.source(),
        );
        Ok(brokk_bifrost_rust::macro_matcher::RootMacroPrelude {
            enabled: brokk_bifrost_rust::syntax::rust_implicit_prelude_contains_type(
                root,
                prepared.source(),
                "String",
            ),
            conditional_no_std,
            conditional_no_core,
            conditional_no_implicit_prelude,
        })
    }

    /// Preserve the forward route owner's reason and receipt when no selected
    /// Cargo root can authorize an implicit standard macro prelude. Native
    /// callers keep their operation frame active across this refinement.
    pub(crate) fn missing_standard_macro_prelude_root(
        &self,
        file: &ProjectFile,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown {
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown as Unknown;
        if cancellation.is_cancelled() {
            return Unknown::Route(RustCargoRouteError::Cancelled);
        }
        match self.file_routes(file, Some(&|| !cancellation.is_cancelled())) {
            Ok(routes) if routes.target_roots(file).is_empty() && !routes.is_complete() => {
                // Content-determined: file_routes succeeded and recorded all
                // manifest/inventory read keys. Do not tag this as an
                // operational provider failure.
                Unknown::Route(RustCargoRouteError::Unavailable)
            }
            Ok(_) => Unknown::PreludeDisabled,
            Err(error) => {
                if error == RustCargoRouteError::Unavailable {
                    brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ConversionSelectionUnavailable), scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                        },
                    );
                }
                Unknown::Route(error)
            }
        }
    }

    /// Record typed Rust module-ownership completeness for `file` (#14240)
    /// whenever forward standard-macro classification depends on selected file
    /// placements. Cached per file in `walk_caches().owner_roots`, so repeated
    /// macro checks in the same file replay in memory with zero extra SQL.
    ///
    /// When `certified` is true (e.g., inside a narrowed `ForwardCrateScope`
    /// such as a primitive-universe proof where the borrowed inventory does not
    /// carry Main authority), construct a certified walker so package queries
    /// cross the Main bridge without recording `UnprovedStage` persistence
    /// refusals.
    pub(crate) fn record_standard_macro_ownership(
        &self,
        token: Option<brokk_bifrost_core::analyzer::query_token::QueryToken<'_>>,
        file: &ProjectFile,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        certified: bool,
    ) -> Result<(), RustCargoRouteError> {
        if cancellation.is_cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let keep_going = || !cancellation.is_cancelled();
        let owned_scope = token.is_none().then(|| {
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::with_cancellation(
                self,
                cancellation,
            )
        });
        let active_token = token.unwrap_or_else(|| {
            owned_scope
                .as_ref()
                .expect("owned scope present when caller passed no token")
                .token()
        });
        let proof = brokk_bifrost_rust::owner_proof::RustOwnerProof::new_while(
            self,
            active_token,
            &keep_going,
            certified,
        )?;
        proof.owner_roots_of(file)?;
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    static TEST_OPEN_PROOFS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn rust_proof_answer<T>(value: T) -> RustProofAnswer<T> {
    #[cfg(test)]
    if TEST_OPEN_PROOFS.with(std::cell::Cell::get) {
        use brokk_bifrost_rust::graph_support::{
            RustGeneratedSurfaceReason, RustProofCause, RustProofCompletion,
        };
        return RustProofAnswer {
            value,
            completion: RustProofCompletion::Open {
                first: RustProofCause::GeneratedSurface(
                    RustGeneratedSurfaceReason::GeneratedSurface,
                ),
                rest: Vec::new(),
            },
        };
    }
    RustProofAnswer::complete(value)
}

/// The store-backed half of the Rust usage substrate. Everything here is
/// something only the analyzer can answer: the store handle behind the six
/// inverted lookups, the live blob mapping, and the caches it owns.
/// Publication preparation is deliberately not part of this query interface.
impl RustFactSource for RustAnalyzer {
    fn selected_standard_macro_identity(
        &self,
        file: &ProjectFile,
        invocation: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        charge: &mut dyn FnMut(usize) -> bool,
    ) -> brokk_bifrost_rust::macro_matcher::StandardMacroIdentity {
        brokk_bifrost_core::profile_count!("rust.macro_identity.bridge", 1);
        let _timing = brokk_bifrost_core::profiling::scope_with(|| {
            format!(
                "rust.macro_identity.bridge file={:?} invocation={}..{}",
                file.rel_path(),
                invocation.invocation.start_byte(),
                invocation.invocation.end_byte(),
            )
        });
        #[cfg(feature = "test-support")]
        if brokk_bifrost_core::profiling::enabled()
            && std::env::var_os("BIFROST_M2_DIFF_BRIDGE_STACKS").is_some()
            && brokk_bifrost_core::analyzer::carried_context::current_rust_producer_meter()
                .is_some()
        {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "rust.macro_identity.bridge stack={}",
                    std::backtrace::Backtrace::force_capture()
                )
            });
        }
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        use brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices;
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedAnalyzerServices;
        use brokk_bifrost_rust::graph_support::RustSource;
        use brokk_bifrost_rust::macro_matcher::{
            StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        let unavailable = || Identity::Unknown(Unknown::Route(RustCargoRouteError::Unavailable));
        if !self.inner.workspace_declaration_identities_authoritative() {
            return unavailable();
        }

        let Some(snapshot) = self
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .cloned()
        else {
            return unavailable();
        };
        let identity = rust_route_question_identity(self, self.analyzer_store().as_ref(), snapshot);
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let mut answer = None;
        self.with_usage_read_frame(&mut || {
            AnalyzerSelectedServices(self).record_source_read(file);
            answer = Some(read_frame::with_read_frame(
                &identity,
                || Err(UnavailableCause::MissingOperationReadFrame),
                |inventory| {
                    let services = AnalyzerSelectedServices(self);
                    let identity = inventory
                        .rust_invocation_identity(
                            &|kind, question| {
                                services.record_selected_derivation(inventory, kind, question)
                            },
                            file.rel_path(),
                            invocation,
                            &cancellation,
                            charge,
                            &mut |root, oid| {
                                let token = invocation
                                    .token
                                    .ok_or(Unknown::Route(RustCargoRouteError::Unavailable))?;
                                self.standard_macro_root_prelude(
                                    token,
                                    &ProjectFile::new(file.root(), root),
                                    oid,
                                )
                            },
                            &services,
                            &mut || self.missing_standard_macro_prelude_root(file, &cancellation),
                        )
                        .map_err(|error| {
                            services.selected_read_failed(
                                &error,
                                cancellation.is_cancelled() || error.is_cancelled(),
                            );
                            if cancellation.is_cancelled() || error.is_cancelled() {
                                RustCargoRouteError::Cancelled
                            } else {
                                RustCargoRouteError::Unavailable
                            }
                        })?;
                    if !matches!(
                        identity,
                        Identity::NotStandard
                            | Identity::LocallyBound
                            | Identity::Unknown(Unknown::Route(RustCargoRouteError::Cancelled))
                    ) {
                        self.record_standard_macro_ownership(
                            invocation.token,
                            file,
                            &cancellation,
                            !inventory.has_unstaged_workspace_scope(),
                        )?;
                    }
                    if !charge(0) {
                        return Err(RustCargoRouteError::Cancelled);
                    }
                    Ok(identity)
                },
            ));
        });
        match answer.expect("usage read frame invokes its reader") {
            Ok(Ok(identity)) => identity,
            Ok(Err(error)) => Identity::Unknown(Unknown::Route(error)),
            Err(UnavailableCause::Cancelled) => {
                Identity::Unknown(Unknown::Route(RustCargoRouteError::Cancelled))
            }
            Err(_) => unavailable(),
        }
    }

    fn hierarchy_read_context<'a>(
        &'a self,
        keep_going: &'a (dyn Fn() -> bool + 'a),
    ) -> Box<dyn brokk_bifrost_rust::graph_support::HierarchyReadContext<'a> + 'a> {
        Box::new(impl_trait_header::HierarchyContext::new(self, keep_going))
    }

    fn structural_parents_in_file(
        &self,
        file: &ProjectFile,
        declarations: &BTreeSet<CodeUnit>,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<brokk_bifrost_core::hash::HashMap<CodeUnit, CodeUnit>>, RustCargoRouteError>
    {
        #[cfg(test)]
        if STANDALONE_DECLARATION_PARENTS.with(std::cell::Cell::get) {
            return Ok(None);
        }
        match self
            .inner
            .structural_parents_in_file(file, declarations, keep_going)
        {
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::StructuralParentsInFile::Ready(
                parents,
            ) => Ok(Some(parents)),
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::StructuralParentsInFile::Unavailable => {
                Ok(None)
            }
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::StructuralParentsInFile::Cancelled => {
                Err(RustCargoRouteError::Cancelled)
            }
        }
    }

    fn capture_walk_completion(
        &self,
        build: &mut dyn FnMut(),
    ) -> Option<brokk_bifrost_rust::route_cache::WalkCompletion> {
        walk_completion::capture(self, build)
    }

    fn capture_leaf_completion(
        &self,
        build: &mut dyn FnMut(),
    ) -> brokk_bifrost_rust::route_cache::LeafCompletion {
        walk_completion::capture_leaf(self, build)
    }

    fn replay_route_failure(&self, reasons: &[QueryReadIncomplete]) {
        brokk_bifrost_analysis::analyzer::common::replay_query_read_incompleteness(reasons);
    }

    fn record_import_binding_inputs(&self, file: &ProjectFile) -> Result<(), RustCargoRouteError> {
        let (_, blob) = self.selected_rust_source(file)?;
        self.inner.record_reads(|sink| {
            sink.push(self.inner.file_read_key(file, blob.oid, blob.variant));
        });
        Ok(())
    }

    fn walk_completion_is_current(
        &self,
        completion: &brokk_bifrost_rust::route_cache::WalkCompletion,
    ) -> bool {
        walk_completion::is_current(self, completion)
    }

    fn local_glob_name_absence(
        &self,
        file: &ProjectFile,
        declaration_start_byte: usize,
        segments: &[String],
        namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
        name: &str,
    ) -> brokk_bifrost_rust::graph_support::RustGlobNameAbsence {
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence as Answer;
        if self.inner.derivations().is_none() {
            return Answer::Incomplete;
        }
        let key = (
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path()),
            serde_json::to_string(&(declaration_start_byte, segments, namespace.as_str(), name))
                .expect("glob question strings"),
        );
        match self.local_glob_name_absence_question(&key) {
            Ok(answer) => answer,
            Err(_) => Answer::Incomplete,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn external_macro_dependency(
        &self,
        file: &ProjectFile,
        exposed: &str,
        member: &str,
    ) -> Result<
        brokk_bifrost_rust::external_macro_identity::GraphQuestion,
        brokk_bifrost_rust::external_macro_identity::GraphFailure,
    > {
        let answer = external_macro_package::dependency(self, file, exposed)?;
        external_macro_package::detect_unbound_facade(self, answer, member)
    }

    fn selected_dependency_package(
        &self,
        file: &ProjectFile,
        exposed: &str,
    ) -> Result<String, String> {
        RustAnalyzer::selected_dependency_package(self, file, exposed)
    }

    fn selected_declares_non_standard_dependency(
        &self,
        file: &ProjectFile,
        exposed: &str,
    ) -> Result<bool, RustCargoRouteError> {
        RustAnalyzer::selected_declares_non_standard_dependency(self, file, exposed)
    }

    fn read_capability(&self) -> brokk_bifrost_core::analyzer::project_reads::ReadCapability {
        self.inner.read_capability()
    }

    fn rust_usage_facts_of_blob(
        &self,
        oid: git2::Oid,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustUsageFacts>>,
        RustCargoRouteError,
    > {
        self.rust_usage_facts_of_blob(oid)
    }

    fn rust_import_target_blobs(
        &self,
        module_path: &str,
    ) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        self.store_result_or_unavailable(
            self.analyzer_store()
                .rust_import_target_blobs("rust", module_path),
            || format!("reading Rust import targets for {module_path:?}"),
        )
    }

    fn rust_parent_import_target_blobs(&self) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        self.store_result_or_unavailable(
            self.analyzer_store()
                .rust_parent_import_target_blobs("rust"),
            || "reading Rust ancestor-relative import targets".to_owned(),
        )
    }

    fn rust_module_import_candidate_blobs(
        &self,
        component: &str,
    ) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows;
        match self
            .recorded_rust_inventory(LookupKind::RustModuleImportCandidateInventory, component)?
        {
            RustInventoryRows::ImportCandidates { blobs, .. } => Ok(blobs),
            _ => unreachable!("import inventory returned another shape"),
        }
    }

    fn rust_module_import_candidate_aliases(
        &self,
        component: &str,
    ) -> Result<(Vec<git2::Oid>, Vec<String>), RustCargoRouteError> {
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows;
        let question = brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion::Name {
            language: Some(Language::Rust),
            name: component.into(),
        };
        let (rows, complete) = self.recorded_rust_inventory_question_with_completeness(
            LookupKind::RustModuleImportCandidateInventory,
            question,
        )?;
        if !complete {
            return Err(RustCargoRouteError::Unavailable);
        }
        match rows {
            RustInventoryRows::ImportCandidates { blobs, aliases } => Ok((blobs, aliases)),
            _ => unreachable!("import inventory returned another shape"),
        }
    }

    fn rust_export_blobs(
        &self,
        exported_name: &str,
    ) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        self.store_result_or_unavailable(
            self.analyzer_store()
                .rust_export_blobs("rust", exported_name),
            || format!("reading Rust exports for {exported_name:?}"),
        )
    }

    fn rust_traits_implemented_by_proof(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<RustProofAnswer<Vec<RustPlacedDeclaration>>, RustCargoRouteError> {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion};
        let rows = self.recorded_rust_inventory_question(
            LookupKind::RustTraitsImplementedByInventory,
            LookupQuestion::RustPlacedDeclaration {
                blob: declaration.blob.as_bytes().try_into().expect("git OID"),
                declaration: declaration.declaration,
                rel_path: declaration.rel_path.clone().into(),
            },
        )?;
        let brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows::Bound(rows) =
            rows
        else {
            unreachable!()
        };
        let mut declarations = rows
            .into_iter()
            .filter_map(|(_, _, _, endpoint)| endpoint)
            .map(|(blob, declaration, rel_path)| RustPlacedDeclaration {
                blob,
                declaration,
                rel_path,
            })
            .collect::<Vec<_>>();
        declarations.sort();
        declarations.dedup();
        Ok(rust_proof_answer(declarations))
    }

    fn rust_types_implementing_proof(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<RustProofAnswer<Vec<RustPlacedDeclaration>>, RustCargoRouteError> {
        let rows = self.rust_trait_impl_rows_proof(declaration)?;
        let mut declarations: Vec<_> = rows
            .value
            .into_iter()
            .filter_map(|row| row.subject)
            .collect();
        declarations.sort();
        declarations.dedup();
        Ok(RustProofAnswer {
            value: declarations,
            completion: rows.completion,
        })
    }

    fn rust_trait_impl_rows_navigation(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<Vec<RustTraitImplRow>, RustCargoRouteError> {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion};
        let rows = self.recorded_rust_inventory_question(
            LookupKind::RustBoundTraitImplInventory,
            LookupQuestion::RustPlacedDeclaration {
                blob: declaration.blob.as_bytes().try_into().expect("git OID"),
                declaration: declaration.declaration,
                rel_path: declaration.rel_path.clone().into(),
            },
        )?;
        let brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows::Bound(rows) =
            rows
        else {
            unreachable!()
        };
        Ok(rows
            .into_iter()
            .map(
                |(impl_blob, impl_rel_path, impl_declaration, subject)| RustTraitImplRow {
                    impl_blob,
                    impl_rel_path,
                    impl_declaration,
                    subject: subject.map(|(blob, declaration, rel_path)| RustPlacedDeclaration {
                        blob,
                        declaration,
                        rel_path,
                    }),
                },
            )
            .collect())
    }

    fn rust_traits_of_impl_proof(
        &self,
        impl_item: &RustPlacedDeclaration,
    ) -> Result<RustProofAnswer<Vec<RustPlacedDeclaration>>, RustCargoRouteError> {
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let result = self.analyzer_store().rust_traits_of_impl(
            self.inner.selected_workspace_snapshots().as_ref(),
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(impl_item.blob, "rust"),
            impl_item.declaration,
            &impl_item.rel_path,
            &cancellation,
        );
        if cancellation.is_cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(rust_proof_answer(placed_declarations(
            self.store_result_or_unavailable(result, || {
                format!("reading the Rust traits stated by impl {impl_item:?}")
            })?
            .ok_or(RustCargoRouteError::Cancelled)?,
        )))
    }

    fn rust_trait_impl_rows_proof(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<RustProofAnswer<Vec<RustTraitImplRow>>, RustCargoRouteError> {
        Ok(rust_proof_answer(
            self.rust_trait_impl_rows_navigation(declaration)?,
        ))
    }

    fn rust_trait_impl_spellings(
        &self,
        declaration: &RustPlacedDeclaration,
    ) -> Result<Vec<String>, RustCargoRouteError> {
        #[cfg(test)]
        match test_support::injected_fault(test_support::FaultSite::TraitSpellings) {
            Some(test_support::InventoryFault::Cancelled) => {
                return Err(RustCargoRouteError::Cancelled);
            }
            Some(test_support::InventoryFault::Store) => {
                return self.store_result_or_unavailable(
                    Err(
                        brokk_bifrost_analysis::analyzer::store::StoreError::corrupt(
                            "injected trait spelling failure",
                        ),
                    ),
                    || format!("reading Rust trait impl spellings for {declaration:?}"),
                );
            }
            None => {}
        }
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let result = self.analyzer_store().rust_trait_impl_spellings(
            self.inner.selected_workspace_snapshots().as_ref(),
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(declaration.blob, "rust"),
            declaration.declaration,
            &declaration.rel_path,
            &cancellation,
        );
        if cancellation.is_cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        self.store_result_or_unavailable(result, || {
            format!("reading Rust trait impl spellings for {declaration:?}")
        })?
        .ok_or(RustCargoRouteError::Cancelled)
    }

    fn rust_alias_blobs_mentioning(
        &self,
        identifier: &str,
    ) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        let rows = self.recorded_rust_inventory(LookupKind::RustAliasBlobInventory, identifier)?;
        let brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows::Imports(
            rows,
        ) = rows
        else {
            unreachable!()
        };
        Ok(rows)
    }

    fn rust_unresolved_trait_impl_files(
        &self,
        spelling: &str,
    ) -> Result<Vec<RustUnresolvedImpl>, RustCargoRouteError> {
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows;
        match self
            .recorded_rust_inventory(LookupKind::RustUnresolvedTraitImplInventory, spelling)?
        {
            RustInventoryRows::Unresolved(rows) => Ok(rows
                .into_iter()
                .map(
                    |(impl_blob, impl_rel_path, impl_declaration)| RustUnresolvedImpl {
                        impl_blob,
                        impl_rel_path,
                        impl_declaration,
                    },
                )
                .collect()),
            _ => unreachable!("impl inventory returned another shape"),
        }
    }

    fn rust_identifier_occurrence_blobs(
        &self,
        identifier: &str,
    ) -> Result<Vec<(git2::Oid, u32)>, RustCargoRouteError> {
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows;
        match self
            .recorded_rust_inventory(LookupKind::RustIdentifierOccurrenceInventory, identifier)?
        {
            RustInventoryRows::Occurrences(rows) => Ok(rows),
            _ => unreachable!("occurrence inventory returned another shape"),
        }
    }

    fn rust_include_blobs(&self, file_name: &str) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        self.store_result_or_unavailable(
            self.analyzer_store().rust_include_blobs("rust", file_name),
            || format!("reading Rust include candidates for {file_name:?}"),
        )
    }

    fn rust_include_host_blobs(&self) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        self.store_result_or_unavailable(
            self.analyzer_store().rust_include_host_blobs("rust"),
            || "reading Rust include hosts".to_owned(),
        )
    }

    fn rust_declaration_facts_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Arc<RustDeclarationFacts>, RustCargoRouteError> {
        #[cfg(test)]
        if test_support::UNAVAILABLE_DECLARATION_FACTS
            .with(|slot| slot.borrow().as_ref() == Some(file))
        {
            self.record_query_incomplete(QueryReadIncomplete::StructureUnavailable(file.clone()));
            return Err(RustCargoRouteError::Unavailable);
        }
        self.rust_declaration_facts_of(file)
    }

    fn canonical_rust_hierarchy_source_facts(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustHierarchySourceFacts>>,
        RustCargoRouteError,
    > {
        #[cfg(test)]
        if test_support::CANCEL_HIERARCHY_FACTS.with(|slot| {
            let mut slot = slot.borrow_mut();
            if let Some((cancelled_file, hits)) = slot.as_mut()
                && cancelled_file == file
            {
                *hits += 1;
                true
            } else {
                false
            }
        }) {
            self.active_query_cancellation()
                .expect("test query cancellation scope")
                .cancel();
            return Err(RustCargoRouteError::Cancelled);
        }
        #[cfg(test)]
        if test_support::UNAVAILABLE_HIERARCHY_FACTS.with(|slot| {
            let mut slot = slot.borrow_mut();
            if let Some((unavailable, hits, skip)) = slot.as_mut()
                && unavailable == file
            {
                let fail = *hits >= *skip;
                *hits += 1;
                fail
            } else {
                false
            }
        }) {
            return Err(RustCargoRouteError::Unavailable);
        }
        self.canonical_rust_hierarchy_source_facts(file, keep_going)
    }

    fn live_blobs(&self) -> Arc<dyn RustLiveBlobs> {
        Arc::new(LiveSnapshotBlobs(self.live_path_snapshot()))
    }

    fn walk_caches(&self) -> &Arc<RustWalkCaches> {
        &self.walk_caches
    }

    fn reference_context_of<'a>(
        &'a self,
        token: QueryToken<'a>,
        file: &ProjectFile,
    ) -> RustReferenceContext<'a> {
        self.reference_context_of(token, file)
    }

    fn reference_context_of_with_progress<'a>(
        &'a self,
        token: QueryToken<'a>,
        file: &ProjectFile,
        progress: &'a dyn Fn() -> bool,
    ) -> Option<RustReferenceContext<'a>> {
        reference_context_with_progress(progress, || {
            self.reference_context_of_while(token, file, progress)
        })
    }
}

impl TestDetectionProvider for RustAnalyzer {}

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

impl CodeUnitIndex for RustAnalyzer {
    brokk_bifrost_analysis::forward_tree_sitter_wrapper!(CodeUnitIndex {
        all_declarations,
        analyzed_files,
        class_range_index,
        declarations,
        declarations_named,
        declarations_sharing_name,
        declares,
        definitions,
        direct_children,
        enclosing_code_unit,
        enclosing_code_unit_for_lines,
        get_all_declarations,
        get_skeleton,
        get_skeleton_header,
        get_source,
        get_sources,
        has_complete_symbol_lookup_index,
        indexed_blob_oid,
        indexed_source,
        indexed_source_files,
        indexed_source_matches,
        is_analyzed,
        known_refused_sources,
        languages,
        location_declarations,
        location_ranges,
        lookup_candidates_by_identifier,
        lookup_candidates_by_short_name,
        owns_source_file,
        project,
        ranges,
        ranges_with_body_normalized_token_counts,
        ranges_with_limit,
        retain_analyzed,
        search_definitions,
        search_definitions_by_suffix_pattern,
        signature_metadata,
        signatures,
        summary_file_projection,
        top_level_declarations,
    });

    // Declaration identity uses the selected file's facts and the inner
    // package/name authority check. No sibling declaration inventory is read.
    // Rust FQ anchors use the selected crate/module publication. The inner
    // authority check rejects edits to Cargo topology inputs; this read never
    // rebuilds crate inventory or enumerates sibling declarations.
    fn declarations_for_files_answer(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<
        brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory,
    > {
        self.inner.declarations_for_files_answer(files)
    }

    /// The same owner lookup as the [`CodeUnitIndex::parent_of`] default plus Rust's
    /// structural fallback, routed through the request-scoped owner memo so a
    /// file of N declarations asking for the same owner name costs one store
    /// query rather than N (#1230 item 6).
    fn parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        self.inner
            .definition_parent_unit(code_unit)
            .or_else(|| self.inner.structural_parent_of(code_unit))
    }
}

impl IAnalyzer for RustAnalyzer {
    fn rust_declaration_placement_ready(&self) -> bool {
        self.inner
            .declaration_placement_is_ready_without_recording()
    }

    fn rust_placement_retry_owner(&self) -> usize {
        Arc::as_ptr(&self.verified_rust_write_epoch) as usize
    }

    fn ensure_resolution_for_tool(
        &self,
        build: &brokk_bifrost_core::CancellationToken,
        wait: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ensure_standalone_resolution(
            Language::Rust,
            Arc::new(self.clone()),
            build,
            wait,
        )
    }

    fn with_batched_route_reads(&self, f: &mut dyn FnMut()) {
        <Self as brokk_bifrost_rust::graph_support::RustSource>::with_usage_read_frame(self, f);
    }

    brokk_bifrost_analysis::forward_tree_sitter_wrapper!(IAnalyzer {
        begin_query,
        compute_cognitive_complexities,
        configuration_external_inputs_unchanged,
        contains_tests,
        definition_lookup_memo,
        end_query,
        find_nearest_declaration,
        indexed_source_files_of,
        selected_generation_ignore_rules,
        selected_generation_source,
        generation_membership,
        import_statements,
        indexed_source_read_identity,
        is_access_expression,
        parse_errors,
        prefetch_definitions,
        record_indexed_source_read,
        search_symbol_candidates,
        snapshot_caches,
        structural_fact_providers,
        test_hooks,
        update_with_listing,
        working_tree_identity,
        workspace_content_identities,
        workspace_fact_indexes,
        workspace_file_index_cell,
        workspace_file_inventory_cell,
    });

    fn rust_fact_source(&self) -> Option<&dyn brokk_bifrost_rust::graph_support::RustFactSource> {
        Some(self)
    }

    fn rust_public_like_declaration(
        &self,
        candidate: &CodeUnit,
    ) -> Option<Result<bool, brokk_bifrost_rust::graph_support::RustCargoRouteError>> {
        Some(brokk_bifrost_rust::graph_support::is_rust_public_like_declaration(self, candidate))
    }
    fn failure_handler_file_body_shapes(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        cancellation: &CancellationToken,
    ) -> Option<RustFileHandlerShapes> {
        use brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict;
        let identities = failure_handlers::rust_failure_handler_identities(workspace, file, syntax);
        let mut reuse = identities.reuse_verdict();
        let mut shapes = brokk_bifrost_core::hash::HashMap::default();
        let mut pending = vec![syntax.tree().root_node()];
        while let Some(node) = pending.pop() {
            if cancellation.is_cancelled() {
                reuse = brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(brokk_bifrost_analysis::analyzer::reuse_verdict::ExecutionCause::Other);
                break;
            }
            if matches!(
                node.kind(),
                "function_item" | "closure_expression" | "async_block"
            ) {
                let range = brokk_bifrost_core::analyzer::tree_walk::node_range(node);
                shapes.insert(
                    range,
                    failure_handlers::rust_failure_handler_body_shapes(&identities, syntax, range),
                );
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        Some((shapes, reuse))
    }

    fn rust_dispatch_topology(
        &self,
        file: &ProjectFile,
        cancellation: &CancellationToken,
    ) -> Option<RustTopologyAnswer> {
        Some(self.selected_dispatch_topology_coverage(file, cancellation))
    }
    fn rust_drop_proof(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        range: Range,
    ) -> Option<RustDropAnswer> {
        Some(std_types::rust_call_is_standard_drop(
            analyzer, file, source, range,
        ))
    }
    fn rust_obligation_proof(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        ordinal: u32,
    ) -> Option<RustObligationAnswer> {
        Some(std_types::rust_native_result_obligation(
            analyzer, target, ordinal,
        ))
    }
    fn rust_field_receiver_declaration(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content: crate::analyzer::semantic::ContentIdentity,
        receiver: std::ops::Range<usize>,
    ) -> Result<(ProjectFile, std::ops::Range<usize>), RustFieldDeclarationRefusal> {
        std_types::rust_field_receiver_declaration(analyzer, file, content, receiver)
    }
    fn rust_function_never_returns(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
    ) -> Option<RustCallReturnAnswer> {
        Some(std_types::rust_function_never_returns(analyzer, target))
    }
    fn rust_never_return_units_in_file(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Option<RustNeverReturnUnits> {
        Some(std_types::rust_never_return_units_in_file(analyzer, file))
    }
    fn rust_standard_macro_identities(
        &self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        source: &str,
        ranges: &[std::ops::Range<usize>],
        token: QueryToken<'_>,
    ) -> Option<Vec<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>> {
        use brokk_bifrost_rust::macro_matcher::{
            ExportedMacroDefinitions, StandardMacroIdentity, StandardMacroIdentityUnknown,
            standard_macro_identity,
        };
        let unresolved =
            || StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::Unresolved);
        let mut identities = Vec::with_capacity(ranges.len());
        brokk_bifrost_rust::graph_support::with_usage_read_frame(self, || {
            let walks = brokk_bifrost_rust::usage_walks::RustUsageWalks::new(self, token);
            let exported = ExportedMacroDefinitions::from_root(syntax.tree().root_node(), source);
            for range in ranges {
                let identity = match (
                    &walks,
                    syntax
                        .tree()
                        .root_node()
                        .descendant_for_byte_range(range.start, range.end),
                ) {
                    (Ok(walks), Some(mut invocation)) => {
                        while invocation.kind() != "macro_invocation"
                            || invocation.byte_range() != *range
                        {
                            match invocation.parent() {
                                Some(parent) => invocation = parent,
                                None => break,
                            }
                        }
                        if invocation.kind() == "macro_invocation"
                            && invocation.byte_range() == *range
                        {
                            standard_macro_identity(
                                self,
                                walks.token(),
                                &|| true,
                                file,
                                invocation,
                                source,
                                syntax.tree(),
                                Some(&exported),
                                invocation,
                                &[],
                            )
                        } else {
                            unresolved()
                        }
                    }
                    _ => unresolved(),
                };
                identities.push(identity);
            }
        });
        Some(identities)
    }
    fn rust_std_variant_identities(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        source: &str,
        requests: &[RustStdVariantRequest],
        _token: QueryToken<'_>,
    ) -> Option<Vec<RustStdVariantAnswer>> {
        let prover = if syntax.source() == source {
            match std_types::completed_proof(analyzer, None, || {
                std_types::RustStdVariantProver::new(analyzer, file, source)
            }) {
                std_types::RustProofAttempt::Complete(prover) => prover,
                std_types::RustProofAttempt::Incomplete { .. } => None,
            }
        } else {
            None
        };
        Some(
            requests
                .iter()
                .map(|request| {
                    let answer = || match request {
                        RustStdVariantRequest::ConstructorName(_) => {
                            RustStdVariantAnswer::ConstructorName(None)
                        }
                        RustStdVariantRequest::ReturnType(_) => {
                            RustStdVariantAnswer::ReturnType(RustStdReturnType::Unknown)
                        }
                    };
                    let Some(prover) = &prover else {
                        return answer();
                    };
                    match std_types::completed_proof(analyzer, None, || {
                        Some(match request {
                            RustStdVariantRequest::ConstructorName(range) => {
                                RustStdVariantAnswer::ConstructorName(prover.variant(range.clone()))
                            }
                            RustStdVariantRequest::ReturnType(range) => {
                                RustStdVariantAnswer::ReturnType(prover.return_type(range.clone()))
                            }
                        })
                    }) {
                        std_types::RustProofAttempt::Complete(Some(result)) => result,
                        _ => answer(),
                    }
                })
                .collect(),
        )
    }
    fn rust_failure_identities(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Option<RustFailureIdentities> {
        Some(failure_handlers::rust_failure_handler_identities(
            workspace, file, syntax,
        ))
    }
    fn rust_failure_shapes(
        &self,
        file: &ProjectFile,
        identities: &RustFailureIdentities,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        callable: Range,
    ) -> Option<RustHandlerBranches> {
        let _ = file;
        Some(failure_handlers::rust_failure_handler_body_shapes(
            identities, syntax, callable,
        ))
    }
    fn prepare_macro_inventory(
        &self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Box<dyn PreparedMacroInventory>> {
        let _ = file;
        Some(Box::new(macro_binding_access::PreparedRustMacroInventory(
            macro_binding_access::MacroDefinitionInventory::build(
                syntax.tree(),
                syntax.source(),
                keep_going,
            )
            .ok()?,
        )))
    }

    fn reverse_dependency_cone(
        &self,
        targets: &[ProjectFile],
        candidates: &[ProjectFile],
    ) -> Option<Result<bool, String>> {
        Some(self.any_file_in_reverse_dependency_cone(targets, candidates))
    }

    fn external_selection_authorities(
        &self,
    ) -> Vec<&dyn brokk_bifrost_core::analyzer::external_selection::ExternalSelectionAuthority>
    {
        vec![&self.toolchain_observation]
    }
    delegate_inner_procedure_fact_methods!();

    fn dependency_file_locations(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Vec<(
            String,
            crate::analyzer::semantic_model::DependencyEvidenceLocation,
        )>,
    > {
        match &self.dependency_evidence_overlay {
            Ok(Some(publication)) => publication.locations(
                &brokk_bifrost_analysis::analyzer::workspace_authority::QueryEvidenceReadRecorder,
            ),
            Ok(None) => self.inner.dependency_file_locations(),
            Err(error) => Err(error.clone()),
        }
    }

    fn dependency_file_evidence(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        crate::analyzer::semantic_model::DependencyFileEvidence,
    > {
        if let Some(error) = self.inner.workspace_input_publication_error() {
            return Err(error);
        }
        match &self.dependency_evidence_overlay {
            Ok(Some(publication)) => publication.read(
                &brokk_bifrost_analysis::analyzer::workspace_authority::QueryEvidenceReadRecorder,
            ),
            Ok(None) => self.inner.dependency_file_evidence(),
            Err(error) => Err(error.clone()),
        }
    }

    forward_relational_definition_batch!();

    forward_file_identity_invalidation!();

    fn abstract_member_implementations(&self, code_unit: &CodeUnit) -> Option<Vec<CodeUnit>> {
        match self.rust_trait_member_implementations(code_unit) {
            Ok(value) => value,
            Err(error) => {
                self.record_hierarchy_error(error);
                None
            }
        }
    }

    brokk_bifrost_analysis::forward_query_read_ledger!();

    /// The hierarchy index still takes double-digit seconds to build on a large
    /// workspace; the Rust usage side no longer builds anything, so its warm is
    /// the fact catch-up, which finds nothing to do on a workspace analysis
    /// already persisted. The two run on separate threads because neither may
    /// wait on the other: on a 401k-file workspace the hierarchy build had not
    /// returned sixteen minutes in (#1757), and a usage query must not inherit
    /// that wait.
    ///
    /// The hierarchy half builds on the dedicated build pool (#1772), so this
    /// scope's own thread only parks on it: neither the warm nor a request
    /// that reaches the same memo spends a global-pool worker on the build's
    /// parallelism.
    fn warm_query_indexes(&self) {
        self.warm_usage_facts();
    }

    fn warm_query_indexes_to_completion(&self) {
        self.warm_usage_facts_to_completion();
    }

    fn query_indexes_warm(&self) -> bool {
        self.rust_usage_facts_warm()
    }

    fn update_with_listing_report(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> (
        Self,
        brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects,
    ) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            // A failed listing read counts as a change, so the delegate's
            // update meets the same read and records the error.
            // Carry also requires unchanged indexed bytes and complete, current configuration reads.
            if self.toolchain_observation.selectors_unchanged()
                && !self.inner.rust_listing_changed(listing).unwrap_or(true)
                && rust_indexed_sources_unchanged(self, changed_files)
                && !changed_files
                    .iter()
                    .any(|file| self.inner.selected_configuration_contains_input(file))
                && self.inner.configuration_external_inputs_unchanged()
                && self
                    .inner
                    .selected_workspace_snapshots()
                    .get("rust")
                    .is_some_and(|snapshot| {
                        // Same-revision carry needs current selected membership and
                        // configuration, including metadata outside the listing.
                        // On an unavailable proof, take the normal update path so
                        // acquisition reports the failure instead of reusing rows.
                        self.inner
                            .analyzer_store()
                            .workspace_inputs_match_project(
                                self.inner.project(),
                                snapshot,
                                Language::Rust,
                            )
                            .unwrap_or(false)
                    })
            {
                let mut next = self.clone();
                self.carry_pending_non_rs_changes(&mut next, changed_files);
                return (
                    next,
                    brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::no_changes(
                    ),
                );
            }

            let inner_changed_files = changed_files
                .iter()
                .filter(|file| {
                    file_language(file) == Language::Rust
                        || self.inner.is_analyzed(file)
                        || self.inner.is_configuration_input(file)
                })
                .cloned()
                .collect();
            let (inner, effects) = self
                .inner
                .update_with_listing_report(&inner_changed_files, listing);
            let mut updated = Self::from_inner(inner);
            self.carry_pending_non_rs_changes(&mut updated, changed_files);
            let previous_snapshots = self.inner.selected_workspace_snapshots();
            let next_snapshots = updated.inner.selected_workspace_snapshots();
            let previous_rust = previous_snapshots.get("rust");
            let next_rust = next_snapshots.get("rust");
            if previous_rust != next_rust {
                let mut state = updated.resolution_context.write().unwrap();
                state.verified = None;
                if matches!(
                    &effects,
                    brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::Paths(_)
                ) && previous_rust.is_some()
                    && state.cold_non_rs_probes_verified.as_ref() == previous_rust
                {
                    // The pending changed paths cover the delta since this proof.
                    state.cold_non_rs_probes_verified = next_rust.cloned();
                } else if !matches!(
                    &effects,
                    brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::Paths(_)
                ) {
                    state.cold_non_rs_probes_verified = None;
                }
            }
            updated.toolchain_observation = self
                .toolchain_observation
                .clone_for_project(updated.inner.shared_project());
            (updated, effects)
        })
    }

    fn update_all(&self) -> Self {
        self.update_all_with_progress(None)
    }

    fn semantic_diagnostics(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        diagnostics::collect_rust_semantic_diagnostics(self, file, source)
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_alias_provider(&self) -> Option<&dyn TypeAliasProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        Some(self)
    }

    fn member_family_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider>
    {
        Some(self)
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }

    /// Per-declaration taint, widened by the file-level verdict: every
    /// declaration in a `#[cfg(test)]`-only module is in a test region, even
    /// the plain helper functions that carry no attribute of their own (#1546).
    fn in_test_region(
        &self,
        code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
        Ok(self.inner.in_test_region(code_unit)? || self.file_is_test_only(code_unit.source())?)
    }

    /// Classify only when the selected Cargo routes prove the answer. A
    /// production route from a target root proves "not test-only" even while
    /// other units or files are unknown, as in a diff endpoint image that holds
    /// only the changed paths; "test-only" needs the complete routes.
    fn file_is_test_only(
        &self,
        file: &ProjectFile,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};

        // A request that reads source placements takes the verdict from the
        // same source walk, with the outcomes of the published routes below.
        if let Some(scope) = self.inner.source_file_test_scope(file) {
            use brokk_bifrost_analysis::analyzer::store::declaration_placements::SourceFileTestScope;
            return match scope? {
                // No target compiles an unmounted file, so nothing shows it is
                // test code.
                SourceFileTestScope::Production | SourceFileTestScope::Unmounted => Ok(false),
                SourceFileTestScope::TestOnly => Ok(true),
                SourceFileTestScope::Inactive => {
                    Err(QueryReadIncomplete::RouteEvidenceGap(Box::new(
                        RustRouteEvidenceGap::InactivePlacement(route_kinds::route_file(file)),
                    )))
                }
                SourceFileTestScope::Undecided => Err(QueryReadIncomplete::SemanticEvidenceGap(
                    route_kinds::uncertain_test_verdict_gap_text(file).into(),
                )),
                SourceFileTestScope::Unknown => Err(QueryReadIncomplete::SemanticEvidenceGap(
                    format!("incomplete Rust file routes for {file:?}")
                        .into_boxed_str()
                        .into(),
                )),
            };
        }

        if !self.inner.declaration_placement_ready_for_query() {
            return Err(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                    brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPlacementUnpublished,
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            });
        }

        let scope = AnalyzerQueryScope::new(self);
        let routes = self.file_routes(file, None);
        match routes {
            Ok(routes) if routes.file_has_production_witness(file) => Ok(false),
            // Compiled by no selected build: neither test code nor provably
            // production, so there is no verdict (#11639).
            Ok(routes) if routes.file_is_inactive(file) => {
                Err(QueryReadIncomplete::RouteEvidenceGap(Box::new(
                    RustRouteEvidenceGap::InactivePlacement(route_kinds::route_file(file)),
                )))
            }
            // A unit places the file only under an undecided `cfg`, or an
            // undecided `cfg` route may make it production: "not test-only"
            // would claim production and "test-only" would ignore the route.
            Ok(routes) if routes.file_test_verdict_uncertain(file) => {
                Err(QueryReadIncomplete::SemanticEvidenceGap(
                    route_kinds::uncertain_test_verdict_gap_text(file).into(),
                ))
            }
            Ok(routes) if routes.is_complete() => {
                scope.read_completion()?;
                Ok(routes.file_is_test_only(file))
            }
            Ok(_) => Err(QueryReadIncomplete::SemanticEvidenceGap(
                format!("incomplete Rust file routes for {file:?}")
                    .into_boxed_str()
                    .into(),
            )),
            Err(RustCargoRouteError::Unavailable) => {
                scope.read_completion()?;
                Err(QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Rust file routes unavailable for {file:?}").into(),
                ))
            }
            Err(RustCargoRouteError::Cancelled) => Err(QueryReadIncomplete::Cancelled),
        }
    }

    fn find_structural_clone_smells(
        &self,
        file: &ProjectFile,
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        self.find_structural_clone_smells_for_files(std::slice::from_ref(file), weights)
    }

    fn find_structural_clone_smells_for_files(
        &self,
        files: &[ProjectFile],
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        detect_language_structural_clone_smells(self, files, weights, Language::Rust, |code_unit| {
            build_rust_clone_candidate_data(self, code_unit, weights)
        })
    }

    fn find_test_assertion_smells(
        &self,
        file: &ProjectFile,
        weights: TestAssertionWeights,
    ) -> Vec<TestAssertionSmell> {
        brokk_bifrost_analysis::analyzer::test_assertion_smells_for_file(
            self,
            file,
            Language::Rust,
            |source| detect_rust_test_assertion_smells(file, source, &weights),
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks for RustAnalyzer {
    brokk_bifrost_analysis::forward_tree_sitter_wrapper!(AnalyzerTestHooks {
        analyzed_listing_cold_derivation_count_for_test,
        definition_candidate_row_read_count_for_test,
        definition_candidates_query_count_for_test,
        definition_prefetch_batch_count_for_test,
        full_declaration_scan_count_for_test,
        relational_definition_batch_call_count_for_test,
        reset_analyzed_listing_cold_derivation_count_for_test,
        reset_candidate_hydration_count_for_test,
        reset_definition_candidate_row_read_count_for_test,
        reset_definition_candidates_query_count_for_test,
        reset_definition_prefetch_batch_count_for_test,
        reset_full_declaration_scan_count_for_test,
        reset_relational_definition_batch_call_count_for_test,
        reset_search_candidate_hydration_count_for_test,
        search_candidate_hydration_count_for_test,
    });

    fn full_candidate_hydration_count_for_test(&self) -> usize {
        self.inner.full_hydration_count_for_test()
    }

    fn bulk_candidate_hydration_count_for_test(&self) -> usize {
        self.inner.bulk_hydration_count_for_test()
    }
}

static RUST_USAGE_STRATEGY: RustNativeUsageStrategy = RustNativeUsageStrategy;

#[doc(hidden)]
pub struct RustSupport;

/// Expand `Path::new` to `std::path::Path::new` when the file's `use`
/// declarations bind `Path` (#2596, the Rust analog of Java's #2364).
///
/// The expansion reads the parser-derived import binders the store already
/// holds: a binder's `local_name` is the name written at the call site
/// (`alias ?? identifier`), and its structured segments are the path it binds
/// to. Nothing here parses source text or reconstructs a path from the raw
/// `use` snippet.
///
/// The binder has to be a proof, not a spelling. Its leading segment must name
/// no workspace declaration in the scope that holds the `use`, which is the
/// question the Rust resolver answers for a written-out scoped path (see
/// [`rust_import_binder_external_callee`]). A workspace `std` module therefore
/// leaves the call it shadows unresolved instead of letting the binder's text
/// borrow a sysroot summary (#3484). The check needs the parsed file and the
/// exact source snapshot the call site was classified against; without them no
/// binder expands.
///
/// A multi-segment callee binds through its leading segment. In
/// `net::TcpStream::connect` with `use std::net as net;`, the binder `net` names
/// the target path `std::net`, and the middle written segments (`TcpStream`)
/// append after it, so the owner is `std::net::TcpStream` (#3491). A
/// single-segment import (`use foo;`, `extern crate foo;`) adds no qualification
/// and is skipped. Every other binder of that local name
/// has to prove this one identity: a binder that proves a different owner
/// answers nothing rather than picking one, and so does a binder that proves
/// nothing at all, whether because a workspace declaration or boundary owns the
/// path or because it is one of two mutually exclusive `#[cfg]` alternatives
/// (see `a_rust_cfg_disjoint_owner_binding_proves_no_external_identity`).
/// Nothing is published from an owner name the file itself leaves open.
///
/// A binder is read where its `use` declaration is in scope, not wherever the
/// file happens to spell the name: see
/// [`rust_import_binder_visible_at_byte`].
fn expand_rust_imported_external_callee(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    _callee_text: &str,
    site: Option<&ExternalCalleeSite<'_>>,
) -> Option<ImportedExternalCallee> {
    let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
    let factory = native_points::RustDefinitionOperationFactory::new(analyzer, &cancellation)?;
    let mut operation = match factory.open(&cancellation).ok()? {
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Ready(operation) => operation,
        _ => return None,
    };
    expand_rust_imported_external_callee_with_operation(
        analyzer,
        file,
        _callee_text,
        site,
        &factory,
        &mut *operation,
    )
}

pub(crate) fn expand_rust_imported_external_callee_with_operation<
    'analyzer,
    'factory,
    'selection,
>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    _callee_text: &str,
    site: Option<&ExternalCalleeSite<'_>>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
) -> Option<ImportedExternalCallee> {
    expand_rust_imported_external_callee_attempt_with_operation(
        analyzer,
        file,
        _callee_text,
        site,
        operation_factory,
        operation,
    )
    .into_value()
}

pub(crate) fn expand_rust_imported_external_callee_binder_only_proof_recording_with_operation<
    'analyzer,
    'factory,
    'selection,
>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    _callee_text: &str,
    site: Option<&ExternalCalleeSite<'_>>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
    evaluated: Option<
        &mut Vec<(
            ProjectFile,
            brokk_bifrost_core::analyzer::structural::facts::Span,
        )>,
    >,
) -> Option<RustExactProof> {
    expand_rust_imported_external_callee_attempt_inner(
        analyzer,
        file,
        site,
        operation_factory,
        operation,
        false,
        evaluated,
    )
    .into_value()
}

pub(crate) fn expand_rust_imported_external_callee_attempt_with_operation<
    'analyzer,
    'factory,
    'selection,
>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    _callee_text: &str,
    site: Option<&ExternalCalleeSite<'_>>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
) -> std_types::RustProofAttempt<ImportedExternalCallee> {
    expand_rust_imported_external_callee_attempt_inner(
        analyzer,
        file,
        site,
        operation_factory,
        operation,
        true,
        None,
    )
    .map(RustExactProof::into_imported_external_callee)
}

fn expand_rust_imported_external_callee_attempt_inner<'analyzer, 'factory, 'selection>(
    analyzer: &'analyzer dyn IAnalyzer,
    file: &ProjectFile,
    site: Option<&ExternalCalleeSite<'_>>,
    operation_factory: &'factory native_points::RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'selection>,
    try_exact_type_call: bool,
    mut evaluated: Option<
        &mut Vec<(
            ProjectFile,
            brokk_bifrost_core::analyzer::structural::facts::Span,
        )>,
    >,
) -> std_types::RustProofAttempt<RustExactProof> {
    let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
    std_types::completed_proof(analyzer, Some(&cancellation), || {
        let site = site?;
        let callee = external_calls::call_path(site.tree, site.callee_start_byte)?;
        // The definition resolver owns receiver-call proofs.
        if callee.kind() == "field_expression" {
            return None;
        }
        let call_site = ResolvedReferenceSite {
            path: String::new(),
            text: String::new(),
            range: Range {
                start_byte: callee.start_byte(),
                end_byte: callee.end_byte(),
                start_line: callee.start_position().row + 1,
                end_line: callee.end_position().row + 1,
            },
            focus_start_byte: callee.start_byte(),
            focus_end_byte: callee.end_byte(),
        };
        if let Some(segments) = brokk_bifrost_rust::graph_support::rust_path_segments(callee)
            && let Some(head_node) = segments.first()
            && !brokk_bifrost_rust::graph_support::rust_path_is_leading_absolute(*head_node)
        {
            let head = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                brokk_bifrost_rust::declarations::rust_node_text(*head_node, site.source),
            );
            if !matches!(head, "crate" | "self" | "super")
                && brokk_bifrost_rust::lexical_scope::enclosing_block_use_may_bind(
                    callee,
                    site.source,
                    head,
                )
            {
                // Selected binders are module-level only, so any visible block-scoped
                // named binding of the head or glob refuses the proof.
                // Block-local cfg activity and closed-absence of block globs are
                // tracked in #19982. Record binders before the fallback can re-prove them.
                if let Some(evaluated) = evaluated.as_deref_mut() {
                    let imports =
                        std_types::selected_import_infos(analyzer, operation, file, &cancellation)?;
                    for import in &imports {
                        if rust_import_binding_name(import)
                            .named()
                            .is_some_and(|name| {
                                brokk_bifrost_rust::imports::rust_binding_name_matches(name, head)
                            })
                            && import.path.as_ref().is_some_and(|path| {
                                rust_import_binder_visible_at_byte(
                                    path,
                                    site.callee_start_byte,
                                    site.tree,
                                )
                            })
                            && let Some(span) = import.binder_span
                        {
                            evaluated.push((file.clone(), span));
                        }
                    }
                }
                return None;
            }
        }
        if try_exact_type_call
            && let Some(pair) = external_calls::exact_rust_external_type_call_with_operation(
                analyzer,
                file,
                site.source,
                site.tree,
                &call_site,
                operation_factory,
                &mut *operation,
                Some(&cancellation),
            )
        {
            // The type-call route selects its member through the activated
            // overlay, as the direct-path route labels it.
            return Some(RustExactProof::new(pair, RustExternalBasis::ModelDeclared));
        }
        let mut expanded: Option<RustExactProof> = None;
        if let Some(segments) = brokk_bifrost_rust::graph_support::rust_path_segments(callee) {
            // The leading written segment names the binder. A single-segment callee
            // is its own binder (`use foo::bar; bar()`).
            let (written_member, written_owner) = segments.split_last()?;
            let binding_node = written_owner.first().unwrap_or(written_member);
            let binding =
                brokk_bifrost_rust::declarations::rust_node_text(*binding_node, site.source);
            let written_member =
                brokk_bifrost_rust::declarations::rust_node_text(*written_member, site.source);
            // A leading `::` does not read the lexical binders around the call.
            // In edition 2018 and later its head is an extern-prelude crate, and
            // in edition 2015 it is a crate-root name: only an active top-level
            // `use` of the crate root file can bind it, wherever the call is
            // written, and the selected absolute root says whether one does.
            let crate_root_only =
                brokk_bifrost_rust::graph_support::rust_path_is_leading_absolute(*binding_node);
            let scope = AnalyzerQueryScope::new(analyzer);
            // The file that declares the candidate binders, with its syntax: the
            // calling file, except that a crate-root import is read from the root.
            let root_file;
            let root_syntax;
            let (import_file, import_source, import_tree) = if crate_root_only {
                root_file = external_calls::crate_root_import_file(
                    analyzer,
                    operation,
                    file,
                    binding,
                    if written_owner.is_empty() {
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Value
                    } else {
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type
                    },
                    Some(&cancellation),
                )?;
                if root_file == *file {
                    (file, site.source, site.tree)
                } else {
                    root_syntax =
                        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                            RustAnalyzer,
                        >(analyzer)?
                        .prepared_syntax(scope.token(), &root_file);
                    let Some(prepared) = root_syntax.as_ref() else {
                        std_types::unavailable_proof_input(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CrateRootSyntaxUnavailable);
                        return None;
                    };
                    (&root_file, prepared.source(), prepared.tree())
                }
            } else {
                (file, site.source, site.tree)
            };
            if analyzer.import_analysis_provider_for_file(file).is_some() {
                let parameter_count =
                    external_calls::rust_call_written_arity(site.tree, site.callee_start_byte)?;
                let imports = std_types::selected_import_infos(
                    analyzer,
                    operation,
                    import_file,
                    &cancellation,
                )?;
                for import in &imports {
                    let binding_name = rust_import_binding_name(import);
                    if binding_name.is_glob()
                        || !binding_name.named().is_some_and(|name| {
                            brokk_bifrost_rust::imports::rust_binding_name_matches(name, binding)
                        })
                    {
                        continue;
                    }
                    // Only an owner path can carry the qualification; a `use foo;`
                    // binder has nothing to expand, exactly as before.
                    let path = match import.path.as_ref() {
                        Some(path) if path.segments.len() >= 2 => path,
                        _ => continue,
                    };
                    // The shared scope check excludes sibling and nested modules,
                    // while retaining imports through nested blocks and function items.
                    // A crate-root binder must be top level, so it records no container;
                    // its bytes belong to another file than the call's.
                    let in_scope = if crate_root_only {
                        path.lexical_scopes.is_empty()
                    } else {
                        rust_import_binder_visible_at_byte(path, site.callee_start_byte, site.tree)
                    };
                    if !in_scope {
                        continue;
                    }
                    if let Some(span) = import.binder_span
                        && let Some(evaluated) = evaluated.as_deref_mut()
                    {
                        evaluated.push((import_file.clone(), span));
                    }
                    // A single-segment callee takes the member from the binder's own
                    // path. A longer callee appends its middle segments after the
                    // binder's target: `net::TcpStream::connect` with `net` bound to
                    // `std::net` owns `std::net::TcpStream`.
                    let (owner_components, member): (Vec<String>, &str) =
                        if written_owner.is_empty() {
                            let (member, owner_components) = path.segments.split_last()?;
                            (owner_components.to_vec(), member.as_str())
                        } else {
                            let appended = written_owner.iter().skip(1).map(|node| {
                                brokk_bifrost_rust::declarations::rust_node_text(*node, site.source)
                                    .to_owned()
                            });
                            (
                                path.segments.iter().cloned().chain(appended).collect(),
                                written_member,
                            )
                        };
                    // A binder that names the local owner but proves no external identity
                    // is evidence against the expansion, so it ends the whole answer
                    // rather than extending the loop.
                    let proof = rust_import_binder_external_callee(
                        analyzer,
                        scope.token(),
                        import_file,
                        import_source,
                        import_tree,
                        parameter_count,
                        import,
                        &imports,
                        member,
                        &owner_components,
                        operation_factory,
                        &mut *operation,
                        Some(&cancellation),
                    )?;
                    match &expanded {
                        Some(existing) if *existing == proof => {}
                        Some(_) => return None,
                        None => expanded = Some(proof),
                    }
                }
            }
        }
        // The binder selected one callable in the activated model, so the call
        // carries that callable's exact proof and owner/member identity into the
        // common dispatch path rather than a spelling a later stage has to
        // re-interpret (#3484).
        expanded
    })
}

/// A `use` binds within its recorded lexical containers and its own module.
/// Nested blocks and function items inherit it; nested modules do not (#12163).
/// Crate-root `extern crate` declarations also populate the extern prelude.
fn rust_import_binder_visible_at_byte(
    path: &StructuredImportPath,
    call_start_byte: usize,
    tree: &tree_sitter::Tree,
) -> bool {
    if !path
        .lexical_scopes
        .iter()
        .all(|scope| scope.start_byte <= call_start_byte && call_start_byte < scope.end_byte)
    {
        return false;
    }
    if path.kind == Some(StructuredImportPathKind::ExternCrate) && path.lexical_scopes.is_empty() {
        return true;
    }
    let enclosing_module = |byte| {
        let mut node = tree.root_node().named_descendant_for_byte_range(byte, byte);
        while let Some(current) = node {
            if current.kind() == "mod_item" {
                return Some(current.id());
            }
            node = current.parent();
        }
        None
    };
    enclosing_module(path.declaration_start_byte) == enclosing_module(call_start_byte)
}

fn open_declared_rust_route_recipe(
    analyzer: &dyn IAnalyzer,
    snapshots: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
    use_inventory: &mut dyn FnMut(
        &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
    ),
) -> Result<(), brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause> {
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedMountInventoryOpenOutcome;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
    let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(
        analyzer,
    )
    .ok_or(UnavailableCause::ValidationFailed)?;
    // Unframed replay cannot substitute Main for live source or publish
    // overlay content just to verify a receipt.
    if rust.inner.selected_membership_needs_live_source() {
        return Err(UnavailableCause::ValidationFailed);
    }
    #[cfg(test)]
    tests::observe_declared_route_recipe_open();
    let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
    match rust.open_selected_rust_inventory_for_snapshots(snapshots, &cancellation) {
        Ok(SelectedMountInventoryOpenOutcome::Ready(inventory)) => {
            use_inventory(&*inventory);
            Ok(())
        }
        Ok(SelectedMountInventoryOpenOutcome::Cancelled) => Err(UnavailableCause::Cancelled),
        Ok(SelectedMountInventoryOpenOutcome::Unavailable(reason)) => {
            Err(UnavailableCause::Failed(format!("{reason:?}").into()))
        }
        Ok(SelectedMountInventoryOpenOutcome::Stale(reason)) => {
            Err(UnavailableCause::Failed(format!("{reason:?}").into()))
        }
        Err(error) => Err(rust.store_failure(error)),
    }
}

struct DropMacroProofRequest<'a, 'request, 'budget> {
    token: crate::analyzer::QueryToken<'a>,
    cancellation: &'a brokk_bifrost_core::cancellation::CancellationToken,
    request: &'a std::cell::RefCell<&'request mut crate::analyzer::semantic::SemanticRequest<'budget>>,
    resolver: std::cell::RefCell<&'a mut dyn brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionMacroResolver>,
}

impl DropMacroProofRequest<'_, '_, '_> {
    fn with_proof<T>(
        &self,
        consume: impl FnOnce(
            &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionProofContext<
                '_,
            >,
        ) -> T,
    ) -> T {
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionProofContext;
        let mut request = self.request.borrow_mut();
        let mut resolver = self.resolver.borrow_mut();
        let proof = CallConversionProofContext::new(
            self.token,
            self.cancellation,
            request.budget,
            &mut **resolver,
        );
        consume(&proof)
    }
}

impl brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionProofRequest
    for DropMacroProofRequest<'_, '_, '_>
{
    fn proof_work(&self) -> crate::analyzer::semantic::SemanticWork {
        self.request.borrow().budget.used()
    }
    fn replay_proof_work(&self, work: crate::analyzer::semantic::SemanticWork) {
        self.with_proof(|proof| proof.replay_proof_work(work));
    }
    fn token(&self) -> crate::analyzer::QueryToken<'_> {
        self.token
    }
    fn cancellation(&self) -> &brokk_bifrost_core::cancellation::CancellationToken {
        self.cancellation
    }
    fn record_dispatch_work(
        &self,
        work: brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationWork,
    ) {
        self.with_proof(|proof| proof.record_dispatch_work(work));
    }
    fn standard_macro_identity(
        &self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
    ) -> Option<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity> {
        self.with_proof(|proof| proof.standard_macro_identity(file, syntax))
    }
}

fn with_drop_inventory<T>(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    native: Option<
        brokk_bifrost_analysis::analyzer::usages::call_conversion::NativeMacroProofSession<'_>,
    >,
    proof: impl FnOnce(
        &dyn Fn(&CodeUnit, &str, std::ops::Range<usize>) -> bool,
        Option<
            &dyn brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionProofRequest,
        >,
    ) -> T,
) -> T {
    let cancellation = request.cancellation;
    let request = std::cell::RefCell::new(request);
    let native = native.map(|native| DropMacroProofRequest {
        token: native.token,
        cancellation,
        request: &request,
        resolver: std::cell::RefCell::new(native.resolver),
    });
    let inventory = |unit: &CodeUnit, source: &str, range: std::ops::Range<usize>| {
        let blob = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
            .expect("source blob hashing succeeds");
        let answer = semantic::rust_drop_inventory_proof(
            workspace,
            unit,
            &blob,
            range,
            &mut request.borrow_mut(),
        );
        drop_inventory_answer_is_absent(workspace, answer, &request.borrow())
    };
    proof(&inventory, native.as_ref().map(|native| native as &dyn brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionProofRequest))
}

fn drop_inventory_answer_is_absent(
    _workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    answer: Result<
        semantic::RustDropInventoryProof,
        crate::analyzer::semantic::SemanticProviderError,
    >,
    request: &crate::analyzer::semantic::SemanticRequest<'_>,
) -> bool {
    use brokk_bifrost_analysis::analyzer::store::rust_drop_inventory::RustDropInventory;
    use semantic::RustDropInventoryProof;
    match answer {
        Ok(RustDropInventoryProof::Answer(RustDropInventory::Absent { .. })) => true,
        Ok(RustDropInventoryProof::Answer(_)) => {
            std_types::incomplete_proof("drop_inventory_not_absent");
            false
        }
        Ok(RustDropInventoryProof::Stopped(cause)) => {
            std_types::operational_proof_stop(brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::DropInventoryUnavailable, cause));
            false
        }
        Err(_) => {
            let cause = if request.cancellation.is_cancelled() {
                crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled
            } else {
                crate::analyzer::read_ledger::DerivationExecutionCause::Provider
            };
            std_types::operational_proof_stop(brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::DropInventoryFailed, cause));
            false
        }
    }
}

impl brokk_bifrost_analysis::analyzer::languages::SelectedSourceMembershipSupport for RustSupport {
    fn replay(
        &self,
        analyzer: &dyn IAnalyzer,
        rel_path: &str,
    ) -> Option<brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        let rust = resolve_analyzer::<RustAnalyzer>(analyzer)?;
        match rust.selected_source_membership_answer(rel_path) {
            Ok(answer) => Some(answer),
            Err(cause) => {
                rust.record_query_incomplete(match cause {
                    UnavailableCause::Cancelled => QueryReadIncomplete::Cancelled,
                    cause => QueryReadIncomplete::SemanticEvidenceUnavailable(
                        format!("selected source membership unavailable: {cause:?}").into(),
                    ),
                });
                None
            }
        }
    }
}

#[cfg(test)]
type TestExecutableFileBaseResult = Result<
    brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
        Option<brokk_bifrost_analysis::analyzer::semantic::service::OwnershipFileBuild>,
    >,
    brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
>;

#[cfg(test)]
type TestExecutableInterpretResult = Result<
    brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
        Option<brokk_bifrost_analysis::analyzer::semantic::service::ExecutableProcedureBuild>,
    >,
    brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
>;

#[cfg(test)]
type TestExecutableFileBaseFn = fn(
    &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
) -> TestExecutableFileBaseResult;

#[cfg(test)]
type TestExecutableInterpretFn = fn(
    &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    &brokk_bifrost_analysis::analyzer::semantic::service::OwnershipFileBase,
    &mut brokk_bifrost_analysis::analyzer::semantic::service::ExecutableRuleContext<'_>,
    &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
) -> TestExecutableInterpretResult;

#[cfg(test)]
pub(crate) struct TestExecutableHook {
    pub(crate) may_refine: fn(&brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle) -> bool,
    pub(crate) file_base: TestExecutableFileBaseFn,
    pub(crate) interpret: TestExecutableInterpretFn,
}

#[cfg(test)]
thread_local! {
    static TEST_EXECUTABLE_HOOK: std::cell::RefCell<Option<TestExecutableHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_executable_hook<R>(hook: TestExecutableHook, run: impl FnOnce() -> R) -> R {
    struct Guard(Option<TestExecutableHook>);
    impl Drop for Guard {
        fn drop(&mut self) {
            TEST_EXECUTABLE_HOOK.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let previous = TEST_EXECUTABLE_HOOK.with(|slot| slot.borrow_mut().replace(hook));
    let _guard = Guard(previous);
    run()
}

struct PreparedResultUse(RustCallResultUseIndex);

impl brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse
    for PreparedResultUse
{
    fn at_span(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<
        &brokk_bifrost_analysis::analyzer::CallResultUseSite,
        brokk_bifrost_analysis::analyzer::CallResultUseOpenReason,
    > {
        self.0.at_span(start_byte, end_byte)
    }
}

use brokk_bifrost_analysis::analyzer::languages::GeneratedFunctionResolution;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol as RustModelSymbol;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay as RustModelOverlay;

impl LanguageSupport for RustSupport {
    // Rust declaration identity and test classification depend on the crate's
    // module tree (#[path], mod, include!, and Cargo targets). A per-file
    // projection cannot establish that context (#19098).
    //
    // #[path] targets outside is_rust_listing_path stay unproven without links too (SelectedRustRoutePathFacts::deny_candidate).
    fn directory_link_entry_requires_coverage(&self, file: &ProjectFile) -> bool {
        self.default_reads_directory_link_entry(file)
    }

    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &["arguments", "array_expression", "tuple_expression"]
    }

    fn identity_keeps_child_wrapper(&self, node: tree_sitter::Node<'_>) -> Option<bool> {
        if node.kind() != "call_expression" {
            return Some(false);
        }
        Some(
            wrapper_content(
                node.child_by_field_name("function"),
                self.identity_transparent_wrapper_kinds(),
            )?
            .is_some_and(|content| content.kind() == "field_expression"),
        )
    }

    fn identity_literal_text_kinds(&self) -> &'static [&'static str] {
        &["raw_string_literal"]
    }

    fn identity_token_gap_kinds(&self) -> &'static [&'static str] {
        &["token_repetition", "token_repetition_pattern"]
    }

    fn lock_acquire_returns_guard(&self, owner_fqn: &str, member: &str) -> bool {
        lock_syntax::lock_acquire_returns_guard(owner_fqn, member)
    }

    fn lock_acquire_may_fail(&self, owner_fqn: &str, member: &str) -> bool {
        lock_syntax::lock_acquire_returns_guard(owner_fqn, member)
            && matches!(member, "try_lock" | "try_read" | "try_write")
    }

    fn call_result_is_receiver_payload(
        &self,
        owner_fqn: &str,
        member: &str,
        first_argument_recovers_poison: bool,
    ) -> brokk_bifrost_analysis::analyzer::languages::ReceiverPayloadHop {
        lock_syntax::call_result_is_receiver_payload(
            owner_fqn,
            member,
            first_argument_recovers_poison,
        )
    }

    fn lock_syntax_facts(
        &self,
        source: &str,
        charge: &mut dyn FnMut(usize) -> bool,
    ) -> brokk_bifrost_analysis::analyzer::languages::LockSyntaxFacts {
        lock_syntax::lock_syntax_facts(source, charge)
    }
    fn is_generated_function(&self, symbol: &RustModelSymbol) -> bool {
        generated_model::is_generated_function(symbol)
    }

    fn model_navigation_candidate_is_exact(
        &self,
        analyzer: &dyn IAnalyzer,
        overlay: &RustModelOverlay,
        symbol: &RustModelSymbol,
    ) -> bool {
        let Some(owner_id) = symbol.owner_id.as_deref() else {
            return true;
        };
        if !brokk_bifrost_analysis::analyzer::semantic_model::overlay::member_is_callable(symbol)
            || generated_model::is_generated_function(symbol)
        {
            return true;
        }
        let Some(active) = analyzer.active_semantic_models() else {
            return false;
        };
        let mut rows = active.all_member_records_with_id(&symbol.id);
        if rows.open_for_language("rust").is_some() {
            return false;
        }
        let Some(fact) = rows
            .rows
            .find(|row| row.shard.manifest.semantic_sha256 == symbol.provenance.pack_digest)
            .map(|row| row.into_record())
        else {
            return false;
        };
        if fact.implemented_trait.is_none() {
            return true;
        }
        let reference = crate::analyzer::semantic_model::ModelSymbolRef {
            symbol_id: owner_id.to_owned(),
            provider: crate::analyzer::semantic_model::ModelProvider::from(&symbol.provenance),
        };
        let cancellation =
            brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation()
                .unwrap_or_default();
        let Ok(crate::analyzer::semantic_model::overlay::ModelRefMapping::Mapped(reference)) =
            overlay.model_canonical_ref(
                &reference,
                &active.model_provider_selection(),
                &cancellation,
            )
        else {
            return false;
        };
        let owners = overlay.symbols_with_id_in_family(&reference.symbol_id, "rust");
        let Some(owner) = owners.records.iter().find(|owner| {
            crate::analyzer::semantic_model::ModelProvider::from(&owner.provenance)
                == reference.provider
                && !owner.provenance.ambiguous
        }) else {
            return false;
        };
        let Some(declaration) =
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
                &active, owner,
            )
        else {
            return false;
        };
        matches!(
            trait_applicability::trait_member_applicability(
                owner,
                &declaration,
                &crate::analyzer::semantic_model::TypeRef::Unknown,
                Some(&fact)
            ),
            trait_applicability::InherentMemberApplicability::Applicable
        )
    }

    /// A name-only target is a qualified name the typed resolver could not
    /// select, so it has no evidence about its member. Only an owner with no
    /// impl self type to join can apply from its name: a module-owned free
    /// function, or a trait's own declaration called with a receiver, which
    /// the downstream `covers_overrides` gate then governs. A receiverless
    /// trait target has no override claim to gate it. Type and alias owners
    /// stay Unknown; `Applies` for them comes only from a typed exact
    /// selection (`new_for_resolver_owned_call`).
    fn model_name_only_target_applicability(
        &self,
        _analyzer: &dyn IAnalyzer,
        overlay: &RustModelOverlay,
        target: &brokk_bifrost_analysis::analyzer::semantic::UnmaterializedExternalTarget,
    ) -> brokk_bifrost_resolution::active_models::RustExternalMemberApplicability {
        use crate::analyzer::semantic_model::SemanticModelSymbolKind;
        use brokk_bifrost_resolution::active_models::RustExternalMemberApplicability::{
            Applies, Unknown,
        };
        match crate_identity::RustOverlayCrates::new(Some(overlay))
            .referenceable_owner(target.owner_fqn())
        {
            Some(owner) if owner.kind == SemanticModelSymbolKind::Module => Applies,
            Some(owner)
                if owner.kind == SemanticModelSymbolKind::Trait && target.has_receiver() =>
            {
                Applies
            }
            _ => Unknown,
        }
    }

    fn resolve_generated_functions(
        &self,
        analyzer: &dyn IAnalyzer,
        overlay: &RustModelOverlay,
        file: &ProjectFile,
        reference: &ResolvedReferenceSite,
    ) -> GeneratedFunctionResolution {
        generated_model::resolve_generated_functions(analyzer, overlay, file, reference)
    }

    fn attach_navigation_claim(
        &self,
        outcome: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome,
    ) {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            ClaimSubjectRole, UnindexedClaim, UnindexedClaimKind,
        };
        use brokk_bifrost_resolution::resolution::model::{
            ResolutionCompletion, ResolutionIncompleteReason, RustOpenBoundaryKind,
            RustOpenBoundaryProvenance,
        };

        // The `rust_prelude_item` diagnostic is also published for a name that
        // a nearer binding shadows (#22607). The boundary's own provenance is
        // absent there, so it alone proves that the name reaches the prelude.
        let reaches_prelude = outcome
            .incomplete_evidence
            .as_ref()
            .is_some_and(|evidence| {
                matches!(&evidence.completion, ResolutionCompletion::Incomplete(reasons)
                if !reasons.is_empty() && reasons.iter().all(|reason| matches!(
                    reason,
                    ResolutionIncompleteReason::OpenBoundary {
                        provenance: Some(RustOpenBoundaryProvenance {
                            kind: RustOpenBoundaryKind::StdPrelude,
                            ..
                        }),
                        ..
                    }
                )))
            });
        if !reaches_prelude {
            return;
        }
        // `core` declares every prelude value and the selected prelude crate
        // re-exports it, so a pack may publish either name.
        let Some((prelude_crate, name)) = std_types::prelude_item_identity_of(outcome, "value")
        else {
            return;
        };
        let subjects: Vec<_> = std::iter::once("core")
            .chain((prelude_crate != "core").then_some(prelude_crate.as_str()))
            .filter_map(|krate| {
                let owner = brokk_bifrost_rust::prelude::rust_prelude_value_owner(krate, &name)?;
                Some(format!("{owner}.{name}"))
            })
            .collect();
        if subjects.is_empty() {
            return;
        }
        outcome
            .diagnostics
            .iter_mut()
            .find(|diagnostic| diagnostic.kind == "rust_prelude_item")
            .expect("prelude evidence comes from its diagnostic")
            .claim = Some(UnindexedClaim {
            kind: UnindexedClaimKind::ResolvedExternal,
            subjects,
            role: ClaimSubjectRole::Any,
        });
    }

    fn overlay_referenceable_symbol(
        &self,
        overlay: Option<&RustModelOverlay>,
        qualified_name: &str,
    ) -> Option<Arc<RustModelSymbol>> {
        crate_identity::RustOverlayCrates::new(overlay).referenceable_symbol(qualified_name)
    }

    fn overlay_referenceable_symbol_for_segments(
        &self,
        overlay: Option<&RustModelOverlay>,
        segments: &[String],
    ) -> Option<Arc<RustModelSymbol>> {
        let pack_name =
            crate::analyzer::rust::crate_identity::RustOverlayCrates::pack_name(segments);
        crate::analyzer::rust::crate_identity::RustOverlayCrates::new(overlay)
            .referenceable_symbol(&pack_name)
    }

    fn prepare_call_result_use(
        &self,
        root: tree_sitter::Node<'_>,
        source: &str,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse>>
    {
        Some(Box::new(PreparedResultUse(RustCallResultUseIndex::new(
            root, source,
        ))))
    }

    fn returns_field_owner(
        &self,
        source: &str,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
        field: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
    ) -> bool {
        semantic::returns_field_owner(source, procedure, field).unwrap_or(false)
    }

    fn selected_source_membership_support(
        &self,
    ) -> Option<&dyn brokk_bifrost_analysis::analyzer::languages::SelectedSourceMembershipSupport>
    {
        Some(self)
    }

    fn model_callable_family_group(
        &self,
        member: &brokk_bifrost_analysis::analyzer::semantic_model::MemberFact,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCallableGroup {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            SemanticModelCallableGroup, TypeRef,
        };
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
        // Instantiations such as From<&str> and From<char> implement the same
        // trait declaration, even when an argument is unknown. Keep them in
        // one group so ambiguous implementations can agree on a result type
        // (#11952). Applicability and certification read the original facts.
        let declaration = match &member.implemented_trait {
            None => return SemanticModelCallableGroup::Owner,
            Some(TypeRef::Named { name, .. }) => TypeRef::named(name.clone()),
            Some(TypeRef::Declared { id, .. }) => TypeRef::Declared {
                id: id.clone(),
                arguments: Vec::new(),
                nullable: false,
            },
            Some(_) => return SemanticModelCallableGroup::UnknownTrait,
        };
        let mut hasher = CanonicalHasher::new(b"bifrost.rust.model-trait-group.v1");
        let encoded =
            serde_json::to_vec(&declaration).expect("model trait references are JSON serializable");
        hasher.field("trait", &encoded);
        SemanticModelCallableGroup::Trait(hasher.finish())
    }

    fn model_callable_locator_group(
        &self,
        owner: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
        matched: &[std::sync::Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
        >],
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCallableGroup> {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            SemanticModelCallableGroup, SemanticModelSymbolKind,
        };
        // A type-qualified declaration name denotes its inherent item when
        // present. Whether an actual call selects it still requires caller
        // scope and applicability in modeled_members.
        (matches!(
            owner.kind,
            SemanticModelSymbolKind::Class
                | SemanticModelSymbolKind::Struct
                | SemanticModelSymbolKind::Union
                | SemanticModelSymbolKind::Enum
                | SemanticModelSymbolKind::TypeAlias
        ) && matched
            .iter()
            .any(|record| record.callable_group == SemanticModelCallableGroup::Owner))
        .then_some(SemanticModelCallableGroup::Owner)
    }

    fn locals_are_definitely_assigned(&self) -> bool {
        true
    }

    fn is_listing_path(&self, path: &Path) -> bool {
        brokk_bifrost_rust::cargo_routes::is_rust_listing_path(path)
    }
    fn resolve_workspace_dependencies(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        config: &brokk_bifrost_analysis::analyzer::AnalyzerConfig,
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome {
        use brokk_bifrost_analysis::analyzer::dependency_support::{
            refuse_external_discovery_reads, report_external_discovery_read,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;
        use brokk_bifrost_analysis::analyzer::workspace_authority::QueryEvidenceReadRecorder;
        use brokk_bifrost_rust::cargo_config::RustCargoConfiguration;
        use dependency_discovery as dep;
        use dependency_discovery::SelectedRustActivationBarriers as Barriers;

        let support =
            brokk_bifrost_analysis::analyzer::store::store_language_support(Language::Rust)
                .filter(|support| support.captures_unavailable_configuration_inputs());
        let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer());
        let cancelled = || {
            refuse_external_discovery_reads();
            let mut outcome = DependencyDiscoveryOutcome::complete(Vec::new());
            outcome.complete = false;
            outcome.cancelled = true;
            outcome
        };
        // Both paths use the same overlay receipt and selected-configuration handling.
        let resolve_recorded = |rust: &RustAnalyzer,
                                snapshots: Option<
            std::sync::Arc<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>,
        >| {
            let unknown = RustCargoConfiguration::unknown_acquired;
            match &rust.dependency_evidence_overlay {
                Ok(Some(publication)) => {
                    for read in publication.cargo_external_reads() {
                        report_external_discovery_read(read.clone());
                    }
                    if !publication.cargo_acquisition_inputs_complete() {
                        refuse_external_discovery_reads();
                    }
                    match publication.acquired_rust_configuration(&QueryEvidenceReadRecorder) {
                        Ok(Some(configuration)) => (configuration, None),
                        Ok(None) => {
                            refuse_external_discovery_reads();
                            (unknown(), None)
                        }
                        Err(error) => {
                            refuse_external_discovery_reads();
                            (unknown(), Some(Barriers::from_store_error(&error)))
                        }
                    }
                }
                Err(_) => {
                    refuse_external_discovery_reads();
                    (unknown(), Some(Barriers::StoreUnavailable))
                }
                Ok(None) => {
                    for read in rust.inner.configuration_external_reads().iter() {
                        report_external_discovery_read(read.clone());
                    }
                    if !rust.inner.configuration_acquisition_inputs_complete() {
                        refuse_external_discovery_reads();
                    }
                    let snapshots =
                        snapshots.or_else(|| rust.inner.request_workspace_snapshots().ok());
                    let result = workspace
                        .store()
                        .zip(snapshots)
                        .and_then(|(store, snapshots)| {
                            snapshots.get("rust").map(|snapshot| {
                                store.selected_rust_cargo_configuration(
                                    snapshot,
                                    &QueryEvidenceReadRecorder,
                                )
                            })
                        });
                    match result {
                        Some(Ok(configuration)) => (configuration, None),
                        Some(Err(error)) => (unknown(), Some(Barriers::from_store_error(&error))),
                        None => (unknown(), None),
                    }
                }
            }
        };
        if support.is_none() {
            if let Some(rust) = rust {
                rust.toolchain_observation.refresh(cancellation);
            }
            let project = match workspace.dependency_discovery_project() {
                Ok(project) => project,
                Err(_) => {
                    return DependencyDiscoveryOutcome::generation_listing_unavailable(
                        cancellation,
                    );
                }
            };
            let recorded = rust
                .map(|rust| resolve_recorded(rust, None).0)
                .unwrap_or_else(RustCargoConfiguration::unknown_acquired);
            return dep::resolve_rust_semantic_pack_dependencies_with_configuration_and_barriers(
                &config.rust,
                project.as_ref(),
                limits,
                Some(cancellation),
                Some(&recorded),
                None,
            );
        }
        let support = support.expect("enabled Rust support");
        if cancellation.is_cancelled() {
            return cancelled();
        }
        let (recorded, barriers) = if let Some(rust) = rust {
            let publication_failed = rust.inner.workspace_input_publication_error().is_some();
            let snapshots = if publication_failed {
                None
            } else {
                rust.inner.request_workspace_snapshots().ok()
            };
            let initial = if publication_failed {
                Barriers::StoreUnavailable
            } else {
                let result =
                    workspace
                        .store()
                        .zip(snapshots.as_ref())
                        .and_then(|(store, snapshots)| {
                            snapshots.get("rust").map(|snapshot| {
                                store.selected_unavailable_configuration_inputs(
                                    snapshot,
                                    cancellation,
                                )
                            })
                        });
                match result {
                    Some(Ok(_)) if cancellation.is_cancelled() => Barriers::Cancelled,
                    Some(Ok(rows)) => Barriers::Admitted {
                        unavailable: rows
                            .into_iter()
                            .map(|row| (row.rel_path, row.cause))
                            .collect(),
                        support: Some(support),
                    },
                    Some(Err(error)) => Barriers::from_store_error(&error),
                    None => Barriers::StoreUnavailable,
                }
            };
            if initial.is_cancelled() || cancellation.is_cancelled() {
                return cancelled();
            }
            let (recorded, barriers) = if initial.is_store_unavailable() {
                refuse_external_discovery_reads();
                (RustCargoConfiguration::unknown_acquired(), initial)
            } else {
                let (recorded, failure) = resolve_recorded(rust, snapshots);
                (recorded, failure.unwrap_or(initial))
            };
            if barriers.is_cancelled() || cancellation.is_cancelled() {
                return cancelled();
            }
            if matches!(barriers, Barriers::Admitted { .. })
                && !barriers.has_root_toolchain_unavailable()
                && !cancellation.is_cancelled()
            {
                rust.toolchain_observation.refresh(cancellation);
            }
            (recorded, barriers)
        } else {
            (
                RustCargoConfiguration::unknown_acquired(),
                Barriers::Admitted {
                    unavailable: std::collections::BTreeMap::new(),
                    support: Some(support),
                },
            )
        };
        let project = match workspace.dependency_discovery_project() {
            Ok(project) => project,
            Err(_) => {
                return DependencyDiscoveryOutcome::generation_listing_unavailable(cancellation);
            }
        };
        dep::resolve_rust_semantic_pack_dependencies_with_configuration_and_barriers(
            &config.rust,
            project.as_ref(),
            limits,
            Some(cancellation),
            Some(&recorded),
            Some(&barriers),
        )
    }

    fn selected_payload_projection(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        snapshot: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
            brokk_bifrost_analysis::analyzer::semantic::SelectedPayloadProjection,
        >,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        std_types::selected_payload_projection(workspace, procedure, snapshot, request)
    }

    /// A trait item of a built-in derive, as the resolver names it once the
    /// derive is proven (#11325). The reviewed table states every item.
    fn intrinsic_external_signature(
        &self,
        callee: &crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::IntrinsicExternalSignature> {
        let derive = brokk_bifrost_rust::prelude::RUST_BUILTIN_DERIVES
            .iter()
            .find(|derive| {
                callee.owner_fqn() == format!("core.{}.{}", derive.module, derive.name)
            })?;
        let item = derive
            .items
            .iter()
            .find(|item| item.name == callee.member())?;
        Some(
            brokk_bifrost_analysis::analyzer::languages::IntrinsicExternalSignature {
                receiver: item.receiver,
                parameters: item.arity,
            },
        )
    }

    fn summary_endpoint_projection_selector(
        &self,
        procedure: &crate::analyzer::semantic::SemanticLocator,
        step: &crate::analyzer::semantic::PatternProjectionStep,
    ) -> Option<crate::analyzer::semantic::partial_flow::HeapSelector> {
        use crate::analyzer::semantic::PatternProjectionStep;
        use crate::analyzer::semantic::partial_flow::HeapSelector;
        let key = match step {
            PatternProjectionStep::Element => return Some(HeapSelector::AnyIndex),
            PatternProjectionStep::Tuple(ordinal) => format!("tuple:{ordinal}"),
            PatternProjectionStep::Named(name) => format!("named:{name}"),
            PatternProjectionStep::Variant { declaration } => format!("variant:{declaration}"),
        };
        Some(HeapSelector::Field(
            semantic::canonical_field_member_locator(procedure, &key),
        ))
    }

    fn publishes_candidate_macro_alternates(&self) -> bool {
        true
    }

    fn ownership_file_base(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &crate::analyzer::semantic::ProcedureHandle,
        admitted: &crate::analyzer::semantic::service::SelectedProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::service::OwnershipFileBuild>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        semantic::ownership_file_base(workspace, base, admitted, request)
    }

    fn admit_ownership_procedure(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &crate::analyzer::semantic::ProcedureHandle,
        _admitted: &crate::analyzer::semantic::service::SelectedProcedureHandle,
        built: &crate::analyzer::semantic::service::OwnershipProcedureBuild,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::service::OwnershipProcedureSelection>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        semantic::admit_ownership_procedure(workspace, base, built, request).map(|outcome| {
            outcome.map(|selected| {
                selected.map(|selected| {
                    crate::analyzer::semantic::service::OwnershipProcedureSelection::new(
                        selected, None,
                    )
                })
            })
        })
    }

    fn ownership_procedure_interpretation(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &crate::analyzer::semantic::ProcedureHandle,
        admitted: &crate::analyzer::semantic::service::SelectedProcedureHandle,
        shared: &crate::analyzer::semantic::service::OwnershipFileBase,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::service::OwnershipProcedureSelection>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        semantic::ownership_procedure_interpretation(workspace, base, admitted, shared, request)
    }

    fn admit_candidate_macros(
        &self,
        context: brokk_bifrost_analysis::analyzer::languages::CandidateMacroAdmissionRequest<'_>,
    ) -> Vec<brokk_bifrost_analysis::analyzer::languages::CandidateMacroAdmissionAnswer> {
        candidate_macro_admission::admit_procedure_candidates(context)
    }

    fn receiver_type_parameter_dependency(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        receiver: Range,
    ) -> brokk_bifrost_analysis::analyzer::languages::ReceiverTypeParameterDependency {
        std_types::receiver_type_parameter_dependency(analyzer, file, receiver)
    }

    fn identity_receiver_lookup(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy {
        brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy::RustUsesTraits
    }

    fn policy_lowering_identity(
        &self,
        _models: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity> {
        Some(
            brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer::identity(
                &semantic::RustSemanticLowerer,
            ),
        )
    }

    fn register_derivation_kinds(
        &self,
        derivations: &brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations,
    ) {
        route_kinds::register(derivations);
        derivations
            .register_declared_route_recipe_opener(Language::Rust, open_declared_rust_route_recipe);
    }
    fn admit_selected_tuple_binding(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        candidate: &brokk_bifrost_analysis::analyzer::semantic::GuardedPatternProjection,
        snapshot: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        pattern_admission::admit_selected_tuple_binding(
            workspace, procedure, candidate, snapshot, request,
        )
    }
    fn admit_selected_pattern_source(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        candidate: &brokk_bifrost_analysis::analyzer::semantic::GuardedPatternProjection,
        field: std::ops::Range<usize>,
        snapshot: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        pattern_admission::admit_selected_pattern_source(
            workspace, procedure, candidate, field, snapshot, request,
        )
    }
    fn fresh_logical_instance(
        &self,
        node: tree_sitter::Node<'_>,
        _allocation: &brokk_bifrost_analysis::analyzer::semantic::AllocationSite,
        _artifact: &brokk_bifrost_analysis::analyzer::semantic::SemanticArtifact,
        _source: &str,
    ) -> brokk_bifrost_analysis::analyzer::languages::FreshEndpoint {
        use brokk_bifrost_analysis::analyzer::languages::FreshEndpoint;
        if node.kind() != "struct_expression" || node.has_error() {
            return FreshEndpoint::Unknown("not an exact Rust struct construction");
        }
        let Some(body) = node.child_by_field_name("body") else {
            return FreshEndpoint::Unknown("Rust struct body unavailable");
        };
        let mut cursor = body.walk();
        if body
            .named_children(&mut cursor)
            .any(|child| child.kind() == "base_field_initializer")
        {
            return FreshEndpoint::Unknown("Rust struct update may retain another referent");
        }
        FreshEndpoint::Proven
    }

    fn direct_formal_referent_at_call(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        caller: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        call: &brokk_bifrost_analysis::analyzer::semantic::SemanticCallSite,
        argument_ordinal: u32,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<Option<u32>, brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError>
    {
        semantic::direct_formal_referent_at_call(workspace, caller, call, argument_ordinal, request)
    }

    fn source_callable_application(
        &self,
        owner: tree_sitter::Node<'_>,
        scope_step: &mut dyn FnMut() -> bool,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::SourceCallableApplication> {
        (scope_step() && owner.kind() == "closure_expression").then_some(
            brokk_bifrost_analysis::analyzer::languages::SourceCallableApplication::NoReceiver,
        )
    }

    fn source_callable_initializer_matches(
        &self,
        declaration: tree_sitter::Node<'_>,
        name: &Range,
        callable: &Range,
        scope_step: &mut dyn FnMut() -> bool,
    ) -> bool {
        scope_step()
            && declaration.kind() == "let_declaration"
            && declaration
                .child_by_field_name("pattern")
                .is_some_and(|node| {
                    scope_step()
                        && node.start_byte() == name.start_byte
                        && node.end_byte() == name.end_byte
                })
            && declaration
                .child_by_field_name("value")
                .is_some_and(|node| {
                    scope_step()
                        && node.start_byte() == callable.start_byte
                        && node.end_byte() == callable.end_byte
                })
    }

    fn requires_selected_receiver_witness(&self) -> bool {
        true
    }

    #[cfg(test)]
    fn executable_procedure_may_refine(
        &self,
        base: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        TEST_EXECUTABLE_HOOK.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|hook| (hook.may_refine)(base))
        })
    }

    #[cfg(test)]
    fn executable_file_base(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        base: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
            Option<brokk_bifrost_analysis::analyzer::semantic::service::OwnershipFileBuild>,
        >,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        let f = TEST_EXECUTABLE_HOOK.with(|slot| slot.borrow().as_ref().map(|h| h.file_base));
        if let Some(file_base) = f {
            file_base(workspace, base, request)
        } else {
            Ok(
                brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome::Complete {
                    value: None,
                    work: Default::default(),
                },
            )
        }
    }

    #[cfg(test)]
    fn executable_procedure_interpretation(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        base: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        shared: &brokk_bifrost_analysis::analyzer::semantic::service::OwnershipFileBase,
        rules: &mut brokk_bifrost_analysis::analyzer::semantic::service::ExecutableRuleContext<'_>,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
            Option<brokk_bifrost_analysis::analyzer::semantic::service::ExecutableProcedureBuild>,
        >,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        let f = TEST_EXECUTABLE_HOOK.with(|slot| slot.borrow().as_ref().map(|h| h.interpret));
        if let Some(interpret) = f {
            interpret(workspace, base, shared, rules, request)
        } else {
            Ok(
                brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome::Complete {
                    value: None,
                    work: Default::default(),
                },
            )
        }
    }

    fn workspace_fact_answer(
        &self,
        analyzer: &dyn IAnalyzer,
        family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily,
        _language: Language,
        subject: &brokk_bifrost_analysis::analyzer::FactSubject,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        use brokk_bifrost_analysis::analyzer::semantic::read_ledger::CARGO_ENVIRONMENT;
        use brokk_bifrost_analysis::analyzer::{FactSubject, WorkspaceFactFamily};
        match (family, subject) {
            (WorkspaceFactFamily::SelectedDependencyEvidence, FactSubject::Named { name })
                if name.as_ref() == CARGO_ENVIRONMENT =>
            {
                resolve_analyzer::<RustAnalyzer>(analyzer)?.cargo_environment_answer()
            }
            _ => None,
        }
    }

    fn replay_owned_lookup(
        &self,
        head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        kind: brokk_bifrost_analysis::analyzer::semantic::read_ledger::LookupKind,
        question: &brokk_bifrost_analysis::analyzer::LookupQuestion,
        row_budget: usize,
        memo: &brokk_bifrost_analysis::analyzer::read_verification::OwnedLookupMemo,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest> {
        use brokk_bifrost_analysis::analyzer::store::rust_copy_absence::RustCopyAbsence;

        let analyzer = head.analyzer();
        let store = head.store()?;
        let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
        if matches!(
            question,
            brokk_bifrost_analysis::analyzer::LookupQuestion::RustDropInventory { .. }
                | brokk_bifrost_analysis::analyzer::LookupQuestion::RustDropSubject { .. }
        ) {
            return semantic::drop_inventory::replay_rust_drop_inventory(
                head,
                question,
                row_budget,
                &*memo.memo::<semantic::drop_inventory::RustDropInventoryMemo>()?,
            );
        }
        let snapshots = analyzer.request_workspace_snapshots_for_reads()?;
        if kind
            != brokk_bifrost_analysis::analyzer::semantic::read_ledger::LookupKind::RustCopyAbsence
        {
            let before = analyzer.workspace_content_identity()?;
            let readiness = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(analyzer)?
                .inner
                .active_query_request_memo::<brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryReadinessMemo>()
                .unwrap_or_default();
            let answer = store
                .rust_inventory_answer(
                    snapshots.as_ref(),
                    kind,
                    question,
                    &cancellation,
                    row_budget,
                    &readiness,
                )
                .ok()
                .flatten()?;
            if cancellation.is_cancelled() || analyzer.workspace_content_identity()? != before {
                return None;
            }
            return Some(answer.digest);
        }
        let stdlib_revision = candidate_macro_admission::selected_stdlib_revision(analyzer);
        match semantic::with_rust_verdict_selection(head, &cancellation, |selection| {
            store.rust_copy_absence_answer(
                snapshots.as_ref(),
                selection,
                question,
                stdlib_revision.as_deref(),
                &cancellation,
                &mut || {},
            )
        })
        .ok()?
        .ok()??
        .answer
        {
            RustCopyAbsence::Absent { digest } => Some(digest),
            RustCopyAbsence::Unknown(_) => None,
        }
    }

    fn declares_receiver_passing(&self) -> bool {
        true
    }

    fn declared_receiver_passing_of_external_member(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        target: &brokk_bifrost_analysis::analyzer::semantic::UnmaterializedExternalTarget,
        receiver_only_record: Option<
            &brokk_bifrost_analysis::analyzer::semantic::ReceiverOnlyRecord,
        >,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::semantic::ReceiverPassing {
        receiver_passing::declared_external_receiver_passing(
            analyzer,
            target,
            receiver_only_record,
            cancellation,
        )
    }

    fn ownership_class_of_call_result(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        callee: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedCallResultOwnership,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        semantic::selected_call_result_ownership(workspace, callee, request)
    }

    fn ownership_class_of_formal(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        callee: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        formal: brokk_bifrost_analysis::analyzer::semantic::ProcedurePortKind,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedCallResultOwnership,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        semantic::selected_formal_ownership(workspace, callee, formal, request)
    }

    fn identity_conversion_between_formals(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        source: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        source_ordinal: u32,
        target: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        target_ordinal: u32,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        semantic::selected_formal_identity_conversion(
            workspace,
            source,
            source_ordinal,
            target,
            target_ordinal,
            request,
        )
    }

    fn local_callable_dispatch(&self) -> bool {
        true
    }

    fn field_callable_dispatch(&self) -> bool {
        true
    }

    fn field_callable_syntax(&self, call: tree_sitter::Node<'_>) -> bool {
        if call.kind() != "call_expression" {
            return false;
        }
        let Some(function) = call.child_by_field_name("function") else {
            return false;
        };
        // Named method syntax is not a field-value invocation. Numeric tuple
        // fields and parenthesized field values do invoke a loaded value.
        if brokk_bifrost_rust::structural::rust_method_call_parts(function).is_some() {
            return false;
        }
        let mut target = brokk_bifrost_rust::structural::call_function_target(function);
        while target.kind() == "parenthesized_expression" {
            let Some(inner) = semantic::first_named_child(target) else {
                return false;
            };
            target = inner;
        }
        target.kind() == "field_expression"
    }

    fn build_model_provider(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::languages::BuildModelProvider> {
        Some(&topology::CARGO_BUILD_MODEL)
    }

    fn certifies_caller_inventory(&self) -> bool {
        true
    }

    fn intrinsic_call(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        call: &brokk_bifrost_analysis::analyzer::semantic::ir::CallSiteHandle,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::semantic::IntrinsicCall>,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        use self::std_types::RustStdBuiltinTransfer;
        use brokk_bifrost_analysis::analyzer::semantic::{IntrinsicCall, IntrinsicTransfer};
        Ok(
            crate::analyzer::semantic::workspace_oracle::rust::rust_std_builtin_call(
                workspace, call,
            )?
            .map(|builtin| IntrinsicCall {
                operation: builtin.operation,
                transfer: match builtin.transfer {
                    RustStdBuiltinTransfer::ReceiverToResult => IntrinsicTransfer::ReceiverToResult,
                    RustStdBuiltinTransfer::ArgumentToResult => IntrinsicTransfer::ArgumentToResult,
                    RustStdBuiltinTransfer::FreshResult => IntrinsicTransfer::FreshResult,
                },
                model_namespace: "bifrost.rust-std",
                content_domain: b"bifrost-rust-std-builtin/v1\0",
            }),
        )
    }

    fn intrinsic_call_has_direct_receiver(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        call: &brokk_bifrost_analysis::analyzer::semantic::ir::CallSiteHandle,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError> {
        crate::analyzer::semantic::workspace_oracle::rust::rust_std_direct_string_receiver(
            workspace, call,
        )
    }

    fn intrinsic_format_result(
        &self,
        identity: &brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity,
    ) -> bool {
        matches!(
            (identity.owner_fqn(), identity.member()),
            ("std" | "core" | "alloc", "format" | "format_args") | ("alloc.fmt", "format")
        )
    }

    fn intrinsic_complete_target(
        &self,
        identity: &brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity,
    ) -> bool {
        matches!(
            (identity.owner_fqn(), identity.member()),
            (
                "std" | "core" | "alloc",
                "format"
                    | "format_args"
                    | "print"
                    | "println"
                    | "eprint"
                    | "eprintln"
                    | "write"
                    | "writeln"
                    | "panic"
            ) | ("alloc.fmt", "format")
                | ("core.panicking", "panic_fmt" | "assert_failed")
                | ("std.io.stdio", "_print" | "_eprint")
                | ("core", "matches")
                | ("alloc", "vec")
        )
    }

    fn taint_uses_call_site_evidence(&self) -> bool {
        true
    }

    fn lexical_pattern_bindings(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::LexicalPatternBindings> {
        Some(
            brokk_bifrost_analysis::analyzer::languages::LexicalPatternBindings {
                declaration_for_name: closure_captures::pattern_binding_declaration,
                is_scope: |kind| {
                    matches!(
                        kind,
                        "if_expression" | "while_expression" | "match_arm" | "for_expression"
                    )
                },
                visible_at: closure_captures::pattern_binding_visible,
                bindings_may_escape_scope: |_| false,
            },
        )
    }

    fn default_definition_points(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        Some(&RustSupport)
    }

    fn definition_only_points(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        Some(&RustSupport)
    }

    fn lexical_definitions_are_authoritative(&self) -> bool {
        false
    }

    fn branch_body_reference_site(
        &self,
        node: tree_sitter::Node<'_>,
        _source: &str,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::branch_relations::ReferenceSite> {
        use brokk_bifrost_analysis::analyzer::structural::branch_relations::{
            ReferenceKind, ReferenceSite,
        };
        if node.kind() != "identifier"
            || node.parent().is_some_and(|parent| {
                matches!(
                    parent.kind(),
                    "scoped_identifier" | "scoped_type_identifier"
                )
            })
        {
            return None;
        }
        let (focus, kind) = (node, ReferenceKind::Field);
        Some(ReferenceSite {
            range: (focus.start_byte(), focus.end_byte()),
            kind,
        })
    }

    fn supports_selected_resolution_overlays(&self) -> bool {
        true
    }

    fn closed_receiver_summary_closes_external_body(&self) -> bool {
        true
    }

    #[cfg(any(test, feature = "test-support"))]
    fn probe_assignment_value(
        &self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
        request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        Option<
            brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
                brokk_bifrost_analysis::analyzer::native_points::NativeAssignmentValueProbe,
            >,
        >,
        String,
    > {
        use brokk_bifrost_analysis::analyzer::native_points::adapt_assignment_value_probe;

        use brokk_bifrost_analysis::analyzer::native_points::map_bounded;

        use brokk_bifrost_analysis::analyzer::native_points::unavailable_assignment_value_probe;

        use brokk_bifrost_resolution::resolution::local_identity::SelectedSemanticLocator;

        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionLocated;

        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

        use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
        use brokk_bifrost_core::path_utils::rel_path_string;
        let analyzer = query.analyzer;
        let site = query.site;
        let budget = query.budget;
        let language = Language::Rust;

        use brokk_bifrost_analysis::analyzer::operation::open::SelectedOperationOpenOutcome as SelectedResolutionOperationOpenOutcome;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;

        let factory = crate::analyzer::rust::native_points::RustDefinitionOperationFactory::new(
            analyzer,
            cancellation,
        )
        .ok_or("assignment-value probe has no authoritative Rust operation factory")?;
        let mut operation = match factory
            .open_for_test(cancellation)
            .map_err(|error| error.to_string())?
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
            SelectedResolutionOperationOpenOutcome::Cancelled => {
                return Ok(Some(BoundedResolution::Cancelled {
                    work: ReceiverAnalysisWork::default(),
                }));
            }
            SelectedResolutionOperationOpenOutcome::Unavailable(reason) => {
                return Err(format!(
                    "assignment-value operation unavailable: {reason:?}"
                ));
            }
            SelectedResolutionOperationOpenOutcome::Stale(reason) => {
                return Err(format!("assignment-value operation stale: {reason:?}"));
            }
        };
        let locator = SelectedSemanticLocator::for_reference_range_in_namespace(
            "rust",
            rel_path_string(&request.file),
            site.focus_start_byte,
            site.focus_end_byte,
            ResolutionNamespace::Value,
        );
        let answer = operation
            .resolve_rust_assignment_value_bounded(
                request.file.rel_path(),
                &locator,
                budget,
                cancellation,
            )
            .map_err(|error| error.to_string())?;
        Ok(Some(map_bounded(answer, |outcome| {
            match outcome {
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answer,
            )) => adapt_assignment_value_probe(analyzer, site, language, answer),
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(_)) => {
                unavailable_assignment_value_probe(
                    site,
                    "native_reference_unavailable",
                    "assignment-value probe has no exact selected reference".into(),
                )
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                unavailable_assignment_value_probe(
                    site,
                    "native_unavailable",
                    format!("{reason:?}"),
                )
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                unavailable_assignment_value_probe(site, "native_stale", format!("{reason:?}"))
            }
            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                unavailable_assignment_value_probe(
                    site,
                    "native_cancelled",
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::public_completion_details(&completion, |_| brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::public_diagnostic_identity("semantic", None, None, None)),
                )
            }
        }
        })))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn assignment_value_type_spelling(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::AssignmentValueTypeSpelling> {
        use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupDiagnostic;
        Some(|spelling, value, diagnostics| {
            let ty = value.ty();
            let rendered = native_points::render_type_spelling(spelling, ty.layers());
            if rendered.is_none() {
                diagnostics.push(TypeLookupDiagnostic {
                    kind: "unsupported_type_indirection".into(),
                    message: format!(
                        "unsupported Rust assignment-value indirection for {spelling:?}: {value:?}"
                    ),
                });
            }
            rendered
        })
    }

    fn request_prepared_syntax(
        &self,
        analyzer: &dyn IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        resolve_analyzer::<RustAnalyzer>(analyzer)?.prepared_syntax(token, file)
    }
    fn resident_prepared_definition_syntax(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        language: Language,
        source: &str,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        if language != Language::Rust {
            return None;
        }
        resolve_analyzer::<RustAnalyzer>(analyzer)?
            .inner
            .resident_indexed_prepared_syntax(file, source)
    }

    fn self_recursion_call_exclusions(
        &self,
        analyzer: &dyn IAnalyzer,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        expected_source: &str,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        reserve_certificates: &mut dyn FnMut(usize) -> bool,
        admit_work: &mut dyn FnMut(usize) -> bool,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::languages::RecursionCallExclusions>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return Ok(None);
        };
        semantic::self_recursion_call_exclusions(
            rust,
            prepared,
            expected_source,
            procedure,
            reserve_certificates,
            admit_work,
            request,
        )
    }

    fn self_recursion_syntax(
        &self,
        analyzer: &dyn IAnalyzer,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        expected_source: &str,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        calls: &[crate::analyzer::semantic::CallSiteId],
        reserve_certificates: &mut dyn FnMut(usize) -> bool,
        admit_work: &mut dyn FnMut(usize) -> bool,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::languages::RecursionSyntaxFacts>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return Ok(None);
        };
        semantic::self_recursion_syntax(
            rust,
            prepared,
            expected_source,
            procedure,
            calls,
            reserve_certificates,
            admit_work,
            request,
        )
    }

    fn prepared_macro_source(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Result<Option<brokk_bifrost_core::retention_budget::BudgetedValue<
        brokk_bifrost_analysis::analyzer::usages::prepared_macro_source::PreparedMacroSource,
    >>, brokk_bifrost_analysis::analyzer::usages::prepared_macro_source::SourceCancelled>{
        brokk_bifrost_analysis::analyzer::usages::rust_source::request_rust_source(
            analyzer,
            file,
            cancellation,
        )
    }

    fn exact_macro_source(
        &self,
        source: &Arc<str>,
        tree: &tree_sitter::Tree,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Result<Option<brokk_bifrost_core::retention_budget::BudgetedValue<
        brokk_bifrost_analysis::analyzer::usages::prepared_macro_source::PreparedMacroSource,
    >>, brokk_bifrost_analysis::analyzer::usages::prepared_macro_source::SourceCancelled>{
        brokk_bifrost_analysis::analyzer::usages::rust_source::exact_rust_source(
            Arc::clone(source),
            tree.clone(),
            cancellation,
        )
        .map(brokk_bifrost_core::retention_budget::BudgetedValue::request_only)
        .map(Some)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn prepared_syntax_for_test(
        &self,
        delegate: &brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(
            delegate.analyzer(),
        );
        delegate
            .as_any()
            .downcast_ref::<RustAnalyzer>()?
            .prepared_syntax(scope.token(), file)
    }

    fn workspace_semantic_diagnostics(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> Option<brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport> {
        // Rust classifies paths that leave the workspace against the activated
        // exact Cargo API packs (#1625), and the semantic-model overlay and the
        // retained Cargo dependency evidence belong to the dispatching
        // analyzer, not to the delegate. Passing `workspace` is what lets a path
        // into an indexed dependency resolve instead of reporting nothing
        // known.
        Some(diagnostics::collect_rust_semantic_diagnostics(
            workspace, file, source,
        ))
    }

    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_rust::RustKnowledge
    }

    fn build_analyzer(
        &self,
        project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
        config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        store_context: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        Ok(
            brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate::new(
                RustAnalyzer::new_with_config_store_context(
                    project,
                    config,
                    store_context,
                    progress,
                )?,
            ),
        )
    }

    fn caller_sites_compiled(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        sites: &[brokk_bifrost_analysis::analyzer::usages::call_relations::CallSite],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Vec<bool>> {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity;

        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
        let mut compiled = vec![true; sites.len()];
        let Some(factory) =
            native_points::RustDefinitionOperationFactory::new(workspace.analyzer(), cancellation)
        else {
            return Ok(compiled);
        };
        let SelectedOperationOpenOutcome::Ready(operation) = factory.open(cancellation)? else {
            return Ok(compiled);
        };
        // Resolve only the retained inventory files. This map dies with the
        // caller query; it never indexes or retains the whole workspace.
        let mut files = brokk_bifrost_core::hash::HashMap::default();
        let mut blobs = Vec::with_capacity(sites.len());
        for site in sites {
            let blob = if site.file.language() != Language::Rust
                || site.file.root() != workspace.analyzer().project().root()
            {
                -1
            } else if let Some(blob) = files.get(&site.file) {
                *blob
            } else {
                let path = brokk_bifrost_core::path_utils::rel_path_string(&site.file);
                let blob = operation
                    .mount_table()
                    .blob_for_path("rust", &path)?
                    .unwrap_or(-1);
                files.insert(&site.file, blob);
                blob
            };
            blobs.push(blob);
        }
        // One statement for this caller request, including duplicate blobs.
        let activity = operation.rust_blob_placement_activity(&blobs)?;
        assert_eq!(activity.len(), sites.len());
        for ((expected, (actual, activity)), compiled) in
            blobs.iter().zip(activity).zip(&mut compiled)
        {
            debug_assert_eq!(*expected, actual);
            *compiled = activity != RustBlobActivity::Inactive;
        }
        Ok(compiled)
    }

    fn prefetch_selected_call_targets(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        files: &[(
            brokk_bifrost_core::analyzer::model::ProjectFile,
            Vec<brokk_bifrost_core::analyzer::model::Range>,
        )],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        semantic_model_input: SemanticModelInput,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::store::Result<
            Vec<(
                brokk_bifrost_core::analyzer::model::ProjectFile,
                brokk_bifrost_analysis::analyzer::usages::call_relations::PrefetchedCallTargets,
            )>,
        >,
    > {
        Some(prefetch::prefetch_selected_files(
            workspace,
            files,
            cancellation,
            semantic_model_input,
        ))
    }

    fn prefetch_reverse_call_targets(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        sites: &[brokk_bifrost_analysis::analyzer::usages::call_relations::CallSite],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        semantic_model_input: SemanticModelInput,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::store::Result<
            brokk_bifrost_core::hash::HashMap<
                brokk_bifrost_core::analyzer::model::ProjectFile,
                brokk_bifrost_analysis::analyzer::usages::call_relations::PrefetchedCallFile,
            >,
        >,
    > {
        Some(prefetch::prefetch_caller_files(
            workspace,
            sites,
            cancellation,
            semantic_model_input,
        ))
    }

    fn procedure_syntax_roles(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles> {
        Some(semantic::PROCEDURE_SYNTAX_ROLES)
    }

    fn bind_generated_symbols(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        symbols: &mut [crate::analyzer::semantic_model::SemanticModelSymbol],
    ) {
        use brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete;
        use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
        if !symbols.iter().any(generated_model::is_generated_function) {
            return;
        }
        // Name generated functions with the generation's own selected
        // configuration, as the file's declarations and the read side are
        // named. A gap refuses the overlay build instead of leaving the
        // functions on a path-derived package.
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            record_current_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                format!(
                    "generated Rust functions in `{}` have no Rust analyzer to name them",
                    brokk_bifrost_core::path_utils::rel_path_string(file)
                )
                .into(),
            ));
            return;
        };
        let package = match rust.inner.adapter().hydrate_content_qualifier("", file) {
            Ok(package) => package,
            Err(error) => {
                record_current_query_incomplete(if error.is_cancelled() {
                    QueryReadIncomplete::Cancelled
                } else if error.is_unresolved_anchor() {
                    QueryReadIncomplete::SemanticEvidenceGap(
                        format!(
                            "generated Rust functions in `{}` cannot be named: {error}",
                            brokk_bifrost_core::path_utils::rel_path_string(file)
                        )
                        .into(),
                    )
                } else {
                    QueryReadIncomplete::StoreFailure(error)
                });
                return;
            }
        };
        generated_model::bind_generated_functions(&package, file, source, symbols);
    }

    fn call_qualifying_type(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        sources: &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionCache,
        file: &ProjectFile,
        source: &str,
        call: tree_sitter::Node<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::usages::call_conversion::RustQualifyingTypeProof>,
        brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown,
    > {
        call_conversion::call_qualifying_type(analyzer, sources, file, source, call)
    }

    fn call_argument_conversion_prover(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::usages::call_conversion::CallArgumentConversionProver>
{
        Some(&call_conversion::CALL_ARGUMENT_CONVERSION_PROVER)
    }

    fn focus_resolves_lexically(&self, focus: tree_sitter::Node<'_>) -> bool {
        brokk_bifrost_rust::field_roles::rust_focus_resolves_lexically(focus)
    }

    fn signature_metadata_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<SignatureMetadata>> {
        resolve_analyzer::<RustAnalyzer>(analyzer)
            .map(|rust| rust.signature_metadata_limited(unit, limit))
    }

    fn signatures_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        brokk_bifrost_analysis::analyzer::languages::with_resolved_analyzer::<RustAnalyzer, _>(
            analyzer,
            |rust| rust.signatures_limited(unit, limit),
        )
    }

    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>> {
        resolve_analyzer::<RustAnalyzer>(analyzer).map(|rust| rust.ranges_limited(unit, limit))
    }

    fn procedure_drops_run_no_user_code(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        file: &ProjectFile,
        source: &Arc<str>,
        callable: std::ops::Range<usize>,
        macro_proofs: Option<
            brokk_bifrost_analysis::analyzer::usages::call_conversion::NativeMacroProofSession<'_>,
        >,
    ) -> bool {
        // The shared structured proof accepts both callable and value nodes.
        self.value_drop_runs_no_user_code(workspace, request, file, source, callable, macro_proofs)
    }

    fn value_drop_runs_no_user_code(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        file: &ProjectFile,
        source: &Arc<str>,
        callable: std::ops::Range<usize>,
        macro_proofs: Option<
            brokk_bifrost_analysis::analyzer::usages::call_conversion::NativeMacroProofSession<'_>,
        >,
    ) -> bool {
        let cancellation = request.cancellation;
        with_drop_inventory(
            workspace,
            request,
            macro_proofs,
            |inventory, macro_proof_request| {
                std_types::procedure_drops_run_no_user_code(
                    workspace.analyzer(),
                    cancellation,
                    file,
                    source,
                    callable,
                    Some(inventory),
                    macro_proof_request,
                )
            },
        )
    }

    fn try_residual_drop_runs_no_user_code(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        file: &ProjectFile,
        source: &Arc<str>,
        expression: std::ops::Range<usize>,
        macro_proofs: Option<
            brokk_bifrost_analysis::analyzer::usages::call_conversion::NativeMacroProofSession<'_>,
        >,
    ) -> bool {
        let cancellation = request.cancellation;
        with_drop_inventory(
            workspace,
            request,
            macro_proofs,
            |inventory, macro_proof_request| {
                std_types::try_residual_drop_runs_no_user_code(
                    workspace.analyzer(),
                    cancellation,
                    file,
                    source,
                    expression,
                    inventory,
                    macro_proof_request,
                )
            },
        )
    }

    fn selected_value_gaps(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        file: &ProjectFile,
        source: &Arc<str>,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        Vec<brokk_bifrost_analysis::analyzer::semantic::SemanticGapId>,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        semantic::selected_unit_struct_value_gaps(workspace, procedure, file, source, request)
    }

    fn residual_conversion_runs_no_user_code(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &Arc<str>,
        conversion: std::ops::Range<usize>,
    ) -> bool {
        std_types::residual_conversion_runs_no_user_code(analyzer, file, source, conversion)
    }

    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider> {
        brokk_bifrost_analysis::analyzer::multi_analyzer::forward_query_provider::<RustAnalyzer>(
            analyzer,
        )
    }

    fn ecosystem(&self) -> UsageEcosystem {
        UsageEcosystem::Rust
    }

    fn dependency_pack_resolver(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver>{
        Some(&dependency_packs::CargoDependencyResolver)
    }

    fn warm_usage_facts(&self, analyzer: &dyn IAnalyzer) {
        if let Some(rust) = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            crate::analyzer::RustAnalyzer,
        >(analyzer)
        {
            // The catch-up issues per-file store queries that are only cheap
            // under request-scoped memoization; without a scope each lookup
            // re-hydrates (observed ~65s instead of ~3.5s on the Bifrost
            // workspace).
            let _scope =
                brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
            rust.warm_usage_facts();
        }
    }

    fn usage_facts_ready(&self, analyzer: &dyn IAnalyzer) -> bool {
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(analyzer)
            .is_none_or(|rust| rust.rust_usage_facts_ready())
    }

    fn usage_facts_warm(&self, analyzer: &dyn IAnalyzer) -> bool {
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(analyzer)
            .is_none_or(|rust| rust.rust_usage_facts_warm())
    }

    fn reference_usage_strategy(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
        &RUST_USAGE_STRATEGY
    }

    fn reference_graph_backend(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
        brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Native(
            &native_graph::RustNativeWorkspaceGraphProvider,
        )
    }

    fn definition_associated_navigation_targets(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        candidate: brokk_bifrost_core::analyzer::model::CodeUnit,
        operation: brokk_bifrost_analysis::navigation::NavigationOperation,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::usages::get_definition::AssociatedNavigationTargets,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        if analyzer
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
        {
            return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
        }
        if operation == brokk_bifrost_analysis::navigation::NavigationOperation::Declaration
            && candidate.is_class()
        {
            let Some(rust) = analyzer.rust_fact_source() else {
                return Ok(brokk_bifrost_analysis::analyzer::usages::get_definition::AssociatedNavigationTargets { targets: crate::analyzer::usages::get_definition::rust::associated_targets_or_candidate(Vec::new(), candidate), incomplete_reason: None, truncated: false, structure_unavailable: false, unproven_link_unit: false });
            };
            let mut incomplete_reason = None;
            let request_cancelled = || {
                analyzer
                    .active_query_cancellation()
                    .is_some_and(|token| token.is_cancelled())
            };
            let keep_going = || !request_cancelled();
            let mut headers = rust.hierarchy_read_context(&keep_going);
            let family = brokk_bifrost_rust::hierarchy::rust_member_implements_of_while(
                rust,
                &mut *headers,
                &candidate,
            );
            // An operational header gap makes the request's open reason
            // operational (the stop itself was recorded once, by the reader).
            let open_reason = headers.operational_gap().map_or(
                brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason::HierarchyTruncated,
                header_evidence::member_family_reason,
            );
            if analyzer
                .active_query_cancellation()
                .is_some_and(|token| token.is_cancelled())
            {
                return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
            }
            let members = match family {
                Ok(brokk_bifrost_rust::hierarchy::RustMemberImplements::Proven(edges)) => {
                    edges.into_iter().map(|edge| edge.member).collect()
                }
                Ok(brokk_bifrost_rust::hierarchy::RustMemberImplements::NotTracked) => Vec::new(),
                Ok(brokk_bifrost_rust::hierarchy::RustMemberImplements::NotEnumerable(edges)) => {
                    incomplete_reason = Some(open_reason);
                    analyzer.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                            "Rust associated-type declaration could not enumerate the owning trait member table".into(),
                        ),
                    );
                    edges.into_iter().map(|edge| edge.member).collect()
                }
                Err(RustCargoRouteError::Cancelled) => {
                    analyzer.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
                    );
                    return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
                }
                Err(error) => {
                    incomplete_reason = Some(open_reason);
                    analyzer.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                            format!("Rust hierarchy could not read canonical facts: {error:?}")
                                .into(),
                        ),
                    );
                    Vec::new()
                }
            };
            return Ok(brokk_bifrost_analysis::analyzer::usages::get_definition::AssociatedNavigationTargets { targets: crate::analyzer::usages::get_definition::rust::associated_targets_or_candidate(members, candidate), incomplete_reason, truncated: false, structure_unavailable: false, unproven_link_unit: false });
        }
        crate::analyzer::usages::get_definition::rust::associated_navigation_targets(
            analyzer, candidate, operation,
        )
    }

    fn definition_batch_resolver<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<
        Box<
            dyn brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchResolver<
                    'a,
                > + 'a,
        >,
    > {
        crate::analyzer::usages::get_definition::rust::definition_batch_resolver(
            analyzer,
            cancellation,
        )
    }

    fn definition_call_reference_candidate(&self, node: tree_sitter::Node<'_>) -> bool {
        crate::analyzer::rust::rust_call_reference_candidate(node)
    }

    fn definition_boundary_evidence(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        name: &str,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<(
        brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus,
        Option<String>,
    )> {
        use brokk_bifrost_core::analyzer::model::Language;

        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
        Some((|| {
            // Rust reads the same pair, resolved through the shared crate
            // identity so a trace, a definition, and a diagnostic classify one
            // crate path identically. A path is spelled with `::` and a pack
            // records it dotted, and a Cargo rename is published as an alias,
            // so the written spelling is the lookup key either way. The lookup
            // is gated on its crate root, so a name reaching a crate the
            // workspace renamed away is unindexed here exactly as it is in
            // diagnostics (#1795).
            let overlay = analyzer.semantic_model_overlay_read().published();
            let crates =
                crate::analyzer::rust::crate_identity::RustOverlayCrates::new(overlay.as_deref());
            if let Some(symbol) = crates.referenceable_symbol(name) {
                return (BoundaryStatus::ExternalIndexed, Some(symbol.id.clone()));
            }
            let declared = analyzer
                .dependency_discovery_evidence(Language::Rust)
                .is_some_and(|evidence| is_declared_crate_path(&evidence, name));
            if declared {
                (BoundaryStatus::ExternalDeclaredUnindexed, None)
            } else {
                (BoundaryStatus::ExternalUnknown, None)
            }
        })())
    }

    /// A Rust call target's canonical name is not a source spelling: the
    /// resolver joins it with `::`, and a model member that happens to share
    /// that spelling does not prove the call. Only an exact external call
    /// carries that proof, so the name alone must not certify the boundary
    /// when a caller's applicability check withheld the member (#14450).
    /// Retained discovery still names a declared but unindexed crate root
    /// (#13869).
    fn definition_boundary_evidence_for_resolved_callee(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        canonical_callee: &str,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<(
        brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus,
        Option<String>,
    )> {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;

        let declared = analyzer
            .dependency_discovery_evidence(Language::Rust)
            .is_some_and(|evidence| is_declared_crate_path(&evidence, canonical_callee));
        Some(if declared {
            (BoundaryStatus::ExternalDeclaredUnindexed, None)
        } else {
            (BoundaryStatus::ExternalUnknown, None)
        })
    }

    fn call_relation_provider(
        &self,
    ) -> Option<
        &'static dyn brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationProvider,
    > {
        Some(&native_call_projection::RustNativeCallRelations)
    }

    fn rename_provider(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::rename::RenameProvider> {
        Some(&native_rename::RustNativeRenameProvider)
    }

    fn selected_inverse_reference_provider(
        &self,
    ) -> Option<
        &'static dyn brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedInverseReferenceProvider,
    >{
        Some(&selected_shadow::RustNativeSelectedInverseProvider)
    }

    fn expand_imported_external_callee(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_text: &str,
        site: Option<&ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<ImportedExternalCallee>,
        brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
    > {
        Ok(expand_rust_imported_external_callee(
            analyzer,
            file,
            callee_text,
            site,
        ))
    }

    fn dead_code(&self) -> DeadCodeSupport {
        DeadCodeSupport {
            strategy: Some(&RUST_USAGE_STRATEGY),
            bulk: None,
        }
    }

    fn dead_code_coverage(
        &self,
        analyzer: &dyn IAnalyzer,
        candidates: &[CodeUnit],
        _file_cap: usize,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::languages::DeadCodeCoverage,
    > {
        dead_code_vetoes::coverage(analyzer, candidates)
    }

    fn dead_code_needs_precise_scan(&self, analyzer: &dyn IAnalyzer, candidate: &CodeUnit) -> bool {
        resolve_analyzer::<RustAnalyzer>(analyzer).is_some_and(|rust| {
            (candidate.is_function() || candidate.is_field() || rust.is_type_alias(candidate))
                && rust.parent_of(candidate).is_some()
        })
    }

    fn structural_receiver(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        Some(&RustSupport)
    }

    fn refine_selector_call_target(
        &self,
        lookup: &mut brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLookup,
        _analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _callee_range: &Range,
        _cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        _member_selection: Option<
            &brokk_bifrost_analysis::analyzer::semantic::DeferredMemberSelection,
        >,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) {
        use brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
        let Some(evidence) = lookup.source_member_evidence.as_deref() else {
            return;
        };
        if lookup.status != Some(DefinitionLookupStatus::Resolved) || lookup.targets.len() != 1 {
            return;
        }
        let associated: Vec<_> = evidence
            .iter()
            .filter(|row| row.definition == lookup.targets[0].definition)
            .collect();
        let [first, rest @ ..] = associated.as_slice() else {
            return;
        };
        if rest.iter().all(|row| {
            row.receiver_owner_relation == first.receiver_owner_relation
                && row.receiver_preparation == first.receiver_preparation
        }) {
            lookup.receiver_owner_relation = first.receiver_owner_relation;
            if first.receiver_owner_relation == ReceiverOwnerRelation::Direct {
                lookup.member_receiver_preparation = first.receiver_preparation;
            }
            lookup.declared_receiver = first.declared_receiver.filter(|declared| {
                associated
                    .iter()
                    .all(|row| row.declared_receiver == Some(*declared))
            });
        }
    }

    fn rewrite_paths(
        &self,
        analyzer: &dyn IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        generation: u64,
        request: &mut brokk_bifrost_analysis::analyzer::structural::rewrite_paths::RewritePathRequest<'_>,
    ) -> brokk_bifrost_analysis::analyzer::structural::rewrite_paths::FileRewritePaths {
        rust_import_alias_paths(analyzer, token, file, generation, request)
    }

    fn value_type_barrier_context<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        Option<Box<dyn crate::analyzer::semantic::ValueTypeBarrierContext + 'a>>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        value_type_barriers::open(analyzer, cancellation).map(Some)
    }

    fn value_type_barrier(
        &self,
        _analyzer: &dyn IAnalyzer,
        observation: &crate::analyzer::semantic::BarrierObservation,
        predicate: crate::analyzer::semantic::ValueTypePredicate,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::ValueTypeBarrierDecision,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        request.classify_value_type_barrier(observation, predicate)
    }

    fn observed_value_type(
        &self,
        _analyzer: &dyn IAnalyzer,
        observation: &brokk_bifrost_analysis::analyzer::semantic::BarrierObservation,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::ObservedValueType,
        brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
    > {
        use brokk_bifrost_analysis::analyzer::semantic::{
            ObservedValueType, ValueTypeBarrierReason,
        };
        let Some(context) = request.value_type_barrier_context() else {
            return Ok(ObservedValueType::Undecided(
                ValueTypeBarrierReason::UnavailableObservation,
            ));
        };
        context.observed_type(observation, request)
    }
}

impl StructuralReceiverResolver for RustSupport {
    fn resolve_type_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome> {
        native_points::resolve_rust_type_bounded(query)
    }

    fn resolve_definition_with_call_evidence_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<(
        DefinitionLookupOutcome,
        brokk_bifrost_analysis::analyzer::usages::get_definition::CallEvidence,
    )> {
        crate::analyzer::usages::get_definition::rust::resolve_definition_with_evidence(query)
    }

    fn resolve_definition_only_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        native_points::resolve_rust_definition_only_bounded(query)
    }

    fn resolve_definition_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        native_points::resolve_rust_definition_bounded(query)
    }
}

impl brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider
    for RustAnalyzer
{
    fn indexed_files(&self) -> Vec<ProjectFile> {
        self.inner.indexed_files_for_semantic_ir()
    }
    fn selected_blob_key(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::semantic::SelectedBlobKey {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::selected_blob_key(&self.inner, file)
    }
    fn selected_snapshots(
        &self,
    ) -> Arc<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots> {
        self.inner.selected_workspace_snapshots()
    }
    fn store(&self) -> &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore> {
        self.inner.analyzer_store()
    }
    fn can_write(&self) -> bool {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::can_write(
            &self.inner,
        )
    }
    fn resolution_epoch(&self) -> &'static str {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&self.inner)
    }
    fn warm_view_identity(
        &self,
    ) -> Option<(
        std::sync::Weak<dyn std::any::Any + Send + Sync>,
        brokk_bifrost_analysis::analyzer::semantic::StableDigest,
    )> {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::warm_view_identity(&self.inner)
    }
    fn possible_projections(&self, file: &ProjectFile) -> &'static [&'static str] {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::possible_projections(&self.inner, file)
    }
    fn prepare_resolution(
        &self,
        file: &ProjectFile,
        key: &brokk_bifrost_analysis::analyzer::store::BlobKey,
        max_source_bytes: usize,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::store::PreparedResolutionRows>,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::prepare_resolution(&self.inner, file, key, max_source_bytes, cancellation)
    }
    fn resolution_epoch_rotated(&self) {
        self.verified_rust_write_epoch.store(
            UNVERIFIED_RUST_WRITE_EPOCH,
            std::sync::atomic::Ordering::Release,
        );
        let mut state = self.resolution_context.write().unwrap();
        state.cold_non_rs_probes_verified = None;
        state.verified = None;
        state.receipts.clear();
    }
    fn resolution_context_identity(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        use brokk_bifrost_analysis::analyzer::semantic::LengthDelimitedDigest;
        let state = self.resolution_context.read().unwrap();
        let mut digest = LengthDelimitedDigest::new(b"rust-resolution-context:v1");
        digest.push(
            &self
                .verified_rust_write_epoch
                .load(std::sync::atomic::Ordering::Acquire)
                .to_le_bytes(),
        );
        let snapshots = self.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("rust")?;
        match self
            .inner
            .analyzer_store()
            .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
        {
            Some(live) => {
                digest.push(&[1]);
                digest.push(&live.to_le_bytes());
            }
            None => digest.push(&[0]),
        }
        digest.push(
            &self
                .inner
                .analyzer_store()
                .rust_derivation_override_generation()
                .to_le_bytes(),
        );
        digest.push(&[u8::from(
            state.cold_non_rs_probes_verified.as_ref() == Some(snapshot),
        )]);
        digest.push(&[u8::from(state.pending_non_rs_overflow)]);
        for path in &state.pending_non_rs_changes {
            digest.push(path.as_bytes());
        }
        for receipt in &state.receipts {
            digest.push(&receipt.snapshot.revision.to_le_bytes());
            digest.push(&receipt.derivation);
            digest.push(receipt.epoch.as_bytes());
            match &receipt.scope {
                RustResolutionReceiptScope::NonHead {
                    publication_stamp,
                    rust_write_epoch,
                } => {
                    digest.push(&rust_write_epoch.to_le_bytes());
                    digest.push(b"non-head");
                    digest.push(&publication_stamp.0.to_le_bytes());
                    digest.push(&publication_stamp.1.to_le_bytes());
                }
                RustResolutionReceiptScope::StagedCandidate { fence } => {
                    digest.push(b"candidate");
                    digest.push(fence.as_bytes());
                }
            }
        }
        Some(digest.finish())
    }
    fn resolution_flight_identity(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        use brokk_bifrost_analysis::analyzer::semantic::LengthDelimitedDigest;
        let state = self.resolution_context.read().unwrap();
        let mut digest = LengthDelimitedDigest::new(b"rust-resolution-flight:v1");
        digest.push(
            &self
                .inner
                .analyzer_store()
                .rust_derivation_override_generation()
                .to_le_bytes(),
        );
        digest.push(&[u8::from(state.pending_non_rs_overflow)]);
        for path in &state.pending_non_rs_changes {
            digest.push(path.as_bytes());
        }
        Some(digest.finish())
    }
    fn resolution_context_warm_cacheable(&self) -> bool {
        let verified = self
            .verified_rust_write_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        let snapshots = self.inner.selected_workspace_snapshots();
        snapshots
            .get("rust")
            .and_then(|snapshot| {
                self.inner
                    .analyzer_store()
                    .try_rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
            })
            .is_some_and(|live| live == verified)
    }
    fn resolution_context_ready(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        epoch: &str,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::store::StoreError> {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("rust") else {
            if let Some(error) = self.inner.source_publication_error() {
                return Err(error.clone());
            }
            return Ok(false);
        };
        let candidate_fence =
            if brokk_bifrost_core::analyzer::carried_context::has_candidate_publication() {
                let Some(fence) = store.building_candidate_fence_id(&snapshot.workspace_id) else {
                    return Ok(false);
                };
                Some(fence)
            } else {
                None
            };
        let Some((derivation, derivation_generation)) =
            current_readiness_derivation(store.as_ref())
        else {
            return Ok(false);
        };
        let mut second_look = false;
        let mut second_stamp = None;
        loop {
            let Some(rust_write_epoch) =
                store.wait_for_rust_resolution_idle(&snapshot.workspace_id, cancellation)
            else {
                return Ok(false);
            };
            let carried = second_stamp.take();
            if carried.is_some_and(|(_, epoch)| epoch != rust_write_epoch) {
                second_look = false;
            }
            let stamp = carried
                .filter(|(_, epoch)| *epoch == rust_write_epoch)
                .map(|(stamp, _)| stamp)
                .or_else(|| {
                    quiescent_publication_stamp(
                        store.as_ref(),
                        cancellation,
                        rust_write_epoch,
                        &snapshot.workspace_id,
                    )
                });
            if stamp.is_none() && candidate_fence.is_none() {
                if !cancellation.is_cancelled()
                    && store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
                        != Some(rust_write_epoch)
                {
                    second_look = false;
                    second_stamp = None;
                    continue;
                }
                return Ok(false);
            }
            let (cold, paths, receipt, non_head, verified) = {
                let state = self.resolution_context.read().unwrap();
                if state.pending_non_rs_overflow {
                    return Ok(false);
                }
                let derivation_matches = state
                    .readiness_derivation
                    .is_none_or(|value| value == (derivation, derivation_generation));
                let receipt = state.receipts.iter().any(|receipt| {
                    derivation_matches
                        && receipt.snapshot == *snapshot
                        && receipt.epoch == epoch
                        && receipt.derivation == derivation
                        && match &receipt.scope {
                            RustResolutionReceiptScope::NonHead {
                                publication_stamp,
                                rust_write_epoch: receipt_epoch,
                            } => {
                                candidate_fence.is_none()
                                    && *receipt_epoch == rust_write_epoch
                                    && stamp == Some(*publication_stamp)
                                    && self
                                        .verified_rust_write_epoch
                                        .load(std::sync::atomic::Ordering::Acquire)
                                        == *receipt_epoch
                            }
                            // Staged readiness is an optimistic claim that the holding flight finished,
                            // not a certificate. Within one process, foreign-workspace publication
                            // waits behind the fence; across processes correctness rests on read-time
                            // stops: placement Gap/None -> rust_placement_unpublished, the roster-checked
                            // selection fill (RustRosterState), and route point reads -> RustRouteUnavailable.
                            RustResolutionReceiptScope::StagedCandidate { fence } => {
                                candidate_fence.as_ref() == Some(fence)
                            }
                        }
                });
                (
                    state.cold_non_rs_probes_verified.as_ref() == Some(snapshot),
                    state
                        .pending_non_rs_changes
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>(),
                    receipt,
                    derivation_matches
                        && candidate_fence.is_none()
                        && state.receipts.iter().any(|receipt| {
                            receipt.snapshot == *snapshot
                                && receipt.epoch == epoch
                                && receipt.derivation == derivation
                                && matches!(
                                    receipt.scope,
                                    RustResolutionReceiptScope::NonHead { .. }
                                )
                        }),
                    derivation_matches
                        && state.verified.as_ref().is_some_and(|witness| {
                            witness.snapshot == *snapshot
                                && witness.epoch == epoch
                                && stamp == Some(witness.publication_stamp)
                                && witness.rust_write_epoch == rust_write_epoch
                                && self
                                    .verified_rust_write_epoch
                                    .load(std::sync::atomic::Ordering::Acquire)
                                    == witness.rust_write_epoch
                        }),
                )
            };
            let head_needed = second_look || (!verified && !receipt);
            let non_head_needed = non_head && !verified && !receipt;
            // If the head gate is skipped, its cancellation and invalidation
            // checks still occur before deciding whether a snapshot is needed.
            let invalidated_after_skipped_head = if head_needed {
                None
            } else {
                if cancellation.is_cancelled() {
                    return Ok(false);
                }
                Some(
                    self.verified_rust_write_epoch
                        .load(std::sync::atomic::Ordering::Acquire)
                        == INVALIDATED_RUST_WRITE_EPOCH,
                )
            };
            let needs_other_checks = !cold
                || invalidated_after_skipped_head.unwrap_or(false)
                || (!verified && !receipt && !self.can_write());
            if !head_needed
                && !needs_other_checks
                && !paths.is_empty()
                && store.rust_pending_paths_force_reconcile(&paths)
            {
                return Ok(false);
            }
            // filesystem probe callback: outside the snapshot by nature (filesystem). The callback captures only the project; the `Project` trait cannot statically exclude a store (`SelectedConfigurationProject` holds one, workspace.rs:650-663), but the exact-path probe delegates to the nested project's filesystem check (workspace.rs:1600-1605). The detector's zero pool-checkout and zero writer-entry counters inside the window are the runtime check that it issues no SQL.
            let project = self.inner.project();
            let probe = |path: &std::path::Path| {
                if cancellation.is_cancelled() {
                    return brokk_bifrost_core::analyzer::project::ProjectPathAbsence::PresentOrUnproven;
                }
                #[cfg(test)]
                RUST_READINESS_FS_PROBES.with(|count| count.set(count.get() + 1));
                project.probe_exact_path_absence(path)
            };
            let pending_only = candidate_fence.is_none()
                && !head_needed
                && !needs_other_checks
                && !paths.is_empty();
            let needs_view = head_needed || needs_other_checks || !paths.is_empty();
            let mut view_ready = true;
            if pending_only {
                view_ready =
                    match store.rust_pending_paths_readiness(snapshot, &paths, cancellation) {
                        Ok(needs_reconcile) => !needs_reconcile,
                        Err(error) if error.is_cancelled() => return Ok(false),
                        Err(error) => return Err(error),
                    };
            } else if needs_view {
                let mut evaluate = |view: &mut dyn brokk_bifrost_analysis::analyzer::store::RustReadinessSnapshot| {
                    if head_needed && !view.head_ready()? { return Ok(false); }
                    if cancellation.is_cancelled() { return Ok(false); }
                    if non_head_needed && view.distinct_from_head()? != Some(true) { return Ok(false); }
                    if cancellation.is_cancelled() { return Ok(false); }
                    let invalidated = invalidated_after_skipped_head.unwrap_or_else(||
                        self.verified_rust_write_epoch.load(std::sync::atomic::Ordering::Acquire)
                            == INVALIDATED_RUST_WRITE_EPOCH);
                    if (invalidated || (!verified && !receipt && !self.can_write())) && view.roster_unpublished()? { return Ok(false); }
                    if !cold || invalidated {
                        if view.damaged()? { return Ok(false); }
                        if cancellation.is_cancelled() { return Ok(false); }
                        if view.non_rs_probes_changed(&probe, cancellation)? { return Ok(false); }
                    }
                    if cancellation.is_cancelled() { return Ok(false); }
                    if !paths.is_empty() && view.pending_paths_need_reconcile(&paths)? { return Ok(false); }
                    if cancellation.is_cancelled() { return Ok(false); }
                    Ok(true)
                };
                view_ready =
                    match store.with_rust_readiness_snapshot(snapshot, cancellation, &mut evaluate)
                    {
                        Ok(ready) => ready,
                        Err(error) if error.is_cancelled() => return Ok(false),
                        Err(error) => return Err(error),
                    };
            }
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            #[cfg(test)]
            if view_ready {
                let probe = RUST_READINESS_PROBE.with(|probe| probe.borrow_mut().take());
                if let Some(probe) = probe {
                    probe();
                }
            }
            if view_ready
                && receipt
                && let Some(fence) = &candidate_fence
            {
                return Ok(!cancellation.is_cancelled()
                    && store
                        .building_candidate_fence_id(&snapshot.workspace_id)
                        .as_ref()
                        == Some(fence));
            }
            if store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
                != Some(rust_write_epoch)
            {
                second_look = false;
                second_stamp = None;
                continue;
            }
            let Some(first) = stamp else {
                return Ok(false);
            };
            if !second_look {
                let Some(after) = quiescent_publication_stamp(
                    store.as_ref(),
                    cancellation,
                    rust_write_epoch,
                    &snapshot.workspace_id,
                ) else {
                    if !cancellation.is_cancelled()
                        && store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
                            != Some(rust_write_epoch)
                    {
                        second_look = false;
                        second_stamp = None;
                        continue;
                    }
                    return Ok(false);
                };
                if cancellation.is_cancelled() {
                    return Ok(false);
                }
                if store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
                    != Some(rust_write_epoch)
                {
                    second_look = false;
                    second_stamp = None;
                    continue;
                }
                if after != first {
                    second_look = true;
                    second_stamp = Some((after, rust_write_epoch));
                    continue;
                }
            }
            if !view_ready {
                return Ok(false);
            }
            let stamp = first;
            if store.rust_derivation_override_generation() != derivation_generation {
                return Ok(false);
            }
            let mut state = self.resolution_context.write().unwrap();
            state.readiness_derivation = Some((derivation, derivation_generation));
            state.cold_non_rs_probes_verified = Some(snapshot.clone());
            if non_head {
                for receipt in &mut state.receipts {
                    if receipt.snapshot == *snapshot
                        && receipt.epoch == epoch
                        && receipt.derivation == derivation
                        && let RustResolutionReceiptScope::NonHead {
                            publication_stamp,
                            rust_write_epoch: receipt_epoch,
                        } = &mut receipt.scope
                    {
                        *publication_stamp = stamp;
                        *receipt_epoch = rust_write_epoch;
                    }
                }
                self.verified_rust_write_epoch
                    .store(rust_write_epoch, std::sync::atomic::Ordering::Release);
            } else if !receipt {
                state.verified = Some(RustReadinessWitness {
                    snapshot: snapshot.clone(),
                    epoch: epoch.to_owned(),
                    publication_stamp: stamp,
                    rust_write_epoch,
                });
                self.verified_rust_write_epoch
                    .store(rust_write_epoch, std::sync::atomic::Ordering::Release);
            }
            for path in paths {
                state.pending_non_rs_changes.remove(&path);
            }
            return Ok(true);
        }
    }
    fn ensure_resolution_context(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        use brokk_bifrost_analysis::analyzer::ResolutionNotPreparedSite as Site;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome as Outcome;
        if cancellation.is_cancelled() {
            return Ok(Outcome::Cancelled);
        }
        #[cfg(any(test, feature = "test-support"))]
        if brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::take_rust_context_prepare_failure_for_test(self.inner.project().root()) {
            return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new("injected Rust context preparation failure"));
        }
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("rust").cloned() else {
            if let Some(error) = self.inner.source_publication_error() {
                return Err(error.clone());
            }
            return Ok(Outcome::NotPrepared(Site::SnapshotMissing));
        };
        let candidate_fence =
            if brokk_bifrost_core::analyzer::carried_context::has_candidate_publication() {
                let Some(fence) = store.building_candidate_fence_id(&snapshot.workspace_id) else {
                    return Ok(Outcome::NotPrepared(Site::CandidateFenceMissing));
                };
                Some(fence)
            } else {
                None
            };
        if !store.candidate_context_is_reversible(&snapshot)? {
            return Ok(Outcome::NotPrepared(Site::CandidateIrreversible));
        }
        let ready = store.rust_resolution_context_ready(&snapshot)?;
        let invalidated = self
            .verified_rust_write_epoch
            .load(std::sync::atomic::Ordering::Acquire)
            == INVALIDATED_RUST_WRITE_EPOCH;
        let (cold_verified, overflow, paths) = {
            let state = self.resolution_context.read().unwrap();
            (
                state.cold_non_rs_probes_verified.as_ref() == Some(&snapshot),
                state.pending_non_rs_overflow,
                state
                    .pending_non_rs_changes
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        };
        let covered_paths = paths.clone();
        let incarnation = store.capture_workspace_projection_incarnation(&snapshot)?;
        #[cfg(any(test, feature = "test-support"))]
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::run_rust_listing_reconcile_observer_for_test(&snapshot);
        #[cfg(test)]
        RUST_ENSURE_BEFORE_RECONCILE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        let worker = self.clone();
        let worker_store = Arc::clone(store);
        let worker_snapshot = snapshot.clone();
        let cancel = cancellation.clone();
        let report = Arc::new(std::sync::Mutex::new(None));
        let worker_report = Arc::clone(&report);
        let preparation = store.prepare_candidate_context(
            &snapshot.workspace_id,
            Box::new(move || {
                let probe =
                    |path: &std::path::Path| worker.inner.project().probe_exact_path_absence(path);
                let result =
                    if ready && !overflow && !paths.is_empty() && cold_verified && !invalidated {
                        #[cfg(test)]
                        if let Some((workspace, changed, _)) =
                            &mut *RUST_RECONCILE_BRANCHES.lock().unwrap()
                            && workspace.as_str() == worker_snapshot.workspace_id.as_str()
                        {
                            *changed += 1;
                        }
                        worker_store.reconcile_rust_crates_after_changes_with_probe(
                            &worker_snapshot,
                            &worker_snapshot,
                            incarnation,
                            &paths,
                            Some(&probe),
                            &cancel,
                        )?
                    } else {
                        #[cfg(test)]
                        if let Some((workspace, _, unless_current)) =
                            &mut *RUST_RECONCILE_BRANCHES.lock().unwrap()
                            && workspace.as_str() == worker_snapshot.workspace_id.as_str()
                        {
                            *unless_current += 1;
                        }
                        worker_store.reconcile_rust_crates_unless_current_with_probe_and_changes(
                            &worker_snapshot,
                            incarnation,
                            Some(&probe),
                            !cold_verified || invalidated,
                            &paths,
                            overflow,
                            &cancel,
                        )?
                    };
                if result.cancelled || cancel.is_cancelled() {
                    return Err(
                        brokk_bifrost_analysis::analyzer::store::StoreError::cancelled(
                            "Rust resolution reconciliation cancelled",
                        ),
                    );
                }
                worker_store.mark_pending_resolution_statistics();
                let notify_worker = worker.clone();
                let notify_report = result.clone();
                worker_store.after_candidate_commit(
                    &worker_snapshot.workspace_id,
                    Box::new(move || {
                        notify_worker
                            .inner
                            .snapshot_caches()
                            .derivations()
                            .forget_rust_units(&notify_report);
                    }),
                );
                *worker_report.lock().unwrap() = Some(result);
                Ok(())
            }),
        );
        if let Err(error) = preparation {
            return if error.is_cancelled() {
                Ok(Outcome::Cancelled)
            } else {
                Err(error)
            };
        }
        if let Err(error) = store.run_candidate_context_preparations(&snapshot.workspace_id) {
            return if error.is_cancelled() {
                Ok(Outcome::Cancelled)
            } else {
                Err(error)
            };
        }
        let Some(report) = report.lock().unwrap().take() else {
            return Ok(Outcome::NotPrepared(Site::ReportMissing));
        };
        if !report.rust_attempt_is_terminal() {
            return Ok(Outcome::NotPrepared(Site::ReportNonterminal));
        }
        // Capture before the durable check so a concurrent Rust publisher
        // cannot turn an older proof into a receipt for its newer epoch.
        let Some(mut rust_write_epoch) =
            store.wait_for_rust_resolution_idle(&snapshot.workspace_id, cancellation)
        else {
            return Ok(if cancellation.is_cancelled() {
                Outcome::Cancelled
            } else {
                Outcome::NotPrepared(Site::WriteEpochMissing)
            });
        };
        let cancelled_or_unprepared = || {
            if cancellation.is_cancelled() {
                Outcome::Cancelled
            } else {
                Outcome::NotPrepared(Site::QuiescentProofMissing)
            }
        };
        // A current head needs a durable attempt stamp. A historical snapshot
        // instead needs proof that it remains distinct from the current head.
        #[cfg(test)]
        RUST_ENSURE_BEFORE_READINESS_VIEW.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        let mut check_head =
            |view: &mut dyn brokk_bifrost_analysis::analyzer::store::RustReadinessSnapshot| {
                Ok(view.head_ready()?
                    && (!invalidated || (!view.damaged()? && !view.roster_unpublished()?)))
            };
        let head_ready =
            match store.with_rust_readiness_snapshot(&snapshot, cancellation, &mut check_head) {
                Ok(ready) => ready,
                Err(error) if error.is_cancelled() => return Ok(Outcome::Cancelled),
                Err(error) => return Err(error),
            };
        if !head_ready
            && let Some(fence) = &candidate_fence
            && (!report.candidate_final_publication_staged
                || store
                    .building_candidate_fence_id(&snapshot.workspace_id)
                    .as_deref()
                    != Some(fence.as_str()))
        {
            return Ok(Outcome::NotPrepared(Site::CandidatePublicationUnconfirmed));
        }
        let checked_stamp = if head_ready || candidate_fence.is_none() {
            let proof = match verify_quiescent_rust_proof(
                store.as_ref(),
                cancellation,
                &snapshot.workspace_id,
                || {
                    #[cfg(test)]
                    RUST_ENSURE_BEFORE_PROOF_VIEW.with(|hook| {
                        if let Some(hook) = hook.borrow_mut().take() {
                            hook();
                        }
                    });
                    let mut check = |view: &mut dyn brokk_bifrost_analysis::analyzer::store::RustReadinessSnapshot| {
                        if head_ready {
                            Ok(view.head_ready()? && (!invalidated || (!view.damaged()? && !view.roster_unpublished()?)))
                        } else {
                            Ok(view.distinct_from_head()? == Some(true))
                        }
                    };
                    store.with_rust_readiness_snapshot(&snapshot, cancellation, &mut check)
                },
            ) {
                Ok(proof) => proof,
                Err(error) if error.is_cancelled() => return Ok(Outcome::Cancelled),
                Err(error) => return Err(error),
            };
            let Some((stamp, proof_epoch)) = proof else {
                return Ok(cancelled_or_unprepared());
            };
            rust_write_epoch = proof_epoch;
            Some(stamp)
        } else {
            None
        };
        let head_stamp = head_ready.then_some(checked_stamp).flatten();
        let receipt_scope = if head_ready {
            None
        } else if let Some(fence) = candidate_fence {
            // Staged readiness is an optimistic claim that the holding flight finished,
            // not a certificate. Within one process, foreign-workspace publication
            // waits behind the fence; across processes correctness rests on read-time
            // stops: placement Gap/None -> rust_placement_unpublished, the roster-checked
            // selection fill (RustRosterState), and route point reads -> RustRouteUnavailable.
            Some(RustResolutionReceiptScope::StagedCandidate { fence })
        } else {
            Some(RustResolutionReceiptScope::NonHead {
                publication_stamp: checked_stamp.expect("non-head proof has a checked stamp"),
                rust_write_epoch,
            })
        };
        let Some((derivation, derivation_generation)) =
            current_readiness_derivation(store.as_ref())
        else {
            return Ok(Outcome::NotPrepared(Site::ReadinessDerivationMissing));
        };
        let mut state = self.resolution_context.write().unwrap();
        state.readiness_derivation = Some((derivation, derivation_generation));
        for path in covered_paths {
            state.pending_non_rs_changes.remove(&path);
        }
        state.cold_non_rs_probes_verified = Some(snapshot.clone());
        if overflow {
            state.pending_non_rs_overflow = false;
        }
        if let Some(publication_stamp) = head_stamp {
            state.verified = Some(RustReadinessWitness {
                snapshot: snapshot.clone(),
                epoch: brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(self).to_owned(),
                publication_stamp,
                rust_write_epoch,
            });
            self.verified_rust_write_epoch
                .store(rust_write_epoch, std::sync::atomic::Ordering::Release);
        }
        if let Some(scope) = receipt_scope {
            if let RustResolutionReceiptScope::NonHead {
                rust_write_epoch, ..
            } = &scope
            {
                self.verified_rust_write_epoch
                    .store(*rust_write_epoch, std::sync::atomic::Ordering::Release);
            }
            if state.receipts.len() == RUST_NON_HEAD_RECEIPT_LIMIT {
                state.receipts.remove(0);
            }
            state.receipts.push(RustResolutionReceipt {
                snapshot,
                derivation,
                epoch: brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(self),
                scope,
            });
        }
        Ok(Outcome::Ready)
    }
}

impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for RustAnalyzer {
    fn resolution_backfill_provider(
        &self,
    ) -> Option<
        &dyn brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider,
    > {
        Some(self)
    }
    fn analyzer(&self) -> &dyn IAnalyzer {
        self
    }

    fn program_semantics_provider(
        &self,
    ) -> &dyn crate::analyzer::semantic::ProgramSemanticsProvider {
        self
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        IAnalyzer::type_hierarchy_provider(self)
    }

    fn type_alias_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider> {
        IAnalyzer::type_alias_provider(self)
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }

    fn update(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(IAnalyzer::update_with_listing(self, changed_files, listing))
    }

    fn listing_changed(
        &self,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> bool {
        self.inner.rust_listing_changed(listing).unwrap_or(true)
    }

    fn update_all_with_progress(
        &self,
        progress: Option<BuildProgress>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(RustAnalyzer::update_all_with_progress(self, progress))
    }

    fn inherit_owner_preparation(
        &self,
        owner: &dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer,
    ) {
        if let Some(owner) = owner.as_any().downcast_ref::<Self>() {
            self.inherit_request_preparation(owner);
        }
    }

    brokk_bifrost_analysis::delegate_generation_membership_updates!(RustAnalyzer, |next: &mut RustAnalyzer| next.fork_resolution_context(), pin: |next: &mut RustAnalyzer| next.detach_resolution_context(), detach: |next: &mut RustAnalyzer| next.share_resolution_context_for_pack_activation());

    #[cfg(any(test, feature = "test-support"))]
    fn clear_retained_file_states_for_test(&mut self) {
        self.inner.clear_retained_file_states_for_test();
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn clone_box(
        &self,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(Clone::clone(self))
    }
}

pub(super) mod dependency_packs {

    use crate::analyzer::semantic_model::DependencyDiscoveryOutcome;

    use crate::analyzer::semantic_model::DependencyPackAdapter;

    use crate::analyzer::semantic_model::DependencyPackLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver;

    use crate::analyzer::semantic_model::DependencyResolverBounds;

    use brokk_bifrost_analysis::analyzer::workspace::READS_FILES_ONLY;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::project::Project;

    use crate::analyzer::RustDependencyPackAdapter;

    use crate::analyzer::resolve_rust_semantic_pack_dependencies;

    pub(crate) struct CargoDependencyResolver;

    impl DependencyResolver for CargoDependencyResolver {
        fn is_discovery_candidate(&self, rel_path: &std::path::Path) -> bool {
            super::file_dependency_evidence::cargo_input(rel_path)
                || super::toolchain_evidence::rust_toolchain_input(rel_path)
        }

        fn is_discovery_membership_candidate(&self, rel_path: &std::path::Path) -> bool {
            // The stdlib host-unit census observes Rust source membership,
            // including newly added build scripts and unowned source units.
            self.is_discovery_candidate(rel_path)
                || brokk_bifrost_core::analyzer::Language::from_path(rel_path)
                    == brokk_bifrost_core::analyzer::Language::Rust
        }

        fn adapter(&self) -> &'static dyn DependencyPackAdapter {
            &RustDependencyPackAdapter
        }

        fn dependency_inputs(&self) -> &'static [&'static str] {
            &["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"]
        }

        fn bounds(&self, _config: &AnalyzerConfig) -> DependencyResolverBounds {
            READS_FILES_ONLY
        }

        fn resolve(
            &self,
            config: &AnalyzerConfig,
            project: &dyn Project,
            _digests: &brokk_bifrost_core::content_digest::ContentDigestCache,
            _verifications: &brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications,
            limits: &DependencyPackLimits,
            cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        ) -> DependencyDiscoveryOutcome {
            resolve_rust_semantic_pack_dependencies(&config.rust, project, limits, cancellation)
        }
    }

    #[cfg(test)]
    #[test]
    fn cargo_discovery_membership_tracks_census_without_reading_source_bodies() {
        use std::path::PathBuf;
        let resolver = CargoDependencyResolver;
        let same = [0u8; 32];
        let check = |path: &str| {
            brokk_bifrost_analysis::analyzer::semantic_model::discovery_membership_unchanged(
                &resolver,
                &[PathBuf::from(path)],
                &[],
                &same,
                &same,
            )
        };
        assert!(!check("src/new.rs"));
        assert!(!check("src/new.RS"));
        assert!(!check("build.rs"));
        assert!(!resolver.is_discovery_candidate(std::path::Path::new("build.rs")));
        assert!(check("README.md"));
        assert!(
            !brokk_bifrost_analysis::analyzer::semantic_model::discovery_membership_unchanged(
                &resolver,
                &[],
                &[PathBuf::from("build.rs")],
                &same,
                &same,
            )
        );
        assert!(!check("crates/x/Cargo.toml"));
        assert!(!check("rust-toolchain.toml"));
    }
}

/// The `rust_import_alias` domain over one Rust file.
fn rust_import_alias_paths(
    analyzer: &dyn IAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &ProjectFile,
    generation: u64,
    request: &mut brokk_bifrost_analysis::analyzer::structural::rewrite_paths::RewritePathRequest<
        '_,
    >,
) -> brokk_bifrost_analysis::analyzer::structural::rewrite_paths::FileRewritePaths {
    use brokk_bifrost_analysis::analyzer::structural::rewrite_paths::FileRewritePaths;

    use brokk_bifrost_analysis::analyzer::structural::rewrite_paths::LineIndex;

    use brokk_bifrost_analysis::analyzer::structural::rewrite_paths::RewritePathCompleteness;

    use brokk_bifrost_analysis::analyzer::structural::rewrite_paths::RewritePathIncompleteReason;
    use brokk_bifrost_core::analyzer::structural::rewrite_path::{
        RewriteDomainKind, RewriteOrigin, RewriteOutcome, RewritePath, RewriteTrace,
    };
    use brokk_bifrost_rust::graph_support::resolve_module_package_traced_while;
    let domain = RewriteDomainKind::RustImportAlias;
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
    let Some(rust) = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        crate::analyzer::RustAnalyzer,
    >(analyzer) else {
        return FileRewritePaths::incomplete(
            vec![RewritePathIncompleteReason::NoDomainAnalyzer(domain)],
            generation,
        );
    };
    let Some(source) = analyzer.indexed_source(file) else {
        return FileRewritePaths::incomplete(
            vec![RewritePathIncompleteReason::NoIndexedSource],
            generation,
        );
    };
    let lines = LineIndex::build(&source);

    let mut reasons = Vec::new();
    let mut paths = Vec::new();
    let mut seen_origins: HashSet<String> = HashSet::default();
    for import in brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider::import_info_of(
        rust, token, file,
    ) {
        if request.cancellation.is_cancelled() {
            reasons.push(RewritePathIncompleteReason::Cancelled);
            break;
        }
        // A wildcard binds no single name, so it has no root the alias rule
        // can rewrite, and the binder records no rewritable root for it.
        if import.is_wildcard {
            continue;
        }
        let (Some(local_name), Some(span)) = (import.local_name(), import.binder_span) else {
            continue;
        };
        if !seen_origins.insert(local_name.to_string()) {
            continue;
        }
        let mut trace = RewriteTrace::default();
        // The resolved name is not this consumer's output, but failure still
        // prevents a complete account of how the instrumented chase terminated.
        if let Err(error) = resolve_module_package_traced_while(
            rust,
            scope.token(),
            file,
            local_name,
            Some(&mut trace),
            &|| !request.cancellation.is_cancelled(),
        ) {
            use brokk_bifrost_rust::graph_support::{ReferenceContextError, RustCargoRouteError};
            reasons.push(match error {
                ReferenceContextError::CargoRoutes(RustCargoRouteError::Unavailable) => {
                    RewritePathIncompleteReason::CanonicalFactsUnavailable
                }
                ReferenceContextError::Interrupted
                | ReferenceContextError::CargoRoutes(RustCargoRouteError::Cancelled) => {
                    RewritePathIncompleteReason::Cancelled
                }
            });
            break;
        }
        let (declared_bound, steps, outcome) = trace.into_parts();
        // A specifier whose root no alias rewrites never engaged the domain,
        // so it is not a path through it.
        if steps.is_empty() {
            continue;
        }
        let outcome = outcome.unwrap_or(RewriteOutcome::ExceededBudget {
            explored: steps.len(),
        });
        paths.push(RewritePath {
            domain,
            origin: RewriteOrigin {
                file: file.clone(),
                specifier: local_name.to_string(),
                range: lines.range(span.start_byte, span.end_byte),
            },
            declared_bound,
            steps,
            outcome,
            generation,
        });
    }
    paths.sort_by_key(|path| {
        (
            path.origin.range.start_byte,
            path.origin.range.end_byte,
            path.origin.specifier.clone(),
        )
    });
    FileRewritePaths {
        paths,
        completeness: RewritePathCompleteness::from_reasons(reasons),
        generation,
    }
}

impl RustAnalyzer {
    fn recorded_rust_inventory(
        &self,
        kind: brokk_bifrost_analysis::analyzer::read_ledger::LookupKind,
        name: &str,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows,
        RustCargoRouteError,
    > {
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion;
        let question = LookupQuestion::Name {
            language: Some(Language::Rust),
            name: name.into(),
        };
        self.recorded_rust_inventory_question(kind, question)
    }

    fn recorded_rust_inventory_question(
        &self,
        kind: brokk_bifrost_analysis::analyzer::read_ledger::LookupKind,
        question: brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows,
        RustCargoRouteError,
    > {
        self.recorded_rust_inventory_question_with_completeness(kind, question)
            .map(|(rows, _)| rows)
    }

    fn recorded_rust_inventory_question_with_completeness(
        &self,
        kind: brokk_bifrost_analysis::analyzer::read_ledger::LookupKind,
        question: brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion,
    ) -> Result<
        (
            brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows,
            bool,
        ),
        RustCargoRouteError,
    > {
        use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
        use brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryReadinessMemo;
        #[cfg(test)]
        if let Some(fault) = test_support::injected_fault(kind.into()) {
            return match fault {
                test_support::InventoryFault::Cancelled => Err(RustCargoRouteError::Cancelled),
                test_support::InventoryFault::Store => self.store_result_or_unavailable(
                    Err(
                        brokk_bifrost_analysis::analyzer::store::StoreError::corrupt(
                            "injected inventory failure",
                        ),
                    ),
                    || format!("reading Rust inventory {kind:?} for {question:?}"),
                ),
            };
        }
        let snapshots = self.inner.selected_workspace_snapshots();
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let readiness = self
            .inner
            .active_query_request_memo::<RustInventoryReadinessMemo>()
            .unwrap_or_default();
        let result = self.analyzer_store().rust_inventory_answer(
            snapshots.as_ref(),
            kind,
            &question,
            &cancellation,
            usize::MAX,
            &readiness,
        );
        if cancellation.is_cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        let answer = self
            .store_result_or_unavailable(result, || {
                format!("reading Rust inventory {kind:?} for {question:?}")
            })?
            .ok_or(RustCargoRouteError::Unavailable)?;
        self.inner
            .record_read(ReadKey::lookup(kind, question, answer.digest));
        for reason in &answer.incomplete {
            self.inner.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                    format!("Rust inventory {kind:?} is incomplete: {reason:?}").into(),
                ),
            );
        }
        Ok((answer.rows, answer.incomplete.is_empty()))
    }
}

#[cfg(test)]
pub(crate) struct RustSelectedOperationOpenReportForTest<'a> {
 pub(crate) outcome: brokk_bifrost_store::analyzer::store::Result<brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome<'a, 'a>>,
}
#[cfg(test)]
impl RustAnalyzer {
    pub(crate) fn open_selected_rust_operation_for_test(
        &self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> RustSelectedOperationOpenReportForTest<'_> {
        use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

        let snapshots = self.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        // Every returned report follows an overlay attempt. Identity admission
        // belongs to callers; cancellation is handled by overlay preparation.
        let outcome = match self
            .inner
            .selected_rust_resolution_overlay_inputs(snapshots.as_ref(), cancellation)
        {
            Ok(SelectedResolutionOverlayInputsOutcome::Ready {
                masks,
                content_mounts,
            }) => {
                let input = self
                    .selected_resolution_operation_input(snapshots.as_ref(), &languages, &masks)
                    .with_content_mounts(content_mounts);
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(self.inner
                    .analyzer_store().as_ref())
                    .open_selected_resolution_operation(input, cancellation)
            }
            Ok(SelectedResolutionOverlayInputsOutcome::Unavailable(reason)) => Ok(brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Unavailable(reason)),
            Ok(SelectedResolutionOverlayInputsOutcome::Stale(reason)) => Ok(brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Stale(reason)),
            Ok(SelectedResolutionOverlayInputsOutcome::Cancelled) => {
                Ok(brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Cancelled)
            }
            Err(error) => Err(error),
        };
        RustSelectedOperationOpenReportForTest { outcome }
    }
}

/// Classify only the answer refusal: all acquisition and overlay causes retry.
fn local_glob_bridge_stop_scope(
    cause: &brokk_bifrost_analysis::analyzer::semantic::derivation::UnavailableCause,
) -> brokk_bifrost_analysis::analyzer::ProofStopScope {
    use brokk_bifrost_analysis::analyzer::ProofStopScope;
    use brokk_bifrost_analysis::analyzer::semantic::derivation::{
        IncompleteReason, UnavailableCause,
    };
    if *cause == UnavailableCause::Incomplete(IncompleteReason::Answer) {
        ProofStopScope::GlobalRequestStableGlobAbsence
    } else {
        ProofStopScope::Global
    }
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#22308: pre-seeded absent or already-acquired Rust captures must fail closed")]
    fn acquire_configuration_inputs_rejects_invalid_phase() {
        use super::RustSupport;
        use brokk_bifrost_analysis::analyzer::store::{
            RustCargoConfigurationCapture, StoreLanguageSupport, WorkspaceConfigurationCapture,
            WorkspaceConfigurationInput,
        };
        use brokk_bifrost_core::analyzer::project::TestProject;
        let temp = tempfile::tempdir().unwrap();
        let project = TestProject::new(
            temp.path().to_path_buf(),
            brokk_bifrost_core::analyzer::Language::Rust,
        );
        let mut absent = WorkspaceConfigurationCapture {
            inputs: vec![WorkspaceConfigurationInput::absent(".cargo/config".into())],
            ..Default::default()
        };
        let error = RustSupport
            .acquire_configuration_inputs_for_capture(&project, &mut absent)
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!absent.inputs[0].file_present);
        assert!(absent.rust_cargo.is_none());

        let mut acquired = WorkspaceConfigurationCapture {
            rust_cargo: Some(RustCargoConfigurationCapture {
                view: Default::default(),
                external_reads: Default::default(),
            }),
            ..Default::default()
        };
        let error = RustSupport
            .acquire_configuration_inputs_for_capture(&project, &mut acquired)
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(acquired.rust_cargo.is_some());
        assert!(acquired.inputs.is_empty());
    }

    #[test]
    #[hardwon("#21193: activation discarded a readiness proof published on its source")]
    fn activation_shares_later_readiness_and_snapshot_key() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationPlacementReadiness;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;

        let (_fixture, source) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='activation_readiness'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let mut candidate = source.clone();
        candidate.share_resolution_context_for_pack_activation();
        assert!(Arc::ptr_eq(
            &source.resolution_context,
            &candidate.resolution_context
        ));
        {
            let mut state = source.resolution_context.write().unwrap();
            state.cold_non_rs_probes_verified = None;
            state.verified = None;
        }
        let store = source.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        assert!(matches!(source.ensure_resolution_context(&store, &token).unwrap(),
            brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome::Ready));
        let epoch = source.resolution_epoch();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let pinned_before = concrete.rust_pinned_selection_counts_for_test();
        assert!(
            candidate
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        assert_eq!(
            concrete.rust_pinned_selection_counts_for_test(),
            pinned_before
        );

        let (derivation, derivation_generation) =
            current_readiness_derivation(store.as_ref()).unwrap();
        let readiness = RustDeclarationPlacementReadiness {
            resolution_context: Arc::clone(&candidate.resolution_context),
            verified_rust_write_epoch: Arc::clone(&candidate.verified_rust_write_epoch),
            epoch,
            derivation,
            derivation_generation,
        };
        let selected = source.inner.selected_workspace_snapshots();
        assert!(readiness.is_ready(store.as_ref(), &selected));
        let mut other = (*selected).clone();
        other.get_mut("rust").unwrap().revision += 1;
        assert!(!readiness.is_ready(store.as_ref(), &other));
        assert!(readiness.is_ready(store.as_ref(), &selected));
    }

    #[test]
    #[hardwon("#21193: path-only Rust updates lost the verified non-Rust probe latch")]
    fn path_only_update_rekeys_verified_probe_latch() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers=['a','b']\nresolver='2'\n",
            ),
            (
                "a/Cargo.toml",
                "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "a/src/lib.rs",
                "#[path=\"missing.inc\"] mod missing; pub fn a() {}\n",
            ),
            (
                "b/Cargo.toml",
                "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "b/src/lib.rs",
                "#[path=\"missing.inc\"] mod missing; pub fn b() {}\n",
            ),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        assert!(
            analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        let old = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        assert_eq!(
            analyzer
                .resolution_context
                .read()
                .unwrap()
                .cold_non_rs_probes_verified
                .as_ref(),
            Some(&old)
        );
        let root = analyzer.inner.project().root().to_path_buf();
        std::fs::write(
            root.join("a/src/lib.rs"),
            "#[path=\"missing.inc\"] mod missing; pub fn a() { let _ = 1; }\n",
        )
        .unwrap();
        std::fs::write(root.join("a/src/missing.inc"), "pub struct Generated;\n").unwrap();
        let changed = BTreeSet::from([
            ProjectFile::new(root.clone(), "a/src/lib.rs"),
            ProjectFile::new(root.clone(), "a/src/missing.inc"),
        ]);
        let (updated, effects) = analyzer.update_with_listing_report(&changed, None);
        assert!(matches!(effects, UpdateEffects::Paths(_)), "{effects:?}");
        let next = updated.inner.selected_workspace_snapshots()["rust"].clone();
        assert_ne!(old, next);
        assert_eq!(
            updated
                .resolution_context
                .read()
                .unwrap()
                .cold_non_rs_probes_verified
                .as_ref(),
            Some(&next)
        );
        // A concurrent reader may publish the successor's durable head while
        // this updated view still owns its pending path and carried proof.
        let mut preparer = updated.clone();
        preparer.fork_resolution_context();
        assert!(matches!(
            preparer.ensure_resolution_for_tool(&token, &token).unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(store.rust_resolution_context_ready(&next).unwrap());
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let before = concrete.rust_pinned_selection_counts_for_test();
        *RUST_RECONCILE_BRANCHES.lock().unwrap() =
            Some((next.workspace_id.as_str().to_owned(), 0, 0));
        let result = updated.ensure_resolution_for_tool(&token, &token).unwrap();
        let after = concrete.rust_pinned_selection_counts_for_test();
        assert!(matches!(
            result,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let (_, changed, unless_current) = RUST_RECONCILE_BRANCHES.lock().unwrap().take().unwrap();
        assert_eq!((changed, unless_current), (1, 0));
        assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1));
        std::fs::write(
            root.join("a/Cargo.toml"),
            "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\ndescription='changed'\n",
        )
        .unwrap();
        let config = BTreeSet::from([ProjectFile::new(root, "a/Cargo.toml")]);
        let (non_path, effects) = updated.update_with_listing_report(&config, None);
        assert!(!matches!(effects, UpdateEffects::Paths(_)), "{effects:?}");
        assert!(
            non_path
                .resolution_context
                .read()
                .unwrap()
                .cold_non_rs_probes_verified
                .is_none()
        );
    }

    #[test]
    #[hardwon("#21193: a path-only update must not rekey another snapshot's probe proof")]
    fn path_update_does_not_rekey_a_different_snapshot_proof() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects;
        let (_fixture, mut analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='other_key'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub fn f() {}\n"),
        ]);
        analyzer.fork_resolution_context();
        let mut other = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        other.revision += 1000;
        analyzer
            .resolution_context
            .write()
            .unwrap()
            .cold_non_rs_probes_verified = Some(other.clone());
        let root = analyzer.inner.project().root().to_path_buf();
        std::fs::write(root.join("src/lib.rs"), "pub fn f() { let _ = 1; }\n").unwrap();
        let (updated, effects) = analyzer.update_with_listing_report(
            &BTreeSet::from([ProjectFile::new(root, "src/lib.rs")]),
            None,
        );
        assert!(matches!(effects, UpdateEffects::Paths(_)), "{effects:?}");
        assert_ne!(updated.inner.selected_workspace_snapshots()["rust"], other);
        assert_eq!(
            updated
                .resolution_context
                .read()
                .unwrap()
                .cold_non_rs_probes_verified
                .as_ref(),
            Some(&other)
        );
    }

    #[test]
    fn retry_owner_matches_rust_delegate_and_separates_workspaces() {
        use super::*;
        let (first, _) = super::test_support::project(&[
            (
                "Cargo.toml",
                "[package]\nname='first'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub fn first() {}"),
        ]);
        let (second, _) = super::test_support::project(&[
            (
                "Cargo.toml",
                "[package]\nname='second'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub fn second() {}"),
        ]);
        let (workspace, delegate) = super::test_support::certified_analyzer(first.path());
        let (other, other_delegate) = super::test_support::certified_analyzer(second.path());
        assert_eq!(
            workspace.analyzer().rust_placement_retry_owner(),
            delegate.rust_placement_retry_owner()
        );
        assert_eq!(
            other.analyzer().rust_placement_retry_owner(),
            other_delegate.rust_placement_retry_owner()
        );
        assert_ne!(
            delegate.rust_placement_retry_owner(),
            other_delegate.rust_placement_retry_owner()
        );
        let mut attempts = 0;
        brokk_bifrost_analysis::analyzer::i_analyzer::run_with_rust_placement_retry(
            workspace.analyzer(),
            None,
            || {
                attempts += 1;
                brokk_bifrost_analysis::analyzer::i_analyzer::run_with_rust_placement_retry(
                    &delegate, None,
                    || {
                        if attempts == 1 {
                            delegate.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                                    brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPlacementUnpublished,
                                ),
                                scope: QueryReadIncomplete::GLOBAL_STOP,
                            });
                        }
                    },
                    || -> Result<brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome, String> { panic!("delegate shares outer retry") },
                    |_, _| panic!("delegate shares outer retry"),
                );
            },
            || {
                Ok::<_, String>(
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(
                        Default::default(),
                    ),
                )
            },
            |_, _| panic!("ready"),
        );
        assert_eq!(attempts, 2);
    }

    #[test]
    fn rust_flight_identity_ignores_publication_progress_but_tracks_inputs() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, prepared) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='flight_identity'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let analyzer = RustAnalyzer::from_inner(prepared.inner.clone());
        let store = analyzer.inner.analyzer_store();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let flight = analyzer.resolution_flight_identity();
        let cold = analyzer.resolution_context_identity();
        concrete.advance_rust_resolution_write_epoch_for_test();
        let advanced = analyzer.resolution_context_identity();
        assert_ne!(cold, advanced);
        assert_eq!(flight, analyzer.resolution_flight_identity());
        let token = brokk_bifrost_core::CancellationToken::new();
        assert!(matches!(
            analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let ready = analyzer.resolution_context_identity();
        assert_ne!(advanced, ready);
        assert_eq!(flight, analyzer.resolution_flight_identity());
        concrete.advance_rust_resolution_write_epoch_for_test();
        assert_ne!(ready, analyzer.resolution_context_identity());
        assert_eq!(flight, analyzer.resolution_flight_identity());
        analyzer
            .resolution_context
            .write()
            .unwrap()
            .pending_non_rs_changes
            .insert("Cargo.toml".into());
        assert_ne!(flight, analyzer.resolution_flight_identity());
    }

    #[test]
    fn placement_witness_is_nonblocking_and_scoped_to_snapshot() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationPlacementReadiness;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;

        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='witness'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        let readiness = RustDeclarationPlacementReadiness {
            resolution_context: Arc::clone(&analyzer.resolution_context),
            verified_rust_write_epoch: Arc::clone(&analyzer.verified_rust_write_epoch),
            epoch,
            derivation: current_readiness_derivation(store.as_ref()).unwrap().0,
            derivation_generation: store.rust_derivation_override_generation(),
        };
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        assert!(readiness.is_ready(store.as_ref(), &snapshots));
        let mut other = (*snapshots).clone();
        other.get_mut("rust").unwrap().revision += 1;
        assert!(!readiness.is_ready(store.as_ref(), &other));
        {
            let _writer = analyzer.resolution_context.write().unwrap();
            assert!(!readiness.is_ready(store.as_ref(), &snapshots));
        }
        readiness.invalidate_verified();
        assert!(!readiness.is_ready(store.as_ref(), &snapshots));
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        assert!(readiness.is_ready(store.as_ref(), &snapshots));
    }

    #[test]
    fn candidate_fence_accepts_verified_unchanged_rust_head() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, DeclarationPlacementReadiness,
        };
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='candidate_head'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let workspace = snapshots.get("rust").unwrap().workspace_id.clone();
        let fence = Arc::clone(&store)
            .begin_pending_candidate_fence_boxed(&workspace, &snapshots)
            .unwrap();
        {
            let _scope = fence.enter_read_scope();
            let readiness = |analyzer: &RustAnalyzer| RustDeclarationPlacementReadiness {
                resolution_context: Arc::clone(&analyzer.resolution_context),
                verified_rust_write_epoch: Arc::clone(&analyzer.verified_rust_write_epoch),
                epoch,
                derivation: current_readiness_derivation(store.as_ref()).unwrap().0,
                derivation_generation: store.rust_derivation_override_generation(),
            };
            assert!(readiness(&analyzer).is_ready(store.as_ref(), &snapshots));
            let fresh = RustAnalyzer::from_inner(analyzer.inner.clone());
            assert!(
                fresh
                    .resolution_context_ready(&store, epoch, &token)
                    .unwrap()
            );
            assert!(readiness(&fresh).is_ready(store.as_ref(), &snapshots));
            let query = AnalyzerQueryScope::capturing_read_incompleteness(&fresh);
            assert!(
                fresh
                    .get_all_declarations()
                    .iter()
                    .any(|unit| unit.identifier() == "Marker")
            );
            assert!(!query.has_rust_placement_unpublished());
            let mut other = (*snapshots).clone();
            other.get_mut("rust").unwrap().revision += 1;
            assert!(!readiness(&fresh).is_ready(store.as_ref(), &other));
        }
        fence.discard().unwrap();
        let direct = RustAnalyzer::from_inner(analyzer.inner.clone());
        assert!(matches!(
            direct.ensure_resolution_context(&store, &token).unwrap(),
            brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome::Ready
        ));
        assert!(direct.inner.declaration_placement_ready_for_query());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r3: a candidate without a matching receipt must close its durable witness"
    )]
    fn rust_candidate_without_receipt_rechecks_racing_commit() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='candidate_race'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        assert!(
            store
                .rust_resolution_context_ready(&snapshots["rust"])
                .unwrap()
        );
        let workspace = snapshots["rust"].workspace_id.clone();
        let fence = Arc::clone(&store)
            .begin_pending_candidate_fence_boxed(&workspace, &snapshots)
            .unwrap();
        let fresh = RustAnalyzer::from_inner(analyzer.inner.clone());
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let token = brokk_bifrost_core::CancellationToken::new();
        let writer = store.clone();
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&fired);
        let _scope = fence.enter_read_scope();
        RUST_READINESS_PROBE.with(|hook| *hook.borrow_mut() = Some(Box::new(move || {
            observed.store(true, std::sync::atomic::Ordering::SeqCst);
            std::thread::spawn(move || {
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer.as_ref()).conn.execute_fixture(|conn| {
                    conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','candidate-race')", []).unwrap();
                });
            }).join().unwrap();
        })));
        let (ready, _, events) = concrete.readiness_connection_counts_for_test(
            || fresh.resolution_context_ready(&store, fresh.resolution_epoch(), &token),
            None,
        );
        assert!(
            fired.load(std::sync::atomic::Ordering::SeqCst),
            "the racing commit hook ran"
        );
        let begins = events
            .iter()
            .filter(|s| s.eq_ignore_ascii_case("proof:BEGIN DEFERRED"))
            .count();
        if ready.unwrap() {
            assert_eq!(
                begins, 2,
                "candidate must re-evaluate after D changes: {events:?}"
            );
            let state = fresh.resolution_context.read().unwrap();
            assert_eq!(
                Some(state.verified.as_ref().unwrap().publication_stamp),
                store.witness_data_version()
            );
        } else {
            assert!(fresh.resolution_context.read().unwrap().verified.is_none());
        }
        drop(_scope);
        fence.discard().unwrap();
    }

    #[test]
    fn placement_witness_rechecks_after_derivation_override_changes() {
        // The derivation identity override and its generation are process-wide,
        // and every concurrent Rust fixture's placement witness reads them.
        // Override only inside a one-test subprocess (#21600, #23172).
        const CHILD_ENV: &str = "BIFROST_21600_DERIVATION_OVERRIDE_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "analyzer::rust::tests::placement_witness_rechecks_after_derivation_override_changes",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed;"),
                "isolated derivation override test failed: {}\nstdout:\n{stdout}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use super::*;
        use brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationPlacementReadiness;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;

        struct ResetOverride;
        impl Drop for ResetOverride {
            fn drop(&mut self) {
                brokk_bifrost_store::analyzer::store::rust_crates::set_derivation_identity(None);
            }
        }
        let _reset = ResetOverride;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='witness_rotation'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        let (derivation, derivation_generation) =
            current_readiness_derivation(store.as_ref()).unwrap();
        let readiness = RustDeclarationPlacementReadiness {
            resolution_context: Arc::clone(&analyzer.resolution_context),
            verified_rust_write_epoch: Arc::clone(&analyzer.verified_rust_write_epoch),
            epoch,
            derivation,
            derivation_generation,
        };
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        assert!(readiness.is_ready(store.as_ref(), &snapshots));
        let old = brokk_bifrost_store::analyzer::store::rust_crates::derivation_identity_before_last_token();
        assert_ne!(old, derivation);
        brokk_bifrost_store::analyzer::store::rust_crates::set_derivation_identity(Some(old));
        assert!(!readiness.is_ready(store.as_ref(), &snapshots));
        brokk_bifrost_store::analyzer::store::rust_crates::set_derivation_identity(None);
        assert!(!readiness.is_ready(store.as_ref(), &snapshots));
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        assert!(readiness.is_ready(store.as_ref(), &snapshots));
    }

    #[test]
    fn cargo_edit_invalidates_the_selected_placement_witness() {
        use super::*;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='witness_edit'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        assert!(analyzer.inner.declaration_placement_ready_for_query());
        let root = analyzer.project().root().to_path_buf();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname='witness_edit'\nversion='0.1.0'\nedition='2021'\ndescription='changed'\n").unwrap();
        let updated = analyzer.update(&BTreeSet::from([ProjectFile::new(root, "Cargo.toml")]));
        {
            let _probe = brokk_bifrost_analysis::analyzer::i_analyzer::allow_unconsumed_rust_placement_stop_for_test();
            assert!(!updated.inner.declaration_placement_ready_for_query());
        }
        super::test_support::prepare_rust_for_test(&updated);
        assert!(updated.inner.declaration_placement_ready_for_query());
    }

    /// Within one process foreign-workspace publication waits behind the staged
    /// fence; across processes correctness rests on the F1/F2/F3 read-time stops.
    #[test]
    #[hardwon(
        "#21249: staged-candidate readiness is certified by fence identity alone; absence answers must stay incomplete or consistent; in-process publication waits, cross-process reads rely on F1/F2/F3"
    )]
    fn staged_candidate_foreign_workspace_enumeration_is_not_complete_wrong() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::i_analyzer::with_query_scope;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_analysis::analyzer::semantic_ir_backfill::candidate_build_waits_for_test;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::TestProject;
        use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;
        use brokk_bifrost_rust::graph_support::RustSource;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("a");
        let root_b = temp.path().join("b");
        let db = temp.path().join("store.db");
        for r in [&root, &root_b] {
            std::fs::create_dir_all(r.join("src")).unwrap();
            std::fs::write(
                r.join("Cargo.toml"),
                "[package]\nname='probe_candidate'\nversion='0.1.0'\nedition='2021'\n",
            )
            .unwrap();
            std::fs::write(
                r.join("src/lib.rs"),
                "pub fn target() {}\nmod caller;\nmod unrelated;\n",
            )
            .unwrap();
            std::fs::write(
                r.join("src/caller.rs"),
                "pub fn caller() { crate::target(); }\n",
            )
            .unwrap();
            std::fs::write(r.join("src/unrelated.rs"), "pub fn other() {}\n").unwrap();
        }
        let make = |r: &std::path::Path| {
            let project = Arc::new(TestProject::new(r.to_path_buf(), Language::Rust));
            let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
            let context = store_context_from_shared_store(project.as_ref(), store, false);
            RustAnalyzer::new_with_config_store_context(project, Default::default(), context, None)
                .unwrap()
        };
        let a = make(&root);
        super::test_support::prepare_rust_for_test(&a);
        let b = make(&root_b);
        super::test_support::prepare_rust_for_test(&b);
        let a_caller = ProjectFile::new(root.clone(), "src/caller.rs");
        let b_caller = ProjectFile::new(root_b.clone(), "src/caller.rs");
        assert_eq!(
            format!("{:?}", a.selected_blob_key(&a_caller)),
            format!("{:?}", b.selected_blob_key(&b_caller))
        );
        let target = a
            .get_all_declarations()
            .into_iter()
            .find(|d| d.identifier() == "target")
            .unwrap();
        let store = a.inner.analyzer_store().clone();
        let snapshots = a.inner.selected_workspace_snapshots();
        let ws = snapshots["rust"].workspace_id.clone();
        let check = |analyzer: &RustAnalyzer, require_complete: bool| {
            let usage = analyzer.find_usages(std::slice::from_ref(&target));
            match &usage {
                FuzzyResult::Success {
                    hits_by_overload, ..
                } => {
                    let hits = hits_by_overload.get(&target).unwrap();
                    assert_eq!(hits.len(), 1);
                    assert_eq!(hits.iter().next().unwrap().file, a_caller);
                }
                FuzzyResult::Incomplete { .. } if !require_complete => {}
                _ => panic!("unexpected usage answer: {usage:?}"),
            }
            let answer = with_query_scope(analyzer, |token| {
                analyzer.package_files_of(token, "probe_candidate.caller", None)
            });
            match answer {
                Ok(answer) if answer.complete => assert_eq!(answer.value, vec![a_caller.clone()]),
                Ok(_) | Err(_) if !require_complete => {}
                other => panic!("unexpected package answer: {other:?}"),
            }
        };
        check(&a, true);
        let fence = Arc::clone(&store)
            .begin_pending_candidate_fence_boxed(&ws, &snapshots)
            .unwrap();
        let scope = fence.enter_read_scope();
        std::fs::write(
            root.join("src/unrelated.rs"),
            "pub fn other() {}\n// staged\n",
        )
        .unwrap();
        let candidate = a.update(&BTreeSet::from([ProjectFile::new(
            root.clone(),
            "src/unrelated.rs",
        )]));
        super::test_support::prepare_rust_for_test(&candidate);
        let fence_id = store.building_candidate_fence_id(&ws).unwrap();
        assert!(candidate.resolution_context.read().unwrap().receipts.iter().any(|r| matches!(&r.scope, RustResolutionReceiptScope::StagedCandidate { fence } if *fence == fence_id)));
        let summary_versions = || {
            let conn = rusqlite::Connection::open_with_flags(
                &db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let mut stmt = conn
                .prepare(
                    "SELECT workspace_id, count(*), coalesce(sum(summary_id), 0) \
                 FROM resolution_unit_summary_versions WHERE lang='rust' \
                 GROUP BY workspace_id ORDER BY workspace_id",
                )
                .unwrap();
            stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
        };
        let before_versions = summary_versions();
        let (updated_tx, updated_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let baseline = candidate_build_waits_for_test();
        let worker = std::thread::spawn(move || {
            std::fs::write(root_b.join("src/caller.rs"), "pub fn caller() {}\n").unwrap();
            let updated = b.update(&BTreeSet::from([b_caller]));
            updated_tx.send(()).unwrap();
            let outcome = super::test_support::attempt_rust_for_test(&updated);
            done_tx.send(format!("{outcome:?}")).unwrap();
        });
        // Safety bounds only: every milestone below is a signal the test
        // observes, and a bound turns a fence-ordering or wakeup regression
        // into a failure instead of a hung suite.
        let milestone = std::time::Duration::from_secs(60);
        updated_rx
            .recv_timeout(milestone)
            .expect("B's workspace update must return while A's fence is held");
        let deadline = std::time::Instant::now() + milestone;
        while candidate_build_waits_for_test() <= baseline {
            assert!(
                std::time::Instant::now() < deadline,
                "B never reached candidate wait"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            AnalyzerStore::open_persistent(&db)
                .unwrap()
                .writer_has_active_candidate_fence()
        );
        assert!(matches!(
            done_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        assert_eq!(
            summary_versions(),
            before_versions,
            "foreign resolution published while the fence was held"
        );
        check(&candidate, false);
        drop(scope);
        fence.discard().unwrap();
        let outcome = done_rx
            .recv_timeout(milestone)
            .expect("B's resolution preparation must wake after A's fence is discarded");
        assert!(outcome.starts_with("Ready"), "{outcome}");
        worker.join().unwrap();
        let fresh = make(&root);
        super::test_support::prepare_rust_for_test(&fresh);
        check(&fresh, true);
    }

    #[test]
    fn staged_candidate_receipt_does_not_prepare_an_unfenced_snapshot() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;

        let (_fixture, analyzer) = super::test_support::lazy_project(&[
            (
                "Cargo.toml",
                "[package]\nname='receipt_scope'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let snapshot = analyzer
            .inner
            .selected_workspace_snapshots()
            .get("rust")
            .unwrap()
            .clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        assert!(!store.rust_resolution_context_ready(&snapshot).unwrap());
        {
            let mut state = analyzer.resolution_context.write().unwrap();
            state.cold_non_rs_probes_verified = Some(snapshot.clone());
            state.receipts.push(RustResolutionReceipt {
                snapshot,
                derivation: brokk_bifrost_resolution::backend::store_backend()
                    .identities()
                    .rust_unit_summary_derivation_identity(),
                epoch,
                scope: RustResolutionReceiptScope::StagedCandidate {
                    fence: "discarded-fence".to_owned(),
                },
            });
        }
        assert!(
            !analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        let publication_stamp = store.witness_data_version().unwrap();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let rust_write_epoch = store
            .rust_resolution_write_epoch_for_workspace(&snapshots.get("rust").unwrap().workspace_id)
            .unwrap();
        analyzer.resolution_context.write().unwrap().receipts[0].scope =
            RustResolutionReceiptScope::NonHead {
                publication_stamp,
                rust_write_epoch,
            };
        analyzer
            .verified_rust_write_epoch
            .store(rust_write_epoch, std::sync::atomic::Ordering::Release);
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: a repeatedly failing publication witness spun the quiescent Rust stamp wait"
    )]
    fn rust_quiescent_publication_stamp_repeated_witness_failure_stops() {
        use brokk_bifrost_analysis::analyzer::store::WorkspaceId;
        use brokk_bifrost_store::analyzer::store::{
            AnalyzerStore, test_support::with_failing_data_version_witness,
        };
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        let store =
            Arc::new(AnalyzerStore::open_persistent(&directory.path().join("store.db")).unwrap());
        let workspace = WorkspaceId::for_root(directory.path());
        let rust_epoch = store
            .rust_resolution_write_epoch_for_workspace(&workspace)
            .unwrap();
        let before = store.local_write_epoch();
        let cancellation = brokk_bifrost_core::CancellationToken::new();
        let waiter_token = cancellation.clone();
        let waiter_store = store.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let result = with_failing_data_version_witness(|| {
                super::quiescent_publication_stamp(
                    waiter_store.as_ref(),
                    &waiter_token,
                    rust_epoch,
                    &workspace,
                )
            });
            done_tx.send(result).unwrap();
        });
        let result = done_rx.recv_timeout(Duration::from_secs(2));
        if result.is_err() {
            cancellation.cancel();
        }
        waiter.join().unwrap();
        assert_eq!(result.expect("idle witness failures must not spin"), None);
        assert!(!cancellation.is_cancelled());
        assert_eq!(
            store.local_write_epoch(),
            before + 2 * super::MAX_IDLE_STAMP_FAILURES as u64
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: a 56 ms quiescent bound turned a concurrent Go summary write into Rust NotPrepared"
    )]
    fn rust_quiescent_publication_stamp_waits_and_cancels() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::{
            ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
        };
        use std::time::Duration;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='bounded_stamp'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let ws = analyzer.inner.selected_workspace_snapshots()["rust"]
            .workspace_id
            .clone();
        let epoch = store
            .rust_resolution_write_epoch_for_workspace(&ws)
            .unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let writer = store.clone();
        let writer_ws = ws.clone();
        let handle = std::thread::spawn(move || {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer.as_ref())
                .with_rust_resolution_guard_for_test(&writer_ws, || {
                    ready_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                });
        });
        ready_rx.recv().unwrap();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let waiter_store = store.clone();
        let waiter_ws = ws.clone();
        let waiter = std::thread::spawn(move || {
            result_tx
                .send(
                    verify_quiescent_rust_proof(
                        waiter_store.as_ref(),
                        &brokk_bifrost_core::CancellationToken::new(),
                        &waiter_ws,
                        || Ok(true),
                    )
                    .unwrap(),
                )
                .unwrap();
        });
        assert!(result_rx.recv_timeout(Duration::from_millis(160)).is_err());
        let token = brokk_bifrost_core::CancellationToken::new();
        let cancel_token = token.clone();
        let cancel_store = store.clone();
        let cancel_ws = ws.clone();
        let (cancel_tx, cancel_rx) = std::sync::mpsc::channel();
        let cancelled = std::thread::spawn(move || {
            cancel_tx
                .send(quiescent_publication_stamp(
                    cancel_store.as_ref(),
                    &cancel_token,
                    epoch,
                    &cancel_ws,
                ))
                .unwrap();
        });
        assert!(cancel_rx.recv_timeout(Duration::from_millis(50)).is_err());
        token.cancel();
        assert_eq!(
            cancel_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            None
        );
        cancelled.join().unwrap();
        let deadline =
            brokk_bifrost_core::CancellationToken::new().with_timeout(Duration::from_millis(30));
        assert_eq!(
            quiescent_publication_stamp(store.as_ref(), &deadline, epoch, &ws),
            None
        );
        let soft = brokk_bifrost_core::CancellationToken::new()
            .with_soft_deadline(std::time::Instant::now() + Duration::from_millis(30))
            .child_stopping_at_soft_deadline();
        assert_eq!(
            quiescent_publication_stamp(store.as_ref(), &soft, epoch, &ws),
            None
        );
        release_tx.send(()).unwrap();
        handle.join().unwrap();
        assert!(
            result_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .is_some()
        );
        waiter.join().unwrap();

        // A non-Rust actor job no longer blocks the Rust proof.
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let other_writer = store.clone();
        let other = std::thread::spawn(move || {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(other_writer.as_ref())
                .conn
                .execute(move |_| {
                    held_tx.send(()).unwrap();
                    done_rx.recv().unwrap();
                });
        });
        held_rx.recv().unwrap();
        let (proof_tx, proof_rx) = std::sync::mpsc::channel();
        let proof_store = store.clone();
        let proof_ws = ws.clone();
        let proof = std::thread::spawn(move || {
            proof_tx
                .send(
                    verify_quiescent_rust_proof(
                        proof_store.as_ref(),
                        &brokk_bifrost_core::CancellationToken::new(),
                        &proof_ws,
                        || Ok(true),
                    )
                    .unwrap(),
                )
                .unwrap();
        });
        let while_held = proof_rx.recv_timeout(Duration::from_secs(2));
        done_tx.send(()).unwrap();
        other.join().unwrap();
        proof.join().unwrap();
        assert!(while_held.unwrap().is_some());

        let reentrant = store.clone();
        let can_wait =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .conn
                .execute(move |_| {
                    reentrant
                        .wait_for_rust_resolution_idle(
                            &ws,
                            &brokk_bifrost_core::CancellationToken::new(),
                        )
                        .is_some()
                });
        assert!(!can_wait);
        assert!(matches!(
            analyzer
                .ensure_resolution_context(&store, &brokk_bifrost_core::CancellationToken::new())
                .unwrap(),
            ResolutionContextEnsureOutcome::Ready
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: an active Rust writer must wait until cancellation, not return NotPrepared"
    )]
    fn rust_guard_wait_reports_deadline_and_rejects_reentrancy() {
        use brokk_bifrost_analysis::analyzer::resolution_backfill::{
            ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
        };
        use std::time::Duration;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='guard_wait'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let ws = analyzer.inner.selected_workspace_snapshots()["rust"]
            .workspace_id
            .clone();
        let same_thread = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            concrete.with_rust_resolution_guard_for_test(&ws, || {
                concrete.wait_for_rust_resolution_idle(
                    &ws,
                    &brokk_bifrost_core::CancellationToken::new(),
                );
            });
        }));
        assert!(same_thread.is_err());
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let writer = store.clone();
        let writer_ws = ws.clone();
        let handle = std::thread::spawn(move || {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer.as_ref())
                .with_rust_resolution_guard_for_test(&writer_ws, || {
                    ready_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
        });
        ready_rx.recv().unwrap();
        let wait_deadline =
            brokk_bifrost_core::CancellationToken::new().with_timeout(Duration::from_millis(20));
        let waited = concrete.wait_for_rust_resolution_idle(&ws, &wait_deadline);
        let deadline =
            brokk_bifrost_core::CancellationToken::new().with_timeout(Duration::from_millis(20));
        let outcome = analyzer.ensure_resolution_context(&store, &deadline);
        release_tx.send(()).unwrap();
        handle.join().unwrap();
        assert!(
            waited.is_none(),
            "active Rust guard must wait until the deadline"
        );
        assert!(wait_deadline.is_cancelled());
        assert!(matches!(
            outcome.unwrap(),
            ResolutionContextEnsureOutcome::Cancelled
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: a saturated readiness reader must return named cancellation"
    )]
    fn rust_readiness_and_ensure_map_saturated_reader_cancellation() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::{
            ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
        };
        use std::{
            cell::RefCell,
            rc::Rc,
            sync::mpsc,
            thread::{self, JoinHandle},
            time::{Duration, Instant},
        };

        fn watchdog(release: mpsc::Sender<()>) -> (mpsc::Sender<()>, JoinHandle<bool>) {
            let (done, finished) = mpsc::channel();
            let handle =
                thread::spawn(
                    move || match finished.recv_timeout(Duration::from_secs(10)) {
                        Ok(()) => false,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            release
                                .send(())
                                .expect("release saturated readers on timeout");
                            true
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            panic!("watchdog owner disappeared")
                        }
                    },
                );
            (done, handle)
        }

        fn finish(
            phase: &str,
            release: mpsc::Sender<()>,
            holder: JoinHandle<()>,
            done: mpsc::Sender<()>,
            watchdog: JoinHandle<bool>,
        ) {
            // A timed-out watchdog has already dropped the done receiver.
            let signalled = done.send(()).is_ok();
            let timed_out = watchdog.join().unwrap();
            if !timed_out {
                release.send(()).unwrap();
            }
            holder.join().unwrap();
            assert!(
                !timed_out,
                "{phase}: readiness blocked past cancellation deadline"
            );
            assert!(signalled, "{phase}: watchdog stopped unexpectedly");
        }

        for phase in [
            "readiness",
            "pending-only",
            "ensure-preliminary",
            "ensure-proof",
        ] {
            let (_fixture, analyzer) = super::test_support::certified_project(&[
                (
                    "Cargo.toml",
                    "[package]\nname='cancel_reader'\nversion='0.1.0'\nedition='2021'\n",
                ),
                ("src/lib.rs", "pub struct Marker;\n"),
            ]);
            let store = analyzer.inner.analyzer_store().clone();
            let concrete =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
            let token =
                brokk_bifrost_core::CancellationToken::new().with_timeout(Duration::from_secs(2));
            if phase == "pending-only" {
                assert!(
                    analyzer
                        .resolution_context_ready(
                            &store,
                            analyzer.resolution_epoch(),
                            &brokk_bifrost_core::CancellationToken::new()
                        )
                        .unwrap()
                );
                analyzer
                    .resolution_context
                    .write()
                    .unwrap()
                    .pending_non_rs_changes
                    .insert("README.md".to_owned());
                let (release, holder) = concrete.saturate_readers_for_test();
                let (done, guard) = watchdog(release.clone());
                let start = Instant::now();
                let token = brokk_bifrost_core::CancellationToken::new()
                    .with_timeout(Duration::from_secs(2));
                let (result, counts, _) = concrete.readiness_connection_counts_for_test(
                    || {
                        analyzer.resolution_context_ready(
                            &store,
                            analyzer.resolution_epoch(),
                            &token,
                        )
                    },
                    None,
                );
                let elapsed = start.elapsed();
                finish(phase, release, holder, done, guard);
                assert_eq!(counts.2, 0, "pending-only must use the pooled path");
                assert!(
                    elapsed >= Duration::from_secs(2),
                    "pending-only must wait for the deadline"
                );
                assert!(token.is_cancelled(), "pending-only deadline must fire");
                assert!(
                    !result.unwrap(),
                    "pending-only cancellation must return Ok(false)"
                );
                continue;
            }
            if phase == "readiness" {
                analyzer.resolution_context.write().unwrap().verified = None;
                let (release, holder) = concrete.saturate_readers_for_test();
                let (done, guard) = watchdog(release.clone());
                let (result, counts, _) = concrete.readiness_connection_counts_for_test(
                    || {
                        analyzer.resolution_context_ready(
                            &store,
                            analyzer.resolution_epoch(),
                            &token,
                        )
                    },
                    None,
                );
                finish(phase, release, holder, done, guard);
                assert_eq!(counts.2, 1, "readiness attempted the dedicated proof open");
                assert!(
                    token.is_cancelled(),
                    "deadline must fire while pool is saturated"
                );
                assert!(
                    !result.unwrap(),
                    "readiness must report false on cancellation"
                );
                continue;
            }
            let held = Rc::new(RefCell::new(None));
            let observed = Rc::clone(&held);
            let hook_store = store.clone();
            let hook = Box::new(move || {
                let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    hook_store.as_ref(),
                );
                let (release, holder) = concrete.saturate_readers_for_test();
                let (done, guard) = watchdog(release.clone());
                *observed.borrow_mut() = Some((release, holder, done, guard));
            });
            if phase == "ensure-preliminary" {
                RUST_ENSURE_BEFORE_READINESS_VIEW.with(|slot| *slot.borrow_mut() = Some(hook));
            } else {
                RUST_ENSURE_BEFORE_PROOF_VIEW.with(|slot| *slot.borrow_mut() = Some(hook));
            }
            let result = analyzer.ensure_resolution_context(&store, &token);
            let (release, holder, done, guard) = held
                .borrow_mut()
                .take()
                .expect("the requested proof path ran");
            finish(phase, release, holder, done, guard);
            assert!(
                token.is_cancelled(),
                "{phase} deadline must fire while pool is saturated"
            );
            assert!(
                matches!(result.unwrap(), ResolutionContextEnsureOutcome::Cancelled),
                "{phase} must return Cancelled"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: cancellation during Rust reconciliation must remain a named outcome"
    )]
    fn rust_ensure_reports_cancellation_during_reconciliation() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::{
            ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
        };
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='cancel_reconcile'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let cancel = token.clone();
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&fired);
        RUST_ENSURE_BEFORE_RECONCILE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
                cancel.cancel();
            }));
        });
        let outcome = analyzer.ensure_resolution_context(&store, &token).unwrap();
        assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
        assert!(matches!(outcome, ResolutionContextEnsureOutcome::Cancelled));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: an unrelated commit during readiness must not make the context unavailable"
    )]
    fn rust_readiness_survives_an_unrelated_publication_stamp_change() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;

        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='ready_probe'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        let before = store.publication_stamp();
        let before_d = store.witness_data_version().unwrap();
        let writer_store = store.clone();
        RUST_READINESS_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move || {
                std::thread::spawn(move || {
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer_store.as_ref())
                        .conn.execute_fixture(|conn| {
                            conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','warm-race')", []).unwrap();
                        });
                }).join().unwrap();
            }));
        });
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let (ready, _, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, epoch, &token),
            None,
        );
        assert!(ready.unwrap());
        assert_eq!(
            events
                .iter()
                .filter(|event| event.eq_ignore_ascii_case("proof:BEGIN DEFERRED"))
                .count(),
            1,
            "a racing warm commit causes one snapshot evaluation: {events:?}"
        );
        assert_ne!(store.publication_stamp(), before);
        assert_ne!(store.witness_data_version().unwrap(), before_d);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: consumer gate: a commit after the pooled pending lookup must trigger a second look"
    )]
    fn rust_pending_only_lookup_rechecks_racing_revocation() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_core::analyzer::{model::Language, project::TestProject};
        use brokk_bifrost_store::analyzer::store::{
            AnalyzerStore,
            resolution_operation::selected_sql_trace::{
                begin_production_general_sql_trace, finish_production_general_sql_trace,
            },
        };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='pending_race'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub struct Marker;\n").unwrap();
        let db = temp.path().join("store.db");
        let project = Arc::new(TestProject::new(root, Language::Rust));
        let concrete = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let context = store_context_from_shared_store(project.as_ref(), concrete.clone(), false);
        let analyzer =
            RustAnalyzer::new_with_config_store_context(project, Default::default(), context, None)
                .unwrap();
        super::test_support::prepare_rust_for_test(&analyzer);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        assert!(
            analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        analyzer
            .resolution_context
            .write()
            .unwrap()
            .pending_non_rs_changes
            .insert("README.md".to_owned());
        let warm_trace = begin_production_general_sql_trace(&concrete);
        let (warm, warm_counts, warm_events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, analyzer.resolution_epoch(), &token),
            None,
        );
        let warm_cost = finish_production_general_sql_trace(&concrete);
        drop(warm_trace);
        assert!(warm.unwrap());
        assert_eq!(
            warm_counts.2, 0,
            "warm pending-only path opens no dedicated connection"
        );
        assert_eq!(
            warm_cost.statement_count(),
            1,
            "warm pending-only path executes one pooled statement: {:?}",
            warm_cost.statements
        );
        assert_eq!(
            warm_events
                .iter()
                .filter(|e| e.starts_with("witness:"))
                .count(),
            2
        );
        analyzer
            .resolution_context
            .write()
            .unwrap()
            .pending_non_rs_changes
            .insert("README.md".to_owned());
        let other = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::clone(&fired);
        RUST_READINESS_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move || {
                other.conn.execute_fixture(|conn| {
                    assert!(
                        conn.execute("DELETE FROM rust_package_route_publications", [])
                            .unwrap()
                            > 0
                    )
                });
                seen.store(true, std::sync::atomic::Ordering::SeqCst);
            }))
        });
        let trace = begin_production_general_sql_trace(&concrete);
        let (ready, counts, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, analyzer.resolution_epoch(), &token),
            None,
        );
        let cost = finish_production_general_sql_trace(&concrete);
        drop(trace);
        assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            cost.statement_count(),
            1,
            "pooled lookup: {:?}",
            cost.statements
        );
        assert_eq!(counts.2, 1, "a dedicated second look must run: {events:?}");
        assert!(
            events
                .iter()
                .any(|e| e.eq_ignore_ascii_case("proof:BEGIN DEFERRED"))
        );
        assert!(
            !ready.unwrap(),
            "the racing revocation must refuse readiness"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: persistent unrelated writes must retry Rust readiness proofs without hiding revocation"
    )]
    fn persistent_rust_proof_retries_data_version_and_rejects_revocation() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::TestProject;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='persistent_proof'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub struct Marker;\n").unwrap();
        let project = Arc::new(TestProject::new(root, Language::Rust));
        let concrete =
            Arc::new(AnalyzerStore::open_persistent(&temp.path().join("store.db")).unwrap());
        let context = store_context_from_shared_store(project.as_ref(), concrete.clone(), false);
        let analyzer =
            RustAnalyzer::new_with_config_store_context(project, Default::default(), context, None)
                .unwrap();
        super::test_support::prepare_rust_for_test(&analyzer);
        let store = analyzer.inner.analyzer_store().clone();
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let rust_epoch = store
            .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
            .unwrap();
        let before = store.publication_stamp().unwrap();
        let mut calls = 0;
        let stamp = verify_quiescent_rust_proof(store.as_ref(), &token, &snapshot.workspace_id, || {
            calls += 1;
            if calls == 1 {
                let writer = concrete.clone();
                std::thread::spawn(move || writer.conn.execute_fixture(|conn| {
                    conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang, producer_epoch) VALUES('python', 'unrelated')", []).unwrap();
                })).join().unwrap();
            }
            store.rust_resolution_context_ready(&snapshot)
        }).unwrap().unwrap();
        assert_eq!(
            calls, 2,
            "proof must be retried once after the writer commits"
        );
        assert_eq!(stamp.1, rust_epoch);
        assert_ne!(
            before.1, stamp.0.1,
            "persistent writer must move reader data_version"
        );
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id),
            Some(rust_epoch)
        );
        assert!(
            analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        let before_readiness = store.publication_stamp().unwrap();
        let writer = concrete.clone();
        RUST_READINESS_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move || {
                std::thread::spawn(move || writer.conn.execute_fixture(|conn| {
                    conn.execute("UPDATE resolution_producer_epochs SET producer_epoch='unrelated-again' WHERE lang='python'", []).unwrap();
                })).join().unwrap();
            }));
        });
        assert!(
            analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        assert_ne!(before_readiness.1, store.publication_stamp().unwrap().1);
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id),
            Some(rust_epoch)
        );
        let writer = concrete.clone();
        RUST_READINESS_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move || {
                std::thread::spawn(move || {
                    writer.conn.execute_fixture(|conn| {
                        conn.execute("DELETE FROM rust_package_route_publications", [])
                            .unwrap();
                    })
                })
                .join()
                .unwrap();
            }))
        });
        assert!(
            !analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r3: a closing witness must check cancellation and Rust epoch after its read"
    )]
    fn rust_proof_rechecks_closing_witness_interleavings() {
        use super::*;
        use std::{cell::Cell, rc::Rc, time::Duration};
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='closing_witness'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let workspace = analyzer.inner.selected_workspace_snapshots()["rust"]
            .workspace_id
            .clone();
        for guard in [false, true] {
            let token =
                brokk_bifrost_core::CancellationToken::new().with_timeout(Duration::from_secs(2));
            let cancel = token.clone();
            let calls = Rc::new(Cell::new(0));
            let seen = Rc::clone(&calls);
            let (start_tx, start_rx) = std::sync::mpsc::channel();
            let (held_tx, held_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let worker_store = store.clone();
            let worker_ws = workspace.clone();
            let worker = guard.then(|| {
                std::thread::spawn(move || {
                    start_rx.recv().unwrap();
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        worker_store.as_ref(),
                    )
                    .with_rust_resolution_guard_for_test(&worker_ws, || {
                        held_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                    });
                })
            });
            let proof = brokk_bifrost_store::analyzer::store::AnalyzerStore::with_rust_witness_read_hook_for_test(move || {
                seen.set(seen.get() + 1);
                if seen.get() == 2 {
                    if guard {
                        start_tx.send(()).unwrap();
                        held_rx.recv().unwrap();
                    } else {
                        cancel.cancel();
                    }
                }
            }, || verify_quiescent_rust_proof(store.as_ref(), &token, &workspace, || Ok(true)).unwrap());
            if let Some(worker) = worker {
                release_tx.send(()).unwrap();
                worker.join().unwrap();
            }
            assert!(calls.get() >= 2, "closing witness ran");
            assert!(proof.is_none(), "closing witness race must not certify");
            assert!(token.is_cancelled());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r3: a false first snapshot must retry when the witness changed"
    )]
    fn rust_proof_rechecks_false_verdict_after_commit() {
        use super::*;
        use std::cell::Cell;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='false_then_true'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let workspace = analyzer.inner.selected_workspace_snapshots()["rust"]
            .workspace_id
            .clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let calls = Cell::new(0);
        let proof = verify_quiescent_rust_proof(store.as_ref(), &token, &workspace, || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                concrete.conn.execute_fixture(|conn| { conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','false-first')", []).unwrap(); });
                Ok(false)
            } else { Ok(true) }
        }).unwrap().expect("second verdict is true");
        assert_eq!(calls.get(), 2);
        assert_eq!(Some(proof.0), store.witness_data_version());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r1: a commit during the second evaluation must be detected on the next check without livelock"
    )]
    fn rust_second_look_is_bounded_and_detects_next_validation() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='second_look'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let mut evaluations = 0;
        let (witness, _) = verify_quiescent_rust_proof(store.as_ref(), &token, &snapshot.workspace_id, || {
            evaluations += 1;
            let ready = store.rust_resolution_context_ready(&snapshot)?;
            let evaluation = evaluations;
            concrete.conn.execute_fixture(move |conn| {
                if evaluation == 2 {
                    assert!(conn.execute("DELETE FROM rust_package_route_publications", []).unwrap() > 0);
                } else {
                    conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','second-look')", []).unwrap();
                }
            });
            Ok(ready)
        }).unwrap().expect("the second snapshot preceded revocation");
        assert_eq!(evaluations, 2);
        assert_ne!(Some(witness), store.witness_data_version());
        assert!(
            !analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
    }

    fn second_look_route_claim_fixture(claim: bool) {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::RustBindingRead;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_analysis::analyzer::usages::file_usage_graph::{
            WorkspaceFileUsageGraphBuildOutcome, build_workspace_file_usage_graph_with_cancellation,
        };
        use brokk_bifrost_core::analyzer::capabilities::WorkspaceImportGapCause;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::sync::atomic::{AtomicBool, Ordering};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        for (path, body) in [
            (
                "Cargo.toml",
                "[workspace]\nmembers=['app','dep']\nresolver='2'\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep={path='../dep'}\n",
            ),
            (
                "app/src/lib.rs",
                "use dep::target;\npub fn caller() { target(); }\n",
            ),
            (
                "dep/Cargo.toml",
                "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("dep/src/lib.rs", "pub fn target() {}\n"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        let project = crate::inline_project::certified_project_at(&root);
        let db = temp.path().join("store.db");
        let concrete = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let context = store_context_from_shared_store(project.as_ref(), concrete.clone(), false);
        let workspace =
            brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_with_store_context_for_test(
                project, Default::default(), context,
            )
            .unwrap();
        super::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            RustAnalyzer,
        >(workspace.analyzer())
        .unwrap();
        let store = analyzer.inner.analyzer_store().clone();
        let token = CancellationToken::new();
        let graph = || {
            let scope = AnalyzerQueryScope::new(workspace.analyzer());
            let outcome = build_workspace_file_usage_graph_with_cancellation(
                workspace.analyzer(),
                scope.token(),
                &BTreeSet::from([UsageEcosystem::Rust]),
                &token,
            );
            let (complete, graph, gaps) = match outcome {
                WorkspaceFileUsageGraphBuildOutcome::Complete(g) => (true, g, Default::default()),
                WorkspaceFileUsageGraphBuildOutcome::Incomplete(g, gaps) => (false, g, gaps),
                _ => panic!("cancelled"),
            };
            let rows: Vec<_> = graph
                .edges
                .iter()
                .map(|e| {
                    (
                        graph.nodes[e.from].primary_file.rel_path().to_owned(),
                        graph.nodes[e.to].primary_file.rel_path().to_owned(),
                    )
                })
                .collect();
            (complete, rows, gaps)
        };
        let control = graph();
        eprintln!("CONTROL graph={control:?}");
        assert!(
            control.0
                && control
                    .1
                    .iter()
                    .any(|(a, b)| a.ends_with("app/src/lib.rs") && b.ends_with("dep/src/lib.rs"))
        );
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let snapshot = snapshots["rust"].clone();
        let before_epoch = store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id);
        let writer = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let first_fired = Arc::new(AtomicBool::new(false));
        let first_seen = Arc::clone(&first_fired);
        let first_writer = Arc::clone(&writer);
        RUST_READINESS_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move || {
                first_writer.conn.execute_fixture(|conn| {
                    conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','second-look-control')", []).unwrap();
                });
                first_seen.store(true, Ordering::SeqCst);
            }));
        });
        let pinned = Arc::new(AtomicBool::new(false));
        let observed_pin = Arc::clone(&pinned);
        let claimed = Arc::new(AtomicBool::new(false));
        let observed_claim = Arc::clone(&claimed);
        let claim_snapshot = snapshot.clone();
        let hook = Arc::new(move |sql: &str| {
            if sql.contains("WITH public_heads AS")
                && !observed_pin.swap(true, Ordering::SeqCst)
                && claim
            {
                let writer = Arc::clone(&writer);
                let snapshot = claim_snapshot.clone();
                std::thread::spawn(move || {
                    writer
                        .supersede_rust_route_attempt_for_test(&snapshot)
                        .unwrap()
                })
                .join()
                .unwrap();
                observed_claim.store(true, Ordering::SeqCst);
            }
        });
        let (ready, _, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, analyzer.resolution_epoch(), &token),
            Some(hook),
        );
        assert!(
            first_fired.load(Ordering::SeqCst),
            "first look committed: {events:?}"
        );
        assert!(
            pinned.load(Ordering::SeqCst),
            "second snapshot pinned: {events:?}"
        );
        assert_eq!(
            claimed.load(Ordering::SeqCst),
            claim,
            "claim committed iff requested"
        );
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id),
            before_epoch
        );
        let ready = ready.unwrap();
        // No readiness or ensure occurs between the racing call and this graph.
        let after = graph();
        eprintln!("AFTER claim={claim} ready={ready} graph={after:?} events={events:?}");
        if claim {
            let roster_unpublished = store
                .rust_selected_summaries_unpublished(&snapshot)
                .unwrap();
            let binding = store
                .rust_summary_certified_binding_surfaces(&snapshots, &["app/src/lib.rs".to_owned()])
                .unwrap();
            eprintln!(
                "REASON roster_unpublished={roster_unpublished} app_binding={binding:?} gaps={:?}",
                after.2
            );
            assert!(ready, "racing readiness must return ready");
            assert!(roster_unpublished, "claim must leave roster Unpublished");
            assert!(
                matches!(binding, RustBindingRead::NotPrepared),
                "app binding must report NotPrepared"
            );
            assert!(!after.0, "the immediately rebuilt graph must be incomplete");
            assert!(
                after
                    .2
                    .get(&WorkspaceImportGapCause::RustImportResolutionNotPrepared)
                    .copied()
                    .unwrap_or(0)
                    > 0,
                "the graph must report a positive RustImportResolutionNotPrepared gap"
            );
        } else {
            assert!(ready, "control readiness must return ready");
            assert!(
                after.0,
                "the immediately rebuilt control graph must be complete"
            );
            assert!(
                after
                    .1
                    .iter()
                    .any(|(a, b)| a.ends_with("app/src/lib.rs") && b.ends_with("dep/src/lib.rs")),
                "the control retains the app-to-dep edge"
            );
        }
    }

    #[test]
    fn second_look_route_claim_control() {
        second_look_route_claim_fixture(false);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r5/r6: a route attempt claimed during the second readiness look must make the immediately rebuilt graph incomplete"
    )]
    fn route_attempt_claim_during_second_look_makes_graph_incomplete() {
        second_look_route_claim_fixture(true);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: unrelated publications must not multiply non-writable roster fills"
    )]
    fn rust_non_writable_roster_fill_counts() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let (_fixture, mut analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='roster_counts'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        analyzer.inner.store_context.read_only_view = true;
        assert!(!analyzer.can_write());
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        AnalyzerStore::take_rust_readiness_roster_fills_for_test();
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        assert_eq!(
            AnalyzerStore::take_rust_readiness_roster_fills_for_test(),
            0,
            "warm"
        );
        for value in ["unrelated-1", "unrelated-2"] {
            concrete.conn.execute_fixture(move |conn| {
                conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python',?1)", [value]).unwrap();
            });
            assert!(
                analyzer
                    .resolution_context_ready(&store, epoch, &token)
                    .unwrap()
            );
            assert_eq!(
                AnalyzerStore::take_rust_readiness_roster_fills_for_test(),
                1,
                "changed D"
            );
        }
        concrete.conn.execute_fixture(|conn| {
            conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','second-look-before')", []).unwrap();
        });
        let writer = store.clone();
        RUST_READINESS_PROBE.with(|probe| *probe.borrow_mut() = Some(Box::new(move || {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer.as_ref()).conn.execute_fixture(|conn| {
                conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','second-look-during')", []).unwrap();
            });
        })));
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        assert_eq!(
            AnalyzerStore::take_rust_readiness_roster_fills_for_test(),
            2,
            "a commit during the first evaluation triggers two fills"
        );
        analyzer.verified_rust_write_epoch.store(
            INVALIDATED_RUST_WRITE_EPOCH,
            std::sync::atomic::Ordering::Release,
        );
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        assert_eq!(
            AnalyzerStore::take_rust_readiness_roster_fills_for_test(),
            1,
            "invalidated readiness"
        );
        analyzer.inner.store_context.read_only_view = false;
        analyzer.verified_rust_write_epoch.store(
            INVALIDATED_RUST_WRITE_EPOCH,
            std::sync::atomic::Ordering::Release,
        );
        assert!(matches!(analyzer.ensure_resolution_context(&store, &token).unwrap(), brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome::Ready));
        assert_eq!(
            AnalyzerStore::take_rust_readiness_roster_fills_for_test(),
            2,
            "invalidated ensure: preliminary and proof"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: commits during a readiness snapshot must not certify stale Rust state"
    )]
    fn rust_readiness_rechecks_commits_at_snapshot_boundaries() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::{
            ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='readiness_race'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        let workspace = analyzer.inner.selected_workspace_snapshots()["rust"]
            .workspace_id
            .clone();
        for (index, (point, guarded)) in [
            ("BEGIN DEFERRED", false),
            ("WITH certificate AS", false),
            ("WITH certificate AS", true),
        ]
        .into_iter()
        .enumerate()
        {
            // Make D differ so the decision must open a physical snapshot.
            concrete.conn.execute_fixture(move |conn| {
                conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python',?1)", [format!("race-start-{index}")]).unwrap();
            });
            let before = store.witness_data_version().unwrap();
            let before_epoch = store
                .rust_resolution_write_epoch_for_workspace(&workspace)
                .unwrap();
            let fired = Arc::new(AtomicBool::new(false));
            let seen = Arc::clone(&fired);
            let writer = Arc::clone(&store);
            let ws = workspace.clone();
            let hook = Arc::new(move |sql: &str| {
                if sql.contains(point) && !seen.swap(true, Ordering::SeqCst) {
                    let writer = Arc::clone(&writer);
                    let ws = ws.clone();
                    std::thread::spawn(move || {
                        let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer.as_ref());
                        if guarded {
                            concrete.with_rust_resolution_guard_for_test(&ws, || concrete.conn.execute_fixture(move |conn| {
                                assert!(conn.execute("UPDATE rust_package_route_publications SET revision=revision", []).unwrap() > 0);
                            }));
                        } else {
                            concrete.conn.execute_fixture(move |conn| {
                                conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python',?1)", [format!("race-mid-{index}")]).unwrap();
                            });
                        }
                    }).join().unwrap();
                }
            });
            let (ready, _, events) = concrete.readiness_connection_counts_for_test(
                || analyzer.resolution_context_ready(&store, epoch, &token),
                Some(hook),
            );
            assert!(
                fired.load(Ordering::SeqCst),
                "race hook did not run at {point}: {events:?}"
            );
            assert_ne!(
                store.witness_data_version().unwrap(),
                before,
                "the hook must commit"
            );
            if guarded {
                assert_ne!(
                    store.rust_resolution_write_epoch_for_workspace(&workspace),
                    Some(before_epoch),
                    "the hook must move the Rust epoch"
                );
            }
            assert!(
                ready.unwrap(),
                "unrelated or guarded no-op publication remains ready"
            );
            let begins = events
                .iter()
                .filter(|s| s.eq_ignore_ascii_case("proof:BEGIN DEFERRED"))
                .count();
            assert_eq!(
                begins, 2,
                "a Rust epoch movement or concurrent commit must re-prove: {events:?}"
            );
            if point == "BEGIN DEFERRED" {
                let (next, _, next_events) = concrete.readiness_connection_counts_for_test(
                    || analyzer.resolution_context_ready(&store, epoch, &token),
                    None,
                );
                assert!(next.unwrap());
                assert_eq!(
                    next_events
                        .iter()
                        .filter(|s| s.eq_ignore_ascii_case("proof:BEGIN DEFERRED"))
                        .count(),
                    0,
                    "the bounded second look already refreshed the witness: {next_events:?}"
                );
            }
            assert!(
                analyzer
                    .resolution_context_ready(&store, epoch, &token)
                    .unwrap()
            );
        }
        let commits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&commits);
        let writer = Arc::clone(&store);
        let hook = Arc::new(move |sql: &str| {
            if sql.contains("WITH certificate AS") {
                let index = observed.load(Ordering::SeqCst);
                if index < 2 {
                    let writer = Arc::clone(&writer);
                    std::thread::spawn(move || {
                        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer.as_ref())
                            .conn.execute_fixture(move |conn| {
                                conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python',?1)", [format!("ensure-race-{index}")]).unwrap();
                            });
                    }).join().unwrap();
                    observed.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let (outcome, _, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.ensure_resolution_context(&store, &token),
            Some(hook),
        );
        assert!(
            commits.load(Ordering::SeqCst) >= 2,
            "ensure must see repeated concurrent commits: {events:?}"
        );
        assert!(matches!(
            outcome.unwrap(),
            ResolutionContextEnsureOutcome::Ready
        ));
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r3: a failed head must stop before roster, probes and pending paths"
    )]
    fn rust_readiness_failed_head_stops_later_checks() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='failed_head'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        concrete.conn.execute_fixture(|conn| {
            assert!(
                conn.execute("DELETE FROM rust_package_route_publications", [])
                    .unwrap()
                    > 0
            );
        });
        {
            let mut state = analyzer.resolution_context.write().unwrap();
            state.cold_non_rs_probes_verified = None;
            state
                .pending_non_rs_changes
                .insert("fixtures/missing.inc".to_owned());
        }
        AnalyzerStore::take_rust_readiness_roster_fills_for_test();
        RUST_READINESS_FS_PROBES.with(|count| count.set(0));
        let token = brokk_bifrost_core::CancellationToken::new();
        let (result, _, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, analyzer.resolution_epoch(), &token),
            None,
        );
        assert!(!result.unwrap());
        assert!(
            events
                .iter()
                .any(|s| s.starts_with("proof:") && s.contains("rust_package_route_publications"))
        );
        assert_eq!(
            AnalyzerStore::take_rust_readiness_roster_fills_for_test(),
            0
        );
        assert_eq!(RUST_READINESS_FS_PROBES.with(|count| count.get()), 0);
        assert!(
            !events
                .iter()
                .any(|s| s.starts_with("proof:") && s.contains("json_each(?1) paths"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r3: cancellation after the head gate must skip non-head SQL"
    )]
    fn rust_readiness_cancel_after_head_skips_non_head() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='cancel_after_head'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        let epoch = analyzer.resolution_epoch();
        let stamp = store.witness_data_version().unwrap();
        let rust_epoch = store
            .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
            .unwrap();
        {
            let mut state = analyzer.resolution_context.write().unwrap();
            state.verified = None;
            state.receipts.push(RustResolutionReceipt {
                snapshot: snapshot.clone(),
                epoch,
                derivation: current_readiness_derivation(store.as_ref()).unwrap().0,
                scope: RustResolutionReceiptScope::NonHead {
                    publication_stamp: stamp,
                    rust_write_epoch: rust_epoch,
                },
            });
        }
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        concrete.conn.execute_fixture(|conn| {
            conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','cancel-after-head')", []).unwrap();
        });
        let token = brokk_bifrost_core::CancellationToken::new();
        let cancel = token.clone();
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&fired);
        let hook = Arc::new(move |sql: &str| {
            if sql.contains("SELECT r.head_parsed_seq") {
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
                cancel.cancel();
            }
        });
        let (ready, _, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, epoch, &token),
            Some(hook),
        );
        assert!(
            fired.load(std::sync::atomic::Ordering::SeqCst),
            "head check ran"
        );
        assert!(!ready.unwrap());
        assert!(
            !events
                .iter()
                .any(|s| s.contains("SELECT generation FROM analysis_epochs")),
            "non-head query must be skipped: {events:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r3: probes must fill the Rust roster only once inside the proof snapshot"
    )]
    fn rust_readiness_probes_only_fills_once_in_snapshot() {
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='probes_only'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        analyzer
            .resolution_context
            .write()
            .unwrap()
            .cold_non_rs_probes_verified = None;
        AnalyzerStore::take_rust_readiness_roster_fills_for_test();
        let token = brokk_bifrost_core::CancellationToken::new();
        let (result, _, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, analyzer.resolution_epoch(), &token),
            None,
        );
        assert!(result.unwrap());
        assert_eq!(
            AnalyzerStore::take_rust_readiness_roster_fills_for_test(),
            1
        );
        let begin = events
            .iter()
            .position(|s| s.eq_ignore_ascii_case("proof:BEGIN DEFERRED"))
            .unwrap();
        let fill = events
            .iter()
            .position(|s| s == "selection-setup:start")
            .unwrap();
        let rollback = events
            .iter()
            .position(|s| s.eq_ignore_ascii_case("proof:ROLLBACK"))
            .unwrap();
        assert!(
            begin < fill && fill < rollback,
            "fill belongs to proof snapshot: {events:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r3: readiness stops at roster before damage while ensure checks damage first"
    )]
    fn rust_readiness_and_ensure_preserve_roster_damage_order() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='ordered_checks'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        concrete.conn.execute_fixture(|conn| {
            assert!(conn.execute("UPDATE resolution_unit_summaries SET member_count=member_count+1 WHERE lang='rust'", []).unwrap() > 0);
            assert!(conn.execute("DELETE FROM rust_summary_coordinate_families WHERE family='placement_impl'", []).unwrap() > 0);
        });
        let token = brokk_bifrost_core::CancellationToken::new();
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        let mut parts = (false, false, false);
        store
            .with_rust_readiness_snapshot(&snapshot, &token, &mut |view| {
                parts = (
                    view.head_ready()?,
                    view.roster_unpublished()?,
                    view.damaged()?,
                );
                Ok(true)
            })
            .unwrap();
        assert_eq!(
            parts,
            (true, true, true),
            "fixture requires head, unpublished roster and damage"
        );
        analyzer.verified_rust_write_epoch.store(
            INVALIDATED_RUST_WRITE_EPOCH,
            std::sync::atomic::Ordering::Release,
        );
        let (ready, _, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, analyzer.resolution_epoch(), &token),
            None,
        );
        assert!(!ready.unwrap());
        assert!(
            events.iter().any(|s| s == "selection-setup:start"),
            "roster check ran"
        );
        assert!(
            !events
                .iter()
                .any(|s| s.contains("FROM main.rust_resolution_unit_summary_versions AS rv")),
            "damage must be skipped after unpublished roster: {events:?}"
        );

        let writer = store.clone();
        RUST_ENSURE_BEFORE_READINESS_VIEW.with(|slot| *slot.borrow_mut() = Some(Box::new(move || {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer.as_ref()).conn.execute_fixture(|conn| {
                assert!(conn.execute("UPDATE resolution_unit_summaries SET member_count=member_count+1 WHERE lang='rust'", []).unwrap() > 0);
            assert!(conn.execute("DELETE FROM rust_summary_coordinate_families WHERE family='placement_impl'", []).unwrap() > 0);
            });
        })));
        analyzer.verified_rust_write_epoch.store(
            INVALIDATED_RUST_WRITE_EPOCH,
            std::sync::atomic::Ordering::Release,
        );
        let (outcome, _, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.ensure_resolution_context(&store, &token),
            None,
        );
        assert!(matches!(
            outcome.unwrap(),
            brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome::NotPrepared(brokk_bifrost_analysis::analyzer::ResolutionNotPreparedSite::QuiescentProofMissing)
        ));
        assert!(
            events
                .iter()
                .any(|s| s.contains("FROM main.rust_resolution_unit_summary_versions AS rv")),
            "ensure damage check ran: {events:?}"
        );
        assert!(
            !events.iter().any(|s| s == "selection-setup:start"),
            "ensure must skip roster after damage: {events:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r3: a pending configuration path refuses without opening a proof snapshot"
    )]
    fn rust_readiness_pending_config_refuses_without_snapshot() {
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='pending_config'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let token = brokk_bifrost_core::CancellationToken::new();
        assert!(
            analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        analyzer
            .resolution_context
            .write()
            .unwrap()
            .pending_non_rs_changes
            .insert(".cargo/config.toml".to_owned());
        let (ready, counts, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, analyzer.resolution_epoch(), &token),
            None,
        );
        assert!(!ready.unwrap());
        assert_eq!(
            counts.2, 0,
            "configuration path needs no proof connection: {events:?}"
        );
        assert!(
            events.iter().any(|s| s.starts_with("witness:")),
            "readiness ran"
        );
        assert!(
            !events.iter().any(|s| s.starts_with("proof:")),
            "no proof SQL: {events:?}"
        );
    }

    /// Mixed readiness inputs use one proof snapshot; a warm pending-path-only check uses one autocommit query on a pooled reader under the revision lease between witness reads.
    /// Head and non-head readiness is certified by the snapshot proof under (D, E). Staged-candidate readiness is not certified by this PR or by master: it is an optimistic statement that the holding flight finished its work, and correctness rests on read-time stops (#21249).
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21213: readiness SQL must stay on its proof connection")]
    fn rust_readiness_detector_uses_one_proof_snapshot() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, mut analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers=['crates/app']\nresolver='2'\n",
            ),
            (
                "crates/app/Cargo.toml",
                "[package]\nname='readiness_detector'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("crates/app/src/lib.rs", "pub struct App;\n"),
            (
                "fixtures/probe/Cargo.toml",
                "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "fixtures/probe/src/lib.rs",
                "#[path = \"missing.inc\"] mod missing;\npub struct Marker;\n",
            ),
        ]);
        analyzer.inner.store_context.read_only_view = true;
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        // Keep the partial module probe while making the roster certificate
        // complete, so the detector reaches the filesystem callback.
        concrete.conn.execute_fixture(|conn| {
            assert!(
                conn.execute(
                    "UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=1",
                    []
                )
                .unwrap()
                    > 0
            );
        });
        let check = |expect_proof: bool| {
            let (result, counts, events) = concrete.readiness_connection_counts_for_test(
                || analyzer.resolution_context_ready(&store, epoch, &token),
                None,
            );
            result.unwrap();
            let witness: Vec<_> = events
                .iter()
                .filter(|s| s.starts_with("witness:"))
                .collect();
            assert!(
                !witness.is_empty(),
                "decision did not read witness: {events:?}"
            );
            assert!(
                witness.iter().all(|s| s
                    .trim_end_matches(';')
                    .eq_ignore_ascii_case("witness:PRAGMA main.data_version")),
                "unexpected witness statement: {events:?}"
            );
            let proof: Vec<_> = events.iter().filter(|s| s.starts_with("proof:")).collect();
            if expect_proof {
                assert!(!proof.is_empty(), "decision did not read proof: {events:?}");
                assert_eq!(counts.2, 1, "dedicated opens: {events:?}");
                assert!(
                    events.iter().any(|s| s == "window:0:0"),
                    "other connections in snapshot: {events:?}"
                );
                let witness_pos = events
                    .iter()
                    .position(|s| s.starts_with("witness:"))
                    .unwrap();
                let lease_pos = events.iter().position(|s| s == "lease").unwrap();
                let begin_pos = events
                    .iter()
                    .position(|s| s.eq_ignore_ascii_case("proof:BEGIN DEFERRED"))
                    .unwrap();
                let rollback_pos = events
                    .iter()
                    .position(|s| s.eq_ignore_ascii_case("proof:ROLLBACK"))
                    .unwrap();
                let window_pos = events.iter().position(|s| s == "window:0:0").unwrap();
                assert!(
                    witness_pos < lease_pos
                        && lease_pos < begin_pos
                        && begin_pos < rollback_pos
                        && rollback_pos < window_pos,
                    "witness, lease, BEGIN, ROLLBACK order: {events:?}"
                );
            } else {
                assert!(proof.is_empty(), "warm hit opened proof: {events:?}");
                assert_eq!(counts, (0, 0, 0), "warm connection use: {events:?}");
                assert_eq!(witness.len(), 2, "warm statement count: {events:?}");
            }
            events
        };
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        let warm = check(false);
        assert_eq!(warm.iter().filter(|s| s.starts_with("proof:")).count(), 0);
        concrete.conn.execute_fixture(|conn| {
            conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','detector')", []).unwrap();
        });
        check(true);
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        let publication_stamp = store.witness_data_version().unwrap();
        let rust_write_epoch = store
            .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
            .unwrap();
        {
            let mut state = analyzer.resolution_context.write().unwrap();
            state.verified = None;
            state.receipts.push(RustResolutionReceipt {
                snapshot,
                epoch,
                derivation: current_readiness_derivation(store.as_ref()).unwrap().0,
                scope: RustResolutionReceiptScope::NonHead {
                    publication_stamp,
                    rust_write_epoch,
                },
            });
        }
        concrete.conn.execute_fixture(|conn| {
            conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','detector-non-head')", []).unwrap();
        });
        let non_head = check(true);
        assert!(
            non_head
                .iter()
                .any(|s| s.starts_with("proof:") && s.contains("workspace_heads"))
        );
        analyzer
            .resolution_context
            .write()
            .unwrap()
            .receipts
            .clear();
        analyzer.verified_rust_write_epoch.store(
            INVALIDATED_RUST_WRITE_EPOCH,
            std::sync::atomic::Ordering::Release,
        );
        check(true);
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id),
            Some(
                analyzer
                    .verified_rust_write_epoch
                    .load(std::sync::atomic::Ordering::Acquire)
            ),
            "pending-path count starts from a matching Rust epoch"
        );
        assert_eq!(
            analyzer
                .resolution_context
                .read()
                .unwrap()
                .verified
                .as_ref()
                .expect("pending-path check needs a verified witness")
                .publication_stamp,
            store.witness_data_version().expect("live witness"),
            "pending-path count starts from a matching witness"
        );
        {
            let mut state = analyzer.resolution_context.write().unwrap();
            state.cold_non_rs_probes_verified = None;
            state
                .pending_non_rs_changes
                .insert("fixtures/probe/src/missing.inc".to_owned());
        }
        RUST_READINESS_FS_PROBES.with(|count| count.set(0));
        brokk_bifrost_store::analyzer::store::AnalyzerStore::take_rust_readiness_roster_fills_for_test();
        let pending = check(true);
        assert!(
            pending
                .iter()
                .any(|s| s.starts_with("proof:") && s.contains("json_each(?1) paths")),
            "pending-path predicate must run: {pending:?}"
        );
        assert_eq!(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::take_rust_readiness_roster_fills_for_test(),
            1,
            "pending-path check"
        );
        assert_eq!(
            pending.iter().filter(|s| s.starts_with("proof:")).count(),
            101,
            "pending proof statement count: {pending:?}"
        );
        let setup_start = pending
            .iter()
            .position(|s| s == "selection-setup:start")
            .unwrap();
        let setup_end = pending
            .iter()
            .position(|s| s == "selection-setup:end")
            .unwrap();
        let setup_count = pending[setup_start..setup_end]
            .iter()
            .filter(|s| s.starts_with("proof:"))
            .count();
        assert_eq!(
            setup_count, 67,
            "lazy TEMP setup now occurs inside the snapshot"
        );
        // The old combined fill read a three-statement selection stamp. The
        // dedicated snapshot has no retained selection memo and omits it.
        assert_eq!(
            101 - setup_count + 3,
            37,
            "the previous count includes the omitted stamp reads"
        );
        assert_eq!(
            pending.iter().filter(|s| s.starts_with("witness:")).count(),
            2,
            "pending witness statement count"
        );
        assert!(
            RUST_READINESS_FS_PROBES.with(|count| count.get()) > 0,
            "pending path must exercise filesystem callback: {pending:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: a replacement data-version witness can repeat an old value"
    )]
    fn rust_readiness_rechecks_after_witness_replacement_and_failed_reopen() {
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_store::analyzer::store::{
            AnalyzerStore, test_support::with_failing_data_version_witness,
        };
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='witness_replace'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        with_failing_data_version_witness(|| assert!(store.witness_data_version().is_none()));
        let first = store.witness_data_version().unwrap();
        assert!(
            analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        concrete.conn.execute_fixture(|conn| {
            assert!(
                conn.execute("DELETE FROM rust_package_route_publications", [])
                    .unwrap()
                    > 0
            );
        });
        let changed = store.witness_data_version().unwrap();
        assert_ne!(first.1, changed.1);
        // SQLite reproduction: A reads 1, an external connection commits, A reads
        // 2, and replacement B reads 1. Values belong to connections, not files.
        with_failing_data_version_witness(|| assert!(store.witness_data_version().is_none()));
        AnalyzerStore::with_failing_data_version_witness_open_for_test(|| {
            assert!(store.witness_data_version().is_none())
        });
        let second = store.witness_data_version().unwrap();
        assert!(
            second.0 > first.0,
            "incarnation must increase across retirement and failed reopen"
        );
        assert_eq!(
            first.1, second.1,
            "replacement must exercise equal data-version values"
        );
        assert!(
            !analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        with_failing_data_version_witness(|| assert!(store.witness_data_version().is_none()));
        let third = store.witness_data_version().unwrap();
        assert!(
            third.0 > second.0,
            "each replacement must advance the incarnation"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: an unguarded route deletion must invalidate an existing Rust proof"
    )]
    fn rust_readiness_rechecks_live_proof_after_revocation() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='ready_revoke'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        assert!(
            store
                .rust_resolution_context_ready(
                    analyzer
                        .inner
                        .selected_workspace_snapshots()
                        .get("rust")
                        .unwrap()
                )
                .unwrap()
        );
        analyzer.resolution_context.write().unwrap().verified = None;
        let writer_store = store.clone();
        RUST_READINESS_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move || {
                std::thread::spawn(move || {
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        writer_store.as_ref(),
                    )
                    .conn
                    .execute_fixture(|conn| {
                        conn.execute("DELETE FROM rust_package_route_publications", [])
                            .unwrap();
                    })
                })
                .join()
                .unwrap();
            }))
        });
        assert!(
            !analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r1: a non-head receipt was re-certified on distinct-from-head alone after its data changed"
    )]
    fn stale_non_head_receipt_rechecks_after_unrelated_commit() {
        exercise_stale_non_head_receipt(false);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: review r1: a non-head receipt was re-certified on distinct-from-head alone after its data changed"
    )]
    fn stale_non_head_receipt_refuses_revoked_historical_summaries() {
        exercise_stale_non_head_receipt(true);
    }

    fn exercise_stale_non_head_receipt(revoke: bool) {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='historical_receipt'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        let root = analyzer.project().root().to_path_buf();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub struct Marker; pub struct New;\n",
        )
        .unwrap();
        let successor = analyzer.update(&BTreeSet::from([ProjectFile::new(root, "src/lib.rs")]));
        let _successor = successor;
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        let mut distinct = None;
        store
            .with_rust_readiness_snapshot(&snapshot, &token, &mut |view| {
                distinct = view.distinct_from_head()?;
                Ok(true)
            })
            .unwrap();
        assert_eq!(distinct, Some(true));
        let stamp = store.witness_data_version().unwrap();
        let write_epoch = store
            .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
            .unwrap();
        {
            let mut state = analyzer.resolution_context.write().unwrap();
            state.verified = None;
            state.cold_non_rs_probes_verified = Some(snapshot.clone());
            state.receipts.push(RustResolutionReceipt {
                snapshot: snapshot.clone(),
                epoch,
                derivation: current_readiness_derivation(store.as_ref()).unwrap().0,
                scope: RustResolutionReceiptScope::NonHead {
                    publication_stamp: stamp,
                    rust_write_epoch: write_epoch,
                },
            });
        }
        analyzer
            .verified_rust_write_epoch
            .store(write_epoch, std::sync::atomic::Ordering::Release);
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        if revoke {
            concrete.conn.execute_fixture(|conn| {
                assert!(
                    conn.execute("DELETE FROM rust_package_route_publications", [])
                        .unwrap()
                        > 0
                );
            });
        } else {
            concrete.conn.execute_fixture(|conn| {
                conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','historical-unrelated')", []).unwrap();
            });
        }
        brokk_bifrost_store::analyzer::store::AnalyzerStore::take_rust_readiness_roster_fills_for_test();
        let (result, counts, events) = concrete.readiness_connection_counts_for_test(
            || analyzer.resolution_context_ready(&store, epoch, &token),
            None,
        );
        assert_eq!(result.unwrap(), !revoke);
        assert_eq!(counts.2, 1, "one fresh snapshot: {events:?}");
        assert_eq!(brokk_bifrost_store::analyzer::store::AnalyzerStore::take_rust_readiness_roster_fills_for_test(), 0);
        let state = analyzer.resolution_context.read().unwrap();
        let updated = state
            .receipts
            .iter()
            .find(|r| r.snapshot == snapshot)
            .unwrap();
        if let RustResolutionReceiptScope::NonHead {
            publication_stamp, ..
        } = updated.scope
        {
            assert_eq!(
                publication_stamp == stamp,
                revoke,
                "revocation cannot refresh the receipt"
            );
        } else {
            panic!("expected non-head receipt");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21213: ephemeral stores must observe unguarded route-receipt deletion"
    )]
    fn ephemeral_rust_readiness_refuses_an_unguarded_route_deletion() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::TestProject;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='ephemeral_revoke'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub struct Marker;\n").unwrap();
        let project = Arc::new(TestProject::new(root, Language::Rust));
        let concrete = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let context = store_context_from_shared_store(project.as_ref(), concrete.clone(), false);
        let analyzer =
            RustAnalyzer::new_with_config_store_context(project, Default::default(), context, None)
                .unwrap();
        super::test_support::prepare_rust_for_test(&analyzer);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let epoch = analyzer.resolution_epoch();
        assert!(
            analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        let before_d = store.witness_data_version().unwrap();
        let before_e = store
            .rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id)
            .expect("ephemeral store has an idle Rust epoch");
        concrete.conn.execute_fixture(|conn| {
            assert!(
                conn.execute("DELETE FROM rust_package_route_publications", [])
                    .unwrap()
                    > 0
            );
        });
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&snapshot.workspace_id),
            Some(before_e)
        );
        assert_ne!(store.witness_data_version().unwrap(), before_d);
        assert!(
            !analyzer
                .resolution_context_ready(&store, epoch, &token)
                .unwrap()
        );
    }

    #[test]
    fn rust_pending_non_rs_overflow_is_bounded_and_reconciles() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
        let (_fixture, mut analyzer) = super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='overflow'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub struct Marker;\n"),
        ]);
        let store = analyzer.inner.analyzer_store().clone();
        let token = brokk_bifrost_core::CancellationToken::new();
        let root = analyzer.inner.project().root().to_path_buf();
        for n in 0..(RUST_PENDING_NON_RS_CHANGE_LIMIT + 20) {
            let mut next = analyzer.clone();
            let changed =
                BTreeSet::from([ProjectFile::new(root.clone(), format!("changed{n}.txt"))]);
            analyzer.carry_pending_non_rs_changes(&mut next, &changed);
            analyzer = next;
        }
        {
            let state = analyzer.resolution_context.read().unwrap();
            assert!(state.pending_non_rs_overflow);
            assert!(state.pending_non_rs_changes.is_empty());
        }
        assert!(
            !analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        brokk_bifrost_store::analyzer::store::rust_crates::observe_rust_reconcile_counts_for_test(
            &snapshot.workspace_id,
        );
        assert!(matches!(
            analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(!brokk_bifrost_store::analyzer::store::rust_crates::take_rust_reconcile_counts_for_test().is_empty(), "overflow must run reconciliation");
        {
            let state = analyzer.resolution_context.read().unwrap();
            assert!(!state.pending_non_rs_overflow);
            assert!(state.pending_non_rs_changes.is_empty());
        }
        assert!(
            analyzer
                .resolution_context_ready(&store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7110: only incomplete glob answers are fence-stable, acquisition failures retry"
    )]
    fn local_glob_bridge_marks_only_incomplete_answer() {
        use brokk_bifrost_analysis::analyzer::ProofStopScope;
        use brokk_bifrost_analysis::analyzer::semantic::derivation::{
            IncompleteReason, UnavailableCause,
        };
        assert_eq!(
            super::local_glob_bridge_stop_scope(&UnavailableCause::Incomplete(
                IncompleteReason::Answer
            )),
            ProofStopScope::GlobalRequestStableGlobAbsence
        );
        for cause in [
            UnavailableCause::Cancelled,
            UnavailableCause::StoreFailure,
            UnavailableCause::Incomplete(IncompleteReason::InventoryStale),
            UnavailableCause::Incomplete(IncompleteReason::InventoryUnavailable),
            UnavailableCause::Incomplete(IncompleteReason::ActiveOperationUnavailable),
            UnavailableCause::RustMembershipOverlaid,
            UnavailableCause::ConfigurationOverlaid,
            UnavailableCause::Failed("budget".into()),
            UnavailableCause::ValidationFailed,
            UnavailableCause::StratumViolation,
            UnavailableCause::ChildUnavailable,
            UnavailableCause::MissingOperationReadFrame,
        ] {
            assert_eq!(
                super::local_glob_bridge_stop_scope(&cause),
                ProofStopScope::Global,
                "{cause:?}"
            );
        }
    }

    #[test]
    fn store_context_views_share_lexical_owner() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::TestProject;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::sync::Arc;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("lib.rs"), "pub fn example() {}\n").unwrap();
        let project = Arc::new(TestProject::new(root, Language::Rust));
        let store =
            Arc::new(AnalyzerStore::open_persistent(&temp.path().join("store.db")).unwrap());
        let context = store_context_from_shared_store(project.as_ref(), store, false);
        let first = super::RustAnalyzer::new_with_config_store_context(
            project.clone(),
            Default::default(),
            context.clone(),
            None,
        )
        .unwrap();
        let second = super::RustAnalyzer::new_with_config_store_context(
            project,
            Default::default(),
            context,
            None,
        )
        .unwrap();
        assert!(Arc::ptr_eq(
            &first.inner.adapter().lexical,
            &second.inner.adapter().lexical
        ));
        let owner = Arc::downgrade(&first.inner.adapter().lexical);
        drop(first);
        drop(second);
        assert!(owner.upgrade().is_none());
    }

    #[test]
    #[hardwon("#22647: Rust definition probes reparsed already resident indexed syntax")]
    fn rust_definition_probes_borrow_only_matching_resident_syntax() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionBatchContext, DefinitionLookupRequest, parse_tree_for_language,
            record_definition_batch_probe_reads, resolve_definition_only_batch_with_source_tree,
            test_support::preparation_work,
        };
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, Language, QueryScope};
        use std::sync::Arc;

        let source = "pub fn target() {}\npub fn caller() { target(); }\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"probe\"\nversion = \"0.1.0\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let rust = resolve_analyzer::<super::RustAnalyzer>(analyzer).unwrap();
        let file = project.file("src/lib.rs");
        let start = source.rfind("target").unwrap();
        let request = DefinitionLookupRequest {
            file: file.clone(),
            start_byte: Some(start),
            end_byte: Some(start + "target".len()),
            line: None,
            column: None,
        };
        let lookup = |primary| {
            resolve_definition_only_batch_with_source_tree(
                analyzer,
                vec![request.clone()],
                file.clone(),
                Arc::from(source),
                primary,
                None,
            )
            .pop()
            .unwrap()
        };
        let ordinary = parse_tree_for_language(&file, Language::Rust, source).unwrap();
        let cold = lookup(Some(ordinary.clone()));
        assert!(!cold.definitions.is_empty(), "{cold:?}");
        let scope = AnalyzerQueryScope::new(analyzer);
        let prepared = rust.prepared_syntax(scope.token(), &file).unwrap();
        let probe = |supply_primary: bool| {
            let mut batch = DefinitionBatchContext::new(analyzer, scope.token());
            batch.sources.insert(file.clone(), Ok(Arc::from(source)));
            if supply_primary {
                batch.set_primary_tree_for_test(file.clone(), ordinary.clone());
            }
            let owners = Arc::strong_count(&prepared);
            let parses = preparation_work().0;
            let (_, receipt) = QueryReadReceipt::capture(analyzer, || {
                record_definition_batch_probe_reads(
                    analyzer,
                    &mut batch,
                    std::slice::from_ref(&request),
                );
            });
            assert_eq!(preparation_work().0, parses);
            assert_eq!(
                Arc::strong_count(&prepared),
                owners + usize::from(!supply_primary)
            );
            assert!(!receipt.captured_keys_for_test().is_empty());
            receipt
        };
        let supplied = probe(true);
        let resident = probe(false);
        assert_eq!(
            supplied.captured_keys_for_test(),
            resident.captured_keys_for_test()
        );
        assert_eq!(supplied.channels(), resident.channels());
        let warm = lookup(None);
        assert_eq!(cold.status, warm.status);
        assert_eq!(cold.definitions, warm.definitions);

        let mut batch = DefinitionBatchContext::new(analyzer, scope.token());
        let budget = rust.inner.analyzer_store().retention_budget();
        let bytes = budget.accounted_bytes();
        let parses = preparation_work().0;
        let reused = batch.tree(&file, Language::Rust, source).unwrap();
        assert_eq!(preparation_work().0, parses);
        assert_eq!(budget.accounted_bytes(), bytes);
        assert_eq!(reused.root_node().to_sexp(), ordinary.root_node().to_sexp());
        drop(batch);

        let changed = source.replace("target();", "let x=42;");
        assert_eq!(changed.len(), source.len());
        let mut edited = DefinitionBatchContext::new(analyzer, scope.token());
        let fresh = edited.tree(&file, Language::Rust, &changed).unwrap();
        assert_eq!(preparation_work().0, parses + 1);
        assert!(fresh.root_node().to_sexp().contains("let_declaration"));
    }

    #[test]
    fn reverse_dependency_cone_covers_targets_dependents_and_detached_files() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_core::analyzer::model::Language;

        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"dep\", \"app\"]\nresolver = \"2\"\n",
            )
            .file("dep/Cargo.toml", "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("dep/src/lib.rs", "pub mod broken;\npub fn dep() {}\n")
            .file("dep/src/broken.rs", "pub fn broken( {\n")
            .file("app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = { path = \"../dep\" }\n")
            .file("app/src/lib.rs", "pub fn app() { dep::dep(); }\n")
            .file("tests/fixtures/recovered.rs", "pub fn recovered( {\n")
            .file("tests/fixtures/standalone.rs", "pub fn standalone() {}\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let rust = resolve_analyzer::<super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let dep = project.file("dep/src/lib.rs");
        let broken = project.file("dep/src/broken.rs");
        let app = project.file("app/src/lib.rs");
        let recovered = project.file("tests/fixtures/recovered.rs");
        let standalone = project.file("tests/fixtures/standalone.rs");
        assert!(
            !rust
                .any_file_in_reverse_dependency_cone(
                    std::slice::from_ref(&dep),
                    std::slice::from_ref(&recovered),
                )
                .unwrap()
        );
        assert!(
            rust.any_file_in_reverse_dependency_cone(std::slice::from_ref(&dep), &[broken])
                .unwrap()
        );
        assert!(
            rust.any_file_in_reverse_dependency_cone(&[dep], &[app])
                .unwrap()
        );
        assert!(
            rust.any_file_in_reverse_dependency_cone(&[standalone], &[recovered])
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14063: an empty partial route read entered the cancellation protocol"
    )]
    fn incomplete_empty_route_metadata_is_not_a_cancelled_type_head() {
        use brokk_bifrost_resolution::resolution::SemanticId;
        use brokk_bifrost_store::analyzer::store::language_support::{
            SelectedExternalRouteCoverage as Coverage, SelectedExternalTypeRoutes,
            SelectedTypeHeadSource,
        };
        struct Source;
        impl SelectedTypeHeadSource for Source {
            fn named_reason(&self, _: SemanticId) -> Option<(&'static str, std::sync::Arc<str>)> {
                None
            }
            fn external_type_import_routes(&self, _: SemanticId) -> SelectedExternalTypeRoutes {
                SelectedExternalTypeRoutes {
                    paths: Vec::new(),
                    coverage: Coverage::Incomplete,
                }
            }
            fn cached_external_type_import_paths(&self, _: SemanticId) -> Vec<Vec<String>> {
                unreachable!("the head consumes only the atomic association read")
            }
            fn external_type_import_path(
                &mut self,
                _: SemanticId,
            ) -> brokk_bifrost_store::analyzer::store::Result<Option<Vec<String>>> {
                unreachable!("a refusing path certifier cannot substitute for partial metadata")
            }
        }
        let head = super::read_selected_type_head(SemanticId::local(0, 0), &mut Source)
            .unwrap()
            .expect("an exhausted partial metadata read is not cancellation");
        assert_eq!(head.coverage, Coverage::Incomplete);
        assert!(head.import_paths.is_empty());
        assert!(head.prelude_item.is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16578: an unrecognized route before a recognized one certified the recognized one"
    )]
    fn every_route_must_classify_for_an_iteration_head() {
        use brokk_bifrost_resolution::resolution::SemanticId;
        use brokk_bifrost_store::analyzer::store::language_support::{
            SelectedExternalRouteCoverage as Coverage, SelectedExternalTypeRoutes,
            SelectedTypeHeadSource,
        };
        // One boundary, whose recorded routes the caller chooses. The
        // certification must classify every route: a written
        // `use other::Vec; use std::vec::Vec;` names two types, and the order
        // the selection happens to record them must not decide.
        struct Source {
            paths: Vec<Vec<&'static str>>,
        }
        impl SelectedTypeHeadSource for Source {
            fn named_reason(&self, _: SemanticId) -> Option<(&'static str, std::sync::Arc<str>)> {
                None
            }
            fn external_type_import_routes(&self, _: SemanticId) -> SelectedExternalTypeRoutes {
                SelectedExternalTypeRoutes {
                    paths: self
                        .paths
                        .iter()
                        .map(|path| path.iter().map(|part| (*part).to_owned()).collect())
                        .collect(),
                    coverage: Coverage::KnownComplete,
                }
            }
            fn cached_external_type_import_paths(&self, _: SemanticId) -> Vec<Vec<String>> {
                Vec::new()
            }
            fn external_type_import_path(
                &mut self,
                _: SemanticId,
            ) -> brokk_bifrost_store::analyzer::store::Result<Option<Vec<String>>> {
                unreachable!("every boundary has a recorded route")
            }
        }
        let boundaries = [SemanticId::local(0, 0)];
        let certify = |paths: Vec<Vec<&'static str>>| {
            super::certified_standard_iteration_head(&boundaries, &mut Source { paths }).unwrap()
        };
        assert!(
            certify(vec![vec!["std", "vec", "Vec"]]).is_some(),
            "a standard route certifies the head"
        );
        assert_eq!(
            certify(vec![vec!["other", "Vec"], vec!["std", "vec", "Vec"]]),
            None,
            "an unrecognized route before a recognized one proves nothing"
        );
        assert_eq!(
            certify(vec![vec!["std", "vec", "Vec"], vec!["other", "Vec"]]),
            None,
            "an unrecognized route after a recognized one proves nothing"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14063: known std::ops::Fn paths beside Incomplete route coverage proved a function trait"
    )]
    fn partial_route_coverage_does_not_prove_a_standard_function_trait() {
        use brokk_bifrost_resolution::resolution::SemanticId;
        use brokk_bifrost_store::analyzer::store::language_support::{
            SelectedExternalRouteCoverage as Coverage, SelectedExternalTypeRoutes,
            SelectedTypeHeadSource,
        };
        // Boundary 0 is the `std::ops` prefix, boundary 1 the `std::ops::Fn` terminal.
        struct Source {
            terminal: Coverage,
            prefix: Coverage,
        }
        impl SelectedTypeHeadSource for Source {
            fn named_reason(&self, _: SemanticId) -> Option<(&'static str, std::sync::Arc<str>)> {
                None
            }
            fn external_type_import_routes(
                &self,
                semantic: SemanticId,
            ) -> SelectedExternalTypeRoutes {
                let path: &[&str] = if semantic == SemanticId::local(0, 0) {
                    &["std", "ops"]
                } else {
                    &["std", "ops", "Fn"]
                };
                SelectedExternalTypeRoutes {
                    paths: vec![path.iter().map(|part| part.to_string()).collect()],
                    coverage: if semantic == SemanticId::local(0, 0) {
                        self.prefix
                    } else {
                        self.terminal
                    },
                }
            }
            fn cached_external_type_import_paths(&self, _: SemanticId) -> Vec<Vec<String>> {
                unreachable!("the head consumes only the atomic association read")
            }
            fn external_type_import_path(
                &mut self,
                _: SemanticId,
            ) -> brokk_bifrost_store::analyzer::store::Result<Option<Vec<String>>> {
                unreachable!("every boundary has a recorded route")
            }
        }
        let boundaries = [SemanticId::local(0, 0), SemanticId::local(0, 1)];
        let classify = |terminal, prefix| {
            super::certified_standard_function_trait(&boundaries, &mut Source { terminal, prefix })
                .unwrap()
        };
        assert_eq!(
            classify(Coverage::KnownComplete, Coverage::KnownComplete),
            Some(true)
        );
        assert_eq!(
            classify(Coverage::Incomplete, Coverage::KnownComplete),
            Some(false)
        );
        assert_eq!(
            classify(Coverage::KnownComplete, Coverage::Incomplete),
            Some(false)
        );
    }

    thread_local! {
        static MEMBERSHIP_OPEN_OBSERVER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
        static DECLARED_RECIPE_OPEN_OBSERVER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn observe_selected_membership_open() {
        let observer = MEMBERSHIP_OPEN_OBSERVER.with(|slot| slot.borrow_mut().take());
        if let Some(observer) = observer {
            observer();
        }
    }

    pub(super) fn observe_declared_route_recipe_open() {
        let observer = DECLARED_RECIPE_OPEN_OBSERVER.with(|slot| slot.borrow_mut().take());
        if let Some(observer) = observer {
            observer();
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23260: declared route replay substituted Main for a live re-export overlay"
    )]
    fn declared_route_recipe_refuses_live_reexport_overlay() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        use brokk_bifrost_store::analyzer::store::liveness::LivePathEntry;

        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"recipe_overlay\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "mod inner; pub use inner::item; pub fn old() {} pub fn new() {}\n",
            )
            .file("src/inner.rs", "pub use crate::old as item;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let rust = resolve_analyzer::<super::RustAnalyzer>(analyzer).unwrap();
        let inner = project.file("src/inner.rs");
        let edited =
            git2::Oid::hash_object(git2::ObjectType::Blob, b"pub use crate::new as item;\n")
                .unwrap();
        assert_ne!(
            rust.inner.live_snapshot().oid_for_path(&inner).unwrap(),
            edited
        );
        assert!(!rust.inner.selected_membership_needs_live_source());
        rust.inner
            .store_context
            .live_paths
            .refresh([LivePathEntry::overlay(inner, edited)]);
        assert!(rust.inner.selected_membership_needs_live_source());

        let _request = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.request_workspace_snapshots_for_reads().unwrap();
        let mut opened = None;
        let result =
            super::open_declared_rust_route_recipe(analyzer, &snapshots, &mut |inventory| {
                let _lease = inventory.derivation_read_boxed().unwrap();
                let binding = inventory.derivation_reader_binding().unwrap();
                let main = binding.proves_main_selection();
                let mounted = inventory
                    .selected_source_membership(Language::Rust, "src/inner.rs")
                    .unwrap();
                opened = Some((main, mounted));
            });
        assert_eq!(
            result,
            Err(UnavailableCause::ValidationFailed),
            "(Main, inner mounted) = {opened:?}"
        );
        assert_eq!(opened, None);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: open_declared_rust_route_recipe opened the live publication instead of the request-pinned snapshot, failing as ChangedHead after a concurrent publication"
    )]
    fn declared_route_recipe_replay_keeps_request_selection_across_publication() {
        use brokk_bifrost_analysis::analyzer::derivation_host::{ReplayMissing, ReplayResult};
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
        use brokk_bifrost_analysis::analyzer::read_verification::{
            ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
            verify_read_set,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{
            DerivationKindId, DerivationQuestion,
        };

        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"recipe_pin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod other;\npub fn item() {}\n")
            .file("src/other.rs", "pub fn v1() {}\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let rust = resolve_analyzer::<super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let host = rust.derivations().unwrap();
        let kind = DerivationKindId("derivation:rust_file_units:v1");
        let question = DerivationQuestion {
            language: Some(Language::Rust),
            subject: None,
            rel_path: Some("src/lib.rs".into()),
            name: None,
        };

        // Without an open request scope (no pin), replay must fail closed.
        assert_eq!(
            host.replay(workspace.analyzer(), kind, &question),
            ReplayResult::Missing(ReplayMissing::ChangedHead)
        );

        let ReplayResult::Identity(identity) = ({
            let _seed = AnalyzerQueryScope::new(workspace.analyzer());
            host.replay(workspace.analyzer(), kind, &question)
        }) else {
            panic!("expected retained RustFileUnits identity on initial snapshot");
        };

        // Publish a newer snapshot in the same SQLite store, then restore disk
        // bytes so the pinned initial snapshot still matches the working tree.
        let other_file = project.file("src/other.rs");
        std::fs::write(other_file.abs_path(), "pub fn v2() {}\n").unwrap();
        let updated_workspace = workspace.update(&BTreeSet::from([other_file.clone()]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated_workspace);
        let newer_snapshots = resolve_analyzer::<super::RustAnalyzer>(updated_workspace.analyzer())
            .unwrap()
            .inner
            .selected_workspace_snapshots();
        std::fs::write(other_file.abs_path(), "pub fn v1() {}\n").unwrap();

        let _request = AnalyzerQueryScope::new(workspace.analyzer());
        let pinned = workspace
            .analyzer()
            .request_workspace_snapshots_for_reads()
            .expect("request entry pins Rust snapshot");
        assert_ne!(pinned.get("rust"), newer_snapshots.get("rust"));

        struct ClearObserver;
        impl Drop for ClearObserver {
            fn drop(&mut self) {
                DECLARED_RECIPE_OPEN_OBSERVER.with(|slot| {
                    slot.borrow_mut().take();
                });
            }
        }
        let _clear_observer = ClearObserver;
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let publication = Arc::clone(&rust.inner.relational_workspace_snapshots);
        let swap = Arc::clone(&newer_snapshots);
        let observer_published = Arc::clone(&published);
        DECLARED_RECIPE_OPEN_OBSERVER.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                // Start the publication from the hook itself on a second thread
                // so a skipped hook fails promptly instead of hanging a barrier.
                std::thread::spawn(move || {
                    publication.store(swap);
                })
                .join()
                .expect("publisher thread panicked");
                observer_published.store(true, std::sync::atomic::Ordering::Release);
            }));
        });

        let digest = identity.0;
        let key = ReadKey::lookup(
            LookupKind::Derivation(kind),
            LookupQuestion::Derivation(question.clone()),
            digest,
        );
        let changed = ChangedFacts::between(&workspace, &workspace);
        let inputs = HeadInputs {
            models: digest,
            policy_semantic_hash: digest,
            policy_source: digest,
            configuration: digest,
            epoch: digest,
        };

        let verdict = verify_read_set(
            &workspace,
            &changed,
            &inputs,
            std::slice::from_ref(&key),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::default(),
        );
        assert!(
            published.load(std::sync::atomic::Ordering::Acquire),
            "expected DECLARED_RECIPE_OPEN_OBSERVER hook to run during replay"
        );
        assert!(
            verdict.is_unchanged(),
            "concurrent publication after request entry must not invalidate pinned replay: {verdict:?}"
        );
        assert_eq!(
            host.replay(workspace.analyzer(), kind, &question),
            ReplayResult::Identity(identity)
        );
        assert!(Arc::ptr_eq(
            &pinned,
            &workspace
                .analyzer()
                .request_workspace_snapshots_for_reads()
                .unwrap()
        ));
        assert_eq!(
            rust.inner.selected_workspace_snapshots().get("rust"),
            newer_snapshots.get("rust")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: Rust selected membership read the unpinned relational snapshot twice, so identity and inventory could straddle a publication"
    )]
    fn selected_membership_keeps_request_selection_across_publication() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"membership\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn target() {}\n").unwrap();
        let analyzer = super::RustAnalyzer::from_project(TestProject::new(root, Language::Rust));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let expected = analyzer
            .selected_source_membership_answer("src/lib.rs")
            .unwrap();
        let selected = analyzer.inner.request_workspace_snapshots().unwrap();
        struct ClearObserver;
        impl Drop for ClearObserver {
            fn drop(&mut self) {
                MEMBERSHIP_OPEN_OBSERVER.with(|slot| {
                    slot.borrow_mut().take();
                });
            }
        }
        let _clear_observer = ClearObserver;
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let publication = Arc::clone(&analyzer.inner.relational_workspace_snapshots);
        let observer_published = Arc::clone(&published);
        MEMBERSHIP_OPEN_OBSERVER.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                // Start the publication from the hook itself on a second thread
                // so a skipped hook fails promptly instead of hanging a barrier.
                std::thread::spawn(move || {
                    // Move only the lifecycle publication pointer. The already
                    // admitted request still owns the actual persisted selection.
                    publication.store(Arc::default());
                })
                .join()
                .expect("publisher thread panicked");
                observer_published.store(true, std::sync::atomic::Ordering::Release);
            }));
        });
        let answer = analyzer.selected_source_membership_answer("src/lib.rs");
        assert!(
            published.load(std::sync::atomic::Ordering::Acquire),
            "expected MEMBERSHIP_OPEN_OBSERVER hook to run during membership read"
        );
        assert_eq!(answer.unwrap(), expected);
        assert_eq!(
            analyzer
                .selected_source_membership_answer("src/lib.rs")
                .unwrap(),
            expected
        );
        assert!(Arc::ptr_eq(
            &selected,
            &analyzer.inner.request_workspace_snapshots().unwrap()
        ));
        assert!(analyzer.inner.selected_workspace_snapshots().is_empty());
    }

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_rust::declarations::rust_package_name_with;
    use brokk_bifrost_rust::hierarchy::RustHierarchySourceFacts;
    use brokk_bifrost_rust::test_helpers::write_fixture_file as write;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14266: Rust route and inventory producer work was invisible to requests"
    )]
    fn rust_producer_work_counts_real_workspace_queries() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::with_query_scope;
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion};
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedContentComparison;
        use brokk_bifrost_core::analyzer::carried_context::RustProducerMeter;
        use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
        use brokk_bifrost_rust::usage_walks::RustUsageWalks;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"meter\"\nversion = \"0.1.0\"\n",
        );
        write(
            &root,
            "src/lib.rs",
            "mod defs;\nmod other;\nuse crate::defs::*;\npub fn caller() { target(); }\n",
        );
        write(&root, "src/defs.rs", "pub fn target() {}\n");
        write(&root, "src/other.rs", "mod defs {}\n");
        let analyzer = crate::test_support::rust_analyzer(&root);
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let file = ProjectFile::new(root.clone(), "src/lib.rs");
        let target_file = ProjectFile::new(root.clone(), "src/defs.rs");
        let other_file = ProjectFile::new(root, "src/other.rs");
        let meter = Arc::new(RustProducerMeter::new());
        let _meter = meter.install();
        with_query_scope(&analyzer, |_token| {
            let before = meter.performed().rust_route_questions;
            assert!(matches!(
                analyzer.file_routes(&file, Some(&|| false)),
                Err(brokk_bifrost_rust::graph_support::RustCargoRouteError::Cancelled)
            ));
            assert_eq!(meter.performed().rust_route_questions, before + 1);
        });
        let (module, baseline_importers, baseline_visits) = with_query_scope(&analyzer, |token| {
            analyzer.file_routes(&file, None).unwrap();
            analyzer.file_routes(&file, None).unwrap();
            let before = meter.performed().rust_route_questions;
            analyzer.unscoped_libraries_of("meter", None).unwrap();
            analyzer.unscoped_libraries_of("meter", None).unwrap();
            assert!(meter.performed().rust_route_questions >= before + 2);
            let walks = RustUsageWalks::new(&analyzer, token).unwrap();
            let target = analyzer
                .declarations_named(&target_file, "target")
                .pop()
                .unwrap();
            let identity = walks.identity_of(&target).unwrap().unwrap();
            walks.importer_candidates_for(&identity).unwrap();
            let before = meter.performed().rust_importer_candidates;
            let baseline_importers = walks.importers_of_module(&identity.module).unwrap();
            let baseline_visits = meter.performed().rust_importer_candidates - before;
            let module = identity.module;
            analyzer
                .recorded_rust_inventory_question(
                    LookupKind::RustIdentifierOccurrenceInventory,
                    LookupQuestion::Name {
                        language: Some(Language::Rust),
                        name: "target".into(),
                    },
                )
                .unwrap();
            analyzer.with_selected_route_demands(None, |inventory| {
                use brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::{
                    rust_selected_units_known, rust_unit_dependents,
                };
                let snapshots = analyzer.inner.selected_workspace_snapshots();
                let snapshot = snapshots.get("rust").unwrap();
                let before = meter.performed().rust_inventory_statements;
                #[expect(clippy::disallowed_methods, reason = "#14266: test named SQL producer accounting directly")]
                let connection = brokk_bifrost_analysis::analyzer::store::concrete_inventory(inventory)
                    .expect("route demands hold the store inventory")
                    .connection();
                rust_selected_units_known(connection, snapshot)
                    .map_err(brokk_bifrost_analysis::analyzer::derivation_host::read_frame::binding_unavailable)?;
                rust_unit_dependents(connection, snapshot, &[0; 32])
                    .map_err(brokk_bifrost_analysis::analyzer::derivation_host::read_frame::binding_unavailable)?;
                assert_eq!(meter.performed().rust_inventory_statements - before, 6);
                // Include one selected comparison input even without an overlay.
                inventory.selected_content_comparisons(&[SelectedContentComparison {
                    path: Some("src/lib.rs".into()),
                    main_oid: None,
                    selected_oid: None,
                    removed: false,
                }], &|_| true)
                    .map_err(brokk_bifrost_analysis::analyzer::derivation_host::read_frame::binding_unavailable)
            }).unwrap();
            (module, baseline_importers, baseline_visits)
        });
        write(
            temp.path(),
            "src/other.rs",
            "mod defs {}\nuse self::defs::*;\n",
        );
        let updated = analyzer.update(&BTreeSet::from([other_file]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&updated);
        with_query_scope(&updated, |token| {
            let walks = RustUsageWalks::new(&updated, token).unwrap();
            let before = meter.performed().rust_importer_candidates;
            let importers = walks.importers_of_module(&module).unwrap();
            let visits = meter.performed().rust_importer_candidates - before;
            assert_eq!(importers, baseline_importers);
            assert!(
                visits > baseline_visits,
                "rejected candidate was not counted"
            );
        });
        let work = meter.performed();
        assert!(work.rust_route_questions > 0, "{work:?}");
        assert!(work.rust_importer_candidates > 0, "{work:?}");
        assert!(work.rust_comparison_rows > 0, "{work:?}");
        assert!(work.rust_inventory_statements > 0, "{work:?}");
        assert!(work.rust_route_memo_hits > 0, "{work:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: Rust listing certificate probes rebuilt every selected crate closure during a one-file update"
    )]
    fn one_file_update_listing_probes_do_not_fill_selected_rust_units() {
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
        use brokk_bifrost_store::analyzer::store::{
            AnalyzerStore, take_selected_rust_fills_for_test,
        };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("source");
        std::fs::create_dir(&root).unwrap();
        write(
            &root,
            "Cargo.toml",
            "[package]\nname='listing_probe'\nversion='0.1.0'\n",
        );
        write(&root, "src/lib.rs", "pub fn value() -> i32 { 1 }\n");
        let project = Arc::new(TestProject::new(root.clone(), Language::Rust));
        let store =
            Arc::new(AnalyzerStore::open_persistent(&temp.path().join("listing.db")).unwrap());
        let context = store_context_from_shared_store(project.as_ref(), store.clone(), false);
        let analyzer = super::RustAnalyzer::new_with_config_store_context(
            project.clone(),
            Default::default(),
            context,
            None,
        )
        .unwrap();
        store.recycle_readers_for_new_statistics();
        take_selected_rust_fills_for_test();
        let listing = analyzer.project().all_files_with_omissions().unwrap();
        assert!(!analyzer.inner.rust_listing_changed(Some(&listing)).unwrap());
        assert_eq!(
            take_selected_rust_fills_for_test(),
            0,
            "listing probes need a lease, never selection materialization"
        );
        write(&root, "src/lib.rs", "pub fn value() -> i32 { 2 }\n");
        let file = ProjectFile::new(root, "src/lib.rs");
        let updated = analyzer.update(&BTreeSet::from([file.clone()]));
        // Reconciliation itself derives the changed crate. Probe the new
        // snapshot through an unselected pooled reader: listing certificates
        // must not materialize that crate's transitive selection again.
        store.recycle_readers_for_new_statistics();
        take_selected_rust_fills_for_test();
        let listing = updated.project().all_files_with_omissions().unwrap();
        assert!(!updated.inner.rust_listing_changed(Some(&listing)).unwrap());
        let snapshots = updated.inner.selected_workspace_snapshots();
        assert!(
            store
                .rust_source_listing_complete(
                    snapshots.get("rust").unwrap(),
                    brokk_bifrost_store::analyzer::store::rust_source_listing_derivation_identity(),
                )
                .unwrap()
        );
        store.selected_rust_cargo_configuration(
            snapshots.get("rust").unwrap(),
            &brokk_bifrost_store::analyzer::store::dependency_file_evidence::NonQueryEvidenceReadRecorder,
        ).unwrap();
        assert_eq!(
            take_selected_rust_fills_for_test(),
            0,
            "listing and Cargo-config probes after a one-file update must not refill the selected Rust closure"
        );
        assert_eq!(
            updated.indexed_source(&file).unwrap(),
            "pub fn value() -> i32 { 2 }\n"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12163: a parent module's use leaked into nested mod items"
    )]
    fn import_binders_stop_at_modules_but_inherit_block_item_scopes() {
        let source = r#"use termio::stdout;
fn root() { stdout(); }
fn outer() { fn nested() { stdout(); } }
mod child { use std::io::*; fn f() { stdout(); } }
fn blocks() { use blockio::stdout; stdout();
    fn nested() { stdout(); }
    { stdout(); }
    mod child { fn f() { stdout(); } }
}
fn sibling() { stdout(); }
"#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut imports = Vec::new();
        let mut calls = Vec::new();
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if node.kind() == "use_declaration" {
                imports.extend(
                    brokk_bifrost_rust::imports::rust_imports_from_use_declaration(node, source),
                );
            }
            if node.kind() == "call_expression" {
                calls.push((node.start_position().row + 1, node.start_byte()));
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        let mut actual = calls
            .into_iter()
            .map(|(line, byte)| {
                let mut owners = imports
                    .iter()
                    .filter_map(|import| {
                        let path = import.path.as_ref().unwrap();
                        super::rust_import_binder_visible_at_byte(path, byte, &tree)
                            .then(|| path.segments[0].as_str())
                    })
                    .collect::<Vec<_>>();
                owners.sort_unstable();
                (line, owners)
            })
            .collect::<Vec<_>>();
        actual.sort_unstable();
        assert_eq!(
            actual,
            vec![
                (2, vec!["termio"]),
                (3, vec!["termio"]),
                (4, vec!["std"]),
                (5, vec!["blockio", "termio"]),
                (6, vec!["blockio", "termio"]),
                (7, vec!["blockio", "termio"]),
                (8, vec![]),
                (10, vec!["termio"]),
            ]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11089: an unready Rust inventory surfaced as an Internal store error"
    )]
    fn recorded_inventory_readiness_replays_after_repair() {
        use brokk_bifrost_analysis::analyzer::{
            QueryReadIncomplete,
            read_ledger::{LookupKind, LookupQuestion},
        };
        use brokk_bifrost_store::analyzer::store::rust_inventory::{
            RustInventoryIncomplete, RustInventoryReadinessMemo,
        };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"partial\"\nversion = \"0.1.0\"\n",
        );
        write(&root, "src/lib.rs", "mod missing;\npub struct Local;\n");
        let analyzer = crate::test_support::rust_analyzer(&root);
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let kind = LookupKind::RustUnresolvedTraitImplInventory;
        let question = LookupQuestion::Name {
            language: Some(Language::Rust),
            name: "Marker".into(),
        };
        let memo = RustInventoryReadinessMemo::default();
        let read = |analyzer: &crate::RustAnalyzer| {
            analyzer
                .analyzer_store()
                .rust_inventory_answer(
                    &analyzer.inner.selected_workspace_snapshots(),
                    kind,
                    &question,
                    &Default::default(),
                    usize::MAX,
                    &memo,
                )
                .unwrap()
                .unwrap()
        };
        let before = read(&analyzer);
        assert!(
            before
                .incomplete
                .contains(&RustInventoryIncomplete::SummaryInventoryIncomplete),
            "{:?}",
            before.incomplete
        );
        {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            analyzer
                .recorded_rust_inventory_question(kind, question.clone())
                .unwrap();
            analyzer
                .recorded_rust_inventory_question(kind, question.clone())
                .unwrap();
            assert!(
                scope
                    .captured_read_incompleteness()
                    .iter()
                    .any(|reason| matches!(
                        reason,
                        QueryReadIncomplete::SemanticEvidenceGap(_)
                            | QueryReadIncomplete::RouteEvidenceGap(_)
                    ))
            );
            assert_eq!(read(&analyzer).digest, before.digest);
        }
        write(&root, "src/missing.rs", "pub struct Added;\n");
        let updated = analyzer.update(&BTreeSet::from([ProjectFile::new(root, "src/missing.rs")]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&updated);
        let after = read(&updated);
        assert!(after.incomplete.is_empty(), "{:?}", after.incomplete);
        assert_ne!(
            after.digest, before.digest,
            "repair must invalidate the recorded lookup"
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&updated);
        updated
            .recorded_rust_inventory_question(kind, question)
            .unwrap();
        assert!(scope.captured_read_incompleteness().is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10774: target-layout classification probed the live disk, not the generation's listing"
    )]
    fn target_layout_uses_the_generation_listing() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"layout\"\nversion = \"0.1.0\"\n",
        );
        write(&root, "src/lib.rs", "pub struct Marker;\n");
        write(&root, "tests/check/helper.rs", "pub fn helper() {}\n");
        let helper = ProjectFile::new(root.clone(), "tests/check/helper.rs");
        let main = ProjectFile::new(root.clone(), "tests/check/main.rs");
        let analyzer = crate::test_support::rust_analyzer(&root);
        let before = brokk_bifrost_rust::imports::rust_crate_root_package_with(
            &analyzer.inner.adapter().naming,
            &helper,
        );
        write(&root, "tests/check/main.rs", "fn main() {}\n");
        analyzer.inner.adapter().naming.invalidate_all();
        assert_eq!(
            brokk_bifrost_rust::imports::rust_crate_root_package_with(
                &analyzer.inner.adapter().naming,
                &helper
            ),
            before
        );
        let updated = analyzer.update(&BTreeSet::from([main.clone()]));
        let after = brokk_bifrost_rust::imports::rust_crate_root_package_with(
            &updated.inner.adapter().naming,
            &helper,
        );
        assert_ne!(after, before);
        std::fs::remove_file(root.join(main.rel_path())).expect("remove target");
        updated.inner.adapter().naming.invalidate_all();
        assert_eq!(
            brokk_bifrost_rust::imports::rust_crate_root_package_with(
                &updated.inner.adapter().naming,
                &helper
            ),
            after
        );
        let removed = updated.update(&BTreeSet::from([main]));
        assert_eq!(
            brokk_bifrost_rust::imports::rust_crate_root_package_with(
                &removed.inner.adapter().naming,
                &helper
            ),
            before
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10774: ignored Cargo target main files were absent from naming authority"
    )]
    fn ignored_target_layout_is_captured() {
        for ignore in [".gitignore", ".bifrostignore"] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            if ignore == ".gitignore" {
                git2::Repository::init(&root).unwrap();
            }
            write(
                &root,
                "Cargo.toml",
                "[package]\nname = \"layout\"\nversion = \"0.1.0\"\n",
            );
            write(&root, "src/lib.rs", "pub struct Marker;\n");
            write(&root, ignore, "main.rs\n");
            for kind in ["tests", "src/bin"] {
                write(&root, &format!("{kind}/check/main.rs"), "fn main() {}\n");
                write(
                    &root,
                    &format!("{kind}/check/helper.rs"),
                    "pub fn helper() {}\n",
                );
            }
            let analyzer = crate::RustAnalyzer::from_project(
                brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.clone())
                    .unwrap(),
            );
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let roots = analyzer
                .analyzer_store()
                .selected_rust_target_roots(snapshots.get("rust").unwrap())
                .unwrap();
            assert!(roots.contains("tests/check/main.rs"), "{ignore}: {roots:?}");
            assert!(
                roots.contains("src/bin/check/main.rs"),
                "{ignore}: {roots:?}"
            );
            for (kind, name) in [("tests", "tests"), ("src/bin", "bin")] {
                let helper = ProjectFile::new(root.clone(), format!("{kind}/check/helper.rs"));
                assert_eq!(
                    brokk_bifrost_rust::imports::rust_crate_root_package_with(
                        &analyzer.inner.adapter().naming,
                        &helper
                    ),
                    format!("layout.{name}.check"),
                    "{ignore}: {kind}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10596: an incremental update kept the old configuration capture and named a newly added file under an ancestor crate"
    )]
    fn added_source_captures_an_unlisted_ancestor_manifest() {
        use brokk_bifrost_core::analyzer::project::Project;
        use brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot;
        use std::{io, path::Path};
        struct FilteredProject(TestProject);
        impl Project for FilteredProject {
            fn install_read_recorder(
                &self,
                capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
            ) -> bool {
                self.0.install_read_recorder(capability)
            }
            fn root(&self) -> &Path {
                self.0.root()
            }
            /// A fixture with no ignore rules of its own: a pair that lists
            /// what a fresh acquisition lists is this project's own view.
            fn bind_listing(
                &self,
                listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
            ) -> io::Result<brokk_bifrost_core::analyzer::project::ObservedWorkspaceFileListing>
            {
                let observed = self.all_files_with_ignore_observation()?;
                if *observed.listing.files() == *listing.files()
                    && *observed.listing.omissions() == *listing.omissions()
                {
                    Ok(observed)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "live workspace inventory changed since this file set was selected",
                    ))
                }
            }
            fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
                self.0.project_read_slot()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                Ok(self
                    .0
                    .all_files()?
                    .into_iter()
                    .filter(|file| file.rel_path() != Path::new("crates/inner/Cargo.toml"))
                    .collect())
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
        }
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"root_pkg\"\nversion = \"0.1.0\"\n",
        );
        write(&root, "src/lib.rs", "pub struct Root;\n");
        write(
            &root,
            "crates/inner/Cargo.toml",
            "[package]\nname = \"inner_pkg\"\nversion = \"0.1.0\"\n",
        );
        let project = || FilteredProject(TestProject::new(root.clone(), Language::Rust));
        let analyzer = super::RustAnalyzer::from_project(project());
        write(&root, "crates/inner/src/lib.rs", "pub struct Inner;\n");
        let added = ProjectFile::new(root.clone(), "crates/inner/src/lib.rs");
        let listing = project().all_files_with_omissions().expect("listing");
        let updated =
            analyzer.update_with_listing(&BTreeSet::from([added.clone()]), Some(&listing));
        let fresh = super::RustAnalyzer::from_project(project());
        let name = rust_package_name_with(&updated.inner.adapter().naming, &added);
        assert_eq!(name, "inner_pkg");
        assert_eq!(
            name,
            rust_package_name_with(&fresh.inner.adapter().naming, &added)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4502: a generated Rust hierarchy result above 16 MiB was hydrated for each inverse target"
    )]
    fn generated_hierarchy_facts_over_sixteen_mib_stay_cached() {
        const GENERATED_UNITS: usize = 15_059;
        let cache_budget = 256 * 1024 * 1024;
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(root, "generated.rs");
        let long_name = "x".repeat(1_500);
        let unit = brokk_bifrost_core::analyzer::model::CodeUnit::new(
            file.clone(),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
            "generated",
            long_name,
        );
        let declaration_units = (0..GENERATED_UNITS)
            .map(|index| {
                (
                    brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId::new(
                        index as u32,
                    ),
                    unit.clone(),
                )
            })
            .collect();
        let facts = Arc::new(RustHierarchySourceFacts {
            items: Default::default(),
            types: Vec::new(),
            declarations: Vec::new(),
            lexical_identifiers: Vec::new(),
            declaration_spans: Vec::new(),
            declaration_units,
            module_names: Default::default(),
            imports: Vec::new(),
            impl_spans: Default::default(),
            blob_oid: None,
        });
        let retained_bytes = facts.estimated_retained_bytes();
        assert!(retained_bytes > (16 * 1024 * 1024));
        assert!(retained_bytes <= cache_budget as usize);

        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(cache_budget);
        let cache = budget.region::<
            super::RustHierarchySourceFactsCacheKey,
            brokk_bifrost_core::retention_budget::SharedAllocation<
                brokk_bifrost_core::retention_budget::Accounted<RustHierarchySourceFacts>,
            >,
        >("rust.hierarchy_source_facts", None);
        let key = (
            brokk_bifrost_store::analyzer::store::GenerationId::BOOTSTRAP,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(git2::Oid::zero(), "rust"),
            file,
        );
        let bytes = super::weight_rust_hierarchy_source_facts(&key, &facts) as usize;
        let facts = Arc::try_unwrap(facts).expect("new hierarchy facts have no other holder");
        let facts = Arc::new(
            brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                &budget, facts, bytes,
            ),
        );
        drop(cache.insert(
            key.clone(),
            brokk_bifrost_core::retention_budget::SharedAllocation::new(Arc::clone(&facts)),
        ));
        for _target in 0..2 {
            let cached = cache.get(&key).expect("large hierarchy entry is retained");
            assert_eq!(cached.arc().declaration_units.len(), GENERATED_UNITS);
            assert!(Arc::ptr_eq(cached.arc(), &facts));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10596: crate naming read new Cargo.toml bytes for an older generation"
    )]
    fn a_manifest_rename_reaches_naming_at_the_next_generation() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"before\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(&root, "src/lib.rs", "pub struct Marker;\n");
        let library = ProjectFile::new(root.clone(), "src/lib.rs");

        let analyzer = crate::test_support::rust_analyzer(&root);
        assert_eq!(
            rust_package_name_with(&analyzer.inner.adapter().naming, &library),
            "before"
        );

        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"after\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        // Force an old-generation miss, as eviction would, after the disk edit.
        analyzer.inner.adapter().naming.invalidate_all();
        let unseen = ProjectFile::new(root.clone(), "src/unseen/new.rs");
        assert!(
            rust_package_name_with(&analyzer.inner.adapter().naming, &unseen).starts_with("before")
        );
        // A newly created nearer manifest is absent for the old generation.
        write(
            &root,
            "src/unseen/Cargo.toml",
            "[package]\nname = \"nearer\"\n",
        );
        analyzer.inner.adapter().naming.invalidate_all();
        assert!(
            rust_package_name_with(&analyzer.inner.adapter().naming, &unseen).starts_with("before")
        );
        let updated = analyzer.update(&BTreeSet::from([ProjectFile::new(
            root.clone(),
            "Cargo.toml",
        )]));
        assert_eq!(
            rust_package_name_with(&updated.inner.adapter().naming, &library),
            "after",
            "update selects the newly captured manifest",
        );
        analyzer.inner.adapter().naming.invalidate_all();
        assert_eq!(
            rust_package_name_with(&analyzer.inner.adapter().naming, &library),
            "before",
            "publishing the next generation cannot mutate the old generation"
        );
        drop(updated);

        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"renamed-again\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        let rebuilt = crate::test_support::rust_analyzer(&root);
        assert_eq!(
            rust_package_name_with(&rebuilt.inner.adapter().naming, &library),
            "renamed_again",
            "constructing an analyzer starts a generation too",
        );
        drop(rebuilt);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "a6d14cf6a78a: a foreign-language file poisoned an otherwise valid Rust request"
    )]
    fn a_foreign_file_is_unavailable_to_rust_without_failing_the_request() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        std::fs::create_dir_all(root.join("src")).expect("create src");
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"foreign\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write manifest");
        std::fs::write(root.join("src/lib.rs"), "pub fn target() {}\n").expect("write Rust");
        std::fs::write(root.join("src/widget.h"), "struct Widget { int v; };\n")
            .expect("write header");
        let analyzer = crate::analyzer::rust::RustAnalyzer::from_project(TestProject::new(
            root.clone(),
            Language::Rust,
        ));

        let scope = AnalyzerQueryScope::new(&analyzer);
        let header = ProjectFile::new(root.clone(), "src/widget.h");
        let outcome = analyzer.canonical_rust_hierarchy_source_facts(&header, &|| true);
        assert!(
            matches!(
                outcome,
                Err(brokk_bifrost_rust::graph_support::RustCargoRouteError::Unavailable)
            ),
            "a foreign file has no canonical Rust source"
        );
        assert!(
            scope.store_error().is_none(),
            "a foreign file must not poison the request: {:?}",
            scope.store_error()
        );

        // A Rust file the snapshot does know still answers, so the guard did
        // not silence the ownership test itself.
        let library = ProjectFile::new(root, "src/lib.rs");
        assert!(
            analyzer
                .canonical_rust_hierarchy_source_facts(&library, &|| true)
                .is_ok()
        );
    }

    #[test]
    fn rust_declaration_facts_entry_forwards_reclaim_hooks() {
        use brokk_bifrost_core::retention_budget::{
            AllocationCharge, RetentionBudget, SharedAllocation, assert_wrapper_reclaim_forwarding,
        };
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        std::fs::create_dir_all(root.join("src")).expect("create src");
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"forward\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write manifest");
        std::fs::write(root.join("src/lib.rs"), "pub fn f() {}\n").expect("write Rust");
        let analyzer = crate::test_support::rust_analyzer(&root);
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let mut facts = brokk_bifrost_rust::declaration_rows::RustDeclarationFacts::default();
        facts.charge = AllocationCharge::acquire(&budget, 4_096);
        let facts = Arc::new(facts);
        let value =
            brokk_bifrost_analysis::analyzer::common::complete_replayable_query_cache_value_labeled(
                &analyzer,
                "rust_declaration_facts_forward",
                || "src/lib.rs".to_owned(),
                || {
                    Ok::<_, brokk_bifrost_rust::graph_support::RustCargoRouteError>(
                        SharedAllocation::new(Arc::clone(&facts)),
                    )
                },
            )
            .ok()
            .expect("complete replayable value");
        let wrapped = crate::analyzer::rust::RustDeclarationFactsEntry { value };
        assert_wrapper_reclaim_forwarding(&budget, wrapped, Some(facts), 4_096);
    }
}

#[cfg(test)]
mod selected_activation_workspace_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;
    use brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport;
    use brokk_bifrost_analysis::analyzer::store::{
        UnavailableConfigurationCause, UnavailableConfigurationInput,
    };
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_core::analyzer::project::{
        FilesystemProject, ProjectFileSnapshot, ProjectSourceSnapshot, SharedWorkspaceFileListing,
    };
    use brokk_bifrost_core::analyzer::project_reads::{PathObservation, ProjectReadSlot};
    use brokk_bifrost_store::analyzer::store::language_support::neutral_fixture;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SelectorSpy {
        inner: FilesystemProject,
        project_reads: ProjectReadSlot,
        selector_observations: AtomicUsize,
    }

    impl brokk_bifrost_core::analyzer::project::Project for SelectorSpy {
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
            Some(&self.project_reads)
        }
        fn install_read_recorder(
            &self,
            capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
        ) -> bool {
            self.project_reads.install(capability.clone());
            self.inner.install_read_recorder(capability)
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.inner.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }
        fn all_files_with_omissions(&self) -> std::io::Result<SharedWorkspaceFileListing> {
            self.inner.all_files_with_omissions()
        }
        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(path)
        }
        fn observe_absolute_path(&self, absolute: &Path) -> std::io::Result<PathObservation> {
            if absolute.ends_with("rust-toolchain") || absolute.ends_with("rust-toolchain.toml") {
                self.selector_observations.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.observe_absolute_path(absolute)
        }
        fn read_file_snapshot_limited(
            &self,
            file: &ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<ProjectFileSnapshot>> {
            self.inner.read_file_snapshot_limited(file, max)
        }
        fn read_source_snapshot_limited(
            &self,
            file: &ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<ProjectSourceSnapshot>> {
            self.inner.read_source_snapshot_limited(file, max)
        }
    }

    struct OptIn;
    impl StoreLanguageSupport for OptIn {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            true
        }
        fn is_configuration_input_path(&self, path: &Path) -> bool {
            super::file_dependency_evidence::cargo_input(path)
                || super::toolchain_evidence::rust_toolchain_input(path)
        }
        fn configuration_input_max_bytes(&self, path: &Path) -> Option<usize> {
            self.is_configuration_input_path(path).then_some(64)
        }
    }
    static OPT_IN: OptIn = OptIn;

    struct OptOut;
    impl StoreLanguageSupport for OptOut {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            false
        }
        fn is_configuration_input_path(&self, path: &Path) -> bool {
            OPT_IN.is_configuration_input_path(path)
        }
    }
    static OPT_OUT: OptOut = OptOut;

    #[test]
    fn resolve_workspace_dependencies_without_rust_analyzer_is_complete() {
        let root = tempfile::tempdir().unwrap();
        let _guard = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_IN);
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, Default::default()).unwrap();
        assert!(resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).is_none());
        let outcome = workspace.resolve_dependency_discovery(
            brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem::Cargo,
            &Default::default(),
            &Default::default(),
            &CancellationToken::default(),
        );
        assert!(outcome.complete, "{outcome:?}");
        assert!(
            outcome
                .diagnostics
                .iter()
                .all(|d| d.code != "rust.cargo.unavailable")
        );
    }

    #[test]
    fn resolve_workspace_dependencies_cargo_gap_allows_toolchain_refresh() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        std::fs::write(root.path().join("src/lib.rs"), "pub fn item() {}\n").unwrap();
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname='x'\nversion='0.1.0'\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel='1.80.0'\n",
        )
        .unwrap();
        let _guard = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_IN);
        let project = Arc::new(SelectorSpy {
            inner: FilesystemProject::new(root.path()).unwrap(),
            project_reads: Default::default(),
            selector_observations: AtomicUsize::new(0),
        });
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::clone(&project) as Arc<dyn Project>,
            Default::default(),
        )
        .unwrap();
        let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
        let mut snapshots = (*rust.inner.relational_workspace_snapshots.load_full()).clone();
        let old = snapshots["rust"].clone();
        let gaps = [UnavailableConfigurationInput {
            rel_path: "Cargo.toml".into(),
            cause: UnavailableConfigurationCause::Oversized,
        }];
        let snapshot = rust
            .inner
            .store_context
            .store
            .as_store_any()
            .unwrap()
            .downcast_ref::<brokk_bifrost_store::analyzer::store::AnalyzerStore>()
            .unwrap()
            .sync_workspace_inputs_with_unavailable_configuration(
                &old.workspace_id,
                "rust",
                old.generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &gaps,
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        snapshots.insert("rust".into(), snapshot);
        rust.inner
            .relational_workspace_snapshots
            .store(Arc::new(snapshots));
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        project.selector_observations.store(0, Ordering::Relaxed);
        let outcome = RustSupport.resolve_workspace_dependencies(
            &workspace,
            &Default::default(),
            &Default::default(),
            &CancellationToken::default(),
        );
        assert!(project.selector_observations.load(Ordering::Relaxed) > 0);
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|d| d.code == "rust.cargo.unavailable")
        );
    }

    #[test]
    fn resolve_workspace_dependencies_late_store_failure_skips_refresh() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        std::fs::write(root.path().join("src/lib.rs"), "pub fn item() {}\n").unwrap();
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname='x'\nversion='0.1.0'\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel='1.80.0'\n",
        )
        .unwrap();
        let _guard = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_IN);
        let project = Arc::new(SelectorSpy {
            inner: FilesystemProject::new(root.path()).unwrap(),
            project_reads: Default::default(),
            selector_observations: AtomicUsize::new(0),
        });
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::clone(&project) as Arc<dyn Project>,
            Default::default(),
        )
        .unwrap();
        let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
        let store = rust
            .inner
            .store_context
            .store
            .as_store_any()
            .unwrap()
            .downcast_ref::<brokk_bifrost_store::analyzer::store::AnalyzerStore>()
            .unwrap();
        store.execute_selection_publication(|connection| {
            connection
                .execute_batch("DROP TABLE dependency_file_evidence")
                .unwrap();
        });
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        project.selector_observations.store(0, Ordering::Relaxed);
        let outcome = RustSupport.resolve_workspace_dependencies(
            &workspace,
            &Default::default(),
            &Default::default(),
            &CancellationToken::default(),
        );
        assert_eq!(project.selector_observations.load(Ordering::Relaxed), 0);
        assert!(!outcome.complete, "{outcome:?}");
        assert!(!outcome.cancelled, "{outcome:?}");
        assert!(outcome.dependencies.is_empty(), "{outcome:?}");
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|d| d.code == "rust.cargo.unavailable")
        );
    }

    #[test]
    fn resolve_workspace_dependencies_respects_selected_unavailable() {
        assert_selected_toolchain_skips_refresh("rust-toolchain.toml");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable legacy toolchain must not trigger compiler refresh"
    )]
    fn selected_unavailable_legacy_toolchain_skips_refresh() {
        assert_selected_toolchain_skips_refresh("rust-toolchain");
    }

    fn assert_selected_toolchain_skips_refresh(selector: &str) {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        std::fs::write(root.path().join("src/lib.rs"), "pub fn item() {}\n").unwrap();
        let padding = format!("# {}\n", "x".repeat(100));
        std::fs::write(
            root.path().join("Cargo.toml"),
            format!("[package]\nname='demo'\nversion='0.1.0'\n{padding}"),
        )
        .unwrap();
        std::fs::write(
            root.path().join("rust-toolchain.toml"),
            format!(
                "[toolchain]\nchannel='{}'\n{padding}",
                super::dependency_discovery::RUST_STDLIB_TOOLCHAIN_CHANNEL
            ),
        )
        .unwrap();
        let guard = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_IN);
        let project = Arc::new(SelectorSpy {
            inner: FilesystemProject::new(root.path()).unwrap(),
            project_reads: Default::default(),
            selector_observations: AtomicUsize::new(0),
        });
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::clone(&project) as Arc<dyn Project>,
            Default::default(),
        )
        .unwrap();
        // The capability fixture is thread-local. Publish a selected gap through
        // the store API so this query exercises the future opted-in generation.
        let rust = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
        let mut snapshots = (*rust.inner.relational_workspace_snapshots.load_full()).clone();
        let old = snapshots["rust"].clone();
        let gaps = ["Cargo.toml", selector].map(|path| UnavailableConfigurationInput {
            rel_path: path.to_owned(),
            cause: UnavailableConfigurationCause::Oversized,
        });
        let snapshot = rust
            .inner
            .store_context
            .store
            .as_store_any()
            .unwrap()
            .downcast_ref::<brokk_bifrost_store::analyzer::store::AnalyzerStore>()
            .unwrap()
            .sync_workspace_inputs_with_unavailable_configuration(
                &old.workspace_id,
                "rust",
                old.generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &gaps,
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        snapshots.insert("rust".into(), snapshot);
        rust.inner
            .relational_workspace_snapshots
            .store(Arc::new(snapshots));
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let run = || {
            RustSupport.resolve_workspace_dependencies(
                &workspace,
                &Default::default(),
                &Default::default(),
                &CancellationToken::default(),
            )
        };
        assert!(rust.toolchain_observation.prepared().is_none());
        project.selector_observations.store(0, Ordering::Relaxed);
        let outcome = run();
        assert_eq!(project.selector_observations.load(Ordering::Relaxed), 0);
        assert!(rust.toolchain_observation.prepared().is_none());
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|d| d.code == "rust.toolchain.metadata"),
            "{:?}",
            outcome.diagnostics
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|d| d.code == "rust.cargo.unavailable"),
            "{:?}",
            outcome.diagnostics
        );
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let cancelled = RustSupport.resolve_workspace_dependencies(
            &workspace,
            &Default::default(),
            &Default::default(),
            &cancellation,
        );
        assert!(cancelled.cancelled, "{cancelled:?}");
        assert!(!cancelled.complete, "{cancelled:?}");
        assert_eq!(cancelled.standard_library_pack_expectations().count(), 0);
        assert!(cancelled.diagnostics.iter().all(|d| {
            d.code != "rust.cargo.unavailable" && d.code != "rust.toolchain.metadata"
        }));
        drop(guard);
        let _opt_out = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_OUT);
        let ordinary = run();
        assert!(rust.toolchain_observation.prepared().is_some());
        assert!(project.selector_observations.load(Ordering::Relaxed) > 0);
        assert!(
            !ordinary
                .diagnostics
                .iter()
                .any(|d| d.code == "rust.cargo.unavailable")
        );
    }
}
