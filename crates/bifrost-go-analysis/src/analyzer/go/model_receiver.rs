//! Projection of one native selected Go model receiver, shared by point,
//! outgoing, and semantic dispatch. This adapter never infers a receiver.
use crate::analyzer::go::GoAnalyzer;
use crate::analyzer::usages::get_definition::go::{
    AnalyzerGoDefinitionProvider, GoDefinitionProvider, GoWorkspacePackageStatus,
    go_selected_receiver_argument_shape_for_call,
};
use brokk_bifrost_analysis::analyzer::QueryScope;
use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
use brokk_bifrost_analysis::analyzer::semantic::{
    DeferredMemberSelection, MemberReceiverPreparation, ResolverOwnedExternalCalleeIdentity,
};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayRead;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection;
use brokk_bifrost_analysis::analyzer::usages::get_definition::{
    DefinitionLookupDiagnostic, DefinitionLookupOutcome, DefinitionLookupStatus,
    ExactExternalCallProof, PARTIAL_IMPORT_BOUNDARY_DIAGNOSTIC,
};
use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, Language, resolve_analyzer};
use brokk_bifrost_core::analyzer::structural::adapter_helpers::qualified_chain_top_with_scope;
use brokk_bifrost_core::analyzer::tree_walk::parent_if_field;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_go::declarations::go_model_type_name_parts;
use brokk_bifrost_resolution::resolution::named_reasons::GO_EXTERNAL_MEMBER_UNPROVIDED;

pub(crate) struct GoSelectedModelReceiverCall {
    pub outcome: DefinitionLookupOutcome,
    pub proof: Option<ExactExternalCallProof>,
    pub identity: Option<ResolverOwnedExternalCalleeIdentity>,
    pub interface: bool,
    pub preparation: Option<MemberReceiverPreparation>,
    pub reasons: Vec<String>,
}

/// Standalone navigation has no semantic place IDs. Retain that absence;
/// native candidate types may prove depth, but syntax alone never does.
pub(crate) fn transient_selection(
    query: BoundedReceiverQuery<'_>,
    selection: &ProjectedNativeModelMemberSelection,
) -> Option<DeferredMemberSelection> {
    let tree = query.tree?;
    let descriptor =
        brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)?;
    let member = descriptor.focused_node();
    let candidates = selection
        .selected_candidate()
        .into_iter()
        .collect::<Vec<_>>();
    Some(DeferredMemberSelection {
        member: query.source.get(member.byte_range())?.into(),
        receiver_place: None,
        receiver_pointer_depth: match candidates.as_slice() {
            [candidate] if candidate.receiver_is_declaring_owner => {
                Some(candidate.receiver_pointer_depth)
            }
            _ => None,
        },
    })
}

pub(crate) enum GoModelReceiverSelection {
    NotModel,
    Handled(Box<GoSelectedModelReceiverCall>),
}

/// A handled open or empty model answer never re-enters legacy inference.
pub(crate) fn go_selected_model_receiver_call(
    query: BoundedReceiverQuery<'_>,
    selection: Option<&ProjectedNativeModelMemberSelection>,
    descriptor: &DeferredMemberSelection,
    session: &ResolutionSession,
) -> GoModelReceiverSelection {
    go_selected_model_receiver_call_at_call(query, selection, descriptor, session, None)
}

pub(crate) fn go_selected_model_receiver_call_at_call(
    query: BoundedReceiverQuery<'_>,
    selection: Option<&ProjectedNativeModelMemberSelection>,
    descriptor: &DeferredMemberSelection,
    session: &ResolutionSession,
    call_node: Option<tree_sitter::Node<'_>>,
) -> GoModelReceiverSelection {
    let Some(selection) = selection else {
        return GoModelReceiverSelection::NotModel;
    };
    let mut result = GoSelectedModelReceiverCall {
        outcome: DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status: if selection.native_target_count > 1 {
                DefinitionLookupStatus::Ambiguous
            } else {
                DefinitionLookupStatus::Incomplete
            },
            reference: Some(query.site.clone()),
            definitions: Vec::new(),
            lexical_definition: None,
            diagnostics: Vec::new(),
        },
        proof: None,
        identity: None,
        interface: false,
        preparation: None,
        reasons: Vec::new(),
    };
    let candidates = selection
        .selected_candidate()
        .into_iter()
        .collect::<Vec<_>>();
    if let Some(canonical) = undeclared_callee(query, selection, session) {
        result.outcome.status = DefinitionLookupStatus::UnresolvableImportBoundary;
        result
            .outcome
            .reference
            .as_mut()
            .expect("selected site")
            .text = canonical.clone();
        result.reasons.push(GO_EXTERNAL_MEMBER_UNPROVIDED.into());
        // Naming the callee does not say that its package was searched.
        result.outcome.diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: PARTIAL_IMPORT_BOUNDARY_DIAGNOSTIC.into(),
            message: format!(
                "no active declaration provider describes the receiver of `{canonical}`"
            ),
        });
        // No declaration can check a spread or unknown argument list.
        if let Some((count, false)) = receiver_argument_shape(query, session, call_node) {
            let count = u32::try_from(count).expect("bounded Go call arity fits u32");
            result.proof = Some(ExactExternalCallProof::go_receiver_candidate(
                canonical, count,
            ));
        }
        return GoModelReceiverSelection::Handled(Box::new(result));
    }
    let [candidate] = candidates.as_slice() else {
        result
            .reasons
            .push("go-model-receiver-selection-open".into());
        result.outcome.diagnostics.push(DefinitionLookupDiagnostic {
            kind: "go-model-receiver-selection-open".into(),
            message: "native model receiver selection is missing, rejected, or ambiguous".into(),
            claim: None,
        });
        return GoModelReceiverSelection::Handled(Box::new(result));
    };
    let canonical = format!(
        "{}.{}",
        candidate.owner.owner_fqn, candidate.declaration.name
    );
    if selection.native_target_count == 1 {
        result.outcome.status = DefinitionLookupStatus::UnresolvableImportBoundary;
    }
    result
        .outcome
        .reference
        .as_mut()
        .expect("selected site")
        .text = canonical.clone();
    result.interface = candidate.abstract_owner;
    let complete = candidate.complete;
    let runtime = candidate.receiver_runtime;
    let pointer = candidate.receiver_pointer_depth;
    let matches_hint = !candidate.receiver_is_declaring_owner
        || descriptor
            .receiver_pointer_depth
            .is_none_or(|hint| hint == pointer);
    let matches_member = descriptor.member.as_ref() == candidate.declaration.name;
    let shape = receiver_argument_shape(query, session, call_node);
    let applicable_shape = shape.filter(|(count, spread)| {
        let Some(signature) = candidate.declaration.structured_signature.as_ref() else {
            return false;
        };
        let variadic = signature
            .parameters
            .last()
            .is_some_and(|parameter| parameter.variadic);
        if *spread {
            variadic && *count == signature.parameters.len()
        } else {
            let minimum = signature
                .parameters
                .iter()
                .filter(|parameter| !parameter.optional && !parameter.variadic)
                .count();
            *count >= minimum && (variadic || *count <= signature.parameters.len())
        }
    });
    let declared_receiver = candidate
        .declaration
        .receiver
        .map(|receiver| receiver.pointer);
    let receiver_applicable = candidate.abstract_owner
        || declared_receiver.is_some_and(|declared| {
            !declared
                || pointer == 1
                || (pointer == 0 && candidate.receiver_addressable == Some(true))
        });
    let declared = selection.native_target_count == 1
        && runtime
        && pointer <= 1
        && matches_hint
        && matches_member
        && receiver_applicable
        && candidate.receiver_proven
        && candidate.owner_path_members_exact;
    let proven = declared && (candidate.selection_complete || candidate.abstract_owner) && complete;
    if let Some((count, _)) =
        applicable_shape.filter(|_| selection.native_target_count == 1 && runtime && matches_member)
    {
        let count = u32::try_from(count).expect("bounded Go call arity fits u32");
        // Go models have no durable member inventory ordinal. These
        // constructors intentionally leave external_member_identity None;
        // the canonical declaring owner, call shape and provenance travel
        // together instead of fabricating a JVM inventory coordinate.
        // Declared owner/member identity and argument shape remain usable
        // when import openness or an open interface implementation family
        // withholds exhaustive invocation proof.
        if declared {
            result.identity = Some(ResolverOwnedExternalCalleeIdentity::new(
                Language::Go,
                candidate.owner.owner_fqn.to_string(),
                candidate.declaration.name.clone(),
            ));
        }
        result.proof = Some(if proven && candidate.abstract_owner {
            ExactExternalCallProof::go_interface_receiver(canonical.clone(), count)
        } else if proven {
            ExactExternalCallProof::go_concrete_receiver(canonical.clone(), count)
        } else {
            ExactExternalCallProof::go_receiver_candidate(canonical.clone(), count)
        });
    }
    result
        .reasons
        .extend(candidate.incomplete_reasons.iter().cloned());
    if !candidate.owner_path_members_exact {
        result
            .reasons
            .push("go-model-members-not-depth-exact".into());
    }
    if !proven || applicable_shape.is_none() {
        result
            .reasons
            .push("go-model-receiver-applicability-unproven".into());
    }
    if !candidate.receiver_is_declaring_owner {
        result
            .reasons
            .push("go-model-promoted-receiver-storage-unavailable".into());
    } else if proven && candidate.abstract_owner {
        // Any implementation may have a pointer receiver that writes the
        // boxed object, whichever one the open family selects. Go has no
        // method set on a pointer to an interface.
        result.preparation = (pointer == 0).then_some(MemberReceiverPreparation::Reference);
    } else if proven {
        // This is the language binding kind, not a fabricated memory place.
        // Shared MemberReceiverFlow requires the descriptor's real place for
        // AddressOfPlace and withholds the storage route when it is absent.
        result.preparation = declared_receiver.and_then(|declared| {
            super::go_method_receiver_preparation(
                declared,
                pointer == 1,
                candidate.receiver_addressable == Some(true),
            )
        });
    }
    if candidate.abstract_owner {
        result
            .reasons
            .push("go-model-interface-implementation-family-open".into());
    }
    result.outcome.diagnostics.push(DefinitionLookupDiagnostic {
        kind: "unresolvable_import_boundary".into(),
        message: format!("`{canonical}` is declared by the selected external Go model"),
        claim: None,
    });
    for reason in &result.reasons {
        result.outcome.diagnostics.push(DefinitionLookupDiagnostic {
            kind: reason.clone(),
            message: format!("{reason}: selected declaring member `{canonical}`"),
            claim: None,
        });
    }
    GoModelReceiverSelection::Handled(Box::new(result))
}

/// Argument count and spread of the call that invokes the selected member, or
/// `None` when no call does or its argument list did not parse.
fn receiver_argument_shape(
    query: BoundedReceiverQuery<'_>,
    session: &ResolutionSession,
    call_node: Option<tree_sitter::Node<'_>>,
) -> Option<(usize, bool)> {
    let call = match call_node {
        Some(call) => call,
        None => {
            let member = selected_member(query, session)?;
            // `(f.Close)()` calls the same member as `f.Close()`.
            let function = qualified_chain_top_with_scope(
                member.parent()?,
                &[("parenthesized_expression", None)],
                || session.scope_step(),
            )?;
            parent_if_field(function, "call_expression", "function")?
        }
    };
    if call.child_by_field_name("arguments")?.has_error() {
        return None;
    }
    let go = resolve_analyzer::<GoAnalyzer>(query.analyzer)?;
    let scope = AnalyzerQueryScope::new(query.analyzer);
    let support = AnalyzerGoDefinitionProvider::bounded(
        go,
        session,
        query.analyzer.semantic_model_overlay_read().published(),
    );
    go_selected_receiver_argument_shape_for_call(
        &support,
        scope.token(),
        go,
        query.file,
        query.source,
        call,
    )
}

/// The member name that the query selects from a receiver expression.
fn selected_member<'tree>(
    query: BoundedReceiverQuery<'tree>,
    session: &ResolutionSession,
) -> Option<tree_sitter::Node<'tree>> {
    let selector = brokk_bifrost_go::references::go_selector_descriptor_with_scope(
        query.tree?.root_node(),
        query.site,
        || session.scope_step(),
    )?;
    let member = *selector
        .members
        .get(selector.focus_segment.checked_sub(1)?)?;
    parent_if_field(member, "selector_expression", "field").map(|_| member)
}

/// The external callee named by a receiver whose written type no selected
/// provider declares. The name proves neither the type nor the member. The
/// package is external only when the workspace is known not to contain it.
pub(super) fn undeclared_callee(
    query: BoundedReceiverQuery<'_>,
    selection: &ProjectedNativeModelMemberSelection,
    session: &ResolutionSession,
) -> Option<String> {
    let owner = selection
        .undeclared_owner
        .as_ref()
        .filter(|_| selection.candidates.is_empty() && selection.native_target_count == 0)?;
    let member = selected_member(query, session)?;
    let (package, _) = go_model_type_name_parts(&owner.owner_fqn)
        .expect("an undeclared Go owner is its import path and type name");
    let go = resolve_analyzer::<GoAnalyzer>(query.analyzer)?;
    // Packs that are pending or unavailable may still declare the type.
    let models = match query.analyzer.semantic_model_overlay_read() {
        SemanticModelOverlayRead::Published(models) => Some(models),
        SemanticModelOverlayRead::NotSelected => None,
        SemanticModelOverlayRead::Pending(_) | SemanticModelOverlayRead::Unavailable(_) => {
            return None;
        }
    };
    let support = AnalyzerGoDefinitionProvider::bounded(go, session, models);
    (support.workspace_package_status(package) == GoWorkspacePackageStatus::Absent)
        .then(|| format!("{}.{}", owner.owner_fqn, &query.source[member.byte_range()]))
}

/// Static membership shares the native receiver operation with modeled calls;
/// the caller supplies its already completed type and addressability category.
pub(crate) fn go_selected_static_type_member(
    request: &mut super::native_points::GoNativePointRequest<'_>,
    query: BoundedReceiverQuery<'_>,
    receiver: brokk_bifrost_resolution::resolution::ResolutionTypeRef,
    member_name: &str,
    receiver_addressable: bool,
) -> brokk_bifrost_analysis::analyzer::store::Result<brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<Option<brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoStaticTypeMember>>>{
    request.go_static_type_member(query, receiver, member_name, receiver_addressable)
}
