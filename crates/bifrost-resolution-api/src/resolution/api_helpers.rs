//! Shared neutral resolution value and validation helpers.
use super::answer_dto::FactResolutionAnswer;
use super::batch_contracts;
use super::batch_contracts::BatchResolutionFragmentSource;
use super::fact_source::language_identity_domain;
use super::model;
use super::model::*;
use super::query_dto::cancelled_completion;
use super::universe;
use super::universe::{
    has_table as universe_has_table, is_entry_digest as universe_is_entry_digest,
    lookup as universe_lookup,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
pub fn write_profile_line(
    output: &std::sync::Mutex<std::fs::File>,
    line: &str,
    poison_message: &str,
    profile_name: &str,
) {
    use std::io::Write;

    let mut output = output.lock().expect(poison_message);
    if let Err(error) = writeln!(output, "{line}").and_then(|()| output.flush()) {
        eprintln!("Bifrost {profile_name} could not write a line: {error}");
    }
}
pub fn with_bounded_resolution_session<T>(
    budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
    cancellation: &brokk_bifrost_core::CancellationToken,
    operation: impl FnOnce(
        &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    ) -> brokk_bifrost_store_api::error::Result<T>,
) -> brokk_bifrost_store_api::error::Result<
    brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<T>,
> {
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

    let session = ResolutionSession::bounded(budget, Some(cancellation));
    let answer = operation(&session)?;
    Ok(session.finish(answer))
}
pub fn callable_receiver_is_incomplete(
    origin: Option<
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionCallableReceiverOrigin,
    >,
    completion: &ResolutionCompletion,
) -> bool {
    origin.is_some() && completion != &ResolutionCompletion::Complete
}
/// Whether a callable reference's forward confirmation failed to decide what
/// the call names, rather than deciding against a reverse target.
///
/// An empty forward target set disproves a name-nominated reverse candidate
/// only when the receiver was decided. A receiver that is an independent
/// declared bound, or one the route could not type (a bare generic parameter,
/// an inference failure), is more uncertain than a receiver whose named type
/// simply lacks the member. Its structurally matching site must stay unproven
/// instead of being dropped as a complete negative; dropping it published a
/// false "dead" for the target.
///
/// The receiver origin keeps the incomplete arm narrow. Rust crate-root rows
/// nominate every structured component of a qualified route, and forward
/// confirmation rejects the prefix components with an unowned gap. Those
/// components carry no callable receiver origin, so they stay disproved; only
/// a site whose source syntax supplied a receiver that the route could not
/// resolve is retained.
#[doc(hidden)]
pub fn undecided_callable_receiver(answer: &FactResolutionAnswer) -> bool {
    answer.binding().targets().is_empty()
        && (answer.type_bound_receiver()
            || callable_receiver_is_incomplete(
                answer.callable_receiver_origin(),
                answer.binding().completion(),
            ))
}
/// Whether a value-member access is unbound because its receiver has no type.
///
/// This is the field counterpart of [`undecided_callable_receiver`]. The
/// receiver origin separates an access from the field name of a record literal
/// or pattern, which has the same site shape and no receiver. The receiver
/// evidence is a declared type parameter or a qualifier slot with no type
/// candidate. A receiver with any candidate type stays decided: Rust gives a
/// variable one type, so one typed arm of a branch types the whole value.
#[doc(hidden)]
pub fn undecided_field_receiver(answer: &FactResolutionAnswer) -> bool {
    use brokk_bifrost_core::analyzer::resolution_facts::{ResolutionNamespace, ResolutionSiteKind};

    answer.binding().targets().is_empty()
        && (answer.type_bound_receiver() || answer.untyped_receiver)
        && answer.site_metadata().is_some_and(|metadata| {
            metadata.site_kind() == ResolutionSiteKind::MemberReference
                && metadata.namespace() == ResolutionNamespace::Value
                && metadata.receiver_origin().is_some()
        })
}
pub fn assert_fresh_metrics_sink<T>(sink: &T, message: &str)
where
    T: std::fmt::Debug + PartialEq + Default,
{
    assert_eq!(sink, &T::default(), "{message}");
}
pub fn add_estimated_map_values(base: usize, values: impl IntoIterator<Item = usize>) -> usize {
    values.into_iter().fold(base, usize::saturating_add)
}
pub fn poll_resolution_work(
    cancellation: &brokk_bifrost_core::CancellationToken,
    work: &mut usize,
) -> bool {
    *work = work
        .checked_add(1)
        .expect("resolution cancellation work must fit usize");
    work.is_multiple_of(CANCELLATION_QUANTUM) && cancellation.is_cancelled()
}
pub fn observe_resolution_row(
    cancellation: &brokk_bifrost_core::CancellationToken,
    work: &mut usize,
) -> bool {
    poll_resolution_work(cancellation, work) | cancellation.is_cancelled()
}
pub fn lookup_definition_node(
    source: &dyn batch_contracts::BatchResolutionFragmentSource,
    definition: SemanticId,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> brokk_bifrost_store_api::error::Result<Option<BindingNodeId>> {
    source.lookup_definition_node(definition, cancellation)
}
pub fn closed_endpoint(
    node: BindingNodeId,
    symbols: impl Into<Box<[SemanticId]>>,
) -> EndpointSignature {
    EndpointSignature::new(
        node,
        StackPattern::closed(symbols),
        StackPattern::closed(Vec::new()),
    )
}
pub fn endpoint_has_empty_scopes(endpoint: &model::EndpointSignature) -> bool {
    endpoint.scopes().fixed().is_empty() && endpoint.scopes().tail().is_none()
}
pub fn reference_inventory_completion_with_session(
    completion: ResolutionCompletion,
    cancellation: &brokk_bifrost_core::CancellationToken,
    session: &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
) -> ResolutionCompletion {
    if let ResolutionCompletion::Incomplete(reasons) = &completion {
        for _ in reasons.iter() {
            if !session.scope_step() || cancellation.is_cancelled() {
                return completion.combine(&cancelled_completion());
            }
        }
    }
    if cancellation.is_cancelled() || !session.observe_cancellation() {
        completion.combine(&cancelled_completion())
    } else {
        completion
    }
}
pub fn open_endpoint(
    node: BindingNodeId,
    symbols: impl Into<Box<[SemanticId]>>,
    variable: StackVariableId,
) -> EndpointSignature {
    EndpointSignature::new(
        node,
        StackPattern::open(symbols, variable),
        StackPattern::closed(Vec::new()),
    )
}
pub fn required_positioned_identifier(
    identifier: Option<&brokk_bifrost_core::analyzer::resolution_facts::PositionedIdentifierFact>,
    site: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId,
) -> &brokk_bifrost_core::analyzer::resolution_facts::PositionedIdentifierFact {
    identifier.unwrap_or_else(|| panic!("site {site} has no positioned identifier"))
}
pub const fn qualifier_compatibility_rank(
    compatibility: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberQualifierCompatibility,
) -> u8 {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberQualifierCompatibility;

    match compatibility {
        ResolutionMemberQualifierCompatibility::RuntimeOnly => 0,
        ResolutionMemberQualifierCompatibility::TypeOnly => 1,
        ResolutionMemberQualifierCompatibility::RuntimeOrType => 2,
    }
}
pub fn assert_reference_identifier(
    identifier: &brokk_bifrost_core::analyzer::resolution_facts::PositionedIdentifierFact,
) {
    assert_eq!(
        identifier.role,
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole::Reference
    );
}
pub fn charge_summary_step(
    session: Option<&brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession>,
) -> bool {
    session.is_none_or(
        brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::summary_step,
    )
}
pub fn charge_round_step(
    session: Option<&brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession>,
) -> bool {
    session.is_none_or(
        brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::round_step,
    )
}
pub fn required_resolution_name<'a>(
    names: &HashMap<brokk_bifrost_core::analyzer::resolution_facts::ResolutionNameId, &'a str>,
    id: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNameId,
) -> &'a str {
    names
        .get(&id)
        .copied()
        .unwrap_or_else(|| panic!("unknown resolution name {id}"))
}
pub fn required_resolution_scope(
    scopes: &HashMap<
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId,
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeFact,
    >,
    id: brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId,
) -> brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeFact {
    *scopes
        .get(&id)
        .unwrap_or_else(|| panic!("unknown resolution scope {id}"))
}
pub fn go_universe_identity_digest(
    namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
    spelling: &str,
) -> Option<[u8; 32]> {
    universe::lookup(
        brokk_bifrost_core::analyzer::Language::Go,
        namespace,
        spelling,
    )
    .map(universe::identity_digest)
}
pub fn never_cancelled() -> bool {
    false
}
/// The name of the runtime-provided declaration behind a selected universe
/// entry, as its language rule spells it: `builtins.len` for Python's `len`.
/// `None` inside means the identity is no such entry; workspace and local
/// declarations cannot share a universe identity. `None` outside means the
/// read was cancelled.
pub fn predeclared_universe_identity(
    source: &impl BatchResolutionFragmentSource,
    identity: SemanticId,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> brokk_bifrost_store_api::error::Result<Option<Option<&'static str>>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let entry = universe_entry_for_identity(source, identity, cancellation)?;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(
        entry
            .filter(|entry| {
                entry.predeclared
                    && (entry.language != brokk_bifrost_core::analyzer::Language::Go
                        || source.supports_go_universe())
            })
            .map(|entry| entry.identity_spelling),
    ))
}
/// Identify a fixed language-universe rule from its selected scalar identity.
/// No source spelling or parser-backed declaration is inferred.
pub fn universe_entry_for_identity(
    source: &impl BatchResolutionFragmentSource,
    identity: SemanticId,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> brokk_bifrost_store_api::error::Result<Option<universe::UniverseEntry>> {
    let Some(digest) = source.shared_name_digest_for_identity(identity, cancellation)? else {
        return Ok(None);
    };
    Ok(universe::entry_for_digest(digest))
}
pub fn required_resolution_site(
    sites: &brokk_bifrost_core::hash::HashMap<
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId,
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteFact,
    >,
    id: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId,
) -> brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteFact {
    *sites
        .get(&id)
        .unwrap_or_else(|| panic!("unknown resolution site {id}"))
}
pub const fn resolution_member_kind_rank(
    kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
) -> u8 {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind;

    match kind {
        ResolutionMemberKind::NestedType => 0,
        ResolutionMemberKind::Method => 1,
        ResolutionMemberKind::Constructor => 2,
        ResolutionMemberKind::Field => 3,
        ResolutionMemberKind::AssociatedType => 4,
    }
}
pub const fn binding_projection_kind_rank(
    kind: brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind,
) -> u8 {
    use brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind;

    match kind {
        BindingProjectionKind::TargetTypeIdentity => 0,
        BindingProjectionKind::TargetDeclaredValueType => 1,
        BindingProjectionKind::TargetCallableResultType => 2,
        BindingProjectionKind::TargetConstructorOwnerType => 3,
        BindingProjectionKind::TargetTypeOrDeclaredValueType => 4,
        BindingProjectionKind::TargetMemberOwnerType => 5,
        BindingProjectionKind::TargetNominalTypeIdentity => 6,
        BindingProjectionKind::TargetCallableLaterResultType => 7,
        BindingProjectionKind::BindingOnlyMemberReference => 8,
        BindingProjectionKind::BareTermBinding => 9,
        BindingProjectionKind::BareTermBindingNoExpectedType => 10,
    }
}
pub const fn declaration_type_role_rank(
    role: brokk_bifrost_core::analyzer::resolution_facts::DeclarationTypeRole,
) -> u8 {
    use brokk_bifrost_core::analyzer::resolution_facts::DeclarationTypeRole;

    match role {
        DeclarationTypeRole::Value => 0,
        DeclarationTypeRole::Parameter => 1,
        DeclarationTypeRole::Return => 2,
        DeclarationTypeRole::Identity => 3,
        DeclarationTypeRole::NominalIdentity => 4,
        DeclarationTypeRole::CallableFirstResult => 5,
        DeclarationTypeRole::ObservedValue => 6,
        DeclarationTypeRole::EvaluatedValue => 7,
    }
}
pub fn binder_namespace_matches_kind(
    kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinderKind,
    namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
) -> bool {
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionBinderKind, ResolutionNamespace,
    };

    match kind {
        ResolutionBinderKind::Type => namespace == ResolutionNamespace::Type,
        ResolutionBinderKind::Callable => namespace == ResolutionNamespace::Callable,
        ResolutionBinderKind::Constructor => namespace == ResolutionNamespace::Constructor,
        ResolutionBinderKind::Field
        | ResolutionBinderKind::Local
        | ResolutionBinderKind::Parameter
        | ResolutionBinderKind::Pattern => namespace == ResolutionNamespace::Value,
        ResolutionBinderKind::Alias { .. } | ResolutionBinderKind::Import => {
            namespace != ResolutionNamespace::TypeOrValue
        }
        ResolutionBinderKind::Macro => namespace == ResolutionNamespace::Macro,
    }
}
pub fn declaration_namespace_matches_site_kind(
    kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind,
    namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
) -> bool {
    use brokk_bifrost_core::analyzer::resolution_facts::{ResolutionNamespace, ResolutionSiteKind};

    match namespace {
        ResolutionNamespace::Type => matches!(
            kind,
            ResolutionSiteKind::TypeDeclaration | ResolutionSiteKind::TypeAliasDeclaration
        ),
        ResolutionNamespace::Value => kind.is_value_declaration(),
        ResolutionNamespace::Callable => kind == ResolutionSiteKind::CallableDeclaration,
        ResolutionNamespace::Constructor => kind == ResolutionSiteKind::ConstructorDeclaration,
        ResolutionNamespace::Macro => kind == ResolutionSiteKind::MacroDeclaration,
        ResolutionNamespace::Constant => kind == ResolutionSiteKind::ValueDeclaration,
        ResolutionNamespace::TypeOrValue | ResolutionNamespace::Package => false,
    }
}
pub fn producer_declares_definition_namespace(
    facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
    declaration: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId,
    namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
    hoisting: brokk_bifrost_core::analyzer::structural::resolution::HoistingClass,
) -> bool {
    facts.additional_definition_namespaces.iter().any(|fact| {
        fact.declaration == declaration && fact.namespace == namespace && fact.hoisting == hoisting
    })
}
pub fn binder_namespace_is_declared(
    facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
    binder: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinderFact,
    namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
) -> bool {
    binder_namespace_matches_kind(binder.kind, namespace)
        || producer_declares_definition_namespace(
            facts,
            binder.declaration,
            namespace,
            binder.hoisting,
        )
}
pub fn declaration_namespace_is_declared(
    facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
    declaration: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId,
    kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind,
    primary_namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
    namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
) -> bool {
    (primary_namespace == namespace && declaration_namespace_matches_site_kind(kind, namespace))
        || facts
            .additional_definition_namespaces
            .iter()
            .any(|fact| fact.declaration == declaration && fact.namespace == namespace)
}

pub const CANCELLATION_QUANTUM: usize = 32;
