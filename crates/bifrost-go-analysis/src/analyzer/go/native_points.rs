//! Go selected-context point resolver used by production queries.

use brokk_bifrost_analysis::analyzer::operation::SelectedOperationExt;
use brokk_bifrost_analysis::analyzer::operation::go::GoSelectedOperation;

use crate::analyzer::go::GoAnalyzer;
use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNativeTypes;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedLocalDeclarationOutcome;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedSourceDeclarationCandidateOutcome;
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_resolution::resolution::SemanticId;

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_resolution::resolution::ResolutionCompletion;

#[cfg(test)]
thread_local! {
    static TEST_MODEL_BINDING_STOP: std::cell::Cell<Option<brokk_bifrost_resolution::resolution::ResolutionIncompleteReason>> = const { std::cell::Cell::new(None) };
    static TEST_MODEL_BINDING_OBSERVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_NONMODEL_BINDING_STOP: std::cell::Cell<Option<brokk_bifrost_resolution::resolution::ResolutionIncompleteReason>> = const { std::cell::Cell::new(None) };
    static TEST_NONMODEL_BINDING_OBSERVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_TYPE_BINDING_STOP: std::cell::Cell<Option<brokk_bifrost_resolution::resolution::ResolutionIncompleteReason>> = const { std::cell::Cell::new(None) };
    static TEST_TYPE_BINDING_OBSERVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
use brokk_bifrost_resolution::resolution::model::ResolutionSlotValue;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_analysis::analyzer::native_points::adapt_definition_answer;
use brokk_bifrost_analysis::analyzer::native_points::{
    NativePointOpen, native_operation_outcome, record_native_point_failure,
    retained_native_point_result,
};

use brokk_bifrost_analysis::analyzer::native_points::adapt_type_answer;

use brokk_bifrost_analysis::analyzer::native_points::unavailable_definition;

use brokk_bifrost_analysis::analyzer::native_points::unavailable_type;

use brokk_bifrost_resolution::operation::go::ForwardCandidateArtifactCacheHandle as ForwardCandidateArtifactCache;

use brokk_bifrost_resolution::resolution::fact_resolution::{
    GoReceiverOverrideSidecar, ReceiverOverrideLanguage, SelectedReceiverSlotOverride,
    SelectedSlotEvidence,
};

use brokk_bifrost_resolution::resolution::batch::ResolutionBatchMetrics;

use brokk_bifrost_resolution::resolution::local_identity::SelectedSemanticLocator;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeAssignmentValue;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoExternalPackageProvenance;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoPreparedImportContext;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoPreparedImportContextOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedExternalImport;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedImportNamespace;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionLocated;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::FullSelectedOperation;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoReceiverAnchorMember;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoReceiverReferenceBinding;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoReceiverTypeAnchor;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::CallApplicationKind;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupDiagnostic;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupDiagnostic;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupType;

use brokk_bifrost_analysis::analyzer::usages::target_kind::TypeLookupTargetKind;

use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
use brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering;
use brokk_bifrost_core::hash::HashMap;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone)]
pub(crate) struct GoNativeDefinitionResolution {
    pub(crate) selected_callable_result_count: Option<usize>,
    pub(crate) source_member_evidence: Option<Box<[brokk_bifrost_analysis::analyzer::usages::get_definition::SourceMemberCallEvidence]>>,
    pub(crate) native_resolution: Option<Box<brokk_bifrost_analysis::analyzer::usages::get_definition::NativeResolutionCompletion>>,
    pub(crate) model_member_selection:
        Option<Box<brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection>>,
    pub(crate) outcome: DefinitionLookupOutcome,
    pub(crate) call_application: CallApplicationKind,
    pub(crate) exact_external_call: Option<ExactExternalCallProof>,
    pub(crate) external_callee_identity: Option<ResolverOwnedExternalCalleeIdentity>,
}

fn historical_cross_package_function(unit: &CodeUnit, source: &ProjectFile) -> bool {
    unit.is_function() && !unit.owner_is_type_scope() && unit.source().parent() != source.parent()
}

pub(crate) fn downgrade_uncertified_historical_import(
    value: &mut GoNativeDefinitionResolution,
    source: &ProjectFile,
    eligible: &[CodeUnit],
) {
    value.selected_callable_result_count = None;
    value.source_member_evidence = None;
    value.native_resolution = None;
    value.model_member_selection = None;
    value.call_application = CallApplicationKind::Unknown;
    value.exact_external_call = None;
    value.external_callee_identity = None;
    value.outcome.selected_sites.clear();
    value.outcome.inventory_evidence = None;
    value.outcome.modeled_definitions.clear();
    value.outcome.lexical_definition = None;
    // Retain only incoming imported functions independently supported by the
    // route; same-directory and non-function units have separate authority.
    value
        .outcome
        .definitions
        .retain(|unit| !historical_cross_package_function(unit, source) || eligible.contains(unit));
    if matches!(
        value.outcome.status,
        DefinitionLookupStatus::Resolved
            | DefinitionLookupStatus::Ambiguous
            | DefinitionLookupStatus::NoDefinition
            | DefinitionLookupStatus::UnresolvableImportBoundary
            | DefinitionLookupStatus::Incomplete
    ) {
        value.outcome.status = DefinitionLookupStatus::Incomplete;
    }
    value.outcome.diagnostics.retain_mut(|diagnostic| {
        diagnostic.claim = None;
        !brokk_bifrost_analysis::analyzer::usages::get_definition::is_adjudicated_answer_diagnostic_kind(&diagnostic.kind)
    });
    value.outcome.diagnostics.push(DefinitionLookupDiagnostic {
        claim: None,
        kind: "go-package-incomplete".into(),
        message: "the historical import route cannot certify this target".into(),
    });
}

fn external_identity_from_proof(
    proof: Option<&ExactExternalCallProof>,
) -> Option<ResolverOwnedExternalCalleeIdentity> {
    let proof = proof?;
    let (owner_fqn, member) =
        brokk_bifrost_analysis::analyzer::semantic::split_canonical_qualified_callee(
            proof.canonical_callee(),
            brokk_bifrost_core::analyzer::model::Language::Go,
        )?;
    Some(ResolverOwnedExternalCalleeIdentity::new(
        brokk_bifrost_core::analyzer::model::Language::Go,
        owner_fqn,
        member,
    ))
}

/// A model-owned declaration proof, separate from a value type and from the
/// durable JVM inventory's overload coordinates.
struct GoOverlayDefinitionProjection {
    direct_target: GoOverlayDirectTarget,
}

struct GoOverlayDirectTarget {
    provider_digest: String,
    canonical_symbol: String,
}

#[derive(Clone)]
struct GoPointFileContext {
    context: GoPreparedImportContext,
    selected_imports: Vec<GoSelectedExternalImport>,
}

/// One native-selected import binder in its captured file context.
#[derive(Debug)]
pub(crate) struct GoSelectedModelImportAuthority {
    pub context: brokk_bifrost_analysis::analyzer::store::go_package_context::GoContextIdentity,
    pub mount: brokk_bifrost_resolution::resolution::local_identity::SelectedResolutionMountOrdinal,
    pub binder: SemanticId,
    pub import: GoSelectedExternalImport,
}

pub(crate) struct GoImportedPointerFormalAuthority {
    pub canonical: brokk_bifrost_resolution::resolution::CanonicalTypeIdentity,
    pub import: GoSelectedModelImportAuthority,
}

/// Read a declaration-site method's owner from indexed declaration identity and
/// metadata, rather than inferring ownership from surrounding source syntax.
fn go_interface_method_owner_type(
    query: BoundedReceiverQuery<'_>,
    go: &GoAnalyzer,
) -> Option<TypeLookupOutcome> {
    let mut owners = go
        .declarations(query.file)
        .into_iter()
        .filter(|unit| {
            unit.is_function()
                && unit.owner_is_type_scope()
                && unit.terminal_name() == query.site.text
        })
        .filter(|unit| {
            go.ranges(unit).iter().any(|range| {
                range.start_byte == query.site.focus_start_byte
                    && query.site.focus_end_byte <= range.end_byte
            })
        })
        .filter(|method| {
            go.signature_metadata(method).iter().any(|metadata| {
                metadata.dispatch_extensibility()
                    == Some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Open)
            })
        })
        .filter_map(|method| go.parent_of(&method))
        .collect::<Vec<_>>();
    owners.sort();
    owners.dedup();
    let [owner] = owners.as_slice() else {
        return None;
    };
    Some(TypeLookupOutcome {
        status: TypeLookupStatus::Resolved,
        reference: Some(query.site.clone()),
        types: vec![TypeLookupType {
            fqn: owner.fq_name().to_string(),
            definitions: vec![owner.clone()],
            semantic_model_id: None,
        }],
        diagnostics: vec![TypeLookupDiagnostic {
            kind: "go_interface_method_owner".into(),
            message: "selected Go interface method belongs to this interface type".into(),
        }],
        target_kind: TypeLookupTargetKind::MemberOwner {
            member_name: query.site.text.clone(),
        },
    })
}

/// The producer has no answer for this site. That is a structured miss, not a
/// failure of the store, so it is incomplete evidence rather than unavailable.
fn incomplete_go_type(
    site: &ResolvedReferenceSite,
    kind: &'static str,
    message: String,
) -> TypeLookupOutcome {
    TypeLookupOutcome {
        status: TypeLookupStatus::Incomplete,
        reference: Some(site.clone()),
        types: Vec::new(),
        diagnostics: vec![TypeLookupDiagnostic {
            kind: kind.into(),
            message,
        }],
        target_kind: TypeLookupTargetKind::ValueExpression,
    }
}

/// The binder names, their initializer expressions and the Go block scope of a
/// candidate declaration that is visible at `usage`.
///
/// Go's implicit blocks (each if/for/switch/select statement and each clause)
/// scope the declarations made in their headers. A receive `:=` binder and a
/// type-switch alias are scoped to their clause body, so neither is admitted
/// outside it, and neither names a single initializer expression.
fn go_point_binder_candidate<'tree>(
    candidate: tree_sitter::Node<'tree>,
    usage: tree_sitter::Node<'tree>,
) -> Option<(
    tree_sitter::Node<'tree>,
    Option<tree_sitter::Node<'tree>>,
    tree_sitter::Node<'tree>,
)> {
    if candidate.kind() == "type_switch_statement" {
        // The alias is declared in each clause after the case types, so a use
        // in the initializer, the switched value or a case type list never
        // binds to it.
        let alias = candidate.child_by_field_name("alias")?;
        let mut clause = usage.parent();
        while let Some(node) = clause {
            if node.parent() == Some(candidate) {
                break;
            }
            clause = node.parent();
        }
        let clause = clause.filter(|clause| brokk_bifrost_go::syntax::is_clause(*clause))?;
        let body = brokk_bifrost_go::syntax::clause_statement_list(clause)?;
        if body.start_byte() <= usage.start_byte() && usage.end_byte() <= body.end_byte() {
            return Some((alias, None, clause));
        }
        return None;
    }
    if candidate.end_byte() > usage.start_byte() {
        return None;
    }
    match candidate.kind() {
        "short_var_declaration" => Some((
            candidate.child_by_field_name("left")?,
            candidate.child_by_field_name("right"),
            brokk_bifrost_go::syntax::go_declaration_scope(candidate)?,
        )),
        "var_spec" => Some((
            candidate.child_by_field_name("name")?,
            candidate.child_by_field_name("value"),
            brokk_bifrost_go::syntax::go_declaration_scope(candidate)?,
        )),
        "range_clause"
            if brokk_bifrost_go::syntax::range_clause_is_short_declaration(candidate) =>
        {
            Some((
                candidate.child_by_field_name("left")?,
                None,
                brokk_bifrost_go::syntax::go_declaration_scope(candidate)?,
            ))
        }
        "receive_statement"
            if brokk_bifrost_go::syntax::receive_statement_is_short_declaration(candidate) =>
        {
            // The receive expression is a unary `<-ch`, which no initializer
            // consumer types, so the binder carries no initializer.
            let clause = candidate
                .parent()
                .filter(|clause| clause.kind() == "communication_case")?;
            (clause.child_by_field_name("communication") == Some(candidate)).then_some((
                candidate.child_by_field_name("left")?,
                None,
                clause,
            ))
        }
        _ => None,
    }
}

fn go_point_local_binding_for_identifier<'tree>(
    identifier: tree_sitter::Node<'tree>,
    usage: tree_sitter::Node<'tree>,
    source: &str,
) -> Option<(tree_sitter::Node<'tree>, Option<tree_sitter::Node<'tree>>)> {
    let name = identifier.utf8_text(source.as_bytes()).ok()?;
    let mut functions = Vec::new();
    let mut use_scopes = Vec::new();
    // Only locals inside the declaring function can shadow its parameter.
    let parameter_body = go_point_parameter_binding_for_identifier(identifier, usage, source)
        .and_then(|(name, _)| {
            let list = name.parent()?.parent()?;
            list.parent()?.child_by_field_name("body")
        });
    let mut ancestor = usage;
    loop {
        if brokk_bifrost_go::syntax::go_opens_implicit_block(ancestor) {
            use_scopes.push(ancestor);
        }
        if matches!(
            ancestor.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) && let Some(body) = ancestor.child_by_field_name("body")
        {
            functions.push(body);
        }
        let Some(parent) = ancestor.parent() else {
            break;
        };
        ancestor = parent;
    }
    if functions.is_empty() {
        return None;
    }
    let mut pending = functions;
    let mut best: Option<(
        usize,
        usize,
        tree_sitter::Node<'_>,
        Option<tree_sitter::Node<'_>>,
    )> = None;
    while let Some(candidate) = pending.pop() {
        if candidate.start_byte() > usage.start_byte() {
            continue;
        }
        if let Some((left, right, scope)) = go_point_binder_candidate(candidate, usage) {
            let lefts = if left.kind() == "expression_list" {
                (0..left.named_child_count())
                    .filter_map(|index| left.named_child(index))
                    .collect::<Vec<_>>()
            } else {
                vec![left]
            };
            let rights = right.map(|right| {
                if right.kind() == "expression_list" {
                    (0..right.named_child_count())
                        .filter_map(|index| right.named_child(index))
                        .collect::<Vec<_>>()
                } else {
                    vec![right]
                }
            });
            for (position, left) in lefts.iter().enumerate() {
                if left.kind() != "identifier"
                    || left.utf8_text(source.as_bytes()).ok() != Some(name)
                {
                    continue;
                }
                // One call on the right initializes several binders only as its
                // results. Position 0 is the call's first result; later positions
                // have no single initializer, so they stay without one.
                let value = rights
                    .as_ref()
                    .and_then(|rights| rights.get(position).copied());
                let Some(depth) = use_scopes.iter().position(|block| block.id() == scope.id())
                else {
                    continue;
                };
                if parameter_body.is_some_and(|body: tree_sitter::Node<'_>| {
                    scope.start_byte() < body.start_byte() || body.end_byte() < scope.end_byte()
                }) {
                    continue;
                }
                let rank = use_scopes.len() - depth;
                if best.is_none_or(|(prior_rank, prior_start, _, _)| {
                    rank > prior_rank
                        || (rank == prior_rank && candidate.start_byte() > prior_start)
                }) {
                    best = Some((rank, candidate.start_byte(), *left, value));
                }
            }
        }
        pending.extend(
            (0..candidate.named_child_count())
                .rev()
                .filter_map(|index| candidate.named_child(index)),
        );
    }
    best.map(|(_, _, name, initializer)| (name, initializer))
}

fn go_point_local_initializer_for_identifier<'tree>(
    identifier: tree_sitter::Node<'tree>,
    usage: tree_sitter::Node<'tree>,
    source: &str,
) -> Option<Option<tree_sitter::Node<'tree>>> {
    go_point_local_binding_for_identifier(identifier, usage, source)
        .map(|(_, initializer)| initializer)
}

pub(crate) struct GoPointReceiverAnchor {
    pub(crate) kind: u8,
    pub(crate) owner_type_name: Option<String>,
    /// The byte range where the caller spelled `owner_type_name`; present
    /// exactly when the name is.
    pub(crate) owner_type_reference: Option<(usize, usize)>,
    pub(crate) owner_call_reference: Option<(usize, usize)>,
    pub(crate) name: String,
    pub(crate) member_name: String,
    pub(crate) reference_start_byte: usize,
    pub(crate) reference_end_byte: usize,
    pub(crate) binding: Option<GoPointBindingAnchor>,
}

pub(crate) struct GoPointBindingAnchor {
    pub(crate) declaration_start_byte: usize,
    pub(crate) declaration_end_byte: usize,
    pub(crate) reference_start_byte: usize,
    pub(crate) reference_end_byte: usize,
    pub(crate) member_name: String,
    pub(crate) followup_member_name: Option<String>,
    pub(crate) initializer: Option<GoPointBindingInitializer>,
}

pub(crate) enum GoPointBindingInitializer {
    CallResult {
        function_start_byte: usize,
        function_end_byte: usize,
    },
    FieldChain {
        root_declaration_start_byte: usize,
        root_declaration_end_byte: usize,
        member_names: Vec<String>,
    },
}

/// The identifier that names a simple type, through pointer, generic and
/// parenthesized wrappers.
fn go_point_simple_type_name(node: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
    let mut current = node;
    loop {
        match current.kind() {
            "identifier" | "type_identifier" => {
                return Some(current);
            }
            "pointer_type" | "generic_type" | "parenthesized_type" => {
                current = current
                    .child_by_field_name("type")
                    .or_else(|| current.named_child(0))?;
            }
            _ => return None,
        }
    }
}

fn go_point_parameter_binding_for_identifier<'tree>(
    identifier: tree_sitter::Node<'tree>,
    usage: tree_sitter::Node<'tree>,
    source: &str,
) -> Option<(tree_sitter::Node<'tree>, Option<tree_sitter::Node<'tree>>)> {
    let name = identifier.utf8_text(source.as_bytes()).ok()?;
    if name == "_" {
        return None;
    }
    let mut function = usage;
    loop {
        if matches!(
            function.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) && let Some(body) = function.child_by_field_name("body")
            && body.start_byte() <= usage.start_byte()
            && usage.end_byte() <= body.end_byte()
        {
            for list in ["receiver", "parameters", "result"]
                .into_iter()
                .filter_map(|field| function.child_by_field_name(field))
                .filter(|list| list.kind() == "parameter_list")
            {
                let mut binding = None;
                brokk_bifrost_go::syntax::for_each_parameter_declaration(list, |parameter| {
                    let mut cursor = parameter.walk();
                    if let Some(binder) = parameter
                        .children_by_field_name("name", &mut cursor)
                        .find(|node| {
                            node.kind() == "identifier"
                                && node.utf8_text(source.as_bytes()).ok() == Some(name)
                        })
                    {
                        // A variadic parameter binds a slice, not its element type. A
                        // named result binds for shadowing only: its type stays
                        // unknown, so the type-name route cannot borrow a
                        // same-spelled type from another scope.
                        let ty = parameter.child_by_field_name("type").filter(|ty| {
                            parameter.kind() == "parameter_declaration"
                                && !ty.is_missing()
                                && function.child_by_field_name("result") != Some(list)
                        });
                        binding = Some((binder, ty));
                    }
                });
                if binding.is_some() {
                    return binding;
                }
            }
        }
        function = function.parent()?;
    }
}

fn go_point_parameter_type_for_identifier<'tree>(
    identifier: tree_sitter::Node<'tree>,
    usage: tree_sitter::Node<'tree>,
    source: &str,
) -> Option<tree_sitter::Node<'tree>> {
    go_point_parameter_binding_for_identifier(identifier, usage, source)
        .and_then(|(_, parameter_type)| parameter_type)
}

fn go_point_binding_for_identifier<'tree>(
    identifier: tree_sitter::Node<'tree>,
    usage: tree_sitter::Node<'tree>,
    source: &str,
) -> Option<(tree_sitter::Node<'tree>, Option<tree_sitter::Node<'tree>>)> {
    go_point_local_binding_for_identifier(identifier, usage, source).or_else(|| {
        go_point_parameter_binding_for_identifier(identifier, usage, source)
            .map(|(name, _parameter_type)| (name, None))
    })
}

fn go_point_binding_initializer(
    initializer: tree_sitter::Node<'_>,
    source: &str,
) -> Option<GoPointBindingInitializer> {
    let mut initializer = initializer;
    while initializer.kind() == "parenthesized_expression" {
        initializer = initializer.named_child(0)?;
    }
    if initializer.kind() == "call_expression" {
        let function = initializer.child_by_field_name("function")?;
        return Some(GoPointBindingInitializer::CallResult {
            function_start_byte: function.start_byte(),
            function_end_byte: function.end_byte(),
        });
    }

    let mut member_names = Vec::new();
    let mut root = initializer;
    while root.kind() == "selector_expression" {
        let field = root.child_by_field_name("field")?;
        member_names.push(field.utf8_text(source.as_bytes()).ok()?.to_owned());
        root = root.child_by_field_name("operand")?;
    }
    if member_names.is_empty() || root.kind() != "identifier" {
        return None;
    }
    let (root_declaration, _) = go_point_binding_for_identifier(root, root, source)?;
    member_names.reverse();
    Some(GoPointBindingInitializer::FieldChain {
        root_declaration_start_byte: root_declaration.start_byte(),
        root_declaration_end_byte: root_declaration.end_byte(),
        member_names,
    })
}

/// The type identifier the caller wrote for `expression`'s declared type. Only
/// its spelling and position are known here; the store decides what it names.
fn go_point_expression_type_name<'tree>(
    expression: tree_sitter::Node<'tree>,
    usage: tree_sitter::Node<'tree>,
    source: &str,
) -> Option<tree_sitter::Node<'tree>> {
    if expression.kind() != "identifier" {
        return None;
    }
    if let Some(initializer) = go_point_local_initializer_for_identifier(expression, usage, source)
    {
        let initializer = initializer?;
        if initializer.kind() == "composite_literal" {
            let type_node = initializer.child_by_field_name("type")?;
            return go_point_simple_type_name(type_node);
        }
        return None;
    }
    let parameter = go_point_parameter_type_for_identifier(expression, usage, source)?;
    go_point_simple_type_name(parameter)
}

fn go_point_call_callee_reference(
    expression: tree_sitter::Node<'_>,
    usage: tree_sitter::Node<'_>,
    source: &str,
) -> Option<(usize, usize)> {
    if expression.kind() != "identifier" {
        return None;
    }
    let initializer = go_point_local_initializer_for_identifier(expression, usage, source)??;
    go_point_call_expression_callee_reference(initializer)
}

fn go_point_call_expression_callee_reference(
    call: tree_sitter::Node<'_>,
) -> Option<(usize, usize)> {
    if !matches!(
        call.kind(),
        "call_expression" | "type_conversion_expression"
    ) {
        return None;
    }
    go_point_expression_value_anchor_reference(call)
}

fn go_point_argument_value_anchor(
    mut expression: tree_sitter::Node<'_>,
) -> Option<(usize, usize, u32)> {
    while let Some(parent) = expression
        .parent()
        .filter(|node| node.kind() == "parenthesized_expression")
    {
        expression = parent;
    }
    let arguments = expression
        .parent()
        .filter(|node| node.kind() == "argument_list")?;
    let call = arguments.parent()?;
    if call.child_by_field_name("arguments") != Some(arguments) {
        return None;
    }
    let (start, end) = go_point_call_expression_callee_reference(call)?;
    let mut cursor = arguments.walk();
    let ordinal = arguments
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .position(|argument| argument == expression)?;
    Some((
        start,
        end,
        u32::try_from(ordinal).expect("Go call argument ordinal fits u32"),
    ))
}

fn go_point_expression_value_anchor_reference(
    expression: tree_sitter::Node<'_>,
) -> Option<(usize, usize)> {
    let mut callee = match expression.kind() {
        "call_expression" => expression.child_by_field_name("function")?,
        // tree-sitter-go can represent a generic function invocation with
        // arguments as a type-conversion node. The keyed call-obligation read
        // below distinguishes it from a real conversion.
        "type_conversion_expression" | "composite_literal" => {
            expression.child_by_field_name("type")?
        }
        _ => return None,
    };
    loop {
        callee = match callee.kind() {
            "identifier" | "type_identifier" | "field_identifier" => {
                return Some((callee.start_byte(), callee.end_byte()));
            }
            "selector_expression" => callee.child_by_field_name("field")?,
            "qualified_type" => callee.child_by_field_name("name")?,
            "generic_type" | "type_instantiation_expression" | "parenthesized_expression" => callee
                .child_by_field_name("type")
                .or_else(|| callee.named_child(0))?,
            // tree-sitter-go represents an unambiguous generic invocation
            // such as New[string, struct{}](...) as an index expression.
            // Only unwrap it when the indexed node is structurally a type;
            // ordinary function-valued indexing is not a declaration anchor.
            "index_expression" => {
                let index = callee.child_by_field_name("index")?;
                if !go_point_is_type_argument(index) {
                    return None;
                }
                callee.child_by_field_name("operand")?
            }
            _ => return None,
        };
    }
}

fn go_point_is_type_argument(node: tree_sitter::Node<'_>) -> bool {
    matches!(
        node.kind(),
        "type_identifier"
            | "qualified_type"
            | "generic_type"
            | "pointer_type"
            | "array_type"
            | "implicit_length_array_type"
            | "slice_type"
            | "map_type"
            | "channel_type"
            | "parenthesized_type"
            | "struct_type"
            | "interface_type"
            | "function_type"
    )
}

/// Whether the site is the field of a selector whose operand is not an
/// identifier, such as `a.b.Name` or `get().Name`. Go names a package with a
/// bare identifier, so such a selector can only select a field or method. A
/// syntax error inside the selector leaves the operand unproven.
pub(crate) fn go_point_selects_from_value(
    site: &ResolvedReferenceSite,
    tree: &tree_sitter::Tree,
) -> bool {
    smallest_named_node_covering(tree.root_node(), site.focus_start_byte, site.focus_end_byte)
        .and_then(|field| {
            field.parent().filter(|selector| {
                selector.kind() == "selector_expression"
                    && selector.child_by_field_name("field") == Some(field)
            })
        })
        .is_some_and(|selector| {
            !selector.has_error()
                && selector
                    .child_by_field_name("operand")
                    .is_some_and(|operand| operand.kind() != "identifier")
        })
}

pub(crate) fn go_point_receiver_anchor(
    site: &ResolvedReferenceSite,
    tree: &tree_sitter::Tree,
    source: &str,
) -> Option<GoPointReceiverAnchor> {
    let root = tree.root_node();
    let focused = smallest_named_node_covering(root, site.focus_start_byte, site.focus_end_byte)?;
    let mut selected = focused;
    loop {
        if selected.kind() == "selector_expression"
            && selected.child_by_field_name("field").is_some_and(|field| {
                field.start_byte() == site.focus_start_byte
                    && field.end_byte() == site.focus_end_byte
            })
        {
            break;
        }
        selected = selected.parent()?;
    }
    let receiver = selected.child_by_field_name("operand")?;
    let member_name = source
        .get(site.focus_start_byte..site.focus_end_byte)?
        .to_owned();
    let (anchor, owner_expression, kind) = match receiver.kind() {
        "selector_expression" => (
            receiver.child_by_field_name("field")?,
            receiver.child_by_field_name("operand")?,
            0,
        ),
        "identifier" => {
            let call_function =
                go_point_local_initializer_for_identifier(receiver, receiver, source)
                    .flatten()
                    .filter(|initializer| initializer.kind() == "call_expression")
                    .and_then(|initializer| initializer.child_by_field_name("function"))
                    .filter(|function| function.kind() == "selector_expression");
            if let Some(function) = call_function {
                (
                    function.child_by_field_name("field")?,
                    function.child_by_field_name("operand")?,
                    1,
                )
            } else {
                let (declaration, binding_initializer) =
                    go_point_binding_for_identifier(receiver, receiver, source)?;
                let name = receiver.utf8_text(source.as_bytes()).ok()?.to_owned();
                return Some(GoPointReceiverAnchor {
                    kind: 2,
                    owner_type_name: None,
                    owner_type_reference: None,
                    owner_call_reference: None,
                    name,
                    member_name: member_name.clone(),
                    reference_start_byte: receiver.start_byte(),
                    reference_end_byte: receiver.end_byte(),
                    binding: Some(GoPointBindingAnchor {
                        declaration_start_byte: declaration.start_byte(),
                        declaration_end_byte: declaration.end_byte(),
                        reference_start_byte: receiver.start_byte(),
                        reference_end_byte: receiver.end_byte(),
                        member_name,
                        followup_member_name: None,
                        initializer: binding_initializer.and_then(|initializer| {
                            go_point_binding_initializer(initializer, source)
                        }),
                    }),
                });
            }
        }
        "call_expression" => {
            let function = receiver.child_by_field_name("function")?;
            if function.kind() != "selector_expression" {
                return None;
            }
            (
                function.child_by_field_name("field")?,
                function.child_by_field_name("operand")?,
                1,
            )
        }
        _ => return None,
    };
    let name = anchor.utf8_text(source.as_bytes()).ok()?.to_owned();
    let reference_start_byte = anchor.start_byte();
    let reference_end_byte = anchor.end_byte();
    // Routes are tried in their established order: a declared type name, then
    // the owner's call callee, and only then the owner's binding with a
    // follow-up member. The binding route adds keyed chain reads, so it must
    // not preempt an owner that the cheaper routes already answer.
    let owner_type = go_point_expression_type_name(owner_expression, owner_expression, source);
    let owner_type_name = match owner_type {
        Some(owner_type) => Some(owner_type.utf8_text(source.as_bytes()).ok()?.to_owned()),
        None => None,
    };
    let owner_type_reference =
        owner_type.map(|owner_type| (owner_type.start_byte(), owner_type.end_byte()));
    let owner_call_reference = owner_type_name
        .is_none()
        .then(|| go_point_call_callee_reference(owner_expression, owner_expression, source))
        .flatten();
    let binding = if owner_type_name.is_none()
        && owner_call_reference.is_none()
        && owner_expression.kind() == "identifier"
    {
        go_point_binding_for_identifier(owner_expression, owner_expression, source).map(
            |(declaration, binding_initializer)| GoPointBindingAnchor {
                declaration_start_byte: declaration.start_byte(),
                declaration_end_byte: declaration.end_byte(),
                reference_start_byte: owner_expression.start_byte(),
                reference_end_byte: owner_expression.end_byte(),
                member_name: name.clone(),
                followup_member_name: Some(member_name.clone()),
                initializer: binding_initializer
                    .and_then(|initializer| go_point_binding_initializer(initializer, source)),
            },
        )
    } else {
        None
    };
    if owner_type_name.is_none() && owner_call_reference.is_none() && binding.is_none() {
        return None;
    }
    Some(GoPointReceiverAnchor {
        kind,
        owner_type_name,
        owner_type_reference,
        owner_call_reference,
        name,
        member_name,
        reference_start_byte,
        reference_end_byte,
        binding,
    })
}

fn go_point_selector_is_package_member_lookup(
    query: BoundedReceiverQuery<'_>,
    tree: &tree_sitter::Tree,
    selected_imports: &[GoSelectedExternalImport],
) -> bool {
    let Some(selector) =
        brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)
    else {
        return false;
    };
    if selector.focus_segment == 0
        || !matches!(selector.base.kind(), "identifier" | "package_identifier")
    {
        return false;
    }
    let Some(base_name) = selector.base.utf8_text(query.source.as_bytes()).ok() else {
        return false;
    };
    // A local declaration shadows an import with the same spelling.
    if go_point_local_initializer_for_identifier(selector.base, selector.base, query.source)
        .is_some()
        || go_point_parameter_binding_for_identifier(selector.base, selector.base, query.source)
            .is_some()
    {
        return true;
    }
    if selected_imports
        .iter()
        .any(|selected| selected.package_name == base_name)
    {
        return false;
    }
    let mut pending = vec![tree.root_node()];
    while let Some(node) = pending.pop() {
        if node.kind() == "import_spec" {
            if brokk_bifrost_go::declarations::go_import_spec_binding_name(node, query.source)
                .as_deref()
                == Some(base_name)
            {
                return false;
            }
            continue;
        }
        pending.extend(
            (0..node.named_child_count())
                .rev()
                .filter_map(|index| node.named_child(index)),
        );
    }
    true
}

fn attach_go_package_incomplete(outcome: &mut DefinitionLookupOutcome, package: &str) {
    if outcome
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == "go-package-incomplete")
    {
        return;
    }
    outcome.diagnostics.push(DefinitionLookupDiagnostic {
        kind: "go-package-incomplete".into(),
        message: format!(
            "package {package:?} has unselected source input, so selected package members may be absent"
        ),
        claim: None,
    });
}

fn go_declaration_definition(
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    definitions: Vec<(
        brokk_bifrost_resolution::resolution::model::SemanticId,
        brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition,
    )>,
) -> Option<DefinitionLookupOutcome> {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition;

    if definitions.is_empty() {
        return None;
    }
    let mut units = Vec::new();
    let mut lexical_definition = None;
    for (_, definition) in definitions {
        match definition {
            SelectedNativeDefinition::Unit(unit) => units.push(unit),
            SelectedNativeDefinition::Lexical(definition) => lexical_definition = Some(definition),
            SelectedNativeDefinition::Intrinsic { .. }
            | SelectedNativeDefinition::ExternalOwner { .. } => {
                debug_assert!(
                    false,
                    "a declaration identifier cannot denote an intrinsic definition"
                );
            }
        }
    }
    Some(DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status: DefinitionLookupStatus::Resolved,
        reference: Some(site.clone()),
        definitions: units,
        lexical_definition,
        diagnostics: Vec::new(),
    })
}

struct GoNativeDefinitionEvidence {
    import_namespace: Option<GoSelectedImportNamespace>,
    selected_callable_result_count: Option<usize>,
    source_member_evidence: Option<Box<[brokk_bifrost_analysis::analyzer::usages::get_definition::SourceMemberCallEvidence]>>,
    model_selection: Option<Box<brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection>>,
    answer: brokk_bifrost_resolution::resolution::fact_resolution::FactResolutionAnswer,
    receiver_application: Option<CallApplicationKind>,
    operand_role: GoCallOperandRole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GoCallOperandRole {
    Value,
    Type,
    Package,
    Unknown,
    Ambiguous,
}

impl GoCallOperandRole {
    fn application(self) -> CallApplicationKind {
        match self {
            Self::Value => CallApplicationKind::BoundReceiver,
            Self::Package => CallApplicationKind::PackageFunction,
            Self::Type => CallApplicationKind::ReceiverBindingUnknown,
            Self::Unknown | Self::Ambiguous => CallApplicationKind::Unknown,
        }
    }
}

enum GoDefinitionOperation<T> {
    Native {
        value: T,
        work: ReceiverAnalysisWork,
    },
    Failed(Box<BoundedResolution<(DefinitionLookupOutcome, Option<GoNativeDefinitionEvidence>)>>),
}

fn go_definition_operation<T>(
    analyzer: &dyn IAnalyzer,
    site: &ResolvedReferenceSite,
    result: brokk_bifrost_analysis::analyzer::store::Result<
        BoundedResolution<SelectedResolutionOperationOutcome<T>>,
    >,
) -> GoDefinitionOperation<T> {
    match result {
        Ok(BoundedResolution::Complete { value, work }) => match native_operation_outcome(value) {
            NativePointOpen::Ready(value) => GoDefinitionOperation::Native { value, work },
            NativePointOpen::Unavailable { kind, message } => {
                GoDefinitionOperation::Failed(Box::new(BoundedResolution::Complete {
                    value: (unavailable_definition(site, kind, message), None),
                    work,
                }))
            }
            NativePointOpen::Cancelled => {
                GoDefinitionOperation::Failed(Box::new(BoundedResolution::Cancelled { work }))
            }
        },
        Ok(BoundedResolution::Cancelled { work }) => {
            GoDefinitionOperation::Failed(Box::new(BoundedResolution::Cancelled { work }))
        }
        Ok(BoundedResolution::Exceeded { limit, work }) => {
            GoDefinitionOperation::Failed(Box::new(BoundedResolution::Exceeded { limit, work }))
        }
        Ok(BoundedResolution::Unavailable { reason, work }) => {
            GoDefinitionOperation::Failed(Box::new(BoundedResolution::Unavailable { reason, work }))
        }
        Err(error) => {
            let (kind, message) = record_native_point_failure(analyzer, error);
            GoDefinitionOperation::Failed(Box::new(BoundedResolution::Complete {
                value: (unavailable_definition(site, kind, message), None),
                work: ReceiverAnalysisWork::default(),
            }))
        }
    }
}

fn go_call_selector_reference_at(
    tree: &tree_sitter::Tree,
    start_byte: usize,
    end_byte: usize,
) -> bool {
    let root = tree.root_node();
    let Some(focused) = root
        .named_descendant_for_byte_range(start_byte, end_byte)
        .filter(|node| node.start_byte() == start_byte && node.end_byte() == end_byte)
    else {
        return false;
    };
    let is_indexed_callee = |function: tree_sitter::Node<'_>, selector: tree_sitter::Node<'_>| {
        let mut current = function;
        loop {
            if current.id() == selector.id() {
                return true;
            }
            current = match current.kind() {
                "parenthesized_expression" => {
                    let Some(inner) = current.named_child(0) else {
                        return false;
                    };
                    inner
                }
                "index_expression" => {
                    let Some(operand) = current.child_by_field_name("operand") else {
                        return false;
                    };
                    operand
                }
                _ => return false,
            };
        }
    };

    let mut current = focused;
    loop {
        if current.kind() == "selector_expression"
            && current.child_by_field_name("field").is_some_and(|field| {
                field.start_byte() == start_byte && field.end_byte() == end_byte
            })
        {
            let selector = current;
            let mut enclosing = current;
            while let Some(parent) = enclosing.parent() {
                if parent.kind() == "call_expression"
                    && parent
                        .child_by_field_name("function")
                        .is_some_and(|function| is_indexed_callee(function, selector))
                {
                    return true;
                }
                enclosing = parent;
            }
        }
        let Some(parent) = current.parent() else {
            return false;
        };
        current = parent;
    }
}

fn go_identifier_call_reference_at(
    tree: &tree_sitter::Tree,
    start_byte: usize,
    end_byte: usize,
) -> bool {
    let Some(mut function) = tree
        .root_node()
        .named_descendant_for_byte_range(start_byte, end_byte)
        .filter(|node| {
            node.start_byte() == start_byte
                && node.end_byte() == end_byte
                && matches!(node.kind(), "identifier" | "package_identifier")
        })
    else {
        return false;
    };
    loop {
        let Some(parent) = function.parent() else {
            return false;
        };
        if parent.kind() == "call_expression" {
            return parent
                .child_by_field_name("function")
                .is_some_and(|callee| callee.id() == function.id());
        }
        if parent.kind() != "parenthesized_expression"
            || parent
                .named_child(0)
                .is_none_or(|child| child.id() != function.id())
        {
            return false;
        }
        function = parent;
    }
}

fn go_generic_instantiation_callee_reference_at(
    tree: &tree_sitter::Tree,
    start_byte: usize,
    end_byte: usize,
) -> bool {
    let Some(mut base) = tree
        .root_node()
        .named_descendant_for_byte_range(start_byte, end_byte)
        .filter(|node| {
            node.start_byte() == start_byte
                && node.end_byte() == end_byte
                && matches!(
                    node.kind(),
                    "identifier" | "type_identifier" | "field_identifier"
                )
        })
    else {
        return false;
    };
    while let Some(application) = base.parent() {
        if application.kind() == "generic_type"
            && application
                .child_by_field_name("type")
                .is_some_and(|type_node| type_node.id() == base.id())
        {
            let Some(parent) = application.parent() else {
                return false;
            };
            if parent.kind() == "type_conversion_expression"
                && parent
                    .child_by_field_name("type")
                    .is_some_and(|type_node| type_node.id() == application.id())
                && parent.child_by_field_name("operand").is_some()
            {
                return true;
            }
            return false;
        }
        if application.kind() == "type_instantiation_expression"
            && application
                .child_by_field_name("type")
                .is_some_and(|type_node| type_node.id() == base.id())
        {
            return application.parent().is_some_and(|call| {
                call.kind() == "call_expression"
                    && call
                        .child_by_field_name("function")
                        .is_some_and(|function| function.id() == application.id())
            });
        }
        if application.kind() != "parenthesized_type" {
            return false;
        }
        base = application;
    }
    false
}

#[cfg(any(test, feature = "test-support"))]
type ConcretePointOperationForTest<'a> =
    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperation<
        'a,
        'a,
    >;
#[expect(
    clippy::large_enum_variant,
    reason = "avoid allocating on each Go file-context read"
)]
enum GoPointContextRead {
    Ready(GoPointFileContext),
    Missing,
    Cancelled,
}

#[cfg(test)]
impl GoPointContextRead {
    fn is_some(&self) -> bool {
        matches!(self, Self::Ready(_))
    }
}

#[doc(hidden)]
pub struct GoNativePointRequest<'a> {
    opening_cancellation: CancellationToken,
    go: &'a GoAnalyzer,
    operation: Box<dyn FullSelectedOperation<'a> + 'a>,
    #[cfg(any(test, feature = "test-support"))]
    oracle_operation_for_test: Option<Box<ConcretePointOperationForTest<'a>>>,
    base_profile: [u8; 32],
    overlay: Option<
        Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
    >,
    files: HashMap<String, GoPointFileContext>,
    file_context_reads:
        HashMap<String, brokk_bifrost_analysis::analyzer::usages::common::RequestReadState>,
    forward_candidate_artifacts: HashMap<String, ForwardCandidateArtifactCache>,
    point_metrics: ResolutionBatchMetrics,
    record_work: bool,
    phase_nanos: GoPointPhaseNanos,
}

#[derive(Default)]
struct GoPointPhaseNanos {
    file_context: u128,
    native_resolution: u128,
    native_sql: u128,
}

#[doc(hidden)]
pub type GoNativePointRequestOpen<'a> = NativePointOpen<Box<GoNativePointRequest<'a>>>;

impl<'a> GoNativePointRequest<'a> {
    /// Join the verdict of a store-created resolution session into the
    /// current captures, where its ambient marks went, and return its value.
    /// Call it right after the store call, while those captures are open.
    fn join_store_session<T>(
        &self,
        judged: brokk_bifrost_core::analyzer::reuse_verdict::Judged<T>,
    ) -> T {
        if !judged.reuse.is_content() {
            self.go.inner.join_reuse_verdict(judged.reuse);
        }
        judged.value
    }

    /// One selected explicit-binding type and its exact modeled import binder.
    pub(crate) fn selected_imported_pointer_formal(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        binding: brokk_bifrost_core::analyzer::model::Range,
        qualifier: brokk_bifrost_core::analyzer::model::Range,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        BoundedResolution<Option<GoImportedPointerFormalAuthority>>,
    > {
        let (canonical, type_work) = match self.explicit_binding_type(
            query,
            binding,
            no_application_source,
        ) {
            BoundedResolution::Complete { value, work } => {
                let Some(canonical @ brokk_bifrost_resolution::resolution::CanonicalTypeIdentity::Nominal {
                    indirection: 1, ..
                }) = value.canonical else {
                    return Ok(BoundedResolution::Complete { value: None, work });
                };
                (canonical, work)
            }
            BoundedResolution::Exceeded { limit, work } => {
                return Ok(BoundedResolution::Exceeded { limit, work });
            }
            BoundedResolution::Unavailable { reason, work } => {
                return Ok(BoundedResolution::Unavailable { reason, work });
            }
            BoundedResolution::Cancelled { work } => {
                return Ok(BoundedResolution::Cancelled { work });
            }
        };
        let remaining = BoundedReceiverQuery {
            budget: super::go_remaining_receiver_budget(query.budget, type_work),
            ..query
        };
        Ok(
            match self.selected_model_import_at_qualifier(remaining, qualifier)? {
                BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
                    value: value
                        .map(|import| GoImportedPointerFormalAuthority { canonical, import }),
                    work: type_work.saturating_add(work),
                },
                BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded {
                    limit,
                    work: type_work.saturating_add(work),
                },
                BoundedResolution::Unavailable { reason, work } => BoundedResolution::Unavailable {
                    reason,
                    work: type_work.saturating_add(work),
                },
                BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled {
                    work: type_work.saturating_add(work),
                },
            },
        )
    }

    /// Join the exact selected package import with a native-selected external
    /// callable occurrence. A package function has no receiver-member route,
    /// so the ordinary native model_member_selection may be absent.
    pub(crate) fn selected_imported_package_callable(
        &self,
        import: &GoSelectedModelImportAuthority,
        target: &brokk_bifrost_analysis::analyzer::store::active_models::UnmaterializedExternalTarget,
        cancellation: &CancellationToken,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelSymbolRef> {
        use brokk_bifrost_analysis::analyzer::semantic::{ArgumentDomain, CallArgumentExpansion};
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::{
            ModelOwnerAnswer, ModelProvider, ModelRefMapping, ModelSymbolRef,
            SemanticModelCallApplication, SemanticModelCallableDisposition,
            SemanticModelCallableKey, SemanticModelOverlayDisposition,
        };
        let GoExternalPackageProvenance::SemanticModel {
            symbol_id,
            pack_id,
            pack_digest,
            record_id,
        } = &import.import.provenance
        else {
            return None;
        };
        let arguments = target.call_arguments()?;
        if cancellation.is_cancelled()
            || target.has_receiver()
            || target.owner_fqn() != import.import.import_path
            || arguments.len() != target.arity() as usize
            || !arguments.iter().all(|argument| {
                argument.keyword.is_none()
                    && matches!(
                        argument.expansion,
                        CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                    )
            })
        {
            return None;
        }
        let overlay = self.overlay.as_ref()?;
        let owner = overlay.symbols_with_id_in_family(symbol_id, "go");
        let [owner] = owner.records.as_slice() else {
            return None;
        };
        let active = overlay.active_models()?;
        let shards = active.shards();
        let shard = shards.iter().find(|shard| {
            shard.manifest.pack_id == *pack_id && shard.manifest.semantic_sha256 == *pack_digest
        })?;
        let contributor = ModelSymbolRef {
            symbol_id: record_id.clone(),
            provider: ModelProvider {
                pack_id: shard.manifest.pack_id.clone(),
                pack_version: shard.manifest.version.clone(),
                pack_digest: shard.manifest.semantic_sha256.clone(),
            },
        };
        let selection = active.model_provider_selection();
        let ModelRefMapping::Mapped(owner_ref) = overlay
            .model_canonical_ref(&contributor, &selection, cancellation)
            .ok()?
        else {
            return None;
        };
        if owner_ref != owner.composed_identity().representative
            || owner.qualified_name != import.import.import_path
        {
            return None;
        }
        let selected = overlay.members_named_in_family(symbol_id, target.member(), "go");
        if selected.disposition != SemanticModelOverlayDisposition::Unique {
            return None;
        }
        let [member] = selected.records.as_slice() else {
            return None;
        };
        if member.owner_id.as_deref() != Some(symbol_id)
            || member.provenance.completeness
                != brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelCompleteness::Complete
        {
            return None;
        }
        let Some(ModelOwnerAnswer::Declared(declarations)) = overlay
            .model_member_declarations(&owner_ref, &selection, cancellation)
            .ok()?
        else {
            return None;
        };
        if !declarations
            .members
            .iter()
            .any(|entry| entry.member == member.composed_identity().representative)
        {
            return None;
        }
        let application = overlay.callable_for_selected_application(
            SemanticModelCallableKey::new(
                "go",
                target.owner_fqn(),
                target.member(),
                false,
                target.arity(),
            ),
            &SemanticModelCallApplication::positional(target.arity()),
            Some((&member.provenance.pack_digest, &member.provenance.record_id)),
        );
        if application.disposition != SemanticModelCallableDisposition::Unique
            || application
                .unique()
                .as_ref()
                .is_none_or(|selected| selected.id != member.id)
            || cancellation.is_cancelled()
        {
            return None;
        }
        let reference = ModelSymbolRef {
            symbol_id: member.id.clone(),
            provider: ModelProvider::from(&member.provenance),
        };
        match overlay
            .model_canonical_ref(&reference, &selection, cancellation)
            .ok()?
        {
            ModelRefMapping::Mapped(reference) => Some(reference),
            _ => None,
        }
    }

    pub(crate) fn selected_model_import_at_qualifier(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        qualifier: brokk_bifrost_core::analyzer::model::Range,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        BoundedResolution<Option<GoSelectedModelImportAuthority>>,
    > {
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        let path = brokk_bifrost_core::path_utils::rel_path_string(query.file);
        let prepared = match self.file_context(&path, &cancellation) {
            Ok(GoPointContextRead::Ready(prepared)) => prepared,
            Ok(GoPointContextRead::Missing) => {
                return Ok(BoundedResolution::Complete {
                    value: None,
                    work: Default::default(),
                });
            }
            Ok(GoPointContextRead::Cancelled) => {
                return Ok(BoundedResolution::Cancelled {
                    work: Default::default(),
                });
            }
            Err(error) => return Err(error),
        };
        let context = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_context_for_file(&self.base_profile, &path)?;
        if cancellation.is_cancelled() || self.opening_cancellation.is_cancelled() {
            return Ok(BoundedResolution::Cancelled {
                work: Default::default(),
            });
        }
        let Some(context) =
            context.filter(|context| context.context_id == prepared.context.demand.context_id)
        else {
            return Ok(BoundedResolution::Complete {
                value: None,
                work: Default::default(),
            });
        };
        let locator = SelectedSemanticLocator::for_reference_range(
            "go",
            &path,
            qualifier.start_byte,
            qualifier.end_byte,
        );
        let mut metrics = SelectedResolutionContextMetrics;
        let answer = (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .resolve_native_reference_units_bounded_for_go_request(
                prepared.context.clone(),
                None,
                &locator,
                query.budget,
                &cancellation,
                &mut metrics,
                self.forward_candidate_artifacts.entry(path).or_default(),
                &mut self.point_metrics,
            )?;
        let answer = self.join_store_session(answer);
        Ok(answer.map(|value| {
            let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(answer)) = value else {
                return None;
            };
            if answer.answer.binding().completion() != &ResolutionCompletion::Complete {
                return None;
            }
            let [binder] = answer.answer.binding().targets() else {
                return None;
            };
            let mount = brokk_bifrost_resolution::resolution::local_identity::SelectedResolutionMountOrdinal::new(binder.ordinal()?);
            let import = prepared.context.demand.modeled_imports.get(&(mount, *binder))?.clone();
            if !matches!(import.provenance, GoExternalPackageProvenance::SemanticModel { .. }) {
                return None;
            }
            Some(GoSelectedModelImportAuthority { context, mount, binder: *binder, import })
        }))
    }

    pub(crate) fn import_diagnostic_view(
        &self,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<
        brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoImportDiagnosticView,
    >>{
        let path = brokk_bifrost_core::path_utils::rel_path_string(file);
        let Some(selected) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_context_for_file(&self.base_profile, &path)?
        else {
            #[cfg(test)]
            super::cancel_at("diagnostic_context");
            if cancellation.is_cancelled() || self.opening_cancellation.is_cancelled() {
                return Err(
                    brokk_bifrost_analysis::analyzer::store::StoreError::cancelled(
                        "Go import diagnostic cancelled",
                    ),
                );
            }
            return Ok(None);
        };
        (&*self.operation as &dyn GoSelectedOperation<'_>).go_import_diagnostic_view(
            selected.context_id,
            &path,
            cancellation,
        )
    }

    pub(crate) fn resolve_local_declaration(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        BoundedResolution<SelectedLocalDeclarationOutcome>,
    > {
        (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .resolve_local_declaration_bounded(locator, budget, cancellation)
    }

    pub(crate) fn resolve_source_declaration_candidate(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        BoundedResolution<SelectedSourceDeclarationCandidateOutcome>,
    > {
        (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .resolve_source_declaration_candidate_bounded(locator, budget, cancellation)
    }

    /// Validate a source-field candidate against the complete native binding.
    /// This stays below Go definition/application inference and its guards.
    pub(crate) fn validate_source_field_candidate(
        &mut self,
        candidate: (SemanticId, &CodeUnit),
        locator: &SelectedSemanticLocator,
        budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        BoundedResolution<SelectedResolutionOperationOutcome<Option<()>>>,
    > {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::{
            SelectedNativeDefinition, SelectedNativeDefinitions,
        };
        let file = candidate.1.source();
        let path = brokk_bifrost_core::path_utils::rel_path_string(file);
        debug_assert_eq!(locator.relative_path(), path);
        let prepared = match self.file_context(&path, cancellation) {
            Ok(GoPointContextRead::Ready(prepared)) => prepared,
            Ok(GoPointContextRead::Missing) => {
                return Ok(BoundedResolution::Unavailable {
                    reason: "selected Go binding context is unavailable",
                    work: Default::default(),
                });
            }
            Ok(GoPointContextRead::Cancelled) => {
                return Ok(BoundedResolution::Cancelled {
                    work: Default::default(),
                });
            }
            Err(error) => return Err(error),
        };
        let result = (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .resolve_native_reference_units_bounded_for_go_request(
                prepared.context,
                None,
                locator,
                budget,
                cancellation,
                &mut SelectedResolutionContextMetrics,
                self.forward_candidate_artifacts.entry(path).or_default(),
                &mut self.point_metrics,
            )?;
        let result = self.join_store_session(result);
        let (located, work) = match result {
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Native(value),
                work,
            } => (value, work),
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Unavailable(reason),
                work,
            } => {
                return Ok(BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Unavailable(reason),
                    work,
                });
            }
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Stale(reason),
                work,
            } => {
                return Ok(BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Stale(reason),
                    work,
                });
            }
            BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Cancelled(completion),
                work,
            } => {
                return Ok(BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Cancelled(completion),
                    work,
                });
            }
            BoundedResolution::Exceeded { limit, work } => {
                return Ok(BoundedResolution::Exceeded { limit, work });
            }
            BoundedResolution::Unavailable { reason, work } => {
                return Ok(BoundedResolution::Unavailable { reason, work });
            }
            BoundedResolution::Cancelled { work } => {
                return Ok(BoundedResolution::Cancelled { work });
            }
        };
        let absent = || BoundedResolution::Complete {
            value: SelectedResolutionOperationOutcome::Native(None),
            work,
        };
        let SelectedResolutionLocated::Found(answer) = located else {
            return Ok(absent());
        };
        let rows = match answer.definitions {
            SelectedNativeDefinitions::Ready(rows) => rows,
            SelectedNativeDefinitions::Unavailable => {
                return Ok(BoundedResolution::Unavailable {
                    reason: "selected Go variable projection is unavailable",
                    work,
                });
            }
            SelectedNativeDefinitions::Cancelled => {
                return Ok(BoundedResolution::Cancelled { work });
            }
        };
        if answer.answer.binding().completion() != &ResolutionCompletion::Complete {
            return Ok(absent());
        }
        let [binder] = answer.answer.binding().targets() else {
            return Ok(absent());
        };
        if *binder != candidate.0 {
            return Ok(absent());
        }
        let selected = match rows.as_slice() {
            [(identity, SelectedNativeDefinition::Unit(unit))]
                if identity == binder
                    && unit == candidate.1
                    && unit.is_field()
                    && unit.source() == file =>
            {
                Some(())
            }
            _ => None,
        };
        Ok(BoundedResolution::Complete {
            value: SelectedResolutionOperationOutcome::Native(selected),
            work,
        })
    }

    #[cfg(test)]
    pub(crate) fn reverse_operation_for_test(
        &mut self,
        target: &CodeUnit,
    ) -> (&mut dyn GoSelectedOperation<'a>, i64, [u8; 32]) {
        let path = brokk_bifrost_core::path_utils::rel_path_string(target.source());
        let (context, profile) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_contexts_for_file(&self.base_profile, &path)
            .unwrap()
            .pop()
            .expect("target context");
        (
            &mut *self.operation as &mut dyn GoSelectedOperation<'a>,
            context.context_id,
            profile,
        )
    }

    #[cfg(test)]
    pub(crate) fn reverse_cancellation_for_test(
        &mut self,
        target: &brokk_bifrost_core::analyzer::model::CodeUnit,
        caller: &CancellationToken,
    ) -> (bool, bool, bool) {
        use brokk_bifrost_resolution::operation::go::{
            GoReverseCandidateOutcome, GoReverseConfirmationMemoHandle,
        };
        let path = brokk_bifrost_core::path_utils::rel_path_string(target.source());
        let (context, profile) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_contexts_for_file(&self.base_profile, &path)
            .unwrap()
            .pop()
            .expect("target context");
        let GoReverseCandidateOutcome::Ready(candidates) = (&*self.operation
            as &dyn GoSelectedOperation<'_>)
            .go_reverse_candidate_sites(target, context.context_id, true, &profile, caller)
            .unwrap()
        else {
            panic!("control candidates")
        };
        let rename_context = candidates.rename_context();
        self.opening_cancellation.cancel();
        let candidate_cancelled = matches!(
            (&*self.operation as &dyn GoSelectedOperation<'_>).go_reverse_candidate_sites(
                target,
                context.context_id,
                true,
                &profile,
                caller
            ),
            Ok(GoReverseCandidateOutcome::Cancelled)
        );
        let rename_cancelled = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_rename_conflict(&rename_context, target, &[], &[], "Changed", caller)
            .is_err_and(|error| error.is_cancelled());
        let confirmed = (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .confirm_go_reverse_candidates_with_memo_callback(
                context.context_id,
                candidates,
                caller,
                &mut SelectedResolutionContextMetrics,
                &mut GoReverseConfirmationMemoHandle::default(),
                &mut |_, _, _| panic!("cancelled confirmation must not visit candidates"),
            );
        let confirmation_cancelled = matches!(
            confirmed,
            Ok(SelectedResolutionOperationOutcome::Cancelled(_))
        );
        (
            candidate_cancelled,
            rename_cancelled,
            confirmation_cancelled,
        )
    }

    #[cfg(test)]
    pub(crate) fn reverse_candidates_for_test(
        &self,
        target: &brokk_bifrost_core::analyzer::model::CodeUnit,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_store::analyzer::store::Result<
        brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidateOutcome,
    >{
        let path = brokk_bifrost_core::path_utils::rel_path_string(target.source());
        let (context, profile) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_contexts_for_file(&self.base_profile, &path)?
            .pop()
            .expect("target context");
        (&*self.operation as &dyn GoSelectedOperation<'_>).go_reverse_candidate_sites(
            target,
            context.context_id,
            true,
            &profile,
            cancellation,
        )
    }

    #[cfg(test)]
    pub(crate) fn method_family_for_test(
        &self,
        target: &brokk_bifrost_core::analyzer::model::CodeUnit,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_store::analyzer::store::Result<
        brokk_bifrost_store::analyzer::store::resolution_operation::go_method_family::GoMethodFamily,
    >{
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidateOutcome;
        let path = brokk_bifrost_core::path_utils::rel_path_string(target.source());
        let (context, profile) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_contexts_for_file(&self.base_profile, &path)?
            .pop()
            .expect("target belongs to a context");
        match (&*self.operation as &dyn GoSelectedOperation<'_>).go_reverse_candidate_sites(
            target,
            context.context_id,
            true,
            &profile,
            cancellation,
        )? {
            GoReverseCandidateOutcome::Ready(candidates) => Ok(candidates.family),
            GoReverseCandidateOutcome::TargetUncovered(reason)
            | GoReverseCandidateOutcome::Unavailable(reason) => Err(
                brokk_bifrost_store::analyzer::store::StoreError::new(reason),
            ),
            GoReverseCandidateOutcome::Cancelled => Err(
                brokk_bifrost_store::analyzer::store::StoreError::new("family query cancelled"),
            ),
        }
    }

    #[cfg(test)]
    pub(crate) fn forward_candidate_cache_hits_for_test(&self) -> usize {
        self.forward_candidate_artifacts
            .values()
            .map(ForwardCandidateArtifactCache::cache_hit_count)
            .sum()
    }

    pub(crate) fn begin_receiver_query(
        &mut self,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    ) {
        if let Some(cache) = self
            .forward_candidate_artifacts
            .get_mut(&brokk_bifrost_core::path_utils::rel_path_string(file))
        {
            cache.reset_owner_expansions();
        }
    }
    /// Open a request that may also read saved unit summaries.
    #[doc(hidden)]
    pub fn open(
        go: &'a GoAnalyzer,
        overlay: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoNativePointRequestOpen<'a>> {
        let base_profile = match Self::selected_base_profile(go, cancellation) {
            Ok(profile) => profile,
            Err(refused) => return Ok(refused),
        };
        let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(go);
        if !go.summary_context_ready(go.inner.analyzer_store(), epoch, cancellation)? {
            if cancellation.is_cancelled() {
                return Ok(GoNativePointRequestOpen::Cancelled);
            }
            return Ok(GoNativePointRequestOpen::Unavailable {
                kind: "resolution_not_prepared",
                message: "Go summaries have not been prepared for the selected view".into(),
            });
        }
        Self::open_operation(go, overlay, cancellation, base_profile, |input| {
            input.with_go_summaries_ready()
        })
    }

    /// Open a request for forward answers. These read published interiors and
    /// no unit summary, so the operation claims no summary readiness and
    /// refuses a reverse read.
    pub(crate) fn open_forward(
        go: &'a GoAnalyzer,
        overlay: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoNativePointRequestOpen<'a>> {
        match Self::selected_base_profile(go, cancellation) {
            Ok(base_profile) => {
                Self::open_operation(go, overlay, cancellation, base_profile, |input| input)
            }
            Err(refused) => Ok(refused),
        }
    }

    /// Publish the interiors that [`Self::open_forward`] reads, and no unit
    /// summary. A reverse query still needs the full preparation: the context
    /// identity below never equals the one a [`GoAnalyzer`] reports, so this
    /// work cannot stand in for it.
    #[doc(hidden)]
    pub fn ensure_forward(
        go: &GoAnalyzer,
        build: &CancellationToken,
        wait: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
    > {
        use brokk_bifrost_analysis::analyzer::resolution_backfill::{
            ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
            ensure_standalone_resolution,
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            LengthDelimitedDigest, SelectedBlobKey, StableDigest,
        };
        use brokk_bifrost_analysis::analyzer::store::{
            AnalyzerStore, BlobKey, PreparedResolutionRows, Result, WorkspaceSnapshots,
        };

        /// A Go view whose only preparation is its interiors.
        struct GoForwardResolutionProvider(GoAnalyzer);
        impl ResolutionBackfillProvider for GoForwardResolutionProvider {
            fn indexed_files(&self) -> Vec<ProjectFile> {
                ResolutionBackfillProvider::indexed_files(&self.0)
            }
            fn selected_blob_key(&self, file: &ProjectFile) -> SelectedBlobKey {
                ResolutionBackfillProvider::selected_blob_key(&self.0, file)
            }
            fn selected_snapshots(&self) -> Arc<WorkspaceSnapshots> {
                ResolutionBackfillProvider::selected_snapshots(&self.0)
            }
            fn store(&self) -> &Arc<AnalyzerStore> {
                ResolutionBackfillProvider::store(&self.0)
            }
            fn can_write(&self) -> bool {
                ResolutionBackfillProvider::can_write(&self.0)
            }
            fn resolution_epoch(&self) -> &'static str {
                ResolutionBackfillProvider::resolution_epoch(&self.0)
            }
            fn warm_view_identity(
                &self,
            ) -> Option<(
                std::sync::Weak<dyn std::any::Any + Send + Sync>,
                StableDigest,
            )> {
                ResolutionBackfillProvider::warm_view_identity(&self.0)
            }
            fn resolution_context_identity(&self) -> Option<StableDigest> {
                Some(LengthDelimitedDigest::new(b"go-forward-interiors:v1").finish())
            }
            fn resolution_context_warm_cacheable(&self) -> bool {
                true
            }
            fn resolution_epoch_rotated(&self) {
                ResolutionBackfillProvider::resolution_epoch_rotated(&self.0)
            }
            fn resolution_context_ready(
                &self,
                _store: &Arc<AnalyzerStore>,
                _epoch: &str,
                cancellation: &CancellationToken,
            ) -> Result<bool> {
                Ok(!cancellation.is_cancelled())
            }
            fn ensure_resolution_context(
                &self,
                _store: &Arc<AnalyzerStore>,
                cancel: &CancellationToken,
            ) -> Result<ResolutionContextEnsureOutcome> {
                Ok(if cancel.is_cancelled() {
                    ResolutionContextEnsureOutcome::Cancelled
                } else {
                    ResolutionContextEnsureOutcome::Ready
                })
            }
            fn possible_projections(&self, file: &ProjectFile) -> &'static [&'static str] {
                ResolutionBackfillProvider::possible_projections(&self.0, file)
            }
            fn prepare_resolution(
                &self,
                file: &ProjectFile,
                key: &BlobKey,
                max_source_bytes: usize,
                cancellation: &CancellationToken,
            ) -> Result<Option<PreparedResolutionRows>> {
                ResolutionBackfillProvider::prepare_resolution(
                    &self.0,
                    file,
                    key,
                    max_source_bytes,
                    cancellation,
                )
            }
        }

        ensure_standalone_resolution(
            Language::Go,
            Arc::new(GoForwardResolutionProvider(go.clone())),
            build,
            wait,
        )
    }

    fn selected_base_profile(
        go: &GoAnalyzer,
        cancellation: &CancellationToken,
    ) -> Result<[u8; 32], GoNativePointRequestOpen<'a>> {
        if cancellation.is_cancelled() {
            return Err(GoNativePointRequestOpen::Cancelled);
        }
        if !go.inner.workspace_declaration_identities_authoritative() {
            return Err(GoNativePointRequestOpen::Unavailable {
                kind: "native_identity_authority_unavailable",
                message: "selected native declaration identities are not authoritative".into(),
            });
        }
        go.native_context_base_profile()
            .ok_or_else(|| GoNativePointRequestOpen::Unavailable {
                kind: "native_context_unavailable",
                message: "selected Go package/import base profile is unavailable".into(),
            })
    }

    fn open_operation(
        go: &'a GoAnalyzer,
        overlay: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        cancellation: &CancellationToken,
        base_profile: [u8; 32],
        prepare_input: impl for<'selection> FnOnce(
            brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationInput<'a, 'selection>,
        ) -> brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationInput<'a, 'selection>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoNativePointRequestOpen<'a>> {
        Ok(NativePointOpen::from(brokk_bifrost_analysis::analyzer::native_points::open_native_point_operation_with_input(&go.inner, cancellation, |input| prepare_input(input).with_model_authority(overlay.clone().map(|overlay| overlay as Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedModelAuthority + Send + Sync>)))?).map(|operation| Box::new(Self {
            go,
            opening_cancellation: cancellation.clone(),
            operation,
            #[cfg(any(test, feature = "test-support"))]
            oracle_operation_for_test: None,
            base_profile,
            overlay,
            files: HashMap::default(),
            file_context_reads: HashMap::default(),
            forward_candidate_artifacts: HashMap::default(),
            point_metrics: ResolutionBatchMetrics::default(),
            record_work: std::env::var_os("BIFROST_TRIAL_NATIVE_GO_POINT_WORK").is_some(),
            phase_nanos: GoPointPhaseNanos::default(),
        })))
    }

    /// [`Self::open_forward`] for one file.
    pub(crate) fn open_forward_for_file(
        go: &'a GoAnalyzer,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        overlay: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoNativePointRequestOpen<'a>> {
        Self::bind_to_file(
            Self::open_forward(go, overlay, cancellation)?,
            file,
            cancellation,
        )
    }

    fn bind_to_file(
        opened: GoNativePointRequestOpen<'a>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoNativePointRequestOpen<'a>> {
        if let GoNativePointRequestOpen::Ready(request) = &opened {
            let path = brokk_bifrost_core::path_utils::rel_path_string(file);
            if (&*request.operation as &dyn GoSelectedOperation<'_>)
                .go_context_for_file(&request.base_profile, &path)?
                .is_none()
            {
                #[cfg(test)]
                super::cancel_at("bind_context");
                if cancellation.is_cancelled() || request.opening_cancellation.is_cancelled() {
                    return Ok(GoNativePointRequestOpen::Cancelled);
                }
                return Ok(GoNativePointRequestOpen::Unavailable {
                    kind: "native_context_unavailable",
                    message: format!("selected Go context has no workspace source {path}"),
                });
            }
        }
        Ok(opened)
    }

    /// A file-scoped request binds authority before any answer or fast path.
    #[doc(hidden)]
    pub fn open_for_file(
        go: &'a GoAnalyzer,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        overlay: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoNativePointRequestOpen<'a>> {
        Self::bind_to_file(Self::open(go, overlay, cancellation)?, file, cancellation)
    }

    /// The selected operation and Go context the unit-summary differential test
    /// uses as the incumbent readers' oracle.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn oracle_for_test(&mut self, path: &str) -> (&mut ConcretePointOperationForTest<'a>, i64) {
        if self.oracle_operation_for_test.is_none() {
            let operation = self.concrete_operation_for_test();
            operation.initialize_go_base_profile(&self.base_profile);
            self.oracle_operation_for_test = Some(operation);
        }
        let operation = self.oracle_operation_for_test.as_mut().unwrap();
        let context = operation
            .go_context_for_file(&self.base_profile, path)
            .expect("select oracle context")
            .expect("oracle source belongs to a context");
        (operation, context.context_id)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn resolve_assignment_value_bounded(
        &mut self,
        path: &str,
        locator: &SelectedSemanticLocator,
        budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<
            BoundedResolution<
                SelectedResolutionOperationOutcome<
                    SelectedResolutionLocated<SelectedNativeAssignmentValue>,
                >,
            >,
        >,
    > {
        if cancellation.is_cancelled() {
            return Ok(Some(BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            }));
        }
        let file_context = match self.file_context(path, cancellation) {
            Ok(GoPointContextRead::Ready(context)) => context,
            Ok(GoPointContextRead::Missing) => return Ok(None),
            Ok(GoPointContextRead::Cancelled) => {
                return Ok(Some(BoundedResolution::Cancelled {
                    work: ReceiverAnalysisWork::default(),
                }));
            }
            Err(error) => return Err(error),
        };
        self.operation
            .resolve_go_assignment_value_bounded(
                file_context.context,
                locator,
                budget,
                cancellation,
            )
            .map(Some)
    }

    fn file_context(
        &mut self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoPointContextRead> {
        let started = self.record_work.then(Instant::now);
        let effective = self.opening_cancellation.combined_with(cancellation);
        let result = self.prepare_file_context(path, &effective);
        if matches!(result, Ok(GoPointContextRead::Cancelled)) {
            self.go.inner.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
            );
        }
        if let Some(started) = started {
            self.phase_nanos.file_context += started.elapsed().as_nanos();
        }
        result
    }

    fn point_receiver_slot_type_overlay(
        &self,
        path: &str,
        file_context: &GoPointFileContext,
        query: BoundedReceiverQuery<'_>,
        tree: &tree_sitter::Tree,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<SelectedReceiverSlotOverride>> {
        let Some(anchor) = go_point_receiver_anchor(query.site, tree, query.source) else {
            return Ok(None);
        };
        let Some(slot) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_point_receiver_slot(
                file_context.context.demand.context_id,
                path,
                query.site.focus_start_byte,
                query.site.focus_end_byte,
                cancellation,
            )?
        else {
            return Ok(None);
        };
        let (
            package_id,
            source_role,
            selected_anchor,
            mut chain_bindings,
            mut chain_slots,
            binding_reference,
        ) = if let Some(binding) = anchor.binding.as_ref() {
            let Some((package_id, source_role, binding_anchor)) =
                (&*self.operation as &dyn GoSelectedOperation<'_>).go_point_binding_type_anchor(
                    file_context.context.demand.context_id,
                    path,
                    binding.declaration_start_byte,
                    binding.declaration_end_byte,
                    &binding.member_name,
                    cancellation,
                )?
            else {
                return Ok(None);
            };
            let binding_reference = Some((
                binding.reference_start_byte,
                binding.reference_end_byte,
                binding_anchor.definition,
            ));
            if let Some(followup_member_name) = binding.followup_member_name.as_ref() {
                let GoReceiverAnchorMember::Known {
                    member,
                    reference_bindings,
                    typed_slots,
                    ..
                } = (&*self.operation as &dyn GoSelectedOperation<'_>)
                    .resolve_go_receiver_anchor_member(
                        file_context.context.demand.context_id,
                        package_id,
                        &source_role,
                        &binding_anchor,
                        cancellation,
                    )?
                else {
                    return Ok(None);
                };
                (
                    package_id,
                    source_role,
                    GoReceiverTypeAnchor::field_type(member, followup_member_name.clone()),
                    reference_bindings.into_vec(),
                    typed_slots.into_vec(),
                    binding_reference,
                )
            } else {
                (
                    package_id,
                    source_role,
                    binding_anchor,
                    Vec::new(),
                    Vec::new(),
                    binding_reference,
                )
            }
        } else if let Some(owner_type_name) = anchor.owner_type_name.as_deref() {
            let (type_start_byte, type_end_byte) = anchor
                .owner_type_reference
                .expect("a spelled Go owner type has its source range");
            let Some((package_id, source_role, selected_anchor)) = (&*self.operation
                as &dyn GoSelectedOperation<'_>)
                .go_point_spelled_receiver_type_anchor(
                    file_context.context.demand.context_id,
                    path,
                    anchor.kind,
                    owner_type_name,
                    type_start_byte,
                    type_end_byte,
                    &anchor.name,
                    &anchor.member_name,
                    cancellation,
                )?
            else {
                return Ok(None);
            };
            (
                package_id,
                source_role,
                selected_anchor,
                Vec::new(),
                Vec::new(),
                None,
            )
        } else {
            let (call_start, call_end) = anchor
                .owner_call_reference
                .expect("a Go receiver anchor has a type name or call-result anchor");
            let Some(call_reference) = (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_point_call_reference_at(path, call_start, call_end, cancellation)?
            else {
                return Ok(None);
            };
            let Some((package_id, source_role, call_anchor)) = (&*self.operation
                as &dyn GoSelectedOperation<'_>)
                .go_point_callable_result_anchor(
                    file_context.context.demand.context_id,
                    path,
                    call_reference,
                    cancellation,
                )?
            else {
                return Ok(None);
            };
            let Some(call_types) = (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_receiver_anchor_types(
                    file_context.context.demand.context_id,
                    package_id,
                    &source_role,
                    &call_anchor,
                    cancellation,
                )?
            else {
                return Ok(None);
            };
            let Some(owner_type_name) = (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_point_type_name(call_types.receiver_type.identity(), cancellation)?
            else {
                return Ok(None);
            };
            let Some(result_slot) = (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_point_callable_result_slot(path, call_reference, 0, cancellation)?
            else {
                return Ok(None);
            };
            let mut chain_bindings = call_types.reference_bindings.into_vec();
            chain_bindings.push(GoReceiverReferenceBinding {
                reference: call_reference,
                definition: call_anchor.definition,
            });
            let mut chain_slots = call_types.typed_slots.into_vec();
            chain_slots.push((
                result_slot,
                brokk_bifrost_resolution::resolution::model::ResolutionSlotValue::runtime(
                    call_types.receiver_type,
                    false,
                ),
            ));
            let Some((member_package_id, member_source_role, selected_anchor)) =
                (&*self.operation as &dyn GoSelectedOperation<'_>).go_point_receiver_type_anchor(
                    file_context.context.demand.context_id,
                    path,
                    anchor.kind,
                    &owner_type_name,
                    &anchor.name,
                    &anchor.member_name,
                    cancellation,
                )?
            else {
                return Ok(None);
            };
            assert_eq!(package_id, member_package_id);
            assert_eq!(source_role, member_source_role);
            (
                package_id,
                source_role,
                selected_anchor,
                chain_bindings,
                chain_slots,
                None,
            )
        };
        let GoReceiverAnchorMember::Known {
            receiver_type,
            member,
            member_result_type,
            reference_bindings,
            typed_slots,
        } = (&*self.operation as &dyn GoSelectedOperation<'_>).resolve_go_receiver_anchor_member(
            file_context.context.demand.context_id,
            package_id,
            &source_role,
            &selected_anchor,
            cancellation,
        )?
        else {
            return Ok(None);
        };
        let Some(query_reference) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_point_reference_at(
                path,
                query.site.focus_start_byte,
                query.site.focus_end_byte,
                cancellation,
            )?
        else {
            return Ok(None);
        };
        let query_result_slot = if let Some(result_type) = member_result_type {
            (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_point_callable_result_slot(path, query_reference, 0, cancellation)?
                .map(|slot| (slot, result_type))
        } else {
            None
        };
        let Some(anchor_reference) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_point_reference_at(
                path,
                anchor.reference_start_byte,
                anchor.reference_end_byte,
                cancellation,
            )?
        else {
            return Ok(None);
        };
        if let Some((start_byte, end_byte, definition)) = binding_reference {
            let Some(reference) = (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_point_reference_at(path, start_byte, end_byte, cancellation)?
            else {
                return Ok(None);
            };
            chain_bindings.push(GoReceiverReferenceBinding {
                reference,
                definition,
            });
        }
        chain_bindings.extend(reference_bindings.into_vec());
        let mut bindings = chain_bindings;
        bindings.push(GoReceiverReferenceBinding {
            reference: anchor_reference,
            definition: selected_anchor.definition,
        });
        bindings.sort_unstable();
        let mut canonical = Vec::with_capacity(bindings.len());
        for binding in bindings {
            if let Some((prior_reference, prior_definition)) = canonical.last()
                && *prior_reference == binding.reference
            {
                if *prior_definition != binding.definition {
                    return Ok(None);
                }
                continue;
            }
            canonical.push((binding.reference, binding.definition));
        }
        chain_slots.extend(typed_slots.into_vec());
        chain_slots.sort_unstable();
        chain_slots.dedup();
        // All three paths previously seeded Complete at initial installation
        // and late reapplication, after the keyed builder proved the chain.
        let mut supporting_slots = chain_slots
            .into_iter()
            .map(|(slot, value)| SelectedSlotEvidence {
                slot,
                value,
                completion: ResolutionCompletion::Complete,
            })
            .collect::<Vec<_>>();
        if let Some((slot, ty)) = query_result_slot {
            supporting_slots.push(SelectedSlotEvidence {
                slot,
                value: ResolutionSlotValue::runtime(ty, false),
                completion: ResolutionCompletion::Complete,
            });
        }
        let overlay = SelectedReceiverSlotOverride {
            receiver: SelectedSlotEvidence {
                slot,
                value: ResolutionSlotValue::runtime(receiver_type, true),
                completion: ResolutionCompletion::Complete,
            },
            supporting_slots: supporting_slots.into_boxed_slice(),
            language: ReceiverOverrideLanguage::Go(GoReceiverOverrideSidecar {
                reference_bindings: canonical.into_boxed_slice(),
                query_binding: (query_reference, member),
                query_result_slot,
            }),
        };
        Ok(Some(overlay))
    }

    fn discard_file_context_memo_state(&mut self) {
        self.files.clear();
        self.file_context_reads.clear();
        self.forward_candidate_artifacts.clear();
        (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .discard_go_request_derived_state();
    }

    #[cfg(test)]
    pub(crate) fn assert_file_context_conformance_for_test(&self, path: &str) {
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, assert_memo_owner_conformance_for_test,
        };
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            self.go.inner.project().root(),
            path,
        );
        assert_memo_owner_conformance_for_test(
            QueryMemoOwner::GoFileContext,
            &self.go.inner,
            || match Self::open_for_file(
                self.go,
                &file,
                self.overlay.clone(),
                &CancellationToken::new(),
            )
            .unwrap()
            {
                GoNativePointRequestOpen::Ready(request) => request,
                _ => panic!("conformance context request must open"),
            },
            |request| {
                request
                    .prepare_file_context(path, &CancellationToken::new())
                    .unwrap()
                    .is_some()
            },
            |request| {
                if request.files.is_empty() {
                    assert!(request.file_context_reads.is_empty());
                    assert!(request.forward_candidate_artifacts.is_empty());
                    assert!(request.operation.go_request_derived_state_empty_for_test());
                    false
                } else {
                    assert_eq!(request.files.len(), request.file_context_reads.len());
                    true
                }
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn snapshot_hits_for_test(&self) -> usize {
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            self.go.inner.store_context.store.as_ref(),
        )
        .cache_budget
        .go_prepared_context_hits_for_test()
    }

    #[cfg(test)]
    pub(crate) fn assert_demand_deadline_at_preparation_boundary_for_test(&self, path: &str) {
        let selected = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_context_for_file(&self.base_profile, path)
            .unwrap()
            .unwrap();
        self.operation
            .assert_go_demand_deadline_at_preparation_boundary_for_test(selected.context_id, path)
            .unwrap();
    }

    #[cfg(test)]
    pub(crate) fn assert_rejected_context_fill_rolls_back_for_test(&mut self, path: &str) {
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, capture_mutable_memo_reads,
        };
        let analyzer = &self.go.inner;
        let (context, receipt) = capture_mutable_memo_reads(
            QueryMemoOwner::GoFileContext,
            analyzer,
            self,
            None,
            Self::discard_file_context_memo_state,
            |request| {
                let context = request
                    .prepare_file_context(path, &CancellationToken::new())
                    .unwrap();
                // Model an operational budget stop, not its annotation alone.
                analyzer.mark_execution_dependent();
                analyzer.record_budget_dependences(1);
                context
            },
        );
        assert!(context.is_some());
        assert!(receipt.is_none());
        assert!(self.files.is_empty());
        assert!(self.file_context_reads.is_empty());
        assert!(self.forward_candidate_artifacts.is_empty());
        assert!(self.operation.go_request_derived_state_empty_for_test());
        assert!(
            self.prepare_file_context(path, &CancellationToken::new())
                .unwrap()
                .is_some()
        );
    }

    fn prepare_file_context(
        &mut self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoPointContextRead> {
        if cancellation.is_cancelled() {
            return Ok(GoPointContextRead::Cancelled);
        }
        if let Some(context) = self.files.get(path) {
            let reads = self
                .file_context_reads
                .get(path)
                .expect("an admitted Go file context has a completion receipt");
            reads.replay(&self.go.inner);
            return Ok(if cancellation.is_cancelled() {
                GoPointContextRead::Cancelled
            } else {
                GoPointContextRead::Ready(context.clone())
            });
        }
        let (result, reads) =
            brokk_bifrost_analysis::analyzer::usages::common::capture_mutable_memo_reads(
                brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner::GoFileContext,
                &self.go.inner,
                self,
                None,
                Self::discard_file_context_memo_state,
                |request| {
                    let result = request.prepare_file_context_uncached(path, cancellation);
                    let result = match result {
                        Ok(_) if cancellation.is_cancelled() => Ok(GoPointContextRead::Cancelled),
                        Err(error) if error.is_cancelled() => Ok(GoPointContextRead::Cancelled),
                        other => other,
                    };
                    if matches!(result, Ok(GoPointContextRead::Cancelled)) {
                        request.go.inner.record_query_incomplete(
                            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                        );
                        result
                    } else {
                        brokk_bifrost_analysis::analyzer::usages::common::memo_store_result(
                            &request.go.inner,
                            result,
                        )
                    }
                },
            );
        if cancellation.is_cancelled() && result.is_ok() {
            Self::discard_file_context_memo_state(self);
            return Ok(GoPointContextRead::Cancelled);
        }
        if matches!(result, Ok(GoPointContextRead::Ready(_)))
            && let Some(reads) = reads
        {
            self.file_context_reads.insert(path.to_owned(), reads);
        }
        result
    }

    fn prepare_file_context_uncached(
        &mut self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<GoPointContextRead> {
        if cancellation.is_cancelled() {
            return Ok(GoPointContextRead::Cancelled);
        }
        let Some(selected) = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_context_for_file(&self.base_profile, path)?
        else {
            return Ok(if cancellation.is_cancelled() {
                GoPointContextRead::Cancelled
            } else {
                GoPointContextRead::Missing
            });
        };
        let context = match (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_file_import_context(selected.context_id, path, cancellation)?
        {
            GoPreparedImportContextOutcome::Ready(context) => context,
            GoPreparedImportContextOutcome::Cancelled => return Ok(GoPointContextRead::Cancelled),
            GoPreparedImportContextOutcome::Unavailable => return Ok(GoPointContextRead::Missing),
        };
        let selected_imports = match (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_selected_external_imports(selected.context_id, path, cancellation)
        {
            Ok(imports) => imports,
            Err(error) if error.is_cancelled() => return Ok(GoPointContextRead::Cancelled),
            Err(error) => return Err(error),
        };
        if cancellation.is_cancelled() {
            return Ok(GoPointContextRead::Cancelled);
        }
        let context = GoPointFileContext {
            context: *context,
            selected_imports,
        };
        self.files.insert(path.to_owned(), context.clone());
        Ok(GoPointContextRead::Ready(context))
    }

    #[cfg(test)]
    pub(crate) fn prepared_file_contexts_for_test(&self) -> usize {
        self.file_context_reads.len()
    }

    fn revalidate_answer<T>(
        &mut self,
        analyzer: &dyn IAnalyzer,
        answer: BoundedResolution<T>,
        cancellation: &CancellationToken,
        unavailable: impl FnOnce(&'static str, String) -> T,
    ) -> BoundedResolution<T> {
        let BoundedResolution::Complete { value, work } = answer else {
            return answer;
        };
        let result = (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .finish_native(value, &ResolutionCompletion::Complete, cancellation)
            .map(native_operation_outcome);
        let result = retained_native_point_result(analyzer, result);
        match result {
            NativePointOpen::Ready(value) => BoundedResolution::Complete { value, work },
            NativePointOpen::Unavailable { kind, message } => BoundedResolution::Complete {
                value: unavailable(kind, message),
                work,
            },
            NativePointOpen::Cancelled => BoundedResolution::Cancelled { work },
        }
    }

    pub(crate) fn go_static_type_member(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        receiver: brokk_bifrost_resolution::resolution::ResolutionTypeRef,
        member_name: &str,
        receiver_addressable: bool,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<BoundedResolution<Option<brokk_bifrost_analysis::analyzer::store::resolution_operation::go_receiver_anchor::GoStaticTypeMember>>>{
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        let session = ResolutionSession::bounded(query.budget, Some(&cancellation));
        let path = brokk_bifrost_core::path_utils::rel_path_string(query.file);
        let context = match self.file_context(&path, &cancellation) {
            Ok(GoPointContextRead::Ready(context)) => context,
            Ok(GoPointContextRead::Missing) => return Ok(session.finish(None)),
            Ok(GoPointContextRead::Cancelled) => {
                return Ok(BoundedResolution::Cancelled {
                    work: ReceiverAnalysisWork::default(),
                });
            }
            Err(error) => return Err(error),
        };
        let lookup =
            (&*self.operation as &dyn GoSelectedOperation<'_>).go_static_member_lookup(member_name);
        Ok(
            match (&mut *self.operation as &mut dyn GoSelectedOperation<'_>).go_static_type_member(
                context.context,
                &path,
                receiver,
                lookup,
                receiver_addressable,
                &cancellation,
                &session,
            )? {
                BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Native(value),
                    work,
                } => BoundedResolution::Complete {
                    value: Some(value),
                    work,
                },
                BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Cancelled(_),
                    work,
                }
                | BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
                BoundedResolution::Complete { work, .. } => {
                    BoundedResolution::Complete { value: None, work }
                }
                BoundedResolution::Exceeded { limit, work } => {
                    BoundedResolution::Exceeded { limit, work }
                }
                BoundedResolution::Unavailable { reason, work } => {
                    BoundedResolution::Unavailable { reason, work }
                }
            },
        )
    }

    /// Project one selected method before the operation's identity table is dropped.
    pub(crate) fn project_allocation_method(
        &self,
        definition: SemanticId,
        budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> BoundedResolution<Option<brokk_bifrost_core::analyzer::model::CodeUnit>> {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::{
            SelectedNativeDefinition, SelectedNativeDefinitions,
        };
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let projected = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .selected_hierarchy_definition_units(&[definition], cancellation, &session);
        let unit = match projected {
            Ok(SelectedNativeDefinitions::Ready(definitions)) => match definitions.as_slice() {
                [(_, SelectedNativeDefinition::Unit(unit))] => Some(unit.clone()),
                _ => None,
            },
            // `finish` below observes cancellation and keeps the first stop, so
            // a budget stop followed by cancellation stays Exceeded.
            Ok(SelectedNativeDefinitions::Cancelled | SelectedNativeDefinitions::Unavailable) => {
                None
            }
            Err(error) => {
                record_native_point_failure(self.go, error);
                None
            }
        };
        session.finish(unit)
    }

    pub(crate) fn resolve_type(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome> {
        self.resolve_type_with_evidence(query, |_| {})
    }

    pub(crate) fn resolve_type_with_evidence(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        evidence: impl FnMut(&brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNativeReferenceTypes),
    ) -> BoundedResolution<TypeLookupOutcome> {
        let answer = self.resolve_type_inner(query, None, None, evidence);
        self.revalidate_answer(
            query.analyzer,
            answer,
            &query.cancellation.cloned().unwrap_or_default(),
            |kind, message| unavailable_type(query.site, kind, message),
        )
    }

    pub(crate) fn composite_literal_nominal_owner(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<Option<GoAggregateOwner>> {
        let mut selected_owner = None;
        let mut selected_type_object = false;
        let answer = self.resolve_type_with_evidence(query, |evidence| {
            if let SelectedNativeTypes::Ready {
                nominal,
                external_owners,
                ..
            } = &evidence.value_types
            {
                selected_type_object = evidence.query_result_slot.is_none();
                selected_owner = if selected_type_object {
                    selected_nominal_type_object_owner(evidence, nominal, external_owners)
                } else {
                    selected_nominal_leaf_owner(evidence, nominal, external_owners)
                };
            }
        });
        match answer {
            BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
                value: (value.status == TypeLookupStatus::Resolved
                    || (selected_type_object && value.status == TypeLookupStatus::NoType))
                    .then_some(selected_owner)
                    .flatten(),
                work,
            },
            BoundedResolution::Exceeded { limit, work } => {
                BoundedResolution::Exceeded { limit, work }
            }
            BoundedResolution::Unavailable { reason, work } => {
                BoundedResolution::Unavailable { reason, work }
            }
            BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        }
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn selected_callable_result_type_identities(
        &self,
        member: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelSymbolRef,
        cancellation: &CancellationToken,
    ) -> Option<(
        Vec<Option<brokk_bifrost_resolution::resolution::CanonicalTypeIdentity>>,
        usize,
    )> {
        match (&*self.operation as &dyn GoSelectedOperation<'_>)
            .go_selected_callable_result_types(member, cancellation)
        {
            Ok(answer) => answer,
            Err(error) => {
                record_native_point_failure(self.go, error);
                None
            }
        }
    }

    /// Resolve the static type of an explicitly typed binding identifier.
    /// Syntax establishes eligibility only; native resolution owns all names.
    pub(crate) fn explicit_binding_type(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        binding: brokk_bifrost_core::analyzer::model::Range,
        source_read: fn(
            &mut GoNativePointRequest<'_>,
            &brokk_bifrost_core::analyzer::model::CodeUnit,
            &brokk_bifrost_core::analyzer::model::ProjectFile,
            &str,
        ) -> Option<super::type_identity_proof::GoSelectedApplicationSource>,
    ) -> BoundedResolution<super::type_identity_proof::GoExplicitBindingDeclaredType> {
        use super::type_identity_proof::GoExplicitBindingDeclaredType;
        let empty = || GoExplicitBindingDeclaredType {
            canonical: None,
            nominal: None,
            application_source: None,
        };
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        let unknown = || BoundedResolution::Complete {
            value: empty(),
            work: Default::default(),
        };
        if cancellation.is_cancelled() {
            return BoundedResolution::Cancelled {
                work: Default::default(),
            };
        }
        let Some(tree) = query.tree else {
            return unknown();
        };
        let canonical_source_complete = !tree.root_node().has_error();
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        let syntax_session = ResolutionSession::bounded(query.budget, Some(&cancellation));
        let eligible = super::type_identity_proof::explicit_binding_type_nodes(
            tree.root_node(),
            binding,
            || syntax_session.scope_step(),
        )
        .is_some_and(|(name, _)| {
            let declaration = name.parent().expect("a written type has a declaration");
            declaration.kind() != "parameter_declaration"
                || !super::type_identity_proof::parameter_has_generic_callable_context(
                    declaration,
                    &mut || syntax_session.scope_step(),
                )
        });
        let syntax_work = match syntax_session.finish(eligible) {
            BoundedResolution::Complete { value: true, work } => work,
            BoundedResolution::Complete { value: false, work } => {
                return BoundedResolution::Complete {
                    value: empty(),
                    work,
                };
            }
            BoundedResolution::Exceeded { limit, work } => {
                return BoundedResolution::Exceeded { limit, work };
            }
            BoundedResolution::Unavailable { reason, work } => {
                return BoundedResolution::Unavailable { reason, work };
            }
            BoundedResolution::Cancelled { work } => return BoundedResolution::Cancelled { work },
        };
        let query = BoundedReceiverQuery {
            budget: query.budget.remaining_after(&syntax_work),
            ..query
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::{
            SelectedNativeDefinition, SelectedNativeDefinitions,
        };
        let locator = SelectedSemanticLocator::for_declaration_range(
            "go",
            brokk_bifrost_core::path_utils::rel_path_string(query.file),
            binding.start_byte,
            binding.end_byte,
        );
        let lookup = match (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .declaration_at_range_bounded(
                &locator,
                query.budget,
                &cancellation,
                |operation, definitions, cancellation, session| {
                    operation.selected_hierarchy_definition_units(
                        definitions,
                        cancellation,
                        session,
                    )
                },
                SelectedNativeDefinitions::Cancelled,
            ) {
            Ok(Some(lookup)) => lookup,
            Ok(None) => {
                return BoundedResolution::Complete {
                    value: empty(),
                    work: syntax_work,
                };
            }
            Err(error) => {
                record_native_point_failure(query.analyzer, error);
                return BoundedResolution::Complete {
                    value: empty(),
                    work: syntax_work,
                };
            }
        };
        let (identity, work) = match lookup {
            BoundedResolution::Complete {
                value:
                    SelectedResolutionOperationOutcome::Native(SelectedNativeDefinitions::Ready(
                        definitions,
                    )),
                work,
            } => {
                let [(identity, definition)] = definitions.as_slice() else {
                    return BoundedResolution::Complete {
                        value: empty(),
                        work: syntax_work.saturating_add(work),
                    };
                };
                // The declaration route selected this exact name range. Global
                // variables have parser units; locals have lexical metadata.
                let exact = match definition {
                    SelectedNativeDefinition::Lexical(lexical) => {
                        lexical.source_file.as_ref() == Some(query.file)
                            && lexical.name_range.start_byte == binding.start_byte
                            && lexical.name_range.end_byte == binding.end_byte
                    }
                    SelectedNativeDefinition::Unit(unit) => {
                        let ranges = self.go.ranges_limited(unit, 2);
                        ranges.complete
                            && super::type_identity_proof::selected_unit_binding_is_exact(
                                unit,
                                query.file,
                                query.source,
                                binding,
                                &ranges.rows,
                            )
                    }
                    SelectedNativeDefinition::Intrinsic { .. }
                    | SelectedNativeDefinition::ExternalOwner { .. } => false,
                };
                if !exact {
                    return BoundedResolution::Complete {
                        value: empty(),
                        work: syntax_work.saturating_add(work),
                    };
                }
                (*identity, work)
            }
            BoundedResolution::Exceeded { limit, work } => {
                return BoundedResolution::Exceeded {
                    limit,
                    work: syntax_work.saturating_add(work),
                };
            }
            BoundedResolution::Unavailable { reason, work } => {
                return BoundedResolution::Unavailable {
                    reason,
                    work: syntax_work.saturating_add(work),
                };
            }
            BoundedResolution::Cancelled { work } => {
                return BoundedResolution::Cancelled {
                    work: syntax_work.saturating_add(work),
                };
            }
            BoundedResolution::Complete { work, .. } => {
                return BoundedResolution::Complete {
                    value: empty(),
                    work: syntax_work.saturating_add(work),
                };
            }
        };
        let mut evidence = None;
        let nominal_unit = std::cell::RefCell::new(None);
        let mut application_source = None;
        let remaining = BoundedReceiverQuery {
            budget: query.budget.remaining_after(&work),
            ..query
        };
        let work = syntax_work.saturating_add(work);
        let answer = self.resolve_declared_type_with_evidence_before_finish(
            remaining,
            identity,
            |answer| {
                if let SelectedNativeTypes::Ready {
                    nominal,
                    intrinsic,
                    external_owners,
                    ..
                } = &answer.value_types
                {
                    *nominal_unit.borrow_mut() =
                        selected_nominal_leaf_owner(answer, nominal, external_owners).and_then(
                            |owner| match owner {
                                GoAggregateOwner::Source(unit) => Some(unit),
                                GoAggregateOwner::ExternalModel(_) => None,
                            },
                        );
                    evidence = answer
                        .query_result_slot
                        .and_then(|slot| {
                            answer
                                .answer
                                .projected_type_shapes()
                                .iter()
                                .find(|shape| shape.output_slot() == slot)
                        })
                        .map(|shape| {
                            (
                                shape.clone(),
                                go_nominal_type_digests(nominal),
                                intrinsic.clone(),
                                external_owners.clone(),
                            )
                        });
                }
            },
            |request| {
                if let Some(unit) = nominal_unit.borrow().as_ref() {
                    application_source = source_read(request, unit, query.file, query.source);
                }
            },
        );
        let nominal_unit = nominal_unit.into_inner();
        let selected = evidence.and_then(|(shape, nominal, intrinsic, external_owners)| {
            self.canonical_declared_type_shape(&shape, &nominal, &intrinsic, &external_owners)
        });
        match answer {
            BoundedResolution::Complete { value, work: type_work } => BoundedResolution::Complete {
                value: if value.status == brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Resolved {
                    GoExplicitBindingDeclaredType { canonical: canonical_source_complete.then_some(selected).flatten(), nominal: nominal_unit, application_source }
                } else { empty() },
                work: work.saturating_add(type_work),
            },
            BoundedResolution::Exceeded { limit, work: type_work } => BoundedResolution::Exceeded { limit, work: work.saturating_add(type_work) },
            BoundedResolution::Unavailable { reason, work: type_work } => BoundedResolution::Unavailable { reason, work: work.saturating_add(type_work) },
            BoundedResolution::Cancelled { work: type_work } => BoundedResolution::Cancelled { work: work.saturating_add(type_work) },
        }
    }

    fn canonical_declared_type_shape(
        &self,
        shape: &brokk_bifrost_resolution::resolution::FactProjectedTypeShape,
        nominal: &[(SemanticId, [u8; 32])],
        intrinsic: &[brokk_bifrost_resolution::resolution::FactIntrinsicTypeDescriptor],
        external_owners: &[(
            SemanticId,
            brokk_bifrost_resolution::resolution::ExternalOwnerIdentity,
        )],
    ) -> Option<brokk_bifrost_resolution::resolution::CanonicalTypeIdentity> {
        use brokk_bifrost_resolution::resolution::canonical_projected_type_identity;
        let names = (&*self.operation as &dyn GoSelectedOperation<'_>)
            .inventory()
            .shared_names();
        canonical_projected_type_identity(shape, |identity| {
            if let Some((_, digest)) = nominal.iter().find(|(owner, _)| *owner == identity) {
                return Some(*digest);
            }
            let name = identity.shared_name_id()?;
            let digest = names.digest_for_id(name)?;
            if external_owners.iter().any(|(owner, _)| *owner == identity) {
                return Some(digest);
            }
            let universe = intrinsic
                .iter()
                .find(|descriptor| descriptor.identity() == identity)
                .and_then(|descriptor| {
                    brokk_bifrost_resolution::resolution::universe::lookup(
                        Language::Go,
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                        descriptor.spelling(),
                    )
                })?;
            (brokk_bifrost_resolution::resolution::universe::identity_digest(universe) == digest)
                .then_some(digest)
        })
    }

    pub(crate) fn call_result_type_identity(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        call: brokk_bifrost_core::analyzer::model::Range,
        ordinal: u32,
    ) -> BoundedResolution<Option<brokk_bifrost_resolution::resolution::CanonicalTypeIdentity>>
    {
        let unknown = || BoundedResolution::Complete {
            value: None,
            work: Default::default(),
        };
        let Some(tree) = query.tree else {
            return unknown();
        };
        if tree.root_node().has_error() {
            return unknown();
        }
        let Some(node) =
            smallest_named_node_covering(tree.root_node(), call.start_byte, call.end_byte)
        else {
            return unknown();
        };
        if node.kind() != "call_expression"
            || node.start_byte() != call.start_byte
            || node.end_byte() != call.end_byte
        {
            return unknown();
        }
        let Some(function) = node.child_by_field_name("function") else {
            return unknown();
        };
        let name = if function.kind() == "selector_expression" {
            function.child_by_field_name("field")
        } else {
            Some(function)
        };
        let Some(name) = name else { return unknown() };
        let mut callee_site = query.site.clone();
        callee_site.focus_start_byte = name.start_byte();
        callee_site.focus_end_byte = name.end_byte();
        callee_site.range.start_byte = name.start_byte();
        callee_site.range.end_byte = name.end_byte();
        callee_site.range.start_line = name.start_position().row + 1;
        callee_site.range.end_line = name.end_position().row + 1;
        callee_site.text = query
            .source
            .get(name.start_byte()..name.end_byte())
            .unwrap_or_default()
            .into();
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        let path = brokk_bifrost_core::path_utils::rel_path_string(query.file);
        let selected =
            (|| -> brokk_bifrost_analysis::analyzer::store::Result<Option<SemanticId>> {
                let Some(reference) = (&*self.operation as &dyn GoSelectedOperation<'_>)
                    .go_point_reference_at(
                        &path,
                        name.start_byte(),
                        name.end_byte(),
                        &cancellation,
                    )?
                else {
                    return Ok(None);
                };
                (&*self.operation as &dyn GoSelectedOperation<'_>).go_point_callable_result_slot(
                    &path,
                    reference,
                    ordinal,
                    &cancellation,
                )
            })();
        let slot = match selected {
            Ok(Some(slot)) => slot,
            Ok(None) => return unknown(),
            Err(error) if error.is_cancelled() => {
                self.go.inner.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                );
                return BoundedResolution::Cancelled {
                    work: Default::default(),
                };
            }
            Err(error) => {
                record_native_point_failure(query.analyzer, error);
                return unknown();
            }
        };
        let mut evidence = None;
        let answer = self.resolve_type_inner(
            BoundedReceiverQuery {
                site: &callee_site,
                ..query
            },
            None,
            Some(slot),
            |answer| {
                if let SelectedNativeTypes::Ready {
                    nominal,
                    intrinsic,
                    external_owners,
                    ..
                } = &answer.value_types
                {
                    evidence = answer
                        .query_result_slot
                        .and_then(|slot| {
                            answer
                                .answer
                                .projected_type_shapes()
                                .iter()
                                .find(|shape| shape.output_slot() == slot)
                        })
                        .map(|shape| {
                            (
                                shape.clone(),
                                go_nominal_type_digests(nominal),
                                intrinsic.clone(),
                                external_owners.clone(),
                            )
                        });
                }
            },
        );
        let answer =
            self.revalidate_answer(query.analyzer, answer, &cancellation, |kind, message| {
                unavailable_type(&callee_site, kind, message)
            });
        let canonical = evidence.and_then(|(shape, nominal, intrinsic, external)| {
            self.canonical_declared_type_shape(&shape, &nominal, &intrinsic, &external)
        });
        answer.map(|outcome| {
            (outcome.status == TypeLookupStatus::Resolved)
                .then_some(canonical)
                .flatten()
        })
    }

    pub(crate) fn resolve_declared_type_with_evidence(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        definition: SemanticId,
        evidence: impl FnMut(&brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNativeReferenceTypes),
    ) -> BoundedResolution<TypeLookupOutcome> {
        self.resolve_declared_type_with_evidence_before_finish(query, definition, evidence, |_| {})
    }

    fn resolve_declared_type_with_evidence_before_finish(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        definition: SemanticId,
        evidence: impl FnMut(&brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNativeReferenceTypes),
        before_finish: impl FnOnce(&mut Self),
    ) -> BoundedResolution<TypeLookupOutcome> {
        let answer = self.resolve_type_inner(query, Some(definition), None, evidence);
        if matches!(answer, BoundedResolution::Complete { .. }) {
            before_finish(self);
        }
        self.revalidate_answer(
            query.analyzer,
            answer,
            &query.cancellation.cloned().unwrap_or_default(),
            |kind, message| unavailable_type(query.site, kind, message),
        )
    }

    fn resolve_type_inner(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        definition: Option<SemanticId>,
        expression_override: Option<SemanticId>,
        mut evidence: impl FnMut(&brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNativeReferenceTypes),
    ) -> BoundedResolution<TypeLookupOutcome> {
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        if cancellation.is_cancelled() {
            return BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            };
        }
        let path = brokk_bifrost_core::path_utils::rel_path_string(query.file);
        let file_context = match self.file_context(&path, &cancellation) {
            Ok(GoPointContextRead::Ready(context)) => context,
            Ok(GoPointContextRead::Cancelled) => {
                return BoundedResolution::Cancelled {
                    work: ReceiverAnalysisWork::default(),
                };
            }
            Ok(GoPointContextRead::Missing) => {
                return BoundedResolution::Complete {
                    value: unavailable_type(
                        query.site,
                        "native_context_unavailable",
                        "selected native import context is unavailable".into(),
                    ),
                    work: ReceiverAnalysisWork::default(),
                };
            }
            Err(error) => {
                let (kind, message) = record_native_point_failure(query.analyzer, error);
                return BoundedResolution::Complete {
                    value: unavailable_type(query.site, kind, message),
                    work: ReceiverAnalysisWork::default(),
                };
            }
        };
        if !self
            .go
            .inner
            .source_matches_selected_native_content(query.file, query.source)
        {
            return BoundedResolution::Complete {
                value: unavailable_type(
                    query.site,
                    "native_source_mismatch",
                    "supplied native reference text differs from the admitted selected source"
                        .into(),
                ),
                work: ReceiverAnalysisWork::default(),
            };
        }
        let parsed_tree = query
            .tree
            .is_none()
            .then(|| crate::analyzer::usages::get_definition::go::parse_go_tree(query.source))
            .flatten();
        // A whole expression asks for its produced value, rather than its
        // anchor binding. Go's AST fields select the anchor; persisted call
        // obligations or construction transfers select its exact value slot.
        let selected_expression = query.tree.or(parsed_tree.as_ref()).and_then(|tree| {
            let selected = smallest_named_node_covering(
                tree.root_node(),
                query.site.focus_start_byte,
                query.site.focus_end_byte,
            )?;
            (selected.start_byte() == query.site.focus_start_byte
                && selected.end_byte() == query.site.focus_end_byte)
                .then_some(selected)
        });
        let expression_anchor =
            selected_expression.and_then(go_point_expression_value_anchor_reference);
        // Computed call arguments already have an exact persisted input slot.
        // Use that slot, not the callee's return type or an operand's type.
        let argument_anchor = selected_expression
            .filter(|node| {
                expression_anchor.is_none()
                    && node.named_child_count() > 0
                    && !matches!(node.kind(), "selector_expression" | "qualified_type")
            })
            .and_then(go_point_argument_value_anchor);
        let expression_value = if let Some((start, end)) = expression_anchor {
            match (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_point_expression_value_slot_at(&path, start, end, &cancellation)
            {
                Ok(slot) => slot,
                Err(error) if error.is_cancelled() => {
                    self.go.inner.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                    );
                    return BoundedResolution::Cancelled {
                        work: ReceiverAnalysisWork::default(),
                    };
                }
                Err(error) => {
                    let (kind, message) = record_native_point_failure(query.analyzer, error);
                    return BoundedResolution::Complete {
                        value: unavailable_type(query.site, kind, message),
                        work: ReceiverAnalysisWork::default(),
                    };
                }
            }
        } else {
            None
        }
        .or(expression_override);
        let mut selected_site = query.site.clone();
        if let Some((start, end)) = argument_anchor
            .map(|(start, end, _)| (start, end))
            .or_else(|| expression_anchor.filter(|_| expression_value.is_some()))
        {
            selected_site.focus_start_byte = start;
            selected_site.focus_end_byte = end;
        }
        let selected_query = BoundedReceiverQuery {
            site: &selected_site,
            ..query
        };
        let receiver_overlay = if let Some(tree) = query.tree.or(parsed_tree.as_ref()) {
            match self.point_receiver_slot_type_overlay(
                &path,
                &file_context,
                selected_query,
                tree,
                &cancellation,
            ) {
                Ok(overlay) => overlay,
                Err(error) if error.is_cancelled() => {
                    self.go.inner.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                    );
                    return BoundedResolution::Cancelled {
                        work: ReceiverAnalysisWork::default(),
                    };
                }
                Err(error) => {
                    let (kind, message) = record_native_point_failure(query.analyzer, error);
                    return BoundedResolution::Complete {
                        value: unavailable_type(query.site, kind, message),
                        work: ReceiverAnalysisWork::default(),
                    };
                }
            }
        } else {
            None
        };
        let generic_callee = query.tree.or(parsed_tree.as_ref()).is_some_and(|tree| {
            go_generic_instantiation_callee_reference_at(
                tree,
                selected_site.focus_start_byte,
                selected_site.focus_end_byte,
            )
        });
        let artifacts = self
            .forward_candidate_artifacts
            .entry(path.clone())
            .or_default();
        let locator = if generic_callee {
            SelectedSemanticLocator::for_reference_range_in_namespace(
                "go",
                path,
                selected_site.focus_start_byte,
                selected_site.focus_end_byte,
                ResolutionNamespace::TypeOrValue,
            )
        } else {
            SelectedSemanticLocator::for_reference_range(
                "go",
                path,
                selected_site.focus_start_byte,
                selected_site.focus_end_byte,
            )
        };
        let locator = if let Some((_, _, ordinal)) = argument_anchor {
            locator.with_call_argument_ordinal(ordinal)
        } else {
            locator
        };
        let mut metrics = SelectedResolutionContextMetrics;
        let native_sql_before = self
            .record_work
            .then(brokk_bifrost_core::cache_db::sql_profile::totals_with_rows)
            .flatten();
        let native_started = self.record_work.then(Instant::now);
        let native = (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .resolve_native_reference_types_bounded_for_go_request(
                file_context.context,
                expression_value,
                receiver_overlay,
                &locator,
                definition,
                query.budget,
                &cancellation,
                &mut metrics,
                artifacts,
                &mut self.point_metrics,
            );
        if let Some(started) = native_started {
            self.phase_nanos.native_resolution += started.elapsed().as_nanos();
            if let (Some(before), Some(after)) = (
                native_sql_before,
                brokk_bifrost_core::cache_db::sql_profile::totals_with_rows(),
            ) {
                self.phase_nanos.native_sql += after.2 - before.2;
            }
        }
        match native {
            Ok(BoundedResolution::Complete { value, work }) => {
                match native_operation_outcome(value) {
                    NativePointOpen::Ready(SelectedResolutionLocated::Found(answer)) => {
                        #[cfg(test)]
                        let mut answer = answer;
                        #[cfg(test)]
                        TEST_TYPE_BINDING_STOP.with(|stop| {
                            if let Some(reason) = stop.get() {
                                TEST_TYPE_BINDING_OBSERVATIONS
                                    .with(|count| count.set(count.get() + 1));
                                answer.answer.combine_binding_completion(
                                    &ResolutionCompletion::incomplete([reason]),
                                );
                            }
                        });
                        evidence(&answer);
                        match answer.value_types {
                        brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeTypes::Cancelled => {
                            brokk_bifrost_analysis::analyzer::native_points::join_selected_binding_stop(
                                query.analyzer, answer.answer.binding().completion(), &[],
                            );
                            BoundedResolution::Cancelled { work }
                        }
                        // A whole expression's type anchor retains TypeReference
                        // metadata, but its explicit value slot is the result.
                        // Only bare type positions have no value type. The type
                        // child of a composite literal selects the expression.
                        _ if answer.query_result_slot.is_none()
                            && answer.answer.site_metadata().is_some_and(|metadata| {
                            metadata.site_kind()
                                == brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::TypeReference
                        }) => {
                            BoundedResolution::Complete {
                                value: if query.tree.or(parsed_tree.as_ref()).is_some_and(|tree| {
                                    let Some(selected) = smallest_named_node_covering(
                                        tree.root_node(),
                                        query.site.focus_start_byte,
                                        query.site.focus_end_byte,
                                    ) else {
                                        return false;
                                    };
                                    selected.parent().is_some_and(|parent| {
                                        parent.kind() == "composite_literal"
                                            && parent.child_by_field_name("type") == Some(selected)
                                    })
                                }) {
                                    adapt_type_answer(query.analyzer, query.site, brokk_bifrost_core::analyzer::model::Language::Go, answer)
                                } else {
                                    brokk_bifrost_analysis::analyzer::native_points::join_selected_binding_stop(
                                        query.analyzer, answer.answer.binding().completion(), &[],
                                    );
                                    go_type_name_site_outcome(query.site)
                                },
                                work,
                            }
                        }
                        _ => BoundedResolution::Complete {
                            value: adapt_type_answer(query.analyzer, query.site, brokk_bifrost_core::analyzer::model::Language::Go, answer),
                            work,
                        },
                    }
                    }
                    NativePointOpen::Ready(SelectedResolutionLocated::Missing(_)) => {
                        let value =
                            go_interface_method_owner_type(query, self.go).unwrap_or_else(|| {
                                let type_parameter_declaration =
                                    query.tree.or(parsed_tree.as_ref()).is_some_and(|tree| {
                                        let Some(selected) = smallest_named_node_covering(
                                            tree.root_node(),
                                            query.site.focus_start_byte,
                                            query.site.focus_end_byte,
                                        ) else {
                                            return false;
                                        };
                                        selected.parent().is_some_and(|parent| {
                                            parent.kind() == "type_parameter_declaration" && {
                                                let mut cursor = parent.walk();
                                                parent
                                                    .children_by_field_name("name", &mut cursor)
                                                    .any(|name| name == selected)
                                            }
                                        })
                                    });
                                if type_parameter_declaration {
                                    go_type_name_site_outcome(query.site)
                                } else {
                                    incomplete_go_type(
                                        query.site,
                                        "native_missing",
                                        "selected native Go type answer is absent".into(),
                                    )
                                }
                            });
                        BoundedResolution::Complete { value, work }
                    }
                    NativePointOpen::Unavailable { kind, message } => BoundedResolution::Complete {
                        value: unavailable_type(query.site, kind, message),
                        work,
                    },
                    NativePointOpen::Cancelled => BoundedResolution::Cancelled { work },
                }
            }
            Ok(BoundedResolution::Exceeded { limit, work }) => {
                BoundedResolution::Exceeded { limit, work }
            }
            Ok(BoundedResolution::Unavailable { reason, work }) => {
                BoundedResolution::Unavailable { reason, work }
            }
            Ok(BoundedResolution::Cancelled { work }) => BoundedResolution::Cancelled { work },
            Err(error) => {
                let (kind, message) = record_native_point_failure(query.analyzer, error);
                BoundedResolution::Complete {
                    value: unavailable_type(query.site, kind, message),
                    work: ReceiverAnalysisWork::default(),
                }
            }
        }
    }

    fn resolve_definition_native(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> (
        BoundedResolution<(DefinitionLookupOutcome, Option<GoNativeDefinitionEvidence>)>,
        Vec<GoSelectedExternalImport>,
    ) {
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        if cancellation.is_cancelled() {
            return (
                BoundedResolution::Cancelled {
                    work: ReceiverAnalysisWork::default(),
                },
                Vec::new(),
            );
        }
        let path = brokk_bifrost_core::path_utils::rel_path_string(query.file);
        let file_context = match self.file_context(&path, &cancellation) {
            Ok(GoPointContextRead::Ready(context)) => context,
            Ok(GoPointContextRead::Cancelled) => {
                return (
                    BoundedResolution::Cancelled {
                        work: ReceiverAnalysisWork::default(),
                    },
                    Vec::new(),
                );
            }
            Ok(GoPointContextRead::Missing) => {
                return (
                    BoundedResolution::Complete {
                        value: (
                            unavailable_definition(
                                query.site,
                                "native_context_unavailable",
                                "selected native import context is unavailable".into(),
                            ),
                            None,
                        ),
                        work: ReceiverAnalysisWork::default(),
                    },
                    Vec::new(),
                );
            }
            Err(error) => {
                let (kind, message) = record_native_point_failure(query.analyzer, error);
                return (
                    BoundedResolution::Complete {
                        value: (unavailable_definition(query.site, kind, message), None),
                        work: ReceiverAnalysisWork::default(),
                    },
                    Vec::new(),
                );
            }
        };
        if !self
            .go
            .inner
            .source_matches_selected_native_content(query.file, query.source)
        {
            return (
                BoundedResolution::Complete {
                    value: (
                        unavailable_definition(
                            query.site,
                            "native_source_mismatch",
                            "supplied native reference text differs from the admitted selected source"
                                .into(),
                        ),
                        None,
                    ),
                    work: ReceiverAnalysisWork::default(),
                },
                Vec::new(),
            );
        }
        let parsed_tree = query
            .tree
            .is_none()
            .then(|| crate::analyzer::usages::get_definition::go::parse_go_tree(query.source))
            .flatten();
        let receiver_overlay = if let Some(tree) = query.tree.or(parsed_tree.as_ref()) {
            match self.point_receiver_slot_type_overlay(
                &path,
                &file_context,
                query,
                tree,
                &cancellation,
            ) {
                Ok(overlay) => overlay,
                Err(error) if error.is_cancelled() => {
                    self.go.inner.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                    );
                    return (
                        BoundedResolution::Cancelled {
                            work: ReceiverAnalysisWork::default(),
                        },
                        Vec::new(),
                    );
                }
                Err(error) => {
                    let (kind, message) = record_native_point_failure(query.analyzer, error);
                    return (
                        BoundedResolution::Complete {
                            value: (unavailable_definition(query.site, kind, message), None),
                            work: ReceiverAnalysisWork::default(),
                        },
                        Vec::new(),
                    );
                }
            }
        } else {
            None
        };
        let selected_imports = file_context.selected_imports.clone();
        let declaration_locator = SelectedSemanticLocator::for_declaration_range(
            "go",
            &path,
            query.site.focus_start_byte,
            query.site.focus_end_byte,
        );
        let declaration = (&mut *self.operation as &mut dyn GoSelectedOperation<'_>).declaration_at_range_bounded(
            &declaration_locator,
            query.budget,
            &cancellation,
            |ready, definitions, cancellation, session| {
                ready.selected_hierarchy_definition_units(
                    definitions,
                    cancellation,
                    session,
                )
            },
            brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinitions::Cancelled,
        );
        if let Some(result) = declaration.transpose() {
            match go_definition_operation(query.analyzer, query.site, result) {
                GoDefinitionOperation::Native {
                    value: definitions,
                    work,
                } => match definitions {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinitions::Ready(definitions) => {
                        if let Some(outcome) = go_declaration_definition(query.site, definitions) {
                            return (
                                BoundedResolution::Complete {
                                    value: (outcome, None),
                                    work,
                                },
                                selected_imports,
                            );
                        }
                    }
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinitions::Cancelled => {
                        return (BoundedResolution::Cancelled { work }, selected_imports);
                    }
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinitions::Unavailable => {
                        return (
                            BoundedResolution::Complete {
                                value: (
                                    unavailable_definition(
                                        query.site,
                                        "native_definition_projection_unavailable",
                                        "selected declaration has no supported source projection".into(),
                                    ),
                                    None,
                                ),
                                work,
                            },
                            selected_imports,
                        );
                    }
                },
                GoDefinitionOperation::Failed(failure) => {
                    return (*failure, selected_imports);
                }
            }
        }
        let call_selector = query.tree.or(parsed_tree.as_ref()).is_some_and(|tree| {
            go_call_selector_reference_at(
                tree,
                query.site.focus_start_byte,
                query.site.focus_end_byte,
            )
        });
        // A completed preparation may be returned without memo admission.
        // Keep that exact value for namespace projection; the memo is optional.
        let import_namespace_context = query
            .tree
            .or(parsed_tree.as_ref())
            .is_some_and(|tree| {
                brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)
                    .is_some_and(|selector| {
                        selector.focus_segment == 0
                            && matches!(selector.base.kind(), "identifier" | "package_identifier")
                    })
            })
            .then(|| file_context.context.clone());
        let artifacts = self
            .forward_candidate_artifacts
            .entry(path.clone())
            .or_default();
        let locator = if call_selector {
            SelectedSemanticLocator::for_reference_range_preferring_namespace(
                "go",
                &path,
                query.site.focus_start_byte,
                query.site.focus_end_byte,
                // Go call sites share their reference with conversions; the
                // resolver orders its Value and Type lookup routes. Method
                // selectors use Callable references over the same token.
                ResolutionNamespace::TypeOrValue,
                ResolutionNamespace::Callable,
            )
        } else {
            SelectedSemanticLocator::for_reference_range(
                "go",
                &path,
                query.site.focus_start_byte,
                query.site.focus_end_byte,
            )
        };
        let mut metrics = SelectedResolutionContextMetrics;
        let native_sql_before = self
            .record_work
            .then(brokk_bifrost_core::cache_db::sql_profile::totals_with_rows)
            .flatten();
        let native_started = self.record_work.then(Instant::now);
        let mut selected_callable_result_count = None;
        let native = (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .resolve_native_reference_units_bounded_for_go_request_with_reader(
                file_context.context,
                receiver_overlay,
                &locator,
                query.budget,
                &cancellation,
                &mut metrics,
                artifacts,
                &mut self.point_metrics,
                &mut |operation, selected| {
                    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::{SelectedNativeDefinition, SelectedNativeDefinitions};
                    if selected.answer.binding().completion() != &brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete {
                        return Ok(());
                    }
                    if let SelectedNativeDefinitions::Ready(rows) = &selected.definitions
                        && let [(identity, SelectedNativeDefinition::Unit(unit))] = rows.as_slice()
                        && unit.is_function()
                        && let Some((counts, completion)) = operation.selected_callable_signature_result_counts(&[*identity])?
                        && completion == brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete
                    {
                        selected_callable_result_count = counts.into_iter().find_map(|(key, count)| (key == *identity).then_some(count));
                    }
                    Ok(())
                },
            );
        let native = native.map(|judged| self.join_store_session(judged));
        if let Some(started) = native_started {
            self.phase_nanos.native_resolution += started.elapsed().as_nanos();
            if let (Some(before), Some(after)) = (
                native_sql_before,
                brokk_bifrost_core::cache_db::sql_profile::totals_with_rows(),
            ) {
                self.phase_nanos.native_sql += after.2 - before.2;
            }
        }
        let result = match go_definition_operation(query.analyzer, query.site, native) {
            GoDefinitionOperation::Native {
                value: SelectedResolutionLocated::Found(answer),
                mut work,
            } => match answer.definitions {
                brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinitions::Cancelled => {
                    BoundedResolution::Cancelled { work }
                }
                _ => {
                    let import_namespace = if let Some(context) = import_namespace_context {
                        let session = brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(
                            query.budget.remaining_after(&work), Some(&cancellation),
                        );
                        let selected = context.selected_import_namespace(&answer.answer, &session);
                        match session.finish(selected) {
                            BoundedResolution::Complete { value, work: projection_work } => {
                                work = go_add_resolution_work(work, projection_work);
                                value
                            }
                            BoundedResolution::Exceeded { limit, work: projection_work } => {
                                return (BoundedResolution::Exceeded { limit, work: go_add_resolution_work(work, projection_work) }, selected_imports);
                            }
                            BoundedResolution::Unavailable { reason, work: projection_work } => {
                                return (BoundedResolution::Unavailable { reason, work: go_add_resolution_work(work, projection_work) }, selected_imports);
                            }
                            BoundedResolution::Cancelled { work: projection_work } => {
                                return (BoundedResolution::Cancelled { work: go_add_resolution_work(work, projection_work) }, selected_imports);
                            }
                        }
                    } else { None };
                    let source_member_evidence = if answer.model_member_selection.is_none()
                        && let brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinitions::Ready(projected) = &answer.definitions
                    {
                        let mut members = Vec::new();
                        for owner in answer.answer.member_owners() {
                            let Some((_, brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition::Unit(definition))) = projected.iter().find(|(identity, _)| *identity == owner.target()) else {
                                continue;
                            };
                            let cases = owner.go_receiver_preparation_cases();
                            let receiver_preparation = if cases == 0 { None } else {
                                let mut preparation = None;
                                let mut compatible = true;
                                for case in 0..8 {
                                    if cases & (1 << case) == 0 { continue; }
                                    let current = super::go_method_receiver_preparation(
                                        case & 4 != 0, case & 2 != 0, case & 1 != 0,
                                    );
                                    if current.is_none() || preparation.is_some_and(|prior| Some(prior) != current) {
                                        compatible = false;
                                        break;
                                    }
                                    preparation = current;
                                }
                                compatible.then_some(preparation).flatten()
                            };
                            let field_anchor = if owner.kind() == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Field {
                                query.tree.and_then(|tree| {
                                    let field = tree.root_node().descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)?;
                                    let selector = field.parent()?;
                                    (selector.kind() == "selector_expression"
                                        && selector.child_by_field_name("field") == Some(field)
                                        && selector.parent().is_some_and(|call| call.kind() == "call_expression" && call.child_by_field_name("function") == Some(selector)))
                                        .then(|| brokk_bifrost_analysis::analyzer::semantic::lowering::source_anchor(field, 0).ok()).flatten()
                                })
                            } else { None };
                            members.push(brokk_bifrost_analysis::analyzer::usages::get_definition::SourceMemberCallEvidence {
                                definition: definition.clone(),
                                kind: owner.kind(),
                                call_application: if owner.kind() != brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Field
                                    && owner.route_kind() == brokk_bifrost_resolution::resolution::FactMemberRouteKind::Member {
                                    CallApplicationKind::BoundReceiver
                                } else {
                                    CallApplicationKind::Unknown
                                },
                                method_owner_is_interface: owner.go_interface_owner(),
                                receiver_preparation,
                                receiver_owner_relation: if owner.implementation_hop() {
                                    brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::Unknown
                                } else if owner.owner_path().len() == 1
                                    && owner.owner() == owner.receiver()
                                {
                                    brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::Direct
                                } else if owner.owner_path().len() > 1 {
                                    brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::Promoted
                                } else {
                                    brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::Unknown
                                },
                                declared_receiver: None,
                                field_anchor,
                            });
                        }
                        (!members.is_empty()).then(|| members.into_boxed_slice())
                    } else { None };
                    // The selected member route already records whether lookup
                    // started from a runtime value or a type qualifier. Do not
                    // resolve its base again with a second type evaluator.
                    let members = answer
                        .member_contexts
                        .iter()
                        .filter(|member| member.selected)
                        .map(|member| member.route_kind)
                        .collect::<Vec<_>>();
                    use brokk_bifrost_resolution::resolution::FactMemberRouteKind;
                    let operand_role = if members.is_empty() {
                        GoCallOperandRole::Unknown
                    } else if members.iter().all(|route| *route == FactMemberRouteKind::Member) {
                        GoCallOperandRole::Value
                    } else if members.iter().all(|route| *route == FactMemberRouteKind::TypeQualified) {
                        GoCallOperandRole::Type
                    } else {
                        GoCallOperandRole::Ambiguous
                    };
                    let local_receiver_application = (operand_role == GoCallOperandRole::Value)
                        .then_some(CallApplicationKind::BoundReceiver);
                    let native_answer = answer.answer.clone();
                    let model_selection = answer.model_member_selection.clone().filter(|selection| selection.native_target_count == 0 || selection.candidates.iter().any(|candidate| candidate.selected && !candidate.rejected));
                    let outcome = if model_selection.is_some() {
                        #[cfg(test)]
                        let mut answer = answer;
                        #[cfg(test)]
                        TEST_MODEL_BINDING_STOP.with(|stop| {
                            if let Some(reason) = stop.get() {
                                TEST_MODEL_BINDING_OBSERVATIONS.with(|count| count.set(count.get() + 1));
                                answer.answer.combine_binding_completion(&ResolutionCompletion::incomplete([reason]));
                            }
                        });
                        brokk_bifrost_analysis::analyzer::native_points::join_selected_binding_stop(
                            query.analyzer, answer.answer.binding().completion(), &[],
                        );
                        DefinitionLookupOutcome {
                            selection_reason: None,
                            selected_sites: Vec::new(),
                            inventory_evidence: None,
                            incomplete_evidence: None,
        modeled_definitions: Vec::new(), status: DefinitionLookupStatus::Incomplete,
                            reference: Some(query.site.clone()), definitions: match &answer.definitions {
                                brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinitions::Ready(rows) => rows.iter().filter_map(|(_, definition)| match definition {
                                    brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition::Unit(unit) => Some(unit.clone()), _ => None,
                                }).collect(),
                                _ => Vec::new(),
                            }, lexical_definition: None,
                            diagnostics: answer.named_reasons.iter().map(|(kind, message)| DefinitionLookupDiagnostic { kind: (*kind).into(), message: message.clone(), claim: None }).collect(),
                        }
                    } else {
                        #[cfg(test)]
                        let mut answer = answer;
                        #[cfg(test)]
                        TEST_NONMODEL_BINDING_STOP.with(|stop| {
                            if let Some(reason) = stop.get() {
                                TEST_NONMODEL_BINDING_OBSERVATIONS.with(|count| count.set(count.get() + 1));
                                answer.answer.combine_binding_completion(&ResolutionCompletion::incomplete([reason]));
                                answer.definitions = brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinitions::Unavailable;
                            }
                        });
                        adapt_definition_answer(query.analyzer, query.site, brokk_bifrost_core::analyzer::model::Language::Go, answer)
                    };
                    BoundedResolution::Complete {
                        value: (
                            outcome,
                            Some(GoNativeDefinitionEvidence {
                                import_namespace,
                                selected_callable_result_count,
                                source_member_evidence,
                                model_selection,
                                answer: native_answer,
                                receiver_application: local_receiver_application,
                                operand_role,
                            }),
                        ),
                        work,
                    }
                }
            },
            GoDefinitionOperation::Native {
                value: SelectedResolutionLocated::Missing(_),
                work,
            } => BoundedResolution::Complete {
                value: (
                    unavailable_definition(
                        query.site,
                        "native_reference_unavailable",
                        "the selected producer has no reference at this source range".into(),
                    ),
                    None,
                ),
                work,
            },
            GoDefinitionOperation::Failed(failure) => *failure,
        };
        (result, selected_imports)
    }

    /// Use selected native binding for the base, then model owner/member
    /// postings for the selected path. Local shadows and workspace packages
    /// cannot enter this external declaration authority.
    fn overlay_definition_projection(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        tree: &tree_sitter::Tree,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        BoundedResolution<Option<GoOverlayDefinitionProjection>>,
    > {
        let empty = || BoundedResolution::Complete {
            value: None,
            work: ReceiverAnalysisWork::default(),
        };
        let Some(overlay) = self.overlay.clone() else {
            return Ok(empty());
        };
        let path = brokk_bifrost_core::path_utils::rel_path_string(query.file);
        let Some(prepared) = self.files.get(&path).cloned() else {
            return Ok(empty());
        };
        if prepared.context.demand.modeled_imports.is_empty()
            || !self
                .go
                .inner
                .source_matches_selected_native_content(query.file, query.source)
        {
            return Ok(empty());
        }
        let Some(selector) =
            brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)
        else {
            return Ok(empty());
        };
        if selector
            .members
            .iter()
            .take(selector.focus_segment)
            .next()
            .is_none()
            || !matches!(selector.base.kind(), "identifier" | "package_identifier")
        {
            return Ok(empty());
        }
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        let locator = SelectedSemanticLocator::for_reference_range(
            "go",
            path.clone(),
            selector.base.start_byte(),
            selector.base.end_byte(),
        );
        let mut metrics = SelectedResolutionContextMetrics;
        let base = (&mut *self.operation as &mut dyn GoSelectedOperation<'_>)
            .resolve_native_reference_units_bounded_for_go_request(
                prepared.context.clone(),
                None,
                &locator,
                query.budget,
                &cancellation,
                &mut metrics,
                self.forward_candidate_artifacts.entry(path).or_default(),
                &mut self.point_metrics,
            )?;
        let base = self.join_store_session(base);
        let (value, work) = match base {
            BoundedResolution::Complete { value, work } => (value, work),
            BoundedResolution::Exceeded { limit, work } => {
                return Ok(BoundedResolution::Exceeded { limit, work });
            }
            BoundedResolution::Unavailable { reason, work } => {
                return Ok(BoundedResolution::Unavailable { reason, work });
            }
            BoundedResolution::Cancelled { work } => {
                return Ok(BoundedResolution::Cancelled { work });
            }
        };
        let direct_target = (|| {
            let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answer,
            )) = value
            else {
                return None;
            };
            if answer.answer.binding().completion()
                != &brokk_bifrost_resolution::resolution::model::ResolutionCompletion::Complete
            {
                return None;
            }
            let [definition] = answer.answer.binding().targets() else {
                return None;
            };
            let ordinal = brokk_bifrost_resolution::resolution::local_identity::SelectedResolutionMountOrdinal::new(
                definition.ordinal()?,
            );
            let provider = prepared
                .context
                .demand
                .modeled_imports
                .get(&(ordinal, *definition))?;
            let GoExternalPackageProvenance::SemanticModel { pack_digest, .. } =
                &provider.provenance
            else {
                // GoTool binders carry no single pack; the receiver walk's mint selects their model owner.
                return None;
            };
            Some((provider.import_path.clone(), pack_digest.clone()))
        })();
        let Some((import_path, provider_digest)) = direct_target else {
            return Ok(BoundedResolution::Complete { value: None, work });
        };
        let session =
            brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(
                query.budget.remaining_after(&work),
                query.cancellation,
            );
        let packages =
            crate::analyzer::go::package_identity::GoOverlayPackages::new(Some(&overlay));
        let package = packages
            .modeled_package_identity(&import_path)
            .expect("a selected modeled import belongs to the captured overlay");
        assert_eq!(
            package.pack_digest, provider_digest,
            "a selected Go binder keeps its captured package provider"
        );
        let selected = crate::analyzer::go::package_identity::go_visible_member_path(
            &import_path,
            selector
                .members
                .iter()
                .take(selector.focus_segment)
                .map(|node| {
                    node.utf8_text(query.source.as_bytes())
                        .expect("selected Go member is source text")
                }),
            |package, member| {
                packages
                    .visible_member(package, member)
                    .map(|symbol| symbol.qualified_name.clone())
            },
            |name| {
                packages
                    .visible_symbol(name)
                    .filter(|symbol| symbol.qualified_name == name)
                    .map(|symbol| symbol.qualified_name.clone())
            },
            || session.scope_step(),
        )
        .and_then(|selected| {
            let symbol = packages.visible_symbol(&selected.symbol_name)?;
            // Promoted members keep the embedded declaration's provider,
            // which can differ from the importing package's provider.
            Some(GoOverlayDefinitionProjection {
                direct_target: GoOverlayDirectTarget {
                    provider_digest: symbol.provenance.pack_digest.clone(),
                    canonical_symbol: selected.reference_name,
                },
            })
        });
        Ok(match session.finish(selected) {
            BoundedResolution::Complete {
                value,
                work: overlay_work,
            } => BoundedResolution::Complete {
                value,
                work: go_add_resolution_work(work, overlay_work),
            },
            BoundedResolution::Exceeded {
                limit,
                work: overlay_work,
            } => BoundedResolution::Exceeded {
                limit,
                work: go_add_resolution_work(work, overlay_work),
            },
            BoundedResolution::Unavailable {
                reason,
                work: overlay_work,
            } => BoundedResolution::Unavailable {
                reason,
                work: go_add_resolution_work(work, overlay_work),
            },
            BoundedResolution::Cancelled { work: overlay_work } => BoundedResolution::Cancelled {
                work: go_add_resolution_work(work, overlay_work),
            },
        })
    }

    pub(crate) fn resolve_definition_with_evidence(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<GoNativeDefinitionResolution> {
        // The one place this operation combines its explicit token with the
        // ambient query-scope token. Everything below polls the result.
        let effective_cancellation = self.go.effective_query_cancellation(query.cancellation);
        let query = BoundedReceiverQuery {
            cancellation: effective_cancellation.as_ref(),
            ..query
        };
        let result = self.resolve_definition_with_evidence_inner(query);
        self.revalidate_answer(
            query.analyzer,
            result,
            &effective_cancellation.clone().unwrap_or_default(),
            |kind, message| GoNativeDefinitionResolution {
                selected_callable_result_count: None,
                source_member_evidence: None,
                native_resolution: None,
                model_member_selection: None,
                outcome: unavailable_definition(query.site, kind, message),
                call_application: CallApplicationKind::Unknown,
                exact_external_call: None,
                external_callee_identity: None,
            },
        )
    }

    // Classification needs the binder's value role, not the receiver's type.
    // In particular, an unmodeled external type must not erase a local or
    // package-level value declaration's bound-receiver application.
    fn selected_call_operand_role(
        &mut self,
        query: BoundedReceiverQuery<'_>,
        tree: &tree_sitter::Tree,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<BoundedResolution<GoCallOperandRole>> {
        let empty = || BoundedResolution::Complete {
            value: GoCallOperandRole::Unknown,
            work: ReceiverAnalysisWork::default(),
        };
        if !go_call_selector_reference_at(
            tree,
            query.site.focus_start_byte,
            query.site.focus_end_byte,
        ) {
            return Ok(empty());
        }
        let Some(selector) =
            brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)
        else {
            return Ok(empty());
        };
        // A call-expression operand is a runtime value even when its result
        // type is open. This classifies application, not a member target.
        if selector.focus_segment > 1 {
            return Ok(BoundedResolution::Complete {
                value: GoCallOperandRole::Ambiguous,
                work: ReceiverAnalysisWork::default(),
            });
        }
        if selector.base.kind() == "call_expression" {
            return Ok(BoundedResolution::Complete {
                value: GoCallOperandRole::Value,
                work: ReceiverAnalysisWork::default(),
            });
        }
        if selector.base.kind() == "composite_literal" {
            return Ok(BoundedResolution::Complete {
                value: GoCallOperandRole::Value,
                work: ReceiverAnalysisWork::default(),
            });
        }
        if !matches!(selector.base.kind(), "identifier" | "package_identifier") {
            return Ok(empty());
        }
        let base = selector.base;
        let locator = SelectedSemanticLocator::for_reference_range(
            "go",
            brokk_bifrost_core::path_utils::rel_path_string(query.file),
            base.start_byte(),
            base.end_byte(),
        );
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        let lexical_work =
            match self.resolve_local_declaration(&locator, query.budget, &cancellation)? {
                BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Native(Some((_, definition))),
                    work,
                } => {
                    // Type parameters share DeclarationKind::Parameter with
                    // value parameters. Only a value declaration binds a
                    // runtime receiver; T.Method(receiver, ...) stays open.
                    let runtime_value = match definition.kind {
                        brokk_bifrost_analysis::analyzer::DeclarationKind::LocalVariable => true,
                        brokk_bifrost_analysis::analyzer::DeclarationKind::Parameter
                        | brokk_bifrost_analysis::analyzer::DeclarationKind::ReceiverParameter => {
                            tree.root_node()
                                .named_descendant_for_byte_range(
                                    definition.name_range.start_byte,
                                    definition.name_range.end_byte,
                                )
                                .and_then(|name| name.parent())
                                .is_some_and(|declaration| {
                                    matches!(
                                        declaration.kind(),
                                        "parameter_declaration" | "variadic_parameter_declaration"
                                    )
                                })
                        }
                        _ => unreachable!("a selected local binder has a local declaration kind"),
                    };
                    return Ok(BoundedResolution::Complete {
                        value: if runtime_value {
                            GoCallOperandRole::Value
                        } else {
                            GoCallOperandRole::Type
                        },
                        work,
                    });
                }
                BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Cancelled(_),
                    work,
                }
                | BoundedResolution::Cancelled { work } => {
                    return Ok(BoundedResolution::Cancelled { work });
                }
                BoundedResolution::Exceeded { limit, work } => {
                    return Ok(BoundedResolution::Exceeded { limit, work });
                }
                BoundedResolution::Unavailable { reason, work } => {
                    return Ok(BoundedResolution::Unavailable { reason, work });
                }
                BoundedResolution::Complete { work, .. } => work,
            };
        let site = ResolvedReferenceSite {
            path: query.site.path.clone(),
            text: query
                .source
                .get(base.byte_range())
                .expect("selector base has a source range")
                .to_owned(),
            range: brokk_bifrost_core::analyzer::model::Range {
                start_byte: base.start_byte(),
                end_byte: base.end_byte(),
                start_line: base.start_position().row + 1,
                end_line: base.end_position().row + 1,
            },
            focus_start_byte: base.start_byte(),
            focus_end_byte: base.end_byte(),
        };
        let (selected, _) = self.resolve_definition_native(BoundedReceiverQuery {
            site: &site,
            tree: Some(tree),
            budget: query.budget.remaining_after(&lexical_work),
            ..query
        });
        Ok(match selected {
            BoundedResolution::Complete {
                value: (definition, _),
                work,
            } => {
                let value = if definition.status == DefinitionLookupStatus::Resolved {
                    if definition.lexical_definition.as_ref().is_some_and(|decl| {
                        decl.kind == brokk_bifrost_analysis::analyzer::DeclarationKind::ImportAlias
                    }) {
                        GoCallOperandRole::Package
                    } else if matches!(definition.definitions.as_slice(), [unit] if unit.is_class())
                    {
                        GoCallOperandRole::Type
                    } else if matches!(definition.definitions.as_slice(), [unit] if unit.is_field())
                    {
                        GoCallOperandRole::Value
                    } else {
                        GoCallOperandRole::Unknown
                    }
                } else if definition.definitions.len() > 1 {
                    GoCallOperandRole::Ambiguous
                } else {
                    GoCallOperandRole::Unknown
                };
                BoundedResolution::Complete {
                    value,
                    work: go_add_resolution_work(lexical_work, work),
                }
            }
            BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded {
                limit,
                work: go_add_resolution_work(lexical_work, work),
            },
            BoundedResolution::Unavailable { reason, work } => BoundedResolution::Unavailable {
                reason,
                work: go_add_resolution_work(lexical_work, work),
            },
            BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled {
                work: go_add_resolution_work(lexical_work, work),
            },
        })
    }

    fn resolve_definition_with_evidence_inner(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<GoNativeDefinitionResolution> {
        let (mut native, selected_imports) = self.resolve_definition_native(query);
        // Capture the native ownership obligation before any syntax projection
        // replaces the answer. A native model selection names its own owner, and
        // the model receiver projection checks an owner without a declaration.
        let mut unproved_external_provider = false;
        if let BoundedResolution::Complete {
            value: (_, Some(evidence)),
            work,
        } = &native
            && evidence.model_selection.is_none()
        {
            let cancellation = query.cancellation.cloned().unwrap_or_default();
            for state in evidence.answer.projected_frontiers() {
                for frontier in state.unindexed_external() {
                    match self.go.workspace_package_absence_authority_for_import(
                        &frontier.provider_path,
                        &cancellation,
                    ) {
                        Ok(true) => (),
                        Ok(false) => unproved_external_provider = true,
                        Err(_) => return BoundedResolution::Cancelled { work: *work },
                    }
                }
            }
        }
        let parsed_tree = query
            .tree
            .is_none()
            .then(|| crate::analyzer::usages::get_definition::go::parse_go_tree(query.source))
            .flatten();
        let mut sibling_query_error = None;
        if let Some(tree) = query.tree.or(parsed_tree.as_ref())
            && let BoundedResolution::Complete { work, .. } = &native
        {
            let prior_work = *work;
            let remaining = BoundedReceiverQuery {
                budget: query.budget.remaining_after(&prior_work),
                ..query
            };
            match self.overlay_definition_projection(remaining, tree) {
                Ok(BoundedResolution::Complete { value, work }) => {
                    if let BoundedResolution::Complete {
                        value: (outcome, answer),
                        work: total,
                    } = &mut native
                    {
                        *total = go_add_resolution_work(prior_work, work);
                        if let Some(projection) = value {
                            assert!(
                                !projection.direct_target.provider_digest.is_empty(),
                                "model target has provider authority"
                            );
                            let mut reference = query.site.clone();
                            reference.text = projection.direct_target.canonical_symbol;
                            *outcome = DefinitionLookupOutcome {
                                selection_reason: None,
                                selected_sites: Vec::new(),
                                inventory_evidence: None,
                                incomplete_evidence: None,
                                modeled_definitions: Vec::new(),
                                status: DefinitionLookupStatus::NoDefinition,
                                reference: Some(reference),
                                definitions: Vec::new(),
                                lexical_definition: None,
                                diagnostics: Vec::new(),
                            };
                            *answer = None;
                        }
                    }
                }
                Ok(BoundedResolution::Exceeded { limit, work }) => {
                    native = BoundedResolution::Exceeded {
                        limit,
                        work: go_add_resolution_work(prior_work, work),
                    }
                }
                Ok(BoundedResolution::Unavailable { reason, work }) => {
                    native = BoundedResolution::Unavailable {
                        reason,
                        work: go_add_resolution_work(prior_work, work),
                    }
                }
                Ok(BoundedResolution::Cancelled { work }) => {
                    native = BoundedResolution::Cancelled {
                        work: go_add_resolution_work(prior_work, work),
                    }
                }
                Err(error) => {
                    sibling_query_error = Some(record_native_point_failure(query.analyzer, error))
                }
            }
        }
        if let Some(tree) = query.tree.or(parsed_tree.as_ref())
            && let BoundedResolution::Complete {
                value: (value, _), ..
            } = &mut native
            && value.status == DefinitionLookupStatus::Incomplete
            && go_point_selector_is_package_member_lookup(query, tree, &selected_imports)
        {
            let path = brokk_bifrost_core::path_utils::rel_path_string(query.file);
            let context_id = self
                .files
                .get(&path)
                .expect("an incomplete native Go point has a prepared file context")
                .context
                .demand
                .context_id;
            match (&*self.operation as &dyn GoSelectedOperation<'_>)
                .go_point_package_with_unselected_source(
                    context_id,
                    &path,
                    &query.cancellation.cloned().unwrap_or_default(),
                ) {
                Ok(Some(package)) => attach_go_package_incomplete(value, &package),
                Ok(None) => {}
                Err(error) if error.is_cancelled() => {
                    self.go.inner.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                    );
                    let BoundedResolution::Complete { work, .. } = native else {
                        unreachable!()
                    };
                    return BoundedResolution::Cancelled { work };
                }
                Err(error) => {
                    sibling_query_error = Some(record_native_point_failure(query.analyzer, error))
                }
            }
        }
        if let Some((kind, message)) = sibling_query_error {
            let work = match &native {
                BoundedResolution::Complete { work, .. } => *work,
                BoundedResolution::Exceeded { .. }
                | BoundedResolution::Unavailable { .. }
                | BoundedResolution::Cancelled { .. } => {
                    unreachable!("only a completed point answer checks package siblings")
                }
            };
            native = BoundedResolution::Complete {
                value: (unavailable_definition(query.site, kind, message), None),
                work,
            };
        }
        let path = brokk_bifrost_core::path_utils::rel_path_string(query.file);
        let selected_role =
            match &native {
                BoundedResolution::Complete {
                    value: (outcome, evidence),
                    ..
                } => {
                    let member_role = evidence
                        .as_ref()
                        .map_or(GoCallOperandRole::Unknown, |value| value.operand_role);
                    // A selected field is a value load, not a method bound to
                    // the selector base. Its eventual callable remains unknown.
                    if member_role == GoCallOperandRole::Value
                        && matches!(outcome.definitions.as_slice(), [unit] if unit.is_field())
                    {
                        GoCallOperandRole::Unknown
                    } else if member_role != GoCallOperandRole::Unknown {
                    member_role
                } else if outcome.status == DefinitionLookupStatus::Resolved
                    && !outcome.definitions.is_empty()
                    && query.tree.or(parsed_tree.as_ref()).is_some_and(|tree| {
                        let bare_call =
                            go_bare_identifier_is_call_target(tree.root_node(), query.site);
                        (bare_call
                            && (matches!(outcome.definitions.as_slice(), [unit] if unit.is_field())
                                || outcome.definitions.iter().all(|unit| {
                                    unit.is_function() && !unit.owner_is_type_scope()
                                })))
                            || (go_call_selector_reference_at(
                                tree,
                                query.site.focus_start_byte,
                                query.site.focus_end_byte,
                            ) && outcome.definitions.iter().all(|unit| {
                                unit.is_function() && !unit.owner_is_type_scope()
                            }))
                    })
                {
                    GoCallOperandRole::Package
                } else {
                    GoCallOperandRole::Unknown
                }
                }
                _ => GoCallOperandRole::Unknown,
            };
        let native_resolution = match &native {
            BoundedResolution::Complete { value: (_, Some(evidence)), .. } => Some(Box::new(
                brokk_bifrost_analysis::analyzer::usages::get_definition::NativeResolutionCompletion {
                    completion: evidence.answer.completion().clone(),
                    identities: (&*self.operation as &dyn GoSelectedOperation<'_>).context_identities().clone(),
                }
            )),
            _ => None,
        };
        let mut answer = finish_go_definition_resolution(
            query,
            self.go,
            self.overlay.clone(),
            selected_imports,
            self.files.get(&path),
            selected_role,
            native,
        );
        if let BoundedResolution::Complete { value, .. } = &mut answer {
            value.native_resolution = native_resolution;
        }
        if let Some(tree) = query.tree.or(parsed_tree.as_ref())
            && let BoundedResolution::Complete { value, work } = &mut answer
            && (value.outcome.definitions.is_empty()
                || matches!(value.outcome.definitions.as_slice(), [unit] if unit.is_function() && unit.owner_is_type_scope())
                || (value.outcome.status == DefinitionLookupStatus::Incomplete
                    && go_call_selector_reference_at(
                        tree,
                        query.site.focus_start_byte,
                        query.site.focus_end_byte,
                    )))
            && value.model_member_selection.is_none()
            && value.exact_external_call.is_none()
            && !matches!(value.outcome.definitions.as_slice(), [unit] if unit.is_field())
            && matches!(
                value.call_application,
                CallApplicationKind::Unknown | CallApplicationKind::ReceiverBindingUnknown
            )
        {
            let prior_work = *work;
            let remaining = BoundedReceiverQuery {
                budget: query.budget.remaining_after(&prior_work),

                ..query
            };
            match self.selected_call_operand_role(remaining, tree) {
                Ok(BoundedResolution::Complete {
                    value: role,
                    work: role_work,
                }) => {
                    *work = go_add_resolution_work(prior_work, role_work);
                    if role != GoCallOperandRole::Unknown && role != GoCallOperandRole::Ambiguous {
                        value.call_application = role.application();
                    }
                }
                Ok(BoundedResolution::Exceeded {
                    limit,
                    work: role_work,
                }) => {
                    answer = BoundedResolution::Exceeded {
                        limit,
                        work: go_add_resolution_work(prior_work, role_work),
                    };
                }
                Ok(BoundedResolution::Unavailable {
                    reason,
                    work: role_work,
                }) => {
                    answer = BoundedResolution::Unavailable {
                        reason,
                        work: go_add_resolution_work(prior_work, role_work),
                    };
                }
                Ok(BoundedResolution::Cancelled { work: role_work }) => {
                    answer = BoundedResolution::Cancelled {
                        work: go_add_resolution_work(prior_work, role_work),
                    };
                }
                Err(error) => {
                    let (kind, message) = record_native_point_failure(query.analyzer, error);
                    value.outcome = unavailable_definition(query.site, kind, message);
                    value.call_application = CallApplicationKind::Unknown;
                }
            }
        }
        if unproved_external_provider && let BoundedResolution::Complete { value, .. } = &mut answer
        {
            // List every carrier explicitly: adding a proof field must revisit
            // this downgrade. No finisher may certify an unproved owner.
            let GoNativeDefinitionResolution {
                selected_callable_result_count,
                source_member_evidence,
                native_resolution,
                model_member_selection,
                outcome,
                call_application,
                exact_external_call,
                external_callee_identity,
            } = value;
            *selected_callable_result_count = None;
            *source_member_evidence = None;
            *native_resolution = None;
            *model_member_selection = None;
            *call_application = CallApplicationKind::Unknown;
            *exact_external_call = None;
            *external_callee_identity = None;
            let DefinitionLookupOutcome {
                selection_reason: _,
                selected_sites,
                // Keep query-local causes of incompleteness, never target proof.
                inventory_evidence: _,
                incomplete_evidence: _,
                modeled_definitions,
                status,
                reference: _,
                definitions,
                lexical_definition,
                diagnostics,
            } = outcome;
            selected_sites.clear();
            modeled_definitions.clear();
            definitions.clear();
            *lexical_definition = None;
            diagnostics.retain_mut(|diagnostic| {
                let DefinitionLookupDiagnostic { kind, message: _, claim } = diagnostic;
                *claim = None;
                !brokk_bifrost_analysis::analyzer::usages::get_definition::is_adjudicated_answer_diagnostic_kind(kind)
            });
            if matches!(
                status,
                DefinitionLookupStatus::Resolved
                    | DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::UnresolvableImportBoundary
                    | DefinitionLookupStatus::Incomplete
            ) {
                *status = DefinitionLookupStatus::Incomplete;
                if !diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "go-package-incomplete")
                {
                    diagnostics.push(DefinitionLookupDiagnostic {
                        claim: None,
                        kind: "go-package-incomplete".into(),
                        message: "the request's workspace package inventory cannot prove an external provider".into(),
                    });
                }
            }
        }
        // A native-selected source member can bypass the import projection.
        // Recheck historical package routes for every displayed candidate,
        // including candidates from an ambiguous or incomplete native answer.
        let route_check = match (&answer, query.tree.or(parsed_tree.as_ref())) {
            (BoundedResolution::Complete { value, work }, Some(tree))
                if !value.outcome.definitions.is_empty()
                    && matches!(self.go.project().build_authority(), brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision) =>
            {
                let candidates: Vec<_> = value.outcome.definitions.iter()
                    .filter(|unit| historical_cross_package_function(unit, query.file))
                    .cloned().collect();
                if candidates.is_empty() {
                    None
                } else {
                let session = brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(
                    query.budget.remaining_after(work), query.cancellation,
                );
                let authoritative = crate::analyzer::usages::get_definition::go::go_historical_native_import_target_authoritative(
                    BoundedReceiverQuery { tree: Some(tree), ..query },
                    self.go,
                    &session,
                    &candidates,
                );
                Some((*work, session.finish(authoritative)))
                }
            }
            _ => None,
        };
        if let Some((prior_work, checked)) = route_check {
            match checked {
                BoundedResolution::Complete {
                    value: authoritative,
                    work,
                } => {
                    if let BoundedResolution::Complete { value, work: total } = &mut answer {
                        *total = go_add_resolution_work(prior_work, work);
                        if let Some(proof) = authoritative
                            && !proof.authoritative
                        {
                            downgrade_uncertified_historical_import(
                                value,
                                query.file,
                                &proof.eligible,
                            );
                        }
                    }
                }
                BoundedResolution::Exceeded { limit, work } => {
                    answer = BoundedResolution::Exceeded {
                        limit,
                        work: go_add_resolution_work(prior_work, work),
                    }
                }
                BoundedResolution::Unavailable { reason, work } => {
                    answer = BoundedResolution::Unavailable {
                        reason,
                        work: go_add_resolution_work(prior_work, work),
                    }
                }
                BoundedResolution::Cancelled { work } => {
                    answer = BoundedResolution::Cancelled {
                        work: go_add_resolution_work(prior_work, work),
                    }
                }
            }
        }
        // Model/import projections can complete after an unavailable native
        // path; the final request boundary must still revalidate its publication.
        self.revalidate_answer(
            query.analyzer,
            answer,
            &query.cancellation.cloned().unwrap_or_default(),
            |kind, message| GoNativeDefinitionResolution {
                selected_callable_result_count: None,
                source_member_evidence: None,
                native_resolution: None,
                model_member_selection: None,
                outcome: unavailable_definition(query.site, kind, message),
                exact_external_call: None,
                call_application: CallApplicationKind::Unknown,
                external_callee_identity: None,
            },
        )
    }
}

/// A same-operation declaration carrier for one complete, supported nominal leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoAggregateOwner {
    Source(brokk_bifrost_core::analyzer::model::CodeUnit),
    ExternalModel(brokk_bifrost_resolution::resolution::ExternalOwnerIdentity),
}

pub(super) fn no_application_source(
    _: &mut GoNativePointRequest<'_>,
    _: &brokk_bifrost_core::analyzer::model::CodeUnit,
    _: &brokk_bifrost_core::analyzer::model::ProjectFile,
    _: &str,
) -> Option<super::type_identity_proof::GoSelectedApplicationSource> {
    None
}

pub(super) fn read_application_source(
    request: &mut GoNativePointRequest<'_>,
    unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
    caller_file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    caller_source: &str,
) -> Option<super::type_identity_proof::GoSelectedApplicationSource> {
    let file = unit.source();
    let path = brokk_bifrost_core::path_utils::rel_path_string(file);
    let selected_oid = match (&*request.operation as &dyn GoSelectedOperation<'_>)
        .mount_table()
        .blob_oid_for_path("go", &path)
    {
        Ok(Some(oid)) => oid,
        Ok(None) => return None,
        Err(error) => {
            record_native_point_failure(request.go, error);
            return None;
        }
    };
    let (oid, snapshot) = match request.go.inner.source_snapshot_limited(file, 1024 * 1024) {
        Ok(Some(source)) => source,
        Ok(None) => return None,
        Err(failure) => {
            request.go.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go selected application source admission failed: {failure:?}").into(),
                ),
            );
            return None;
        }
    };
    if oid != selected_oid || (file == caller_file && snapshot.source() != caller_source) {
        return None;
    }
    let ranges = request
        .go
        .inner
        .ranges_for_source_oid_limited(unit, selected_oid, 2);
    let [declaration] = ranges.rows.as_slice() else {
        return None;
    };
    if !ranges.complete || declaration.end_byte > snapshot.source().len() {
        return None;
    }
    Some(super::type_identity_proof::GoSelectedApplicationSource {
        source: snapshot.into_source(),
        declaration: *declaration,
    })
}

fn go_nominal_type_digests(
    nominal: &[(SemanticId, brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition)],
) -> Vec<(SemanticId, [u8; 32])> {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition;
    nominal
        .iter()
        .filter_map(|(identity, definition)| {
            let SelectedNativeDefinition::Unit(unit) = definition else {
                return None;
            };
            Some((
                *identity,
                brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
                    b"bifrost.go.nominal-type.v1",
                    unit.declaration_id().as_str().as_bytes(),
                ),
            ))
        })
        .collect()
}

fn selected_nominal_leaf_owner(
    types: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNativeReferenceTypes,
    nominal: &[(SemanticId, brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition)],
    external_owners: &[(
        SemanticId,
        brokk_bifrost_resolution::resolution::ExternalOwnerIdentity,
    )],
) -> Option<GoAggregateOwner> {
    use brokk_bifrost_resolution::resolution::ResolutionSlotValue;
    let slot = types.query_result_slot?;
    let [frontier] = types.answer.projected_frontiers() else {
        return None;
    };
    let [ResolutionSlotValue::Runtime { ty, .. }] = frontier.possible_values() else {
        return None;
    };
    selected_proven_nominal_owner(types, nominal, external_owners, slot, ty)
}

// An elided literal has no value expression at its boundary. Its structured
// component type may instead select an exact type-object frontier.
fn selected_nominal_type_object_owner(
    types: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNativeReferenceTypes,
    nominal: &[(SemanticId, brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition)],
    external_owners: &[(
        SemanticId,
        brokk_bifrost_resolution::resolution::ExternalOwnerIdentity,
    )],
) -> Option<GoAggregateOwner> {
    use brokk_bifrost_resolution::resolution::ResolutionSlotValue;
    if types.query_result_slot.is_some()
        || !types.answer.site_metadata().is_some_and(|metadata| {
            metadata.site_kind()
                == brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::TypeReference
        })
    {
        return None;
    }
    let [frontier] = types.answer.projected_frontiers() else {
        return None;
    };
    let [ResolutionSlotValue::TypeObject(ty, None)] = frontier.possible_values() else {
        return None;
    };
    selected_proven_nominal_owner(types, nominal, external_owners, frontier.slot(), ty)
}

fn selected_proven_nominal_owner(
    types: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNativeReferenceTypes,
    nominal: &[(SemanticId, brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition)],
    external_owners: &[(
        SemanticId,
        brokk_bifrost_resolution::resolution::ExternalOwnerIdentity,
    )],
    slot: SemanticId,
    ty: &brokk_bifrost_resolution::resolution::ResolutionTypeRef,
) -> Option<GoAggregateOwner> {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedNativeDefinition;
    use brokk_bifrost_resolution::resolution::FactProjectedTypeNodeForm;
    let [frontier] = types.answer.projected_frontiers() else {
        return None;
    };
    let [shape] = types.answer.projected_type_shapes() else {
        return None;
    };
    let admitted = types.answer.completion() == &ResolutionCompletion::Complete
        && types.answer.binding().completion() == &ResolutionCompletion::Complete
        && frontier.slot() == slot
        && frontier.completion() == &ResolutionCompletion::Complete
        && shape.output_slot() == slot
        && shape.root_slot() == slot
        && shape.supported()
        && shape.completion() == &ResolutionCompletion::Complete
        && ty.layers().is_empty()
        && !shape.nodes().is_empty()
        && shape.nodes().iter().all(|node| {
            node.identity() == ty.identity()
                && node.indirection() == 0
                && matches!(node.form(), FactProjectedTypeNodeForm::Leaf)
        });
    if !admitted {
        return None;
    }
    let mut units = nominal
        .iter()
        .filter_map(|(identity, definition)| match definition {
            SelectedNativeDefinition::Unit(unit) if *identity == ty.identity() => Some(unit),
            _ => None,
        });
    let mut externals = external_owners
        .iter()
        .filter_map(|(identity, owner)| (*identity == ty.identity()).then_some(owner));
    match (units.next(), externals.next()) {
        (Some(unit), None) if units.next().is_none() => {
            Some(GoAggregateOwner::Source(unit.clone()))
        }
        (None, Some(owner)) if externals.next().is_none() => {
            Some(GoAggregateOwner::ExternalModel(owner.clone()))
        }
        _ => None,
    }
}

#[cfg(test)]
fn external_callee_identity(
    proof: Option<&ExactExternalCallProof>,
) -> Option<ResolverOwnedExternalCalleeIdentity> {
    external_identity_from_proof(proof)
}

pub(super) fn go_add_resolution_work(
    first: ReceiverAnalysisWork,
    second: ReceiverAnalysisWork,
) -> ReceiverAnalysisWork {
    first.saturating_add(second)
}

fn go_bare_identifier_is_call_target(
    root: tree_sitter::Node<'_>,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
) -> bool {
    let Some(identifier) =
        smallest_named_node_covering(root, site.focus_start_byte, site.focus_end_byte)
    else {
        return false;
    };
    if !matches!(identifier.kind(), "identifier" | "package_identifier") {
        return false;
    }
    identifier.parent().is_some_and(|callable| {
        callable.kind() == "call_expression"
            && callable
                .child_by_field_name("function")
                .is_some_and(|function| function.id() == identifier.id())
    })
}

pub(crate) fn append_model_backed_external_imports(
    unresolved_import_paths: impl IntoIterator<Item = String>,
    overlay: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    >,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    selected_imports: &mut Vec<GoSelectedExternalImport>,
) {
    let packages = crate::analyzer::go::package_identity::GoOverlayPackages::new(overlay);
    for import_path in unresolved_import_paths {
        if cancellation.is_cancelled() {
            return;
        }
        if selected_imports
            .iter()
            .any(|selected| selected.source_spelling == import_path)
        {
            continue;
        }
        let Some(identity) = packages.modeled_package_identity(&import_path) else {
            continue;
        };
        selected_imports.push(GoSelectedExternalImport {
            source_spelling: import_path.clone(),
            import_path,
            package_name: identity.package_name,
            provenance: GoExternalPackageProvenance::SemanticModel {
                symbol_id: identity.symbol_id,
                pack_id: identity.pack_id,
                pack_digest: identity.pack_digest,
                record_id: identity.record_id,
            },
        });
    }
}

// Measurement state exists only when point-work logging is enabled. The
// request independently samples its own work flag and owns its phase clocks.
struct GoPointWorkProfile {
    total_started: Option<Instant>,
    sql_before: Option<(u64, u64, u128)>,
    path: Option<String>,
    focus: (usize, usize),
    open_nanos: u128,
}

struct GoPointWorkReport<'result> {
    sql: Option<(u64, u64, u128)>,
    work: &'result ReceiverAnalysisWork,
    candidate_cache: Option<(usize, usize)>,
    total_nanos: u128,
    native_non_sql_nanos: u128,
    other_nanos: u128,
}

impl GoPointWorkProfile {
    fn start(query: BoundedReceiverQuery<'_>) -> Option<Self> {
        let record_work = std::env::var_os("BIFROST_TRIAL_NATIVE_GO_POINT_WORK").is_some();
        let total_started = record_work.then(Instant::now);
        let sql_before = record_work
            .then(brokk_bifrost_core::cache_db::sql_profile::totals_with_rows)
            .flatten();
        let path = record_work.then(|| brokk_bifrost_core::path_utils::rel_path_string(query.file));
        let focus = (query.site.focus_start_byte, query.site.focus_end_byte);
        record_work.then_some(Self {
            total_started,
            sql_before,
            path,
            focus,
            open_nanos: 0,
        })
    }

    #[track_caller]
    fn collect<'result, T>(
        &self,
        request: &GoNativePointRequest<'_>,
        result: &'result BoundedResolution<T>,
    ) -> GoPointWorkReport<'result> {
        // Preserve the SQL boundary before reading result work and cache stats.
        let sql_after = brokk_bifrost_core::cache_db::sql_profile::totals_with_rows();
        let sql = self
            .sql_before
            .zip(sql_after)
            .map(|(before, after)| (after.0 - before.0, after.1 - before.1, after.2 - before.2));
        let work = match result {
            BoundedResolution::Complete { work, .. }
            | BoundedResolution::Exceeded { work, .. }
            | BoundedResolution::Unavailable { work, .. }
            | BoundedResolution::Cancelled { work } => work,
        };
        let candidate_cache =
            (&*request.operation as &dyn GoSelectedOperation<'_>).go_point_candidate_read_stats();
        let total_nanos = self
            .total_started
            .expect("point work logging starts a request timer")
            .elapsed()
            .as_nanos();
        let native_non_sql_nanos = request
            .phase_nanos
            .native_resolution
            .saturating_sub(request.phase_nanos.native_sql);
        let accounted_nanos = self
            .open_nanos
            .saturating_add(request.phase_nanos.file_context)
            .saturating_add(request.phase_nanos.native_resolution);
        let other_nanos = total_nanos.saturating_sub(accounted_nanos);
        GoPointWorkReport {
            sql,
            work,
            candidate_cache,
            total_nanos,
            native_non_sql_nanos,
            other_nanos,
        }
    }

    #[track_caller]
    fn report_definition(
        self,
        request: &GoNativePointRequest<'_>,
        result: &BoundedResolution<GoNativeDefinitionResolution>,
    ) {
        let GoPointWorkReport {
            sql,
            work,
            candidate_cache,
            total_nanos,
            native_non_sql_nanos,
            other_nanos,
        } = self.collect(request, result);
        let open_nanos = self.open_nanos;
        eprintln!(
            "go_native_point_work kind=definition path={} focus={:?} sql={sql:?} phases_ns=(request:{total_nanos},open:{open_nanos},file_context:{},native_resolution:{},native_sql:{},native_non_sql:{native_non_sql_nanos},other:{other_nanos}) resolution={:?} receiver={work:?} candidate_cache={candidate_cache:?} request_file_contexts={}",
            self.path
                .as_deref()
                .expect("profile path is captured when point work logging is enabled"),
            self.focus,
            request.phase_nanos.file_context,
            request.phase_nanos.native_resolution,
            request.phase_nanos.native_sql,
            request.point_metrics,
            request.files.len(),
        );
    }

    #[track_caller]
    fn report_type(
        self,
        request: &GoNativePointRequest<'_>,
        result: &BoundedResolution<TypeLookupOutcome>,
    ) {
        let GoPointWorkReport {
            sql,
            work,
            candidate_cache,
            total_nanos,
            native_non_sql_nanos,
            other_nanos,
        } = self.collect(request, result);
        let open_nanos = self.open_nanos;
        eprintln!(
            "go_native_point_work kind=type path={} focus={:?} sql={sql:?} phases_ns=(request:{total_nanos},open:{open_nanos},file_context:{},native_resolution:{},native_sql:{},native_non_sql:{native_non_sql_nanos},other:{other_nanos}) resolution={:?} receiver={work:?} candidate_cache={candidate_cache:?} request_file_contexts={}",
            self.path
                .as_deref()
                .expect("profile path is captured when point work logging is enabled"),
            self.focus,
            request.phase_nanos.file_context,
            request.phase_nanos.native_resolution,
            request.phase_nanos.native_sql,
            request.point_metrics,
            request.files.len(),
        );
    }
}

#[doc(hidden)]
pub fn resolve_go_definition_bounded(
    query: BoundedReceiverQuery<'_>,
    after_open: impl FnOnce(),
) -> BoundedResolution<DefinitionLookupOutcome> {
    resolve_go_definition_with_evidence_bounded(query, after_open).map(|value| value.outcome)
}

pub(crate) fn resolve_go_definition_with_evidence_bounded(
    query: BoundedReceiverQuery<'_>,
    after_open: impl FnOnce(),
) -> BoundedResolution<GoNativeDefinitionResolution> {
    with_go_point_request(
        query,
        after_open,
        |kind, message| unavailable_go_definition_open(query, kind, message),
        |request, profile| {
            let result = request.resolve_definition_with_evidence(query);
            if let Some(profile) = profile {
                profile.report_definition(request, &result);
            }
            result
        },
    )
}

/// The point-request lifecycle that the Go definition and type questions share:
/// pin the selected model, open one request for the query's file, record the
/// pinned model dependency, then let `run` answer and report its work profile.
fn with_go_point_request<'a, T>(
    query: BoundedReceiverQuery<'a>,
    after_open: impl FnOnce(),
    unavailable: impl Fn(&'static str, String) -> BoundedResolution<T>,
    run: impl FnOnce(&mut GoNativePointRequest<'a>, Option<GoPointWorkProfile>) -> BoundedResolution<T>,
) -> BoundedResolution<T> {
    let Ok(_model_scope) =
        brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::pin_selected_model_snapshot(
            query.analyzer,
        )
    else {
        return unavailable(
            "native_stale",
            "Go model snapshot conflicts with the outer overlay".into(),
        );
    };
    let Some(go) = resolve_analyzer::<GoAnalyzer>(query.analyzer) else {
        return unavailable(
            "native_analyzer_unavailable",
            "Go analyzer is unavailable".into(),
        );
    };
    let mut profile = GoPointWorkProfile::start(query);
    let cancellation = query.cancellation.cloned().unwrap_or_default();
    let open_started = profile.as_ref().map(|_| Instant::now());
    // The delegate owns the store, but a composite analyzer may own the
    // overlay authority. Include overlay acquisition in the open interval.
    let opened = GoNativePointRequest::open_for_file(
        go,
        query.file,
        super::selected_go_model_overlay(query.analyzer),
        &cancellation,
    );
    if let (Some(profile), Some(started)) = (profile.as_mut(), open_started) {
        profile.open_nanos = started.elapsed().as_nanos();
    }
    let opened = retained_native_point_result(query.analyzer, opened);
    let mut request = match opened {
        NativePointOpen::Ready(request) => request,
        NativePointOpen::Unavailable { kind, message } => return unavailable(kind, message),
        NativePointOpen::Cancelled => {
            return BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            };
        }
    };
    after_open();
    // The selected operation consumes this authority during resolution. The
    // input capture above is read-free; record the pinned model dependency here.
    let _ = query.analyzer.semantic_model_overlay_read().published();
    run(&mut request, profile)
}

pub(crate) fn unavailable_go_definition_open(
    query: BoundedReceiverQuery<'_>,
    kind: &'static str,
    message: String,
) -> BoundedResolution<GoNativeDefinitionResolution> {
    BoundedResolution::Complete {
        value: GoNativeDefinitionResolution {
            selected_callable_result_count: None,
            source_member_evidence: None,
            native_resolution: None,
            model_member_selection: None,
            outcome: unavailable_definition(query.site, kind, message),
            exact_external_call: None,
            call_application: CallApplicationKind::Unknown,
            external_callee_identity: None,
        },
        work: ReceiverAnalysisWork::default(),
    }
}

fn finish_go_definition_resolution(
    query: BoundedReceiverQuery<'_>,
    go: &GoAnalyzer,
    overlay: Option<
        Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
    >,
    selected_imports: Vec<GoSelectedExternalImport>,
    file_context: Option<&GoPointFileContext>,
    operand_role: GoCallOperandRole,
    native: BoundedResolution<(DefinitionLookupOutcome, Option<GoNativeDefinitionEvidence>)>,
) -> BoundedResolution<GoNativeDefinitionResolution> {
    match native {
        BoundedResolution::Complete {
            value: (mut outcome, native_evidence),
            work,
        } => {
            let (
                local_receiver_application,
                model_selection,
                source_member_evidence,
                selected_callable_result_count,
                import_namespace,
            ) = native_evidence.map_or((None, None, None, None, None), |evidence| {
                (
                    evidence.receiver_application,
                    evidence.model_selection,
                    evidence.source_member_evidence,
                    evidence.selected_callable_result_count,
                    evidence.import_namespace,
                )
            });
            if query.cancellation.is_some_and(|token| token.is_cancelled()) {
                return BoundedResolution::Cancelled { work };
            }
            if let Some(selection) = model_selection.as_deref() {
                let parsed = query
                    .tree
                    .is_none()
                    .then(|| {
                        crate::analyzer::usages::get_definition::go::parse_go_tree(query.source)
                    })
                    .flatten();
                let query = BoundedReceiverQuery {
                    tree: query.tree.or(parsed.as_ref()),
                    budget: query.budget.remaining_after(&work),
                    ..query
                };
                let descriptor =
                    crate::analyzer::go::model_receiver::transient_selection(query, selection)
                        .unwrap_or_else(|| {
                            brokk_bifrost_analysis::analyzer::semantic::DeferredMemberSelection {
                                member: query.site.text.clone().into(),
                                receiver_place: None,
                                receiver_pointer_depth: None,
                            }
                        });
                let session = brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(query.budget, query.cancellation);
                let crate::analyzer::go::model_receiver::GoModelReceiverSelection::Handled(
                    mut selected,
                ) = crate::analyzer::go::model_receiver::go_selected_model_receiver_call(
                    query,
                    Some(selection),
                    &descriptor,
                    &session,
                )
                else {
                    unreachable!("a model selection is handled even when open");
                };
                selected.outcome.definitions = outcome.definitions;
                selected.outcome.diagnostics.extend(outcome.diagnostics);
                let application = selected.proof.as_ref().map_or(
                    operand_role.application(),
                    ExactExternalCallProof::call_application,
                );
                let finished = session.finish(());
                let work = go_add_resolution_work(work, finished.work());
                return match finished {
                    BoundedResolution::Complete { .. } => BoundedResolution::Complete {
                        value: GoNativeDefinitionResolution {
                            selected_callable_result_count: None,
                            source_member_evidence: None,
                            native_resolution: None,
                            model_member_selection: Some(Box::new(selection.clone())),
                            outcome: selected.outcome,
                            call_application: application,
                            exact_external_call: selected.proof,
                            external_callee_identity: selected.identity,
                        },
                        work,
                    },
                    BoundedResolution::Exceeded { limit, .. } => {
                        BoundedResolution::Exceeded { limit, work }
                    }
                    BoundedResolution::Unavailable { reason, .. } => {
                        BoundedResolution::Unavailable { reason, work }
                    }
                    BoundedResolution::Cancelled { .. } => BoundedResolution::Cancelled { work },
                };
            }
            let mut call_application = CallApplicationKind::Unknown;
            let mut external_callee_identity = None;
            let mut exact_external_call = None;
            let external_projection_unavailable = outcome.status
                == DefinitionLookupStatus::Unavailable
                && outcome.diagnostics.iter().any(|diagnostic| {
                    diagnostic.kind == "native_definition_projection_unavailable"
                });
            let native_import_context_unavailable = outcome.status
                == DefinitionLookupStatus::Unavailable
                && outcome.diagnostics.iter().any(|diagnostic| {
                    matches!(
                        diagnostic.kind.as_str(),
                        "native_context_unavailable"
                            | "native_unavailable"
                            | "native_reference_unavailable"
                            | "native_definition_projection_unavailable"
                    )
                });
            let external_candidate_status = matches!(
                outcome.status,
                DefinitionLookupStatus::Resolved
                    | DefinitionLookupStatus::Incomplete
                    | DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            ) || external_projection_unavailable
                || native_import_context_unavailable;
            let parsed_tree = (external_candidate_status && query.tree.is_none())
                .then(|| crate::analyzer::usages::get_definition::go::parse_go_tree(query.source))
                .flatten();
            let tree = query.tree.or(parsed_tree.as_ref());
            let selector = tree.and_then(|tree| {
                brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), query.site)
            });
            let import_qualifier = selector.as_ref().is_some_and(|selector| {
                selector.focus_segment == 0
                    && matches!(selector.base.kind(), "identifier" | "package_identifier")
            });
            let external_package_member = selector.as_ref().is_some_and(|selector| {
                selector.focus_segment == 1
                    && selector.members.len() == 1
                    && matches!(selector.base.kind(), "identifier" | "package_identifier")
            });
            let selected_count_definitions =
                selected_callable_result_count.map(|_| outcome.definitions.clone());
            let identifier_call = tree.is_some_and(|tree| {
                go_identifier_call_reference_at(
                    tree,
                    query.site.focus_start_byte,
                    query.site.focus_end_byte,
                )
            });
            if import_qualifier {
                let projection = brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(
                    query.budget.remaining_after(&work), query.cancellation,
                );
                if let Some(namespace) = import_namespace {
                    outcome = crate::analyzer::usages::get_definition::go::go_selected_import_namespace_resolution(
                        BoundedReceiverQuery { tree, ..query }, &projection, namespace,
                    ).unwrap_or_else(|| unavailable_definition(
                        query.site, "native_import_projection_unavailable",
                        "the selected import has no exact source syntax projection".into(),
                    ));
                }
                let projected = projection.finish(GoNativeDefinitionResolution {
                    selected_callable_result_count: None,
                    source_member_evidence,
                    native_resolution: None,
                    model_member_selection: None,
                    outcome,
                    call_application: CallApplicationKind::Unknown,
                    exact_external_call: None,
                    external_callee_identity: None,
                });
                return match projected {
                    BoundedResolution::Complete {
                        value,
                        work: projection_work,
                    } => BoundedResolution::Complete {
                        value,
                        work: go_add_resolution_work(work, projection_work),
                    },
                    BoundedResolution::Exceeded {
                        limit,
                        work: projection_work,
                    } => BoundedResolution::Exceeded {
                        limit,
                        work: go_add_resolution_work(work, projection_work),
                    },
                    BoundedResolution::Unavailable {
                        reason,
                        work: projection_work,
                    } => BoundedResolution::Unavailable {
                        reason,
                        work: go_add_resolution_work(work, projection_work),
                    },
                    BoundedResolution::Cancelled {
                        work: projection_work,
                    } => BoundedResolution::Cancelled {
                        work: go_add_resolution_work(work, projection_work),
                    },
                };
            }
            if external_candidate_status
                && (!selected_imports.is_empty() || external_package_member || identifier_call)
                && let Some(tree) = tree
            {
                let query_with_tree = BoundedReceiverQuery {
                    tree: Some(tree),
                    ..query
                };
                let external_session =
                        brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(
                            query.budget.remaining_after(&work),
                            query.cancellation,
                        );
                call_application = operand_role.application();
                let external = selector.as_ref().and_then(|selector| {
                        if !matches!(selector.base.kind(), "identifier" | "package_identifier") {
                            return None;
                        }
                        if selector.focus_segment == 1 {
                            selected_imports.iter().find_map(|selected| {
                                crate::analyzer::usages::get_definition::go::go_native_external_package_member_resolution(
                                        query_with_tree,
                                        go,
                                        &external_session,
                                        overlay.clone(),
                                        selected,
                                )
                            }).or_else(|| {
                                // A selected source definition is authoritative even when an
                                // import's spelling differs from its canonical package path.
                                if !outcome.definitions.is_empty() {
                                    return None;
                                }
                                crate::analyzer::usages::get_definition::go::go_native_source_imported_member_resolution(
                                    query_with_tree,
                                    go,
                                    &external_session,
                                    file_context.map_or(&[], |file| &file.context.source_import_refusals),
                                )
                            })
                        } else {
                            None
                        }
                    });
                if let Some((external_outcome, proof, application, identity)) = external {
                        outcome = external_outcome;
                        exact_external_call = proof;
                        if application != CallApplicationKind::Unknown {
                            call_application = application;
                        }
                        external_callee_identity = identity;
                    } else if outcome.definitions.is_empty()
                        && let Some((external_outcome, proof, identity)) =
                        crate::analyzer::usages::get_definition::go::go_native_unmodeled_external_package_member_resolution(
                            query_with_tree,
                            go,
                            &external_session,
                            overlay.clone(),
                            &selected_imports,
                        )
                    {
                        outcome = external_outcome;
                        exact_external_call = proof;
                        external_callee_identity = identity;
                    } else if let Some((external_outcome, proof, application, identity)) =
                        crate::analyzer::usages::get_definition::go::go_native_external_dot_import_call_resolution(
                            query_with_tree,
                            go,
                            &external_session,
                        )
                    {
                        outcome = external_outcome;
                        exact_external_call = proof;
                        call_application = exact_external_call
                            .as_ref()
                            .map_or(application, ExactExternalCallProof::call_application);
                        external_callee_identity = identity;
                    } else if outcome.definitions.is_empty()
                        && let Some(call_outcome) = crate::analyzer::usages::get_definition::go::go_native_workspace_unqualified_call_resolution(
                            query_with_tree,
                            &external_session,
                        )
                        // For placed callers only the selected store can establish build membership.
                        && (file_context.is_none() || call_outcome.definitions.is_empty())
                    {
                        outcome = call_outcome;
                        outcome.reference.get_or_insert_with(|| query.site.clone());
                        call_application = CallApplicationKind::PackageFunction;
                    }
                if call_application == CallApplicationKind::Unknown
                    && outcome.status == DefinitionLookupStatus::Resolved
                    && outcome.definitions.len() == 1
                    && outcome.definitions[0].is_function()
                    && !outcome.definitions[0].owner_is_type_scope()
                    && go_bare_identifier_is_call_target(tree.root_node(), query.site)
                {
                    call_application = CallApplicationKind::PackageFunction;
                }
                if outcome.status == DefinitionLookupStatus::Resolved
                    && outcome.definitions.len() == 1
                    && outcome.definitions[0].is_function()
                    && outcome.definitions[0].owner_is_type_scope()
                    && matches!(
                        call_application,
                        CallApplicationKind::Unknown | CallApplicationKind::ReceiverBindingUnknown
                    )
                    && exact_external_call.is_none()
                {
                    call_application = local_receiver_application.unwrap_or(call_application);
                }
                if outcome.status == DefinitionLookupStatus::Resolved
                    && let Some(rejected) =
                        crate::analyzer::usages::get_definition::go::go_source_call_arity_rejection(
                            query_with_tree,
                            &external_session,
                            &outcome.definitions,
                            call_application,
                        )
                {
                    outcome = rejected;
                    exact_external_call = None;
                    external_callee_identity = None;
                }
                match external_session.finish((
                    outcome,
                    call_application,
                    exact_external_call,
                    external_callee_identity,
                )) {
                    BoundedResolution::Complete {
                        value:
                            (outcome, call_application, exact_external_call, external_callee_identity),
                        work: external_work,
                    } => {
                        return BoundedResolution::Complete {
                            value: GoNativeDefinitionResolution {
                                selected_callable_result_count: (outcome.status
                                    == DefinitionLookupStatus::Resolved
                                    && selected_count_definitions.as_ref()
                                        == Some(&outcome.definitions))
                                .then_some(selected_callable_result_count)
                                .flatten(),
                                source_member_evidence: source_member_evidence.filter(|members| {
                                    outcome.status == DefinitionLookupStatus::Resolved
                                        && members.iter().all(|member| {
                                            outcome.definitions.contains(&member.definition)
                                        })
                                }),
                                native_resolution: None,
                                model_member_selection: None,
                                outcome,
                                call_application,
                                exact_external_call,
                                external_callee_identity,
                            },
                            work: go_add_resolution_work(work, external_work),
                        };
                    }
                    BoundedResolution::Exceeded {
                        limit,
                        work: external_work,
                    } => {
                        return BoundedResolution::Exceeded {
                            limit,
                            work: go_add_resolution_work(work, external_work),
                        };
                    }
                    BoundedResolution::Unavailable {
                        reason,
                        work: external_work,
                    } => {
                        return BoundedResolution::Unavailable {
                            reason,
                            work: go_add_resolution_work(work, external_work),
                        };
                    }
                    BoundedResolution::Cancelled {
                        work: external_work,
                    } => {
                        return BoundedResolution::Cancelled {
                            work: go_add_resolution_work(work, external_work),
                        };
                    }
                }
            }
            let external_callee_identity = external_callee_identity
                .or_else(|| external_identity_from_proof(exact_external_call.as_ref()));
            BoundedResolution::Complete {
                value: GoNativeDefinitionResolution {
                    selected_callable_result_count: (outcome.status
                        == DefinitionLookupStatus::Resolved
                        && matches!(outcome.definitions.as_slice(), [unit] if unit.is_function()))
                    .then_some(selected_callable_result_count)
                    .flatten(),
                    source_member_evidence: source_member_evidence.filter(|members| {
                        outcome.status == DefinitionLookupStatus::Resolved
                            && members
                                .iter()
                                .all(|member| outcome.definitions.contains(&member.definition))
                    }),
                    native_resolution: None,
                    model_member_selection: None,
                    outcome,
                    call_application,
                    exact_external_call,
                    external_callee_identity,
                },
                work,
            }
        }
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
    }
}

pub(crate) fn resolve_go_type_bounded(
    query: BoundedReceiverQuery<'_>,
    after_open: impl FnOnce(),
) -> BoundedResolution<TypeLookupOutcome> {
    with_go_point_request(
        query,
        after_open,
        |kind, message| BoundedResolution::Complete {
            value: unavailable_type(query.site, kind, message),
            work: ReceiverAnalysisWork::default(),
        },
        |request, profile| {
            let result = request.resolve_type(query);
            if let Some(profile) = profile {
                profile.report_type(request, &result);
            }
            result
        },
    )
}

#[cfg(test)]
#[path = "native_points/tests.rs"]
mod tests;

/// The no-type answer for a Go reference that names a type. The incumbent gives
/// this outcome, with this diagnostic, for a type-name site.
fn go_type_name_site_outcome(site: &ResolvedReferenceSite) -> TypeLookupOutcome {
    brokk_bifrost_analysis::analyzer::usages::get_type::no_type(
        "go_no_supported_type",
        format!("`{}` does not have a supported explicit Go type", site.text),
    )
}

/// The production Go point and type resolver.
pub(crate) struct GoNativeRolloutPoints;

fn bounded_keyed_owner_type<'tree>(
    key: tree_sitter::Node<'tree>,
    mut budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
) -> BoundedResolution<Option<tree_sitter::Node<'tree>>> {
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    use brokk_bifrost_go::shape::{self, CompositeLiteralContainerStep};
    budget.max_hierarchy_order_work = budget
        .max_hierarchy_order_work
        .min(budget.max_hierarchy_order_steps);
    let session = ResolutionSession::bounded(budget, cancellation);
    let owner = (|| {
        let path = shape::composite_literal_owner_path_for_key_with_scope(key, || {
            session.hierarchy_order_step()
        })?;
        let mut owner = path.type_node;
        for step in path.steps {
            owner = match step {
                CompositeLiteralContainerStep::ElementOrValue => {
                    shape::go_container_element_or_value_type_with_scope(owner, || {
                        session.hierarchy_order_step()
                    })?
                }
                CompositeLiteralContainerStep::MapKey => {
                    shape::go_map_key_type_with_scope(owner, || session.hierarchy_order_step())?
                }
            };
        }
        Some(owner)
    })();
    session.finish(owner)
}

#[derive(Default)]
struct GoKeyedMemberCache {
    owners: HashMap<(String, String, String), Arc<GoKeyedMemberOwner>>,
}

struct GoKeyedMemberOwner {
    owner: Arc<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol>,
    fields: super::external_field_memory::GoDirectFieldIndex,
}

pub(crate) fn map_go_definition_evidence(
    result: BoundedResolution<GoNativeDefinitionResolution>,
) -> BoundedResolution<(
    DefinitionLookupOutcome,
    brokk_bifrost_analysis::analyzer::usages::get_definition::CallEvidence,
)> {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::CallEvidence;
    result.map(|value| {
        let mut evidence = CallEvidence {
            authority: brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver::definition_authority(&GoNativeRolloutPoints),
            source_member_evidence: value.source_member_evidence,
            native_resolution: value.native_resolution,
            model_member_selection: value.model_member_selection,
            call_application: value.call_application,
            external_callee_identity: value.external_callee_identity,
            ..CallEvidence::default()
        };
        if let Some(proof) = value.exact_external_call {
            evidence.call_application = proof.call_application();
            evidence.dispatch_extensibility = proof.dispatch_extensibility();
            evidence.exact_external_call = Some(proof);
        }
        (value.outcome, evidence)
    })
}

impl brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver
    for GoNativeRolloutPoints
{
    #[allow(clippy::too_many_arguments)]
    fn keyed_entry_member_targets(
        &self,
        service: &brokk_bifrost_analysis::analyzer::usages::receiver_query::ReceiverQueryService<
            '_,
        >,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
        range: brokk_bifrost_core::analyzer::model::Range,
        ledger: &mut brokk_bifrost_analysis::analyzer::usages::receiver_query::ReceiverWorkLedger,
        cancellation: Option<&CancellationToken>,
    ) -> Option<
        Result<
            brokk_bifrost_analysis::analyzer::usages::receiver_query::ReceiverQueryReport,
            brokk_bifrost_analysis::analyzer::usages::receiver_query::ReceiverQueryError,
        >,
    > {
        use brokk_bifrost_analysis::analyzer::usages::receiver_query::{
            CompatibilityOutcome, ReceiverQueryAnalysis, ReceiverQueryOperation,
            ReceiverQueryReport, budget_report, charge_bounded_resolution, site,
            unavailable_report,
        };
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisOutcome;
        let mut entry = tree
            .root_node()
            .descendant_for_byte_range(range.start_byte, range.end_byte)?;
        while entry.start_byte() == range.start_byte
            && entry.end_byte() == range.end_byte
            && entry.kind() != "keyed_element"
        {
            entry = entry.parent()?;
        }
        if entry.kind() != "keyed_element"
            || entry.start_byte() != range.start_byte
            || entry.end_byte() != range.end_byte
        {
            return None;
        }
        let operation = ReceiverQueryOperation::MemberTargets;
        let mut key = entry.child_by_field_name("key")?;
        while key.kind() == "literal_element" {
            key = key.named_child(0)?;
        }
        let report_site = site(
            file,
            brokk_bifrost_core::analyzer::model::Language::Go,
            range,
            source,
            "collection_entry",
            Some(source[key.start_byte()..key.end_byte()].to_owned()),
        );
        let member_range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: key.start_byte(),
            end_byte: key.end_byte(),
            start_line: key.start_position().row,
            end_line: key.end_position().row,
        };
        let mut report = ReceiverQueryReport {
            operation,
            site: report_site.clone(),
            analysis: ReceiverQueryAnalysis::MemberTargets(ReceiverAnalysisOutcome::Incomplete {
                candidates: Vec::new(),
            }),
            member_range: Some(member_range),
            work: ledger.work(),
            candidates_truncated: false,
            semantic_unsupported: None,
            definition_diagnostics: Vec::new(),
            possible_candidates_suppressed: false,
            points_to: None,
        };
        if entry
            .parent()
            .and_then(|body| body.parent())
            .filter(|node| node.kind() == "composite_literal")
            .and_then(|literal| literal.child_by_field_name("type"))
            .is_some_and(|ty| {
                matches!(
                    ty.kind(),
                    "map_type" | "slice_type" | "array_type" | "implicit_length_array_type"
                )
            })
        {
            report.definition_diagnostics.push(brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupDiagnostic {
                kind: "go_collection_key".to_owned(),
                message: "keyed entry belongs to a non-struct collection".to_owned(),
                claim: None,
            });
            return Some(Ok(report));
        }
        if key.kind() != "identifier" && key.kind() != "field_identifier" {
            return Some(Ok(report));
        }
        let reference_site =
            brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
                path: brokk_bifrost_core::path_utils::rel_path_string(file),
                text: source[key.start_byte()..key.end_byte()].to_owned(),
                range: member_range,
                focus_start_byte: key.start_byte(),
                focus_end_byte: key.end_byte(),
            };
        let query = BoundedReceiverQuery {
            analyzer,
            file,
            source,
            tree: Some(tree),
            site: &reference_site,
            budget: ledger.remaining_budget(),
            cancellation,
        };
        let evidence = match charge_bounded_resolution(
            ledger,
            resolve_go_definition_with_evidence_bounded(query, || {}),
        ) {
            Ok(CompatibilityOutcome::Complete(value)) => value,
            Ok(CompatibilityOutcome::Exceeded(limit)) => {
                // dual-write: ledger
                analyzer.mark_execution_dependent();
                return Some(Ok(budget_report(
                    operation,
                    report_site,
                    ledger.work(),
                    limit,
                )));
            }
            Ok(CompatibilityOutcome::Unavailable(reason)) => {
                return Some(Ok(unavailable_report(
                    operation,
                    report_site,
                    ledger.work(),
                    reason,
                )));
            }
            Err(error) => {
                // dual-write: ledger
                analyzer.mark_execution_dependent();
                return Some(Err(error));
            }
        };
        report.work = ledger.work();
        report.definition_diagnostics = evidence.outcome.diagnostics.clone();
        let mut targets = Vec::new();
        if evidence.outcome.status == brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved
            && let Some(members) = &evidence.source_member_evidence
        {
            for member in members.iter() {
                if member.kind == brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Field
                    && member.receiver_owner_relation == brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::Direct
                    && evidence.outcome.definitions.contains(&member.definition)
                {
                    targets.push(brokk_bifrost_analysis::analyzer::usages::receiver_query::ReceiverMemberTarget::Workspace {
                        receiver: None, member: member.definition.clone(),
                    });
                }
            }
        }
        if targets.len() == 1 && evidence.outcome.definitions.len() == 1 {
            report.analysis = ReceiverQueryAnalysis::MemberTargets(
                ReceiverAnalysisOutcome::single_precise_or_ambiguous(
                    targets,
                    ledger.remaining_budget(),
                ),
            );
        } else {
            let remaining = ledger.remaining_budget();
            let owner_type = match charge_bounded_resolution(
                ledger,
                bounded_keyed_owner_type(key, remaining, cancellation),
            ) {
                Ok(CompatibilityOutcome::Complete(owner)) => owner,
                Ok(CompatibilityOutcome::Exceeded(limit)) => {
                    // dual-write: ledger
                    analyzer.mark_execution_dependent();
                    return Some(Ok(budget_report(
                        operation,
                        report_site,
                        ledger.work(),
                        limit,
                    )));
                }
                Ok(CompatibilityOutcome::Unavailable(reason)) => {
                    return Some(Ok(unavailable_report(
                        operation,
                        report_site,
                        ledger.work(),
                        reason,
                    )));
                }
                Err(error) => {
                    // dual-write: ledger
                    analyzer.mark_execution_dependent();
                    return Some(Err(error));
                }
            };
            let Some(owner_type) = owner_type else {
                report.work = ledger.work();
                return Some(Ok(report));
            };
            // Explicit literals have an allocation/value anchor. Elided literals
            // instead resolve the structurally selected container component type.
            let owner_node = entry
                .parent()
                .and_then(|body| body.parent())
                .filter(|literal| literal.kind() == "composite_literal")
                .unwrap_or_else(|| owner_type.child_by_field_name("name").unwrap_or(owner_type));
            let remaining = ledger.remaining_budget();
            if remaining.max_hierarchy_order_work == 0 || remaining.max_hierarchy_order_steps == 0 {
                let refusal = BoundedResolution::<()>::Exceeded {
                    limit: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::HierarchyOrderSteps,
                    work: ReceiverAnalysisWork::default(),
                };
                if let Err(error) = charge_bounded_resolution(ledger, refusal) {
                    return Some(Err(error));
                }
                // dual-write: ledger
                analyzer.mark_execution_dependent();
                return Some(Ok(budget_report(operation, report_site, ledger.work(), brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::HierarchyOrderSteps)));
            }
            let owner_range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: owner_node.start_byte(),
                end_byte: owner_node.end_byte(),
                start_line: owner_node.start_position().row,
                end_line: owner_node.end_position().row,
            };
            let owner_site =
                brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
                    path: brokk_bifrost_core::path_utils::rel_path_string(file),
                    text: source
                        .get(owner_type.start_byte()..owner_type.end_byte())
                        .unwrap_or_default()
                        .chars()
                        .take(256)
                        .collect(),
                    range: owner_range,
                    focus_start_byte: owner_node.start_byte(),
                    focus_end_byte: owner_node.end_byte(),
                };
            let query = BoundedReceiverQuery {
                analyzer,
                file,
                source,
                tree: Some(tree),
                site: &owner_site,
                budget: ledger.remaining_budget(),
                cancellation,
            };
            let owner = with_go_point_request(
                query,
                || {},
                |reason, _| BoundedResolution::Unavailable {
                    reason,
                    work: ReceiverAnalysisWork::default(),
                },
                |request, _| request.composite_literal_nominal_owner(query),
            );
            let owner = match charge_bounded_resolution(ledger, owner) {
                Ok(CompatibilityOutcome::Complete(owner)) => owner,
                Ok(CompatibilityOutcome::Exceeded(limit)) => {
                    // dual-write: ledger
                    analyzer.mark_execution_dependent();
                    return Some(Ok(budget_report(
                        operation,
                        report_site,
                        ledger.work(),
                        limit,
                    )));
                }
                Ok(CompatibilityOutcome::Unavailable(reason)) => {
                    return Some(Ok(unavailable_report(
                        operation,
                        report_site,
                        ledger.work(),
                        reason,
                    )));
                }
                Err(error) => {
                    // dual-write: ledger
                    analyzer.mark_execution_dependent();
                    return Some(Err(error));
                }
            };
            if let Some(GoAggregateOwner::ExternalModel(identity)) = owner {
                let remaining = ledger.remaining_budget();
                if remaining.max_hierarchy_order_work == 0
                    || remaining.max_hierarchy_order_steps == 0
                {
                    let limit = brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::HierarchyOrderSteps;
                    if let Err(error) = charge_bounded_resolution(
                        ledger,
                        BoundedResolution::<()>::Exceeded {
                            limit,
                            work: ReceiverAnalysisWork::default(),
                        },
                    ) {
                        return Some(Err(error));
                    }
                    // dual-write: ledger
                    analyzer.mark_execution_dependent();
                    return Some(Ok(budget_report(
                        operation,
                        report_site,
                        ledger.work(),
                        limit,
                    )));
                }
                let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
                    report.work = ledger.work();
                    return Some(Ok(report));
                };
                let cache_key = (
                    identity.provider_id.to_string(),
                    identity.owner_fqn.to_string(),
                    overlay.active_model_set_hash().to_owned(),
                );
                let cached = {
                    let mut caches = service.keyed_entry_caches.borrow_mut();
                    let cache = caches
                        .entry(brokk_bifrost_core::analyzer::model::Language::Go)
                        .or_insert_with(|| Box::new(GoKeyedMemberCache::default()))
                        .downcast_mut::<GoKeyedMemberCache>()
                        .expect("Go keyed-entry cache has its own language slot");
                    cache.owners.get(&cache_key).cloned()
                };
                let cached = if let Some(cached) = cached {
                    Some(cached)
                } else if let Some(active) = analyzer.active_semantic_model_snapshot() {
                    let cancellation = cancellation.cloned().unwrap_or_default();
                    let selection = active.active_models().model_provider_selection();
                    if let Ok(owner) = super::external_field_memory::selected_go_struct_owner(
                        &overlay,
                        &selection,
                        &identity.owner_fqn,
                        &cancellation,
                    ) && owner.provenance.pack_digest == identity.provider_id.as_ref()
                    {
                        let remaining = ledger.remaining_budget();
                        let limit = remaining
                            .max_hierarchy_order_work
                            .min(remaining.max_hierarchy_order_steps);
                        let (fields, visited) =
                            super::external_field_memory::selected_go_direct_fields_bounded(
                                &overlay,
                                &selection,
                                &owner,
                                limit,
                                &cancellation,
                            );
                        let work = ReceiverAnalysisWork {
                            hierarchy_order_steps: visited,
                            ..ReceiverAnalysisWork::default()
                        };
                        let resolution = match fields {
                            Err(super::external_field_memory::GoExternalFieldGap::BudgetExhausted) => BoundedResolution::Exceeded {
                                limit: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::HierarchyOrderSteps, work,
                            },
                            Err(super::external_field_memory::GoExternalFieldGap::Cancelled) => BoundedResolution::Cancelled { work },
                            result => BoundedResolution::Complete { value: result.ok(), work },
                        };
                        let fields = match charge_bounded_resolution(ledger, resolution) {
                            Ok(CompatibilityOutcome::Complete(fields)) => fields,
                            Ok(CompatibilityOutcome::Exceeded(limit)) => {
                                // dual-write: ledger
                                analyzer.mark_execution_dependent();
                                return Some(Ok(budget_report(
                                    operation,
                                    report_site,
                                    ledger.work(),
                                    limit,
                                )));
                            }
                            Ok(CompatibilityOutcome::Unavailable(reason)) => {
                                return Some(Ok(unavailable_report(
                                    operation,
                                    report_site,
                                    ledger.work(),
                                    reason,
                                )));
                            }
                            Err(error) => {
                                // dual-write: ledger
                                analyzer.mark_execution_dependent();
                                return Some(Err(error));
                            }
                        };
                        fields.map(|fields| {
                            let cached = Arc::new(GoKeyedMemberOwner { owner, fields });
                            let mut caches = service.keyed_entry_caches.borrow_mut();
                            let cache = caches
                                .get_mut(&brokk_bifrost_core::analyzer::model::Language::Go)
                                .expect("Go cache slot was created above")
                                .downcast_mut::<GoKeyedMemberCache>()
                                .expect("Go keyed-entry cache has its own language slot");
                            cache.owners.insert(cache_key, Arc::clone(&cached));
                            cached
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(cached) = cached
                    && let Some(member) = cached.fields.get(&reference_site.text)
                {
                    let target = brokk_bifrost_analysis::analyzer::usages::receiver_query::ReceiverMemberTarget::SemanticModel {
                        receiver: Box::new(cached.owner.as_ref().into()), member: Box::new(member.as_ref().into()),
                        receiver_proof: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverIdentityProof::ExactValueAnalysis,
                    };
                    report.analysis = ReceiverQueryAnalysis::MemberTargets(
                        ReceiverAnalysisOutcome::single_precise_or_ambiguous(
                            vec![target],
                            ledger.remaining_budget(),
                        ),
                    );
                    report.definition_diagnostics.clear();
                }
            }
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Some(Err(brokk_bifrost_analysis::analyzer::usages::receiver_query::ReceiverQueryError::Cancelled));
            }
            report.work = ledger.work();
        }

        Some(Ok(report))
    }

    fn definition_authority(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolutionAuthority
    {
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolutionAuthority::NativeGoSelected
    }

    fn reuses_request_scoped_native_points(&self) -> bool {
        true
    }

    fn resolve_type_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome> {
        resolve_go_type_bounded(query, || {})
    }

    fn resolve_definition_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        resolve_go_definition_bounded(query, || {})
    }

    fn resolve_definition_with_call_evidence_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<(
        DefinitionLookupOutcome,
        brokk_bifrost_analysis::analyzer::usages::get_definition::CallEvidence,
    )> {
        map_go_definition_evidence(resolve_go_definition_with_evidence_bounded(query, || {}))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn resolve_definition_with_evidence_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<(DefinitionLookupOutcome, Option<ExactExternalCallProof>)> {
        match resolve_go_definition_with_evidence_bounded(query, || {}) {
            BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
                value: (value.outcome, value.exact_external_call),
                work,
            },
            BoundedResolution::Exceeded { limit, work } => {
                BoundedResolution::Exceeded { limit, work }
            }
            BoundedResolution::Unavailable { reason, work } => {
                BoundedResolution::Unavailable { reason, work }
            }
            BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        }
    }
}

impl brokk_bifrost_analysis::analyzer::languages::ReceiverRequest for GoNativePointRequest<'_> {
    fn resolve_type(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome> {
        self.begin_receiver_query(query.file);
        GoNativePointRequest::resolve_type(self, query)
    }

    fn resolve_definition(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        self.resolve_definition_with_evidence(query)
            .map(|value| value.outcome)
    }
}

/// A receiver request can outlive the hook that creates it. Reinstall its exact
/// selection around each lazy answer instead of retaining a thread-bound guard.
pub(super) struct GoScopedReceiverRequest<'a> {
    pub(super) analyzer: &'a dyn IAnalyzer,
    pub(super) semantic_model_input: SemanticModelInput,
    pub(super) request: Box<GoNativePointRequest<'a>>,
}

impl brokk_bifrost_analysis::analyzer::languages::ReceiverRequest for GoScopedReceiverRequest<'_> {
    fn resolve_type(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome> {
        let _scope = match AnalyzerQueryScope::with_compatible_semantic_model_input(
            self.analyzer,
            self.semantic_model_input.clone(),
        ) {
            Ok(scope) => scope,
            Err(_) => {
                return BoundedResolution::Complete {
                    value: unavailable_type(
                        query.site,
                        "native_stale",
                        "Go receiver request conflicts with the outer model selection".into(),
                    ),
                    work: ReceiverAnalysisWork::default(),
                };
            }
        };
        brokk_bifrost_analysis::analyzer::languages::ReceiverRequest::resolve_type(
            self.request.as_mut(),
            query,
        )
    }

    fn resolve_definition(
        &mut self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        let _scope = match AnalyzerQueryScope::with_compatible_semantic_model_input(
            self.analyzer,
            self.semantic_model_input.clone(),
        ) {
            Ok(scope) => scope,
            Err(_) => {
                return unavailable_go_definition_open(
                    query,
                    "native_stale",
                    "Go receiver request conflicts with the outer model selection".into(),
                )
                .map(|value| value.outcome);
            }
        };
        brokk_bifrost_analysis::analyzer::languages::ReceiverRequest::resolve_definition(
            self.request.as_mut(),
            query,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn activate_receiver_models_for_test(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
) -> brokk_bifrost_analysis::analyzer::semantic_model::SemanticPackCatalog {
    activate_receiver_models_for_test_with_read(analyzer).0
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn activate_receiver_models_for_test_with_read(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
) -> (
    brokk_bifrost_analysis::analyzer::semantic_model::SemanticPackCatalog,
    SemanticModelActivationRead,
) {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CatalogOptions, CompilerOptions, SemanticModelActivationRequest,
        SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome, SemanticPackCatalog,
        SessionPackSource, SessionPackSourceKind, acquire_active_semantic_models_with_read,
        compile_pack,
    };
    use serde_json::json;
    let declarations = brokk_bifrost_analysis::analyzer::semantic_model::overlay::go_extra_support_0::go_external_receiver_test_overlay();
    let mut types = Vec::new();
    let mut members = Vec::new();
    let (declarations, complete) = declarations.symbols();
    assert!(complete, "receiver fixture requires complete symbols");
    let ids = declarations
        .iter()
        .enumerate()
        .map(|(index, declaration)| (declaration.id.clone(), format!("symbol-{index}")))
        .collect::<std::collections::HashMap<_, _>>();
    for declaration in declarations {
        let locator = json!({"kind":"artifact", "path":"synthetic/receiver.go", "symbol":declaration.qualified_name});
        if let Some(owner) = &declaration.owner_id {
            members.push(json!({"id":ids[declaration.id.as_str()], "owner":ids[owner.as_str()], "name":declaration.name,
                "member_kind":"method", "visibility":"public", "is_static":false,
                "signature":declaration.structured_signature, "receiver":declaration.receiver, "locator":locator}));
        } else {
            let kind = match declaration.kind {
                SemanticModelSymbolKind::Module => "module",
                SemanticModelSymbolKind::Struct => "struct",
                _ => unreachable!("receiver fixture supplies modules and structs"),
            };
            types.push(
                json!({"id":ids[declaration.id.as_str()], "name":declaration.qualified_name, "type_kind":kind,
                "aliases":declaration.aliases, "visibility":"public", "locator":locator}),
            );
        }
    }
    let authored: AuthoredSemanticModelPack = serde_json::from_value(json!({
        "schema_version":brokk_bifrost_analysis::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
        "language":"go", "ecosystem":"go-module", "pack_id":"test.go-selected-receivers", "version":"1.0.0",
        "compatibility":{}, "license":"MIT", "safety":{"generated_code_only":false,"review_required":false},
        "producer":{"name":"test-only","version":"1.0.0"}, "completeness":"complete",
        "provenance":{"source":"Synthetic engine receiver fixture, activated through the selected model catalog"},
        "shards":[{"id":"declarations", "activation":[{}], "payload":{"kind":"declaration_facts", "types":types, "members":members}}],
    })).unwrap();
    let compiled = compile_pack(&authored, &CompilerOptions::default()).unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    catalog
        .register_compiled_pack(
            &compiled,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:go-selected-receivers".into(),
            },
        )
        .unwrap();
    let activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        evidence: vec![
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".into(),
                ecosystem: "go-module".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
        ],
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    let (outcome, read) = acquire_active_semantic_models_with_read(
        analyzer,
        &catalog,
        None,
        &activation,
        &brokk_bifrost_core::cancellation::CancellationToken::new(),
    );
    assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
    (catalog, read)
}

#[cfg(any(test, feature = "test-support"))]
impl<'a> GoNativePointRequest<'a> {
    fn concrete_operation_for_test(
        &self,
    ) -> Box<
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperation<
            'a,
            'a,
        >,
    > {
        let captured = self.operation.captured_input_for_test();
        match brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(self.go.inner.analyzer_store().as_ref()).open_selected_resolution_operation(captured.input(), &CancellationToken::new()).unwrap() {
brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
outcome => panic!("inspection operation: {outcome:?}"),
}
    }
}
