//! C and C++ lowering into the language-neutral executable-semantics IR.
//!
//! This module deliberately interprets tree-sitter nodes and fields directly.
//! Graph construction, abrupt-completion routing, cleanup specialization, and
//! physical adjacency storage remain owned by the shared semantic substrate.

use brokk_bifrost_analysis::analyzer::semantic::inventory::*;
use brokk_bifrost_analysis::analyzer::semantic::lowering::*;

use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType;

use brokk_bifrost_analysis::analyzer::declared_scalar::binding_nodes;

use brokk_bifrost_analysis::analyzer::semantic::lowering::ConditionTargets;

use brokk_bifrost_analysis::analyzer::semantic::lowering::ProcedureWork;

use brokk_bifrost_analysis::analyzer::semantic::lowering::ProcedureWorkHandler;

use brokk_bifrost_analysis::analyzer::semantic::lowering::ShortCircuitKind;

use brokk_bifrost_analysis::analyzer::semantic::lowering::dispatch_procedure_work;

use brokk_bifrost_analysis::analyzer::semantic::lowering::emit_cleanup_completion_route;

use brokk_bifrost_analysis::analyzer::semantic::lowering::field_matches;

use brokk_bifrost_analysis::analyzer::semantic::lowering::schedule_sequential_work;

use brokk_bifrost_analysis::analyzer::semantic::lowering::schedule_short_circuit_condition;

use brokk_bifrost_analysis::analyzer::semantic::lowering::unique_map_value;

use brokk_bifrost_analysis::analyzer::tree_walk::call_arguments;
use brokk_bifrost_core::analyzer::model::{StructuredTypeIdentity, StructuredTypeNodeView};
use brokk_bifrost_core::analyzer::structural::adapter_helpers::is_spread_argument_node;
use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;
use brokk_bifrost_cpp::call_match::cpp_literal_arg_type;
use brokk_bifrost_cpp::declarations::enclosing_cpp_namespace_nodes;
use brokk_bifrost_cpp::declarations::{
    cpp_callable_declaration_return_type_identity, cpp_declaration_type_identity,
    cpp_structured_type_path, normalize_cpp_whitespace,
};
use brokk_bifrost_cpp::graph::resolver::{
    cpp_member_call_callee, is_recovered_declaration_scope_container,
};
use brokk_bifrost_cpp::raii::CppTemporaryFreeCallIndex;
use brokk_bifrost_cpp::structural::{
    constructor_scope_matches_name, declarator_binds_reference, declarator_name_node,
};
use tree_sitter::Node;

use crate::analyzer::cpp::expression_branch_facts::has_atomic_qualifier;

use crate::analyzer::cpp::expression_branch_facts::has_object_qualifier;

use crate::analyzer::cpp::external::CppExternalTypeModelResolution;

use crate::analyzer::cpp::external::external_namespace_model_resolution;

use crate::analyzer::cpp::external::external_structured_type_model_resolution;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner_with_nodes;

use brokk_bifrost_analysis::analyzer::semantic::cfg::CompletionKind;

use brokk_bifrost_analysis::analyzer::semantic::cfg::CompletionRequest;

use brokk_bifrost_analysis::analyzer::semantic::cfg::ProcedureCfgBuilder;

use brokk_bifrost_analysis::analyzer::semantic::cfg::ScopeBinding;

use brokk_bifrost_analysis::analyzer::semantic::cfg::ScopeFrameId;

use brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer;

use brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity;

use brokk_bifrost_analysis::analyzer::semantic::*;

use brokk_bifrost_analysis::analyzer::semantic_model::ExplicitValueOperation;

use brokk_bifrost_analysis::analyzer::semantic_model::ImplicitOperation;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMemberTargetDisposition;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeMoveSemantics;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_core::analyzer::tree_walk::WalkControl;

use brokk_bifrost_core::analyzer::tree_walk::try_walk_named_tree_preorder;

use brokk_bifrost_analysis::analyzer::usages::callable_signature::agreed_callable_identity;

use brokk_bifrost_analysis::analyzer::usages::callable_signature::callable_signature_reports;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use crate::analyzer::usages::get_definition::cpp::CppBoundedLocalBindingIndex;

use crate::analyzer::usages::get_definition::cpp::cpp_bounded_local_binding_index;

use crate::analyzer::usages::get_definition::cpp::resolve_cpp_bounded;

use crate::analyzer::usages::get_definition::cpp::resolve_cpp_bounded_with_known_local_names;

use brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_call_target_batch_with_source;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use crate::analyzer::CppAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_core::text_utils::find_line_index_for_offset;
use std::sync::Arc;

/// The cpp adapter lever (#11570): `levers/cpp-adapter.tokens`. Add a line there
/// when a change alters the semantics this lowerer publishes for unchanged
/// source; see `.agents/docs/cache-identity-levers.md`.
fn adapter_version() -> &'static [u8] {
    brokk_bifrost_core::lever_label!("cpp-cfg-values", "cpp-adapter.tokens").as_bytes()
}

/// Procedure-local source roles for both C and C++. The two dialects share
/// tree-sitter syntax for the control constructs covered by B2 and B3; their
/// semantic lowerings publish the exact entries and loop sites below.
pub(crate) const PROCEDURE_SYNTAX_ROLES:
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles =
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles {
        statement_kind: cpp_statement_kind,
        loop_site: cpp_loop_site,
        loop_site_with_source: None,
        procedure_matches: cpp_procedure_matches,
        nested_procedure: cpp_nested_execution_boundary_for_roles,
    };

fn cpp_statement_kind(node: Node<'_>) -> Option<&'static str> {
    // A switch compound statement is a label-dispatch region, not an
    // executable statement with an entry of its own. The statements before
    // the first case label remain children of this region and are still
    // candidates: they have no legal switch entry and are genuinely
    // unreachable.
    if node.kind() == "compound_statement"
        && node.parent().is_some_and(|parent| {
            parent.kind() == "switch_statement"
                && parent
                    .child_by_field_name("body")
                    .is_some_and(|body| body.id() == node.id())
        })
    {
        return None;
    }
    Some(match node.kind() {
        "compound_statement" => "block",
        "expression_statement" => "expression",
        "declaration" => "local_declaration",
        "field_declaration" => "declaration",
        // The list only groups the individual initializer expressions, each
        // of which has its own CFG entry and statement assessment.
        "field_initializer_list" => return None,
        "field_initializer" => "expression",
        "init_statement" => {
            let mut cursor = node.walk();
            let child = node
                .named_children(&mut cursor)
                .find(|child| !child.is_extra());
            match child.map(|child| child.kind()) {
                Some("declaration") => "local_declaration",
                Some("expression_statement") => "expression",
                Some("alias_declaration" | "type_definition") => "declaration",
                // Do not guess a category for unknown or recovered syntax.
                _ => return None,
            }
        }
        "return_statement" | "co_return_statement" => "return",
        "throw_statement" => "throw",
        "break_statement" => "break",
        "continue_statement" => "continue",
        "goto_statement" | "seh_leave_statement" => "goto",
        "if_statement" => "if",
        "while_statement" => "while",
        "do_statement" => "do",
        "for_statement" => "for",
        // C++ range-for is a statement for B2, but is deliberately not a B3
        // conditional loop site because it is an iteration construct.
        "for_range_loop" => "enhanced_for",
        "switch_statement" => "switch",
        "case_statement" => "labeled",
        "try_statement" | "seh_try_statement" => "try",
        "co_yield_statement" => "yield",
        "empty_statement" => "empty",
        "attributed_statement" => "attributed",
        _ => return None,
    })
}

fn cpp_loop_site(
    node: Node<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::loop_facts::LoopSyntax<'_>> {
    use brokk_bifrost_analysis::analyzer::loop_facts::LoopKind;

    use brokk_bifrost_analysis::analyzer::loop_facts::LoopSyntax;
    let kind = match node.kind() {
        "while_statement" => LoopKind::While,
        "do_statement" => LoopKind::Do,
        "for_statement" => LoopKind::For,
        _ => return None,
    };
    Some(LoopSyntax {
        kind,
        body: node.child_by_field_name("body"),
        condition: node.child_by_field_name("condition"),
    })
}

fn cpp_procedure_matches(kind: ProcedureKind, node: Node<'_>) -> bool {
    match kind {
        ProcedureKind::Lambda => node.kind() == "lambda_expression",
        _ => node.kind() == "function_definition",
    }
}

fn cpp_nested_execution_boundary_for_roles(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_definition"
            | "lambda_expression"
            | "namespace_definition"
            | "class_specifier"
            | "struct_specifier"
            | "union_specifier"
            | "enum_specifier"
            | "template_declaration"
    )
}

/// Occurrence rows of one declaration the declared-type reader decides: an
/// in-class member prototype beside the out-of-line definition that completes
/// it (#3508). More rows mean the declaration describes more than one callable,
/// which this reader cannot name a return type for.
const DECIDABLE_OCCURRENCE_ROWS: usize = 2;

impl_program_semantics_provider!(CppAnalyzer, |analyzer| CppSemanticLowerer::new(analyzer));

struct CppSemanticLowerer<'a> {
    analyzer: &'a CppAnalyzer,
    dependencies: DependencyFingerprint,
}

impl<'a> CppSemanticLowerer<'a> {
    fn new(analyzer: &'a CppAnalyzer) -> Self {
        let snapshot = analyzer.active_semantic_model_snapshot();
        let dependencies = semantic_model_overlay_dependency_fingerprint(
            snapshot.as_deref(),
            b"cpp-semantic-model-set-v1\0",
        );
        Self {
            analyzer,
            dependencies,
        }
    }
}

pub(super) fn policy_lowering_identity(
    models: Option<&brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
) -> SemanticAdapterIdentity {
    lowering_identity_for_dependencies(semantic_model_dependency_fingerprint(
        models,
        b"cpp-semantic-model-set-v1\0",
    ))
}

fn lowering_identity_for_dependencies(
    dependencies: DependencyFingerprint,
) -> SemanticAdapterIdentity {
    SemanticAdapterIdentity::for_adapter(
        "cpp",
        adapter_version(),
        b"cpp-intrafile-execution-defaults-v1",
        dependencies,
    )
}

impl ProgramSemanticsLowerer for CppSemanticLowerer<'_> {
    fn identity(&self) -> SemanticAdapterIdentity {
        lowering_identity_for_dependencies(self.dependencies)
    }

    fn capabilities(&self) -> SemanticCapabilities {
        cpp_capabilities()
    }

    fn lower(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
        _memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError> {
        let (inventory, initial_work) =
            match enumerate_procedures(self.analyzer, file, prepared, budget, cancellation)?
                .into_lowering_input()
            {
                ProcedureLoweringInput::Complete {
                    value,
                    initial_work,
                } => (value, initial_work),
                ProcedureLoweringInput::Stopped(outcome) => return Ok(outcome),
            };

        let function_procedures = Arc::new(FunctionProcedureIndex::new(&inventory.specs));
        let file_names = CppFileNames::build(prepared.source(), prepared.tree().root_node());
        let resolved_call_facts = resolve_function_declaration_calls(
            self.analyzer,
            file,
            prepared,
            &inventory.specs,
            cancellation,
        );
        let resolved_call_ids = Arc::new(resolved_call_facts.resolved_call_ids);
        let resolved_function_targets = Arc::new(resolved_call_facts.resolved_function_targets);
        let ProcedureInventory {
            specs,
            member_declarations,
            file_facts,
        } = inventory;
        // Parent lookup is a property of the prepared translation unit, not
        // of an individual callable.  Building this index inside
        // `lower_procedure` rebuilt one hash table for every procedure and
        // made large headers quadratic in their number of callables.
        let ancestry = ParentIndex::new(prepared.tree().root_node());
        lower_procedure_batch(
            &specs,
            initial_work,
            budget,
            cancellation,
            |spec, staged_budget, cancellation| {
                lower_procedure(
                    self.analyzer,
                    file,
                    prepared,
                    spec,
                    &ancestry,
                    &member_declarations,
                    &file_names,
                    &file_facts.trivial_types,
                    &file_facts.scalar_types,
                    &file_facts.function_like_macros,
                    &file_facts.object_like_macros,
                    &file_facts.noreturn_names,
                    Arc::clone(&resolved_call_ids),
                    Arc::clone(&resolved_function_targets),
                    Arc::clone(&function_procedures),
                    staged_budget,
                    cancellation,
                )
            },
        )
    }
}

/// Resolve C/C++ call declarations once for the translation unit. The normal
/// lowering call effect deliberately keeps local call-target dispatch open,
/// but B2 also needs to distinguish an unresolved C call that could be a
/// header macro from a call whose callee is a structured function declaration.
/// Keeping this as one source batch avoids repeating a resolver walk for every
/// procedure or every candidate.
#[derive(Default)]
struct ResolvedCallFacts {
    resolved_call_ids: HashSet<usize>,
    resolved_function_targets: HashMap<usize, CodeUnit>,
}

fn resolve_function_declaration_calls(
    analyzer: &CppAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    specs: &[ProcedureSpec<'_>],
    cancellation: &CancellationToken,
) -> ResolvedCallFacts {
    let is_c_source = file
        .rel_path()
        .extension()
        .and_then(|extension| extension.to_str())
        == Some("c");
    let mut requests = Vec::new();
    let mut call_ids = Vec::new();
    let mut local_names_by_request = Vec::new();
    let mut local_bindings_by_request = Vec::new();
    let mut macro_names_by_request = Vec::new();
    if is_c_source {
        let mut stack = vec![prepared.tree().root_node()];
        while let Some(node) = stack.pop() {
            add_function_declaration_request(
                node,
                file,
                &mut requests,
                &mut call_ids,
                None,
                prepared.source(),
            );
            stack.extend(named_children(node));
        }
    } else {
        // A C++ unresolved call is relevant to the semantic gap only when an
        // argument can carry a local or parameter value. Walk each callable
        // separately so a large header does not resolve calls in declarations,
        // namespace initializers, or unrelated functions that cannot affect
        // this procedure's local-argument proof. Nested callables have their
        // own spec and are skipped here.
        let macro_names = Arc::new(cpp_macro_names_in_tree(
            prepared.tree().root_node(),
            prepared.source(),
        ));
        for spec in specs {
            let local_names = Arc::new(local_names_for_call_resolution(
                spec.callable,
                prepared.source(),
            ));
            let local_bindings = Arc::new(cpp_bounded_local_binding_index(
                spec.callable,
                prepared.source(),
            ));
            let request_start = requests.len();
            let mut stack = vec![spec.callable];
            while let Some(node) = stack.pop() {
                if node.id() != spec.callable.id() && cpp_nested_execution_boundary(node) {
                    continue;
                }
                add_function_declaration_request(
                    node,
                    file,
                    &mut requests,
                    &mut call_ids,
                    Some(local_names.as_ref()),
                    prepared.source(),
                );
                stack.extend(named_children(node));
            }
            for _ in request_start..requests.len() {
                local_names_by_request.push(Arc::clone(&local_names));
                local_bindings_by_request.push(Arc::clone(&local_bindings));
                macro_names_by_request.push(Arc::clone(&macro_names));
            }
        }
    }
    if requests.is_empty() {
        return ResolvedCallFacts::default();
    }
    let mut facts = ResolvedCallFacts::default();
    if is_c_source {
        let scope = AnalyzerQueryScope::new(analyzer);
        let outcomes = resolve_call_target_batch_with_source(
            analyzer,
            scope.token(),
            requests,
            file.clone(),
            Arc::from(prepared.source()),
            Some(cancellation),
        );
        for (call_id, outcome) in call_ids.into_iter().zip(outcomes) {
            record_resolved_call_fact(&mut facts, call_id, &outcome.outcome);
        }
    } else {
        // The full C++ navigation batch performs declaration-occurrence and
        // body-selection work for every request. Semantic lowering needs only
        // the bounded callable target, so use the receiver resolver directly
        // for C++ calls and retain the same resolved/ambiguous distinction.
        // Keep one analyzer query scope for the whole translation unit: the
        // bounded resolver is still per-call, but its relational definition
        // memo is safely reusable across those calls.
        let scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
        assert_eq!(local_names_by_request.len(), requests.len());
        assert_eq!(local_bindings_by_request.len(), requests.len());
        assert_eq!(macro_names_by_request.len(), requests.len());
        for ((((call_id, request), local_names), local_bindings), macro_names) in call_ids
            .into_iter()
            .zip(requests)
            .zip(local_names_by_request)
            .zip(local_bindings_by_request)
            .zip(macro_names_by_request)
        {
            if let Some(outcome) = resolve_cpp_call_target(
                analyzer,
                file,
                prepared,
                &request,
                local_names.as_ref(),
                local_bindings.as_ref(),
                macro_names.as_ref(),
                cancellation,
            ) {
                record_resolved_call_fact(&mut facts, call_id, &outcome);
            }
        }
        if let Err(reason) = scope.read_completion() {
            analyzer.record_query_incomplete(reason);
        }
    }
    facts
}

fn record_resolved_call_fact(
    facts: &mut ResolvedCallFacts,
    call_id: usize,
    outcome: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome,
) {
    if outcome.status == DefinitionLookupStatus::Resolved
        && outcome.definitions.iter().any(CodeUnit::is_function)
    {
        facts.resolved_call_ids.insert(call_id);
        if let [definition] = outcome.definitions.as_slice() {
            facts
                .resolved_function_targets
                .insert(call_id, definition.clone());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_cpp_call_target(
    analyzer: &CppAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    request: &DefinitionLookupRequest,
    known_local_names: &HashSet<Box<str>>,
    local_bindings: &CppBoundedLocalBindingIndex<'_>,
    macro_names: &HashSet<Box<str>>,
    cancellation: &CancellationToken,
) -> Option<brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome> {
    let site = cpp_call_reference_site(file, prepared, request)?;
    match resolve_cpp_bounded_with_known_local_names(
        analyzer,
        file,
        prepared.source(),
        Some(prepared.tree()),
        &site,
        ReceiverAnalysisBudget::default(),
        Some(cancellation),
        known_local_names,
        Some(local_bindings),
        Some(macro_names),
    ) {
        BoundedResolution::Complete { value, .. } => Some(value),
        BoundedResolution::Exceeded { .. }
        | BoundedResolution::Unavailable { .. }
        | BoundedResolution::Cancelled { .. } => None,
    }
}

fn cpp_call_reference_site(
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    request: &DefinitionLookupRequest,
) -> Option<ResolvedReferenceSite> {
    let start = request.start_byte?;
    let end = request.end_byte?;
    let text = prepared.source().get(start..end)?.to_owned();
    let line_starts = prepared.line_starts();
    Some(ResolvedReferenceSite {
        path: brokk_bifrost_core::path_utils::rel_path_string(file),
        text,
        range: brokk_bifrost_core::analyzer::model::Range {
            start_byte: start,
            end_byte: end,
            start_line: find_line_index_for_offset(line_starts, start) + 1,
            end_line: find_line_index_for_offset(line_starts, end.saturating_sub(1)) + 1,
        },
        focus_start_byte: start,
        focus_end_byte: end,
    })
}

fn add_function_declaration_request(
    node: Node<'_>,
    file: &ProjectFile,
    requests: &mut Vec<DefinitionLookupRequest>,
    call_ids: &mut Vec<usize>,
    local_names: Option<&HashSet<Box<str>>>,
    source: &str,
) {
    if node.kind() != "call_expression"
        || local_names.is_some_and(|names| !call_has_local_argument(node, names, source))
    {
        return;
    }
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    let function = cpp_member_call_callee(function);
    requests.push(DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(function.start_byte()),
        end_byte: Some(function.end_byte()),
    });
    call_ids.push(node.id());
}

fn call_has_local_argument(call: Node<'_>, local_names: &HashSet<Box<str>>, source: &str) -> bool {
    let mut stack = call_arguments(call);
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier"
            && nonempty_node_text(source, node).is_some_and(|name| local_names.contains(name))
        {
            return true;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

fn local_names_for_call_resolution(callable: Node<'_>, source: &str) -> HashSet<Box<str>> {
    let mut names = HashSet::default();
    let mut stack = vec![callable];
    while let Some(node) = stack.pop() {
        if node.id() != callable.id() && cpp_nested_execution_boundary(node) {
            continue;
        }
        match node.kind() {
            "parameter_declaration" | "optional_parameter_declaration" => {
                if let Some(declarator) = node.child_by_field_name("declarator")
                    && let Some(name) = declarator_name_node(declarator)
                    && let Some(text) = nonempty_node_text(source, name)
                {
                    names.insert(Box::<str>::from(text));
                }
            }
            "declaration" => {
                for declarator in cpp_local_declarators(node) {
                    if let Some(name) = declarator_name_node(declarator)
                        && let Some(text) = nonempty_node_text(source, name)
                    {
                        names.insert(Box::<str>::from(text));
                    }
                }
            }
            "catch_clause" => {
                if let Some(parameter) = catch_clause_parameter(node)
                    && let Some(declarator) = parameter.child_by_field_name("declarator")
                    && let Some(name) = declarator_name_node(declarator)
                    && let Some(text) = nonempty_node_text(source, name)
                {
                    names.insert(Box::<str>::from(text));
                }
            }
            "structured_binding_declarator" | "lambda_capture" => {
                let mut bindings = vec![node];
                while let Some(binding) = bindings.pop() {
                    if binding.kind() == "identifier"
                        && let Some(text) = nonempty_node_text(source, binding)
                    {
                        names.insert(Box::<str>::from(text));
                    }
                    bindings.extend(named_children(binding));
                }
            }
            "lambda_capture_initializer" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let name = declarator_name_node(left).unwrap_or(left);
                    if name.kind() == "identifier"
                        && let Some(text) = nonempty_node_text(source, name)
                    {
                        names.insert(Box::<str>::from(text));
                    }
                }
            }
            _ => {}
        }
        stack.extend(named_children(node));
    }
    names
}

fn cpp_macro_names_in_tree(root: Node<'_>, source: &str) -> HashSet<Box<str>> {
    let mut names = HashSet::default();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "preproc_def" | "preproc_function_def")
            && let Some(name) = node.child_by_field_name("name")
            && let Some(text) = nonempty_node_text(source, name)
        {
            names.insert(Box::<str>::from(text));
        }
        stack.extend(named_children(node));
    }
    names
}

fn cpp_capabilities() -> SemanticCapabilities {
    let mut builder =
        brokk_bifrost_analysis::analyzer::semantic::capabilities::tree_sitter_adapter_capabilities(
        );
    for capability in [
        // Partial, not complete: a write or read through a member, element, or
        // static target becomes a `MemoryStore`/`MemoryLoad` against a
        // structured location, but whether that location is the *declared*
        // member is only known when this file can resolve the base's type, and
        // an element is only addressed when the subscript is constant and the
        // base is provably an array. Every other occurrence publishes its own
        // location-subject gap (#2666, #2665).
        SemanticCapability::StaticMemory,
        SemanticCapability::ConcurrentSpawn,
        SemanticCapability::AsyncSuspendResume,
        SemanticCapability::GeneratorSuspension,
    ] {
        builder = builder.partial(capability);
    }
    // GuardFacts stays partial: every decision this adapter's condition lowering reaches
    // publishes a row, and a literal constant condition publishes the
    // constant it folded on. Comparisons, null tests, and every other
    // condition are recorded `Opaque` rather than normalized (#2443).
    builder.build()
}

#[derive(Clone)]
struct ProcedureSpec<'tree> {
    id: ProcedureId,
    body: Node<'tree>,
    callable: Node<'tree>,
    locator: SemanticLocator,
    lexical_parent: Option<ProcedureId>,
    kind: ProcedureKind,
    properties: ProcedureProperties,
    has_implicit_object_context: bool,
    has_raii_boundaries: bool,
    raii_declarations: Vec<usize>,
    has_vla_boundaries: bool,
    has_preprocessing: bool,
    has_syntax_errors: bool,
    noexcept: NoexceptSpecification,
    is_noreturn: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoexceptSpecification {
    MayThrow,
    Unconditional,
    Conditional,
}

/// One data member of a class, struct, or union, as the enumeration pass sees
/// it.
///
/// `anchor` is the *declaration's* own source anchor, which is what makes two
/// occurrences of the same member -- a store in one statement and a load in
/// another -- agree on one [`MemoryLocationKind::Field`] identity instead of
/// each minting a location that only looks like the other.
#[derive(Debug, Clone)]
struct MemberDeclaration {
    anchor: SourceAnchor,
    /// A `static` data member is one class-wide slot addressed by nothing, so
    /// it is a [`MemoryLocationKind::Static`] rather than a field of a base.
    is_static: bool,
    /// Whether a `static` member sits inside a template declaration: a class
    /// template, a partial or explicit specialization, or a class nested in
    /// one. Such a member has one slot per specialization, and the
    /// declaration anchor names all of them at once.
    in_template: bool,
    /// Whether writing the member is the very object the written expression
    /// denotes: a pointer or reference member, or a member of fundamental
    /// type. Combined with `is_c_source` at the use site, this is the member's
    /// half of the same question [`cpp_identity_is_preserved`] asks of a local.
    identity_preserved: bool,
    /// The member's own declared type name, when it names one. This is what
    /// lets `a.b.c` find the type that declares `c` from the declaration of
    /// `b`, instead of stopping at the first hop.
    type_name: Option<Box<str>>,
}

/// Data members declared in this file, keyed by owning type and member name.
///
/// A `None` value records a name that more than one declaration in this file
/// claims. Such a name resolves to no single anchor, so an occurrence of it
/// declines rather than picking one arbitrarily.
type MemberDeclarations = HashMap<TypeMemberKey, Option<MemberDeclaration>>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TypeMemberKey {
    /// The enclosing namespace path, outermost first, so a `Holder` in two
    /// namespaces of one file stays two types.
    namespace: Box<[Box<str>]>,
    owner: Box<str>,
    name: Box<str>,
}

/// The class, struct, union, and enum names this file declares whose
/// construction and destruction provably run no user code.
///
/// A C++ automatic object of such a type opens no RAII boundary: there is no
/// destructor to run at scope exit and no constructor or conversion function
/// to run at initialization, so the cleanup, lifetime-call, and unwinding
/// declines those boundaries publish would be claims about code that does not
/// exist. Because those declines carry value, heap, and aliasing impact, an
/// unqualified "this scope has an automatic object" made every C++ procedure
/// holding a plain aggregate unprovable (#2666).
///
/// The proof is deliberately narrow and purely structural. A class name
/// qualifies only when every declaration of it in this file is a class body
///
/// - has no base-class clause,
/// - declares nothing but data members and access specifiers, so no
///   constructor, destructor, assignment operator, or virtual function,
/// - gives no member a default member initializer, and
/// - gives every member a type that is fundamental, a pointer or reference, or
///   another name proved trivial the same way.
///
/// An enum name qualifies when this file contains exactly one complete enum
/// definition for it and no struct, class, union, or alias reuses the name.
/// Forward declarations do not prove an enum's underlying object type is
/// available here, and repeated definitions remain ambiguous.
///
/// Anything this file cannot see -- a type from a header, a template
/// parameter, a name declared twice -- is absent from the set, and its objects
/// keep every boundary they had.
#[derive(Debug, Default)]
pub(crate) struct TrivialTypeIndex {
    names: HashSet<Box<str>>,
    enum_names: HashSet<Box<str>>,
}

impl TrivialTypeIndex {
    /// Build the index by fixpoint over the file's class bodies.
    ///
    /// The dependency `Middle { Leaf c; }` is resolved by iterating: each pass
    /// admits the candidates all of whose member types are already admitted,
    /// and the loop stops when a pass admits nothing new. At most one name is
    /// admitted per pass, so the iteration is bounded by the candidate count.
    fn build(source: &str, root: Node<'_>, include_cpp_types: bool) -> Self {
        // name -> member type names it depends on; `None` once a second,
        // conflicting declaration of the name is seen.
        let mut candidates: HashMap<Box<str>, Option<Vec<Box<str>>>> = HashMap::default();
        let mut conflicting_type_names = HashSet::default();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            stack.extend(named_children(node));
            match node.kind() {
                "struct_specifier" | "class_specifier" | "union_specifier" => {
                    if let Some(name) = node
                        .child_by_field_name("name")
                        .and_then(|name| nonempty_node_text(source, name))
                    {
                        conflicting_type_names.insert(Box::<str>::from(name));
                    }
                }
                "type_definition" | "alias_declaration" | "namespace_alias_definition" => {
                    conflicting_type_names.extend(declared_alias_names(source, node));
                }
                _ => {}
            }
            if !matches!(
                node.kind(),
                "struct_specifier" | "class_specifier" | "union_specifier"
            ) {
                continue;
            }
            if !include_cpp_types {
                continue;
            }
            let Some(name) = node
                .child_by_field_name("name")
                .and_then(|name| nonempty_node_text(source, name))
            else {
                continue;
            };
            let dependencies = trivial_body_dependencies(source, node);
            match candidates.entry(Box::from(name)) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(dependencies);
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    // A forward declaration carries no body and no members, so
                    // it neither proves nor disproves anything; a second body
                    // for one name is an ambiguity this file cannot settle.
                    if node.child_by_field_name("body").is_some() {
                        entry.insert(None);
                    }
                }
            }
        }
        let mut names: HashSet<Box<str>> = CPP_EXACT_SCALAR_TYPE_NAMES
            .iter()
            .map(|name| Box::<str>::from(*name))
            .collect();
        loop {
            let mut admitted = false;
            for (name, dependencies) in &candidates {
                if names.contains(name) {
                    continue;
                }
                let Some(dependencies) = dependencies else {
                    continue;
                };
                if dependencies
                    .iter()
                    .all(|dependency| names.contains(dependency))
                {
                    names.insert(name.clone());
                    admitted = true;
                }
            }
            if !admitted {
                break;
            }
        }
        let mut enum_definitions: HashMap<Box<str>, usize> = HashMap::default();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            stack.extend(named_children(node));
            if node.kind() != "enum_specifier" || node.child_by_field_name("body").is_none() {
                continue;
            }
            let Some(name) = node
                .child_by_field_name("name")
                .and_then(|name| nonempty_node_text(source, name))
            else {
                continue;
            };
            *enum_definitions.entry(Box::from(name)).or_default() += 1;
        }
        let enum_names = enum_definitions
            .into_iter()
            .filter_map(|(name, definitions)| {
                (definitions == 1 && !conflicting_type_names.contains(&name)).then_some(name)
            })
            .collect();
        Self { names, enum_names }
    }

    fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    fn contains_enum(&self, name: &str) -> bool {
        self.enum_names.contains(name)
    }

    /// A named enum is safe for an ordinary assignment only when its spelling
    /// cannot be shadowed by a nested namespace or class scope. The file-wide
    /// identity set has already rejected duplicate enum definitions and every
    /// struct/class/union/alias collision.
    pub(crate) fn named_enum_use_is_unambiguous(&self, source: &str, type_node: Node<'_>) -> bool {
        if type_node.kind() != "type_identifier"
            || !self.contains_enum(nonempty_node_text(source, type_node).unwrap_or_default())
        {
            return false;
        }
        let mut current = type_node.parent();
        while let Some(parent) = current {
            if matches!(
                parent.kind(),
                "namespace_definition" | "struct_specifier" | "class_specifier" | "union_specifier"
            ) {
                return false;
            }
            current = parent.parent();
        }
        true
    }

    fn declaration_is_enum(&self, source: &str, declaration: Node<'_>) -> bool {
        declared_type_name(source, declaration).is_some_and(|name| self.contains_enum(&name))
            && !cpp_declaration_is_function(declaration)
    }

    /// Whether every object `declaration` declares is of a proved-trivial
    /// type, so its construction and destruction run no user code.
    fn declaration_is_trivial(&self, source: &str, declaration: Node<'_>) -> bool {
        declared_type_name(source, declaration)
            .is_some_and(|name| self.contains(&name) || self.contains_enum(&name))
            // A declarator that introduces a function is not an object at all,
            // and the `type` field then names the return type.
            && !cpp_declaration_is_function(declaration)
    }

    fn estimated_retained_bytes(&self) -> usize {
        fn set_bytes(set: &HashSet<Box<str>>) -> usize {
            brokk_bifrost_core::allocation_size::allocation_size(
                set.capacity()
                    .saturating_mul(2 * std::mem::size_of::<Box<str>>() + 1),
            )
            .saturating_add(set.iter().fold(0usize, |bytes, name| {
                bytes.saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                    name.len(),
                ))
            }))
        }
        set_bytes(&self.names).saturating_add(set_bytes(&self.enum_names))
    }
}

/// Structured facts that are constant for one prepared translation unit.
///
/// The assignment policy and C++ semantic lowering both need the trivial-type
/// table. Keeping the macro names beside it prevents each procedure candidate
/// from re-walking the file and gives both consumers one bounded cache entry.
#[derive(Debug, Default)]
pub(crate) struct CppFileFacts {
    pub(crate) trivial_types: TrivialTypeIndex,
    pub(crate) scalar_types: CppScalarTypeIndex,
    pub(crate) function_like_macros: HashSet<Box<str>>,
    pub(crate) object_like_macros: HashSet<Box<str>>,
    pub(crate) noreturn_names: HashSet<Box<str>>,
}

/// Exact scalar aliases proved from the translation unit's structured type
/// declarations. Plain C and C++ `int`/`long` spellings are intentionally
/// absent: this adapter has no configured target data model, so their width is
/// implementation-defined. The reserved fixed-width implementation spellings
/// below are accepted as exact bases, and same-file typedef chains are reduced
/// to them once at file-facts construction.
#[derive(Debug, Default)]
pub(crate) struct CppScalarTypeIndex {
    aliases: HashMap<Box<str>, DeclaredScalarType>,
    ambiguous: HashSet<Box<str>>,
    /// Byte ranges of operands whose address is taken. The ranges are
    /// collected with the other file facts so each scalar candidate can
    /// exclude an escaped binding without re-walking the translation unit.
    address_taken_operands: Vec<(usize, usize)>,
    /// Initializer operands of local reference bindings. A direct binding
    /// aliases its initializer's storage, so the referent cannot keep a
    /// closed scalar fact when the alias identity is not modeled.
    reference_binding_operands: Vec<(usize, usize)>,
}

impl CppScalarTypeIndex {
    fn build(source: &str, root: Node<'_>) -> Self {
        let mut targets = HashMap::<Box<str>, Option<Box<str>>>::default();
        let mut ambiguous = HashSet::default();
        let mut non_scalar_aliases = HashSet::default();
        let mut conflicting_type_names = HashSet::default();
        let mut address_taken_operands = Vec::new();
        let mut reference_binding_operands = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            stack.extend(named_children(node));
            if node.kind() == "pointer_expression"
                && has_direct_token(node, "&")
                && let Some(argument) = node.child_by_field_name("argument")
            {
                address_taken_operands.push((argument.start_byte(), argument.end_byte()));
            }
            if node.kind() == "declaration" {
                for declarator in cpp_local_declarators(node) {
                    if declarator_binds_reference(declarator)
                        && let Some(initializer) = cpp_declarator_initializer(node, declarator)
                    {
                        reference_binding_operands
                            .push((initializer.start_byte(), initializer.end_byte()));
                    }
                }
            }
            if matches!(
                node.kind(),
                "struct_specifier" | "class_specifier" | "union_specifier" | "enum_specifier"
            ) && let Some(name) = node
                .child_by_field_name("name")
                .and_then(|name| nonempty_node_text(source, name))
            {
                conflicting_type_names.insert(Box::<str>::from(name));
            }
            let names = match node.kind() {
                "type_definition" => cpp_local_declarators(node)
                    .into_iter()
                    .filter_map(|declarator| {
                        let name = declarator_name_node(declarator)
                            .and_then(|name| nonempty_node_text(source, name))
                            .map(Box::<str>::from)?;
                        if [
                            "pointer_declarator",
                            "reference_declarator",
                            "array_declarator",
                            "function_declarator",
                        ]
                        .into_iter()
                        .any(|kind| cpp_declarator_contains_kind(declarator, kind))
                            || has_object_qualifier(source, node, declarator, "volatile")
                            || has_atomic_qualifier(source, node, declarator)
                        {
                            non_scalar_aliases.insert(name.clone());
                        }
                        Some(name)
                    })
                    .collect::<Vec<_>>(),
                "alias_declaration" => {
                    let Some(name) = node
                        .child_by_field_name("name")
                        .and_then(|name| nonempty_node_text(source, name))
                    else {
                        continue;
                    };
                    if node
                        .child_by_field_name("type")
                        .is_some_and(|type_node| cpp_type_node_is_non_scalar(source, type_node))
                    {
                        non_scalar_aliases.insert(Box::<str>::from(name));
                    }
                    vec![Box::<str>::from(name)]
                }
                _ => continue,
            };
            let target = node
                .child_by_field_name("type")
                .and_then(|type_node| {
                    cpp_exact_scalar_type_node(source, type_node)
                        .and_then(|_| {
                            source
                                .get(type_node.byte_range())
                                .map(normalize_cpp_whitespace)
                        })
                        .or_else(|| {
                            cpp_structured_type_path(type_node, source).map(|path| path.join("::"))
                        })
                })
                .map(Box::<str>::from);
            let file_scope = node
                .parent()
                .is_some_and(|parent| parent.kind() == "translation_unit");
            for name in names {
                if !file_scope {
                    ambiguous.insert(name);
                    continue;
                }
                match targets.entry(name) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(target.clone());
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        entry.insert(None);
                    }
                }
            }
        }

        let mut aliases = HashMap::default();
        for (name, target) in &targets {
            let Some(target) = target else {
                ambiguous.insert(name.clone());
                continue;
            };
            if non_scalar_aliases.contains(name.as_ref())
                || conflicting_type_names.contains(name.as_ref())
            {
                ambiguous.insert(name.clone());
                continue;
            }
            if let Some(scalar_type) = cpp_exact_scalar_type_name(target) {
                aliases.insert(name.clone(), scalar_type);
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for (name, target) in &targets {
                if aliases.contains_key(name) || ambiguous.contains(name) {
                    continue;
                }
                let Some(target) = target else {
                    continue;
                };
                if let Some(scalar_type) = aliases.get(target).copied() {
                    aliases.insert(name.clone(), scalar_type);
                    changed = true;
                }
            }
        }
        address_taken_operands.sort_unstable();
        reference_binding_operands.sort_unstable();
        Self {
            aliases,
            ambiguous,
            address_taken_operands,
            reference_binding_operands,
        }
    }

    fn scalar_type(&self, source: &str, type_node: Node<'_>) -> Option<DeclaredScalarType> {
        if let Some(scalar_type) = cpp_exact_scalar_type_node(source, type_node) {
            return Some(scalar_type);
        }
        if cpp_type_use_has_shadowing_scope(type_node) {
            return None;
        }
        let path = cpp_structured_type_path(type_node, source)?;
        let [name] = path.as_slice() else {
            return None;
        };
        let name = name.as_str();
        (!self.ambiguous.contains(name))
            .then(|| self.aliases.get(name).copied())
            .flatten()
    }

    fn estimated_retained_bytes(&self) -> usize {
        fn map_bytes<V>(map: &HashMap<Box<str>, V>) -> usize {
            brokk_bifrost_core::allocation_size::allocation_size(
                map.capacity()
                    .saturating_mul(2 * std::mem::size_of::<(Box<str>, V)>() + 1),
            )
            .saturating_add(map.keys().fold(0usize, |bytes, name| {
                bytes.saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                    name.len(),
                ))
            }))
        }
        fn set_bytes(set: &HashSet<Box<str>>) -> usize {
            brokk_bifrost_core::allocation_size::allocation_size(
                set.capacity()
                    .saturating_mul(2 * std::mem::size_of::<Box<str>>() + 1),
            )
            .saturating_add(set.iter().fold(0usize, |bytes, name| {
                bytes.saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                    name.len(),
                ))
            }))
        }
        std::mem::size_of::<Self>()
            .saturating_add(map_bytes(&self.aliases))
            .saturating_add(set_bytes(&self.ambiguous))
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.address_taken_operands
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(usize, usize)>()),
            ))
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.reference_binding_operands
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(usize, usize)>()),
            ))
    }
}

fn cpp_type_use_has_shadowing_scope(mut node: Node<'_>) -> bool {
    loop {
        if matches!(
            node.kind(),
            "namespace_definition"
                | "class_specifier"
                | "struct_specifier"
                | "union_specifier"
                | "template_declaration"
                | "template_parameter_list"
        ) {
            return true;
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        node = parent;
    }
}

fn cpp_type_node_is_non_scalar(source: &str, root: Node<'_>) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "pointer_type"
                | "reference_type"
                | "array_type"
                | "function_type"
                | "pointer_declarator"
                | "reference_declarator"
                | "array_declarator"
                | "function_declarator"
        ) {
            return true;
        }
        if node.kind() == "type_qualifier"
            && nonempty_node_text(source, node).is_some_and(|text| text == "volatile")
        {
            return true;
        }
        if matches!(node.kind(), "atomic_type_specifier" | "atomic_type")
            || nonempty_node_text(source, node).is_some_and(|text| text == "_Atomic")
        {
            return true;
        }
        stack.extend(named_children(node));
    }
    false
}

impl CppFileFacts {
    pub(crate) fn build(source: &str, root: Node<'_>, is_c_source: bool) -> Self {
        let mut trivial_types = TrivialTypeIndex::build(source, root, !is_c_source);
        let scalar_types = CppScalarTypeIndex::build(source, root);
        trivial_types
            .names
            .extend(scalar_types.aliases.keys().cloned());
        let mut function_like_macros = HashSet::default();
        let mut object_like_macros = HashSet::default();
        let mut noreturn_names = HashSet::default();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "preproc_function_def" => {
                    if let Some(name) = node
                        .child_by_field_name("name")
                        .and_then(|name| nonempty_node_text(source, name))
                    {
                        function_like_macros.insert(Box::<str>::from(name));
                    }
                }
                "preproc_def" => {
                    if let Some(name) = node
                        .child_by_field_name("name")
                        .and_then(|name| nonempty_node_text(source, name))
                    {
                        object_like_macros.insert(Box::<str>::from(name));
                    }
                }
                "function_definition"
                    if cpp_function_is_noreturn(source, node)
                        && callable_name(source, node).is_some() =>
                {
                    noreturn_names.insert(callable_name(source, node).expect("checked name"));
                }
                _ => {}
            }
            stack.extend(named_children(node));
        }
        Self {
            trivial_types,
            scalar_types,
            function_like_macros,
            object_like_macros,
            noreturn_names,
        }
    }

    pub(crate) fn estimated_retained_bytes(&self) -> usize {
        fn set_bytes(set: &HashSet<Box<str>>) -> usize {
            brokk_bifrost_core::allocation_size::allocation_size(
                set.capacity()
                    .saturating_mul(2 * std::mem::size_of::<Box<str>>() + 1),
            )
            .saturating_add(set.iter().fold(0usize, |bytes, name| {
                bytes.saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                    name.len(),
                ))
            }))
        }
        std::mem::size_of::<Self>()
            .saturating_add(set_bytes(&self.function_like_macros))
            .saturating_add(set_bytes(&self.object_like_macros))
            .saturating_add(set_bytes(&self.noreturn_names))
            .saturating_add(self.scalar_types.estimated_retained_bytes())
            .saturating_add(self.trivial_types.estimated_retained_bytes())
    }
}

const CPP_EXACT_SCALAR_TYPE_NAMES: &[&str] = &[
    "bool",
    "_Bool",
    "__int8",
    "signed __int8",
    "__int16",
    "signed __int16",
    "__int32",
    "signed __int32",
    "__int64",
    "signed __int64",
    "unsigned __int8",
    "unsigned __int16",
    "unsigned __int32",
    "unsigned __int64",
];

fn cpp_exact_scalar_type_name(name: &str) -> Option<DeclaredScalarType> {
    match name {
        "bool" | "_Bool" => Some(DeclaredScalarType::Boolean),
        "__int8" => Some(DeclaredScalarType::Signed(8)),
        "signed __int8" => Some(DeclaredScalarType::Signed(8)),
        "__int16" => Some(DeclaredScalarType::Signed(16)),
        "signed __int16" => Some(DeclaredScalarType::Signed(16)),
        "__int32" => Some(DeclaredScalarType::Signed(32)),
        "signed __int32" => Some(DeclaredScalarType::Signed(32)),
        "__int64" => Some(DeclaredScalarType::Signed(64)),
        "signed __int64" => Some(DeclaredScalarType::Signed(64)),
        "unsigned __int8" => Some(DeclaredScalarType::Unsigned(8)),
        "unsigned __int16" => Some(DeclaredScalarType::Unsigned(16)),
        "unsigned __int32" => Some(DeclaredScalarType::Unsigned(32)),
        "unsigned __int64" => Some(DeclaredScalarType::Unsigned(64)),
        _ => None,
    }
}

fn cpp_exact_scalar_type_node(source: &str, type_node: Node<'_>) -> Option<DeclaredScalarType> {
    cpp_exact_scalar_type_name(&normalize_cpp_whitespace(
        source.get(type_node.byte_range())?,
    ))
}

fn cpp_exact_scalar_value_node(source: &str, value_node: Node<'_>) -> Option<DeclaredScalarType> {
    if matches!(value_node.kind(), "true" | "false")
        || source
            .get(value_node.byte_range())
            .is_some_and(|text| matches!(text, "true" | "false"))
    {
        return Some(DeclaredScalarType::Boolean);
    }
    cpp_exact_scalar_type_node(source, value_node)
}

fn cpp_scalar_type_for_declaration(
    source: &str,
    declaration: Node<'_>,
    declarator: Node<'_>,
    scalar_types: &CppScalarTypeIndex,
) -> Option<DeclaredScalarType> {
    if has_object_qualifier(source, declaration, declarator, "volatile")
        || has_atomic_qualifier(source, declaration, declarator)
        || has_storage_class(source, declaration, "static")
        || has_storage_class(source, declaration, "thread_local")
        // The grammar has no C11 `_Thread_local` keyword: it parses that word,
        // like any unexpanded object-like macro in the specifier run, as a
        // `macro_modifier`, whose expansion may be a storage class or qualifier.
        || named_children(declaration)
            .into_iter()
            .any(|child| child.kind() == "macro_modifier")
        || cpp_declarator_contains_kind(declarator, "pointer_declarator")
        || cpp_declarator_contains_kind(declarator, "reference_declarator")
        || cpp_declarator_contains_kind(declarator, "array_declarator")
        || cpp_declarator_contains_kind(declarator, "function_declarator")
    {
        return None;
    }
    let type_node = declaration.child_by_field_name("type")?;
    scalar_types.scalar_type(source, type_node).or_else(|| {
        (type_node.kind() == "placeholder_type_specifier")
            .then(|| cpp_declarator_initializer(declaration, declarator))
            .flatten()
            .and_then(|initializer| cpp_exact_scalar_value_node(source, initializer))
    })
}

pub(crate) fn cpp_binding_declaration<'tree>(
    parameter: bool,
    node: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    if parameter {
        let declaration =
            std::iter::successors(Some(node), |current| current.parent()).find(|current| {
                matches!(
                    current.kind(),
                    "parameter_declaration" | "optional_parameter_declaration"
                )
            })?;
        return declaration
            .child_by_field_name("declarator")
            .map(|declarator| (declaration, declarator));
    }
    let declaration = std::iter::successors(Some(node), |current| current.parent())
        .find(|current| current.kind() == "declaration")?;
    let name = node.id();
    cpp_local_declarators(declaration)
        .into_iter()
        .find(|declarator| {
            declarator_name_node(*declarator).is_some_and(|candidate| candidate.id() == name)
        })
        .map(|declarator| (declaration, declarator))
}

/// The C/C++ scalar type of each non-volatile, by-value local or parameter
/// whose exact representation is established by this file's structured type
/// facts. Implementation-defined `int`, `long`, ordinary `char`, enums,
/// floating types and user-defined aliases remain untyped.
pub(crate) fn cpp_declared_scalar_types(
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
    scalar_types: &CppScalarTypeIndex,
) -> Vec<(ValueId, DeclaredScalarType)> {
    let unstable_bindings = cpp_unstable_scalar_bindings(procedure, prepared, scalar_types);
    binding_nodes(procedure, prepared)
        .into_iter()
        .filter_map(|(value, parameter, node)| {
            if unstable_bindings.contains(&value) {
                return None;
            }
            let (declaration, declarator) = cpp_binding_declaration(parameter, node)?;
            let scalar_type = cpp_scalar_type_for_declaration(
                prepared.source(),
                declaration,
                declarator,
                scalar_types,
            )?;
            Some((value, scalar_type))
        })
        .collect::<Vec<_>>()
}

/// Resolve cached address-of operand ranges back to this procedure's binding
/// values.  A file-level range list avoids a translation-unit walk for every
/// procedure, while the lexical scope selection keeps a same-named nested
/// local from escaping its outer binding's scalar proof.
pub(crate) fn cpp_unstable_scalar_bindings(
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
    scalar_types: &CppScalarTypeIndex,
) -> HashSet<ValueId> {
    let semantics = procedure.semantics();
    let procedure_mapping = semantics
        .source_mapping(semantics.source())
        .expect("validated procedure owns its source mapping");
    if procedure_mapping.kind != SourceMappingKind::Exact {
        return HashSet::default();
    }
    let span = procedure_mapping.locator.anchor().span();
    let Some(callable) = prepared
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start_byte() as usize, span.end_byte() as usize)
        .filter(|callable| {
            callable.start_byte() == span.start_byte() as usize
                && callable.end_byte() == span.end_byte() as usize
                && !callable.has_error()
        })
    else {
        return HashSet::default();
    };

    let source = prepared.source();
    let mut bindings = Vec::new();
    for (value, parameter, node) in binding_nodes(procedure, prepared) {
        let Some((declaration, declarator)) = cpp_binding_declaration(parameter, node) else {
            continue;
        };
        let Some(name_node) = declarator_name_node(declarator) else {
            continue;
        };
        let Some(name) = nonempty_node_text(source, name_node) else {
            continue;
        };
        let (scope_start, scope_end) = if parameter {
            (callable.start_byte(), callable.end_byte())
        } else {
            let Some(scope) = cpp_local_scope(node, callable) else {
                continue;
            };
            scope
        };
        bindings.push((
            Box::<str>::from(name),
            name_node.end_byte(),
            scope_start,
            scope_end,
            declaration.start_byte(),
            value,
        ));
    }

    let mut escaped = HashSet::default();
    let callable_start = callable.start_byte();
    let callable_end = callable.end_byte();
    for (ranges, reference_binding) in [
        (&scalar_types.address_taken_operands, false),
        (&scalar_types.reference_binding_operands, true),
    ] {
        let first = ranges.partition_point(|&(start, _)| start < callable_start);
        for &(start, end) in &ranges[first..] {
            if start >= callable_end {
                break;
            }
            if end > callable_end {
                continue;
            }
            let Some(mut operand) = prepared
                .tree()
                .root_node()
                .descendant_for_byte_range(start, end)
                .filter(|node| node.start_byte() == start && node.end_byte() == end)
            else {
                continue;
            };
            while operand.kind() == "parenthesized_expression" {
                let Some(inner) = first_named_child(operand) else {
                    break;
                };
                operand = inner;
            }
            let Some(name) = (operand.kind() == "identifier")
                .then(|| nonempty_node_text(source, operand))
                .flatten()
            else {
                continue;
            };
            let byte = operand.start_byte();
            let Some((_, _, _, _, _, value)) = bindings
                .iter()
                .filter(|(candidate, visible_from, scope_start, scope_end, _, _)| {
                    candidate.as_ref() == name
                        && *visible_from <= byte
                        && *scope_start <= byte
                        && byte < *scope_end
                })
                .min_by_key(
                    |(_, visible_from, scope_start, scope_end, declaration_start, _)| {
                        (
                            scope_end.saturating_sub(*scope_start),
                            std::cmp::Reverse(*visible_from),
                            std::cmp::Reverse(*declaration_start),
                        )
                    },
                )
            else {
                if reference_binding {
                    escaped.extend(bindings.iter().map(|(_, _, _, _, _, value)| *value));
                }
                continue;
            };
            escaped.insert(*value);
        }
    }
    escaped
}

fn declared_alias_names(source: &str, node: Node<'_>) -> Vec<Box<str>> {
    match node.kind() {
        "alias_declaration" | "namespace_alias_definition" => node
            .child_by_field_name("name")
            .and_then(|name| nonempty_node_text(source, name))
            .map(|name| vec![Box::<str>::from(name)])
            .unwrap_or_default(),
        "type_definition" => cpp_local_declarators(node)
            .into_iter()
            .filter_map(|declarator| {
                declarator_name_node(declarator)
                    .and_then(|name| nonempty_node_text(source, name))
                    .map(Box::<str>::from)
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The member type names a class body depends on for triviality, or `None`
/// when the body itself disqualifies it.
fn trivial_body_dependencies(source: &str, specifier: Node<'_>) -> Option<Vec<Box<str>>> {
    let body = specifier.child_by_field_name("body")?;
    if named_children(specifier)
        .into_iter()
        .any(|child| child.kind() == "base_class_clause")
    {
        return None;
    }
    let mut dependencies = Vec::new();
    for member in named_children(body) {
        match member.kind() {
            "access_specifier" | "comment" => continue,
            "field_declaration" => {}
            // A member function, a nested definition, a using declaration, a
            // friend, or a template is beyond what this proof inspects.
            _ => return None,
        }
        if cpp_declaration_is_function(member) {
            return None;
        }
        // A default member initializer is an expression that runs on
        // construction.
        if member.child_by_field_name("default_value").is_some() {
            return None;
        }
        let declarators = cpp_local_declarators(member);
        if declarators.is_empty() {
            return None;
        }
        let type_node = member.child_by_field_name("type")?;
        for declarator in declarators {
            if cpp_declarator_initializer(member, declarator).is_some() {
                return None;
            }
            // A pointer or reference member holds an address; destroying it
            // runs nothing whatever it points at.
            if cpp_declarator_preserves_identity(declarator) {
                continue;
            }
            if cpp_type_is_fundamental(type_node) {
                continue;
            }
            let name = declared_type_name(source, member)?;
            dependencies.push(name);
        }
    }
    Some(dependencies)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CppFileNameKind {
    Enumerator,
    Function,
}

struct CppFileName {
    kind: CppFileNameKind,
    visible: usize,
    scope_start: usize,
    scope_end: usize,
}

#[derive(Default)]
struct CppFileNames {
    names: HashMap<Box<str>, Vec<CppFileName>>,
}

fn cpp_scoped_enum(node: Node<'_>) -> bool {
    has_direct_token(node, "class") || has_direct_token(node, "struct")
}

impl CppFileNames {
    fn build(source: &str, root: Node<'_>) -> Self {
        let mut result = Self::default();
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if matches!(
                node.kind(),
                "translation_unit" | "declaration" | "type_definition"
            ) {
                pending.extend(named_children(node));
            }
            let (kind, names) = if node.kind() == "enum_specifier" {
                if cpp_scoped_enum(node) {
                    continue;
                }
                let Some(body) = node.child_by_field_name("body") else {
                    continue;
                };
                (
                    CppFileNameKind::Enumerator,
                    named_children(body)
                        .into_iter()
                        .filter_map(|item| item.child_by_field_name("name"))
                        .collect::<Vec<_>>(),
                )
            } else if node.kind() == "function_definition" {
                (
                    CppFileNameKind::Function,
                    node.child_by_field_name("declarator")
                        .and_then(cpp_direct_function_name)
                        .into_iter()
                        .collect(),
                )
            } else if node.kind() == "declaration" && cpp_declaration_is_function(node) {
                (
                    CppFileNameKind::Function,
                    cpp_local_declarators(node)
                        .into_iter()
                        .filter(|d| cpp_declarator_contains_kind(*d, "function_declarator"))
                        .filter_map(cpp_direct_function_name)
                        .collect(),
                )
            } else {
                continue;
            };
            let mut ancestor = node.parent();
            let mut scope = None;
            while let Some(parent) = ancestor {
                if parent.kind().starts_with("preproc_") {
                    scope = Some(parent);
                    break;
                }
                if parent.kind() == "namespace_definition" {
                    scope = Some(parent);
                    break;
                }
                if matches!(parent.kind(), "class_specifier" | "struct_specifier") {
                    if kind == CppFileNameKind::Enumerator {
                        scope = Some(parent);
                    }
                    break;
                }
                if matches!(parent.kind(), "compound_statement" | "translation_unit") {
                    scope = Some(parent);
                    break;
                }
                ancestor = parent.parent();
            }
            let Some(scope) = scope else {
                continue;
            };
            for name in names {
                if let Some(text) = nonempty_node_text(source, name) {
                    result
                        .names
                        .entry(text.into())
                        .or_default()
                        .push(CppFileName {
                            kind,
                            visible: name.end_byte(),
                            scope_start: scope.start_byte(),
                            scope_end: scope
                                .child_by_field_name("alternative")
                                .map_or(scope.end_byte(), |alternative| alternative.start_byte()),
                        });
                }
            }
        }
        result
    }
    fn lookup(&self, name: &str, byte: usize) -> Option<CppFileNameKind> {
        let candidates = self.names.get(name)?;
        let visible = candidates.iter().filter(|item| {
            item.visible <= byte && item.scope_start <= byte && byte < item.scope_end
        });
        visible
            .max_by_key(|item| (item.scope_start, item.visible))
            .map(|item| item.kind)
    }
}

fn cpp_direct_function_name(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        if node.kind() == "function_declarator" {
            return node
                .child_by_field_name("declarator")
                .filter(|name| name.kind() == "identifier");
        }
        node = node.child_by_field_name("declarator")?;
    }
}

struct ProcedureInventory<'tree> {
    specs: Vec<ProcedureSpec<'tree>>,
    member_declarations: MemberDeclarations,
    file_facts: Arc<brokk_bifrost_core::retention_budget::Accounted<CppFileFacts>>,
}

/// Function definitions mounted from this artifact, keyed by their exact
/// source ranges in the prepared syntax tree.
#[derive(Default)]
struct FunctionProcedureIndex {
    procedures: Vec<FunctionProcedure>,
}

#[derive(Clone)]
struct FunctionProcedure {
    start_byte: usize,
    end_byte: usize,
    procedure: ProcedureId,
    is_noreturn: bool,
}

impl FunctionProcedureIndex {
    fn new(specs: &[ProcedureSpec<'_>]) -> Self {
        let procedures = specs
            .iter()
            .filter(|spec| {
                matches!(
                    spec.kind,
                    ProcedureKind::Function | ProcedureKind::LocalFunction
                )
            })
            .map(|spec| FunctionProcedure {
                start_byte: spec.callable.start_byte(),
                end_byte: spec.callable.end_byte(),
                procedure: spec.id,
                is_noreturn: spec.is_noreturn,
            })
            .collect();
        Self { procedures }
    }

    /// Join one resolver-selected definition to the exact procedure mounted
    /// from that definition. Resolution has already proven the declaration;
    /// this final join requires its persisted declaration range to equal one
    /// function-definition node in this immutable syntax tree.
    fn exact_procedure(
        &self,
        analyzer: &CppAnalyzer,
        file: &ProjectFile,
        definition: &CodeUnit,
    ) -> Option<ProcedureId> {
        if definition.source() != file || !definition.is_function() {
            return None;
        }
        let definition_ranges = analyzer.ranges(definition);
        let matches = self
            .procedures
            .iter()
            .filter(|procedure| {
                definition_ranges.iter().any(|range| {
                    range.start_byte == procedure.start_byte && range.end_byte == procedure.end_byte
                })
            })
            .map(|procedure| procedure.procedure)
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [procedure] => Some(*procedure),
            _ => None,
        }
    }

    fn is_noreturn(&self, procedure: ProcedureId) -> bool {
        self.procedures
            .iter()
            .find(|candidate| candidate.procedure == procedure)
            .is_some_and(|candidate| candidate.is_noreturn)
    }
}

type ProcedureEnumeration<'tree> = ProcedureInventoryOutcome<ProcedureInventory<'tree>>;

struct ProcedureEnumerationFrame<'tree> {
    node: Node<'tree>,
    lexical_parent: Option<ProcedureId>,
    declaration_path: usize,
    member_context: bool,
}

#[derive(Default)]
struct CallablePreflight {
    work: SemanticWork,
    has_raii_boundaries: bool,
    raii_declarations: Vec<usize>,
    has_vla_boundaries: bool,
    has_preprocessing: bool,
    has_syntax_errors: bool,
    is_async: bool,
    is_generator: bool,
}

enum CallablePreflightStop {
    ExceededBudget {
        exceeded: SemanticBudgetExceeded,
        work: Box<SemanticWork>,
    },
    Cancelled {
        work: Box<SemanticWork>,
    },
}

fn enumerate_procedures<'tree>(
    analyzer: &CppAnalyzer,
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<ProcedureEnumeration<'tree>, SemanticProviderError> {
    let is_c_source = file
        .rel_path()
        .extension()
        .and_then(|extension| extension.to_str())
        == Some("c");
    let root = prepared.tree().root_node();
    let mut inventory =
        ProcedureInventoryBuilder::new(file, prepared.dialect(), root, "cpp-source", budget)?;
    // The per-file proof that an exact local free-function call cannot
    // materialize a destructible temporary (#1984). C never opens RAII
    // boundaries, so only C++ pays for the extra walk.
    let temporary_free_calls =
        (!is_c_source).then(|| CppTemporaryFreeCallIndex::build(prepared.source(), root));
    if let Some(index) = &temporary_free_calls
        && let Err(stop) = inventory.observe_additional_work(SemanticWork {
            nested_entries: index.visited_nodes(),
            ..SemanticWork::default()
        })
    {
        return Ok(stop.into_outcome());
    }
    // Built before the enumeration walk, because a callable's RAII preflight
    // asks about a type that may be declared later in the file.
    let file_facts = analyzer.file_facts_for(file, prepared.source(), root, is_c_source);
    let mut specs: Vec<ProcedureSpec<'tree>> = Vec::new();
    let mut member_declarations = MemberDeclarations::default();
    let mut stack = vec![ProcedureEnumerationFrame {
        node: root,
        lexical_parent: None,
        declaration_path: inventory.root_path(),
        member_context: false,
    }];

    while let Some(frame) = stack.pop() {
        if cancellation.is_cancelled() {
            return Ok(inventory.cancelled());
        }

        // Enumeration itself is an iterative AST walk with one retained stack
        // entry per pending node. Bound that work even in files that contain no
        // callable declarations, instead of charging only when a procedure is
        // eventually discovered.
        if let Err(stop) = inventory.charge_traversal_entry() {
            return Ok(stop.into_outcome());
        }

        record_member_declarations(
            &mut member_declarations,
            frame.node,
            prepared.source(),
            is_c_source,
        );

        if frame.node.kind() == "function_definition"
            && is_recovered_declaration_scope_container(frame.node, prepared.source())
        {
            return Ok(ProcedureEnumeration::Unknown {
                work: inventory.observed_work(),
            });
        }

        let mut child_path = frame.declaration_path;
        let mut child_member_context = frame.member_context;
        if let Some(segment_kind) = declaration_container_kind(frame.node) {
            let name = declaration_container_name(prepared.source(), frame.node);
            let anchor =
                source_anchor(frame.node, 0).map_err(SemanticProviderError::invalid_identity)?;
            child_path = inventory.push_container(
                frame.declaration_path,
                segment_kind,
                name.as_deref(),
                anchor,
            )?;
            child_member_context = segment_kind == DeclarationSegmentKind::Type;
        }

        let shape = callable_shape(
            prepared.source(),
            frame.node,
            frame.lexical_parent,
            frame.member_context,
        )
        .or_else(|| {
            let synthetic_initializer = executable_initializer(frame.node)
                || (!is_c_source
                    && !frame.member_context
                    && declaration_may_construct_object(frame.node));
            (frame.lexical_parent.is_none() && synthetic_initializer).then(|| {
                (
                    ProcedureKind::Initializer,
                    DeclarationSegmentKind::Initializer,
                    frame.node,
                    ProcedureProperties {
                        is_static: !frame.member_context
                            || has_storage_class(prepared.source(), frame.node, "static"),
                        is_synthetic: true,
                        ..ProcedureProperties::new(brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation)
                    },
                )
            })
        });

        let mut callable_body_scope = None;
        if let Some((kind, segment_kind, body, mut properties)) = shape {
            let scan = match callable_preflight(
                frame.node,
                prepared.source(),
                &file_facts.trivial_types,
                temporary_free_calls.as_ref(),
                budget,
                inventory.observed_work(),
                cancellation,
            ) {
                Ok(scan) => scan,
                Err(CallablePreflightStop::ExceededBudget { exceeded, work }) => {
                    return Ok(ProcedureEnumeration::ExceededBudget {
                        exceeded,
                        work: *work,
                    });
                }
                Err(CallablePreflightStop::Cancelled { work }) => {
                    return Ok(ProcedureEnumeration::Cancelled { work: *work });
                }
            };
            if let Err(stop) = inventory.observe_additional_work(scan.work) {
                return Ok(stop.into_outcome());
            }
            properties.is_async = scan.is_async;
            properties.is_generator = scan.is_generator;
            properties.invocation = if scan.is_async || scan.is_generator {
                ProcedureInvocationKind::Deferred
            } else {
                ProcedureInvocationKind::Immediate
            };
            let parent_has_implicit_object_context = frame
                .lexical_parent
                .and_then(|parent| specs.get(parent.index()))
                .is_some_and(|parent| parent.has_implicit_object_context);
            let qualified_callable = frame
                .node
                .child_by_field_name("declarator")
                .and_then(qualified_declarator)
                .is_some();
            let has_implicit_object_context = !properties.is_static
                && match kind {
                    ProcedureKind::Method | ProcedureKind::Constructor => true,
                    ProcedureKind::Operator => frame.member_context || qualified_callable,
                    ProcedureKind::Initializer => frame.member_context,
                    ProcedureKind::Lambda => parent_has_implicit_object_context,
                    _ => false,
                };
            let name = callable_name(prepared.source(), frame.node);
            let anchor =
                source_anchor(frame.node, 0).map_err(SemanticProviderError::invalid_identity)?;
            let identity = match inventory.allocate_procedure(
                child_path,
                segment_kind,
                name.as_deref(),
                anchor,
            )? {
                Ok(identity) => identity,
                Err(stop) => return Ok(stop.into_outcome()),
            };
            specs.push(ProcedureSpec {
                id: identity.id,
                body,
                callable: frame.node,
                locator: identity.locator,
                lexical_parent: frame.lexical_parent,
                kind,
                properties,
                has_implicit_object_context,
                has_raii_boundaries: scan.has_raii_boundaries,
                raii_declarations: scan.raii_declarations,
                has_vla_boundaries: scan.has_vla_boundaries,
                has_preprocessing: scan.has_preprocessing,
                has_syntax_errors: scan.has_syntax_errors,
                noexcept: noexcept_specification(frame.node),
                is_noreturn: frame.node.kind() == "function_definition"
                    && cpp_function_is_noreturn(prepared.source(), frame.node),
            });
            let direct_body = (body.id() != frame.node.id()).then_some(body.id());
            callable_body_scope = Some((direct_body, identity.id, identity.declaration_path));
        }

        let children = named_children(frame.node);
        for child in children.into_iter().rev() {
            let callable_child = callable_body_scope
                .filter(|(body_id, _, _)| body_id.is_none_or(|body_id| body_id == child.id()));
            let (lexical_parent, declaration_path) = callable_child
                .map(|(_, procedure, path)| (Some(procedure), path))
                .unwrap_or((frame.lexical_parent, child_path));
            stack.push(ProcedureEnumerationFrame {
                node: child,
                lexical_parent,
                declaration_path,
                member_context: if callable_child.is_some() {
                    false
                } else {
                    child_member_context
                },
            });
        }
    }

    Ok(inventory.complete(ProcedureInventory {
        specs,
        member_declarations,
        file_facts,
    }))
}

/// Index one node's data-member declarations, if it declares any.
///
/// A member of a nested type is indexed like any other. The key carries only
/// the innermost type name, so a nested `Inner` and a top-level `Inner` in the
/// same namespace share one key -- and the duplicate collapse below turns that
/// into a decline, which is the honest answer.
fn record_member_declarations(
    members: &mut MemberDeclarations,
    node: Node<'_>,
    source: &str,
    is_c_source: bool,
) {
    if node.kind() != "field_declaration" {
        return;
    }
    // A member function declaration is not storage.
    if cpp_declaration_is_function(node) {
        return;
    }
    let Some(owner_node) = enclosing_member_owner(node) else {
        return;
    };
    let Some(owner) = declaration_container_name(source, owner_node) else {
        return;
    };
    let is_static = has_storage_class(source, node, "static");
    let in_template = is_static
        && brokk_bifrost_core::analyzer::tree_walk::has_ancestor_kind(node, "template_declaration");
    let namespace = enclosing_namespace_path(source, node);
    for declarator in cpp_local_declarators(node) {
        let Some(name_node) = declarator_name_node(declarator) else {
            continue;
        };
        let Some(name) = nonempty_node_text(source, name_node) else {
            continue;
        };
        let Ok(anchor) = source_anchor(name_node, 0) else {
            continue;
        };
        let key = TypeMemberKey {
            namespace: namespace.clone(),
            owner: owner.clone(),
            name: Box::from(name),
        };
        let declaration = MemberDeclaration {
            anchor,
            type_name: declared_type_name(source, node),
            is_static,
            in_template,
            identity_preserved: is_c_source
                || cpp_declarator_preserves_identity(declarator)
                || (!cpp_declarator_contains_kind(declarator, "array_declarator")
                    && node
                        .child_by_field_name("type")
                        .is_some_and(cpp_type_is_fundamental)),
        };
        match members.entry(key) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Some(declaration));
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
        }
    }
}

/// The class, struct, or union declaration a member declaration belongs to.
fn enclosing_member_owner(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if is_cpp_type_specifier(parent) {
            return Some(parent);
        }
        if parent.kind() == "function_definition" {
            return None;
        }
        current = parent.parent();
    }
    None
}

/// The type a declaration's `type` field names, when it names one by name.
///
/// Read from the AST's own `type` field and the specifier's `name` field. A
/// spelled-out type that is not a named one -- a primitive, a `decltype`, an
/// `auto` placeholder -- has no member owner and yields `None`.
fn declared_type_name(source: &str, declaration: Node<'_>) -> Option<Box<str>> {
    let type_node = declaration.child_by_field_name("type")?;
    let name_node = match type_node.kind() {
        "struct_specifier" | "class_specifier" | "union_specifier" | "enum_specifier" => {
            type_node.child_by_field_name("name")?
        }
        "type_identifier" => type_node,
        "qualified_identifier" => last_named_field_child(type_node, "name")?,
        "template_type" => type_node.child_by_field_name("name")?,
        _ => return None,
    };
    // A qualified or template name resolves to its innermost identifier, which
    // is the spelling the member index is keyed by.
    let name_node = match name_node.kind() {
        "qualified_identifier" => last_named_field_child(name_node, "name")?,
        _ => name_node,
    };
    nonempty_node_text(source, name_node).map(Box::from)
}

/// The class, struct, or union definition a node lexically sits inside.
fn enclosing_type_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if is_cpp_type_specifier(parent) {
            return Some(parent);
        }
        current = parent.parent();
    }
    None
}

fn is_cpp_type_specifier(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "struct_specifier" | "class_specifier" | "union_specifier"
    )
}

/// The single named parameter a catch clause binds, if it has one.
///
/// `catch (...)` binds nothing, and a handler that names a type without a
/// declarator binds nothing either.
fn catch_clause_parameter<'tree>(catch: Node<'tree>) -> Option<Node<'tree>> {
    let parameters = catch.child_by_field_name("parameters")?;
    match named_children(parameters).as_slice() {
        [only] if only.kind() == "parameter_declaration" => Some(*only),
        _ => None,
    }
}

/// The enclosing `namespace` names, outermost first.
fn enclosing_namespace_path(source: &str, node: Node<'_>) -> Box<[Box<str>]> {
    let mut path = Vec::new();
    for parent in enclosing_cpp_namespace_nodes(node) {
        if let Some(name) = parent
            .child_by_field_name("name")
            .and_then(|name| nonempty_node_text(source, name))
        {
            path.push(Box::<str>::from(name));
        }
    }
    path.into_boxed_slice()
}

#[allow(clippy::too_many_arguments)]
fn callable_preflight(
    root: Node<'_>,
    source: &str,
    trivial_types: &TrivialTypeIndex,
    // `Some` for C++ sources; `None` for C, which never opens RAII boundaries.
    temporary_free_calls: Option<&CppTemporaryFreeCallIndex<'_>>,
    budget: &SemanticBudget,
    observed: SemanticWork,
    cancellation: &CancellationToken,
) -> Result<CallablePreflight, CallablePreflightStop> {
    let is_c_source = temporary_free_calls.is_none();
    let mut result = CallablePreflight {
        has_raii_boundaries: !is_c_source
            && callable_name_node(root).is_some_and(|name| name.kind() == "destructor_name"),
        ..CallablePreflight::default()
    };
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if cancellation.is_cancelled() {
            return Err(CallablePreflightStop::Cancelled {
                work: Box::new(observed.conservative_add(result.work)),
            });
        }
        let candidate = result.work.conservative_add(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let total = observed.conservative_add(candidate);
        if let Err(exceeded) = budget.check_admission(total) {
            return Err(CallablePreflightStop::ExceededBudget {
                exceeded,
                work: Box::new(total),
            });
        }
        result.work = candidate;

        if node.id() != root.id()
            && matches!(node.kind(), "function_definition" | "lambda_expression")
        {
            continue;
        }
        result.has_preprocessing |= node.kind().starts_with("preproc_");
        result.has_syntax_errors |= node.kind() == "ERROR";
        result.is_async |= matches!(
            node.kind(),
            "co_await_expression" | "co_return_statement" | "co_yield_statement"
        );
        result.is_generator |= node.kind() == "co_yield_statement";
        if is_c_source
            && matches!(
                node.kind(),
                "declaration" | "field_declaration" | "parameter_declaration"
            )
            && declarator_bound_expressions(node)
                .into_iter()
                .any(|bound| !matches!(bound.kind(), "number_literal" | "char_literal"))
        {
            result.has_vla_boundaries = true;
        }
        if let Some(index) = temporary_free_calls {
            // A call expression can materialize a class-typed temporary that
            // is destroyed at the end of the full expression, unless the
            // per-file index proves this exact call temporary-free (#1984).
            if declaration_may_construct_object(node)
                && !trivial_types.declaration_is_trivial(source, node)
            {
                result.raii_declarations.push(node.id());
            }
            // Range-for introduces hidden range and iterator objects. Their
            // destruction is not proved trivial, even when the written loop
            // binding and every ordinary local have fundamental types.
            result.has_raii_boundaries |= matches!(
                node.kind(),
                "new_expression" | "compound_literal_expression" | "for_range_loop"
            ) || (node.kind() == "call_expression"
                && !index.call_is_provably_temporary_free(node));
        }
        stack.extend(named_children(node));
    }
    Ok(result)
}

fn declaration_container_kind(node: Node<'_>) -> Option<DeclarationSegmentKind> {
    match node.kind() {
        "namespace_definition" => Some(DeclarationSegmentKind::Namespace),
        "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier" => {
            Some(DeclarationSegmentKind::Type)
        }
        _ => None,
    }
}

use brokk_bifrost_analysis::analyzer::common::declaration_container_name;

use brokk_bifrost_analysis::analyzer::common::is_comment_kind;

fn callable_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    match node.kind() {
        "function_definition" => callable_name_node(node)
            .and_then(|name| nonempty_node_text(source, name))
            .map(Box::<str>::from),
        "lambda_expression" => enclosing_initializer_name(source, node),
        "declaration" | "field_declaration" => initializer_declarator(node)
            .and_then(declarator_name_node)
            .and_then(|name| nonempty_node_text(source, name))
            .map(Box::<str>::from)
            .map(|name| format!("<initializer:{name}>").into_boxed_str()),
        _ => None,
    }
}

/// Whether a function definition carries a structured C or C++ no-return
/// declaration. The function body is excluded so an attribute on a nested
/// statement cannot annotate its enclosing callable.
fn cpp_function_is_noreturn(source: &str, node: Node<'_>) -> bool {
    assert_eq!(node.kind(), "function_definition");
    let body = node.child_by_field_name("body");
    let mut stack = named_children(node)
        .into_iter()
        .filter(|child| body.is_none_or(|body| child.id() != body.id()))
        .collect::<Vec<_>>();
    while let Some(node) = stack.pop() {
        if (node.kind() == "attribute"
            && node
                .child_by_field_name("name")
                .and_then(|name| nonempty_node_text(source, name))
                == Some("noreturn"))
            || (matches!(
                node.kind(),
                "storage_class_specifier" | "type_qualifier" | "_Noreturn"
            ) && nonempty_node_text(source, node) == Some("_Noreturn"))
        {
            return true;
        }
        stack.extend(named_children(node));
    }
    false
}

fn enclosing_initializer_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let mut value = node;
    loop {
        let parent = value.parent()?;
        match parent.kind() {
            "parenthesized_expression" => value = parent,
            "init_declarator" if field_matches(parent, "value", value) => {
                return parent
                    .child_by_field_name("declarator")
                    .and_then(declarator_name_node)
                    .and_then(|name| nonempty_node_text(source, name))
                    .map(Box::<str>::from);
            }
            "assignment_expression" if field_matches(parent, "right", value) => {
                return parent
                    .child_by_field_name("left")
                    .and_then(declarator_name_node)
                    .and_then(|name| nonempty_node_text(source, name))
                    .map(Box::<str>::from);
            }
            _ => return None,
        }
    }
}

fn callable_shape<'tree>(
    source: &str,
    node: Node<'tree>,
    lexical_parent: Option<ProcedureId>,
    member_context: bool,
) -> Option<(
    ProcedureKind,
    DeclarationSegmentKind,
    Node<'tree>,
    ProcedureProperties,
)> {
    match node.kind() {
        "function_definition" => {
            node.child_by_field_name("body")?;
            let kind = function_kind(source, node, lexical_parent, member_context);
            let segment_kind = match kind {
                ProcedureKind::Constructor => DeclarationSegmentKind::Constructor,
                ProcedureKind::Method | ProcedureKind::Operator => DeclarationSegmentKind::Method,
                ProcedureKind::LocalFunction => DeclarationSegmentKind::LocalFunction,
                _ => DeclarationSegmentKind::Function,
            };
            Some((
                kind,
                segment_kind,
                // Include constructor initializer lists and function-try-block structure.
                node,
                ProcedureProperties {
                    is_static: has_storage_class(source, node, "static"),
                    is_synthetic: false,
                    construction_return: if kind == ProcedureKind::Constructor {
                        brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::PreservesAllocation
                    } else {
                        brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation
                    },
                    ..ProcedureProperties::new(brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation)
                },
            ))
        }
        "lambda_expression" => {
            let body = node.child_by_field_name("body")?;
            Some((
                ProcedureKind::Lambda,
                DeclarationSegmentKind::Lambda,
                body,
                ProcedureProperties {
                    is_static: false,
                    is_synthetic: false,
                    ..ProcedureProperties::new(brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation)
                },
            ))
        }
        _ => None,
    }
}

fn noexcept_specification(callable: Node<'_>) -> NoexceptSpecification {
    let mut declarator = callable.child_by_field_name("declarator");
    while let Some(node) = declarator {
        if let Some(specification) = named_children(node)
            .into_iter()
            .find(|child| child.kind() == "noexcept")
        {
            let Some(condition) = first_named_child(specification) else {
                return NoexceptSpecification::Unconditional;
            };
            return match condition.kind() {
                "true" => NoexceptSpecification::Unconditional,
                "false" => NoexceptSpecification::MayThrow,
                _ => NoexceptSpecification::Conditional,
            };
        }
        declarator = node.child_by_field_name("declarator");
    }
    NoexceptSpecification::MayThrow
}

fn function_kind(
    source: &str,
    node: Node<'_>,
    lexical_parent: Option<ProcedureId>,
    member_context: bool,
) -> ProcedureKind {
    let declarator = node.child_by_field_name("declarator");
    let name = declarator.and_then(declarator_name_node);
    if name.is_some_and(|name| matches!(name.kind(), "operator_name" | "operator_cast")) {
        return ProcedureKind::Operator;
    }
    if name.is_some_and(|name| name.kind() == "destructor_name") {
        return ProcedureKind::Method;
    }
    let scoped_member = declarator.and_then(qualified_declarator).is_some();
    if member_context || scoped_member {
        if node.child_by_field_name("type").is_none()
            && constructor_name_matches_scope(source, declarator)
        {
            ProcedureKind::Constructor
        } else {
            ProcedureKind::Method
        }
    } else if lexical_parent.is_some() {
        ProcedureKind::LocalFunction
    } else {
        ProcedureKind::Function
    }
}

fn constructor_name_matches_scope(source: &str, declarator: Option<Node<'_>>) -> bool {
    let Some(qualified) = declarator.and_then(qualified_declarator) else {
        // In-class functions without a return type are constructors.
        return true;
    };
    let scope = qualified
        .child_by_field_name("scope")
        .and_then(declarator_name_node);
    let name = qualified
        .child_by_field_name("name")
        .and_then(declarator_name_node);
    match (scope, name) {
        (Some(scope), Some(name)) => constructor_scope_matches_name(scope, name, source),
        _ => false,
    }
}

fn qualified_declarator(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        match node.kind() {
            "qualified_identifier" => return Some(node),
            "function_declarator"
            | "pointer_declarator"
            | "array_declarator"
            | "init_declarator"
            | "attributed_declarator" => node = node.child_by_field_name("declarator")?,
            "reference_declarator" | "parenthesized_declarator" => {
                node = first_named_child(node)?;
            }
            _ => return None,
        }
    }
}

use brokk_bifrost_core::analyzer::tree_walk::last_named_field_child;

fn initializer_declarator(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("declarator")
        .and_then(|declarator| {
            if declarator.kind() == "init_declarator" {
                declarator.child_by_field_name("declarator")
            } else {
                Some(declarator)
            }
        })
}

fn executable_initializer(node: Node<'_>) -> bool {
    matches!(node.kind(), "declaration" | "field_declaration")
        && !initializer_values(node).is_empty()
}

fn has_storage_class(source: &str, node: Node<'_>, expected: &str) -> bool {
    named_children(node).into_iter().any(|child| {
        child.kind() == "storage_class_specifier"
            && node_text(source, child).is_some_and(|text| text == expected)
    })
}

type CppLoweringError = ProcedureLoweringError;

type EdgeTarget = ControlTarget;

type Work<'tree> = ProcedureWork<'tree>;
type WorkStack<'stack, 'tree> = dyn brokk_bifrost_analysis::analyzer::semantic::lowering::WorkSink<Work<'tree>, Context = ()>
    + 'stack;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct GapFact {
    point: ProgramPointId,
    subject: SemanticGapSubject,
    capability: SemanticCapability,
}

struct LoweringContext<'tree, 'targets> {
    analyzer: &'targets CppAnalyzer,
    file: &'targets ProjectFile,
    source: &'tree str,
    ancestry: &'targets ParentIndex<'tree>,
    session: ProcedureLoweringSession<'targets>,
    expression_values: HashMap<usize, ValueId>,
    parameters: HashMap<Box<str>, ValueId>,
    locals: HashMap<Box<str>, Vec<LocalBinding>>,
    /// Declarations not represented by locals still hide outer bindings when
    /// proving a plain auto's initializer type.
    proof_shadows: HashMap<Box<str>, Vec<ProofShadow>>,
    proof_unknown_shadows: Vec<ProofShadow>,
    identity_bindings: HashSet<ValueId>,
    /// Bindings whose declared type is fundamental, so every built-in operator
    /// written over them is the built-in operator (`cpp_binding_is_fundamental`).
    fundamental_bindings: HashSet<ValueId>,
    /// Arithmetic bindings, excluding enums which may overload operator&.
    arithmetic_bindings: HashSet<ValueId>,
    /// Autos proven arithmetic only for subsequent initializer proofs.
    deduced_arithmetic_bindings: HashSet<ValueId>,
    /// Autos whose locally proved initializer also has an integral type.
    deduced_integral_bindings: HashSet<ValueId>,
    /// Data members declared anywhere in this file, so a store and a load of
    /// one member anchor to that member's declaration rather than to
    /// themselves (#2666).
    member_declarations: &'targets MemberDeclarations,
    file_names: &'targets CppFileNames,
    /// Class names this file proves trivially constructible and destructible,
    /// so an automatic object of one opens no RAII boundary.
    trivial_types: &'targets TrivialTypeIndex,
    /// Exact scalar representations proved once from this file's structured
    /// type declarations. Ordinary C/C++ `int` and `long` remain absent.
    scalar_types: &'targets CppScalarTypeIndex,
    /// Function-like macros declared in this translation unit. A call through
    /// one cannot inherit the ordinary call's exact control continuation.
    function_like_macros: &'targets HashSet<Box<str>>,
    /// Object-like macros declared in this translation unit. A condition that
    /// names one has an unavailable replacement value and remains open.
    object_like_macros: &'targets HashSet<Box<str>>,
    /// Exact scalar type for each local or by-value parameter in this
    /// procedure, used by guard normalization and update lowering.
    scalar_bindings: HashMap<ValueId, DeclaredScalarType>,
    /// Bindings declared with a pointer declarator, whose `->` is the built-in
    /// indirection operator rather than a user-defined `operator->`.
    pointer_bindings: HashSet<ValueId>,
    /// Bindings declared with an array declarator. Subscripting one is the
    /// built-in subscript operator addressing that array's storage, which is
    /// what `operator[]` on a class type is not.
    array_bindings: HashSet<ValueId>,
    variably_modified: bool,
    shadowed_file_names: HashSet<Box<str>>,
    /// Bindings whose declared base type is fundamental, whatever the
    /// declarator wraps it in. This answers the identity question for an
    /// element write, whose target type is the array's element type.
    fundamental_storage_bindings: HashSet<ValueId>,
    /// Declarations whose every object is proved a plain fundamental auto.
    fundamental_auto_declarations: HashSet<usize>,
    /// The declared type name of a bound object, when its declaration named a
    /// type by name. This is what lets `holder.tainted` find the `Holder`
    /// declaration that owns `tainted`.
    binding_type_names: HashMap<ValueId, Box<str>>,
    /// Parser-derived declared type shape for each binding. Unlike the display
    /// name above, this retains qualification, template arguments, and
    /// pointer/reference category for resolver-backed value semantics.
    binding_type_identities: HashMap<ValueId, StructuredTypeIdentity>,
    /// Exact active semantic-model owner ids proved by C++ resolution for the
    /// corresponding declared type occurrence.
    binding_model_type_ids: HashMap<ValueId, Box<str>>,
    /// Function definitions mounted from this exact artifact, available for
    /// joining a resolver-proven address-of-function target to its procedure.
    function_procedures: Arc<FunctionProcedureIndex>,
    /// Names worth resolving for an exact local no-return target. This is a
    /// per-file prefilter; the target's declaration and mounted procedure are
    /// still checked before removing a call's normal continuation.
    noreturn_function_names: &'targets HashSet<Box<str>>,
    /// Call expressions whose function operand resolved to a structured C/C++
    /// function declaration in the one per-file navigation batch.
    resolved_call_ids: Arc<HashSet<usize>>,
    /// One exact function declaration per resolved call when the batch had no
    /// competing targets. C uses this normal call resolver because the C++
    /// bounded receiver route deliberately declines plain C nodes.
    resolved_function_targets: Arc<HashMap<usize, CodeUnit>>,
    /// Local bindings proved stable and initialized from one exact function.
    function_pointer_targets: HashMap<ValueId, ProcedureId>,
    /// The immutable syntax backing every node and source location in context.
    prepared_tree: &'tree PreparedSyntaxTree,
    /// Parameters eligible for C++'s implicit-move return rule. This set is
    /// limited to non-const by-value parameters; named locals remain declined
    /// because NRVO makes their selected transfer conditional.
    implicit_move_return_parameters: HashSet<ValueId>,
    /// Bindings whose by-value return selects the copy constructor exactly.
    /// See [`cpp_binding_return_selects_copy`] for the two declared shapes
    /// that are neither implicitly movable nor elidable.
    exact_copy_return_bindings: HashSet<ValueId>,
    const_qualified_bindings: HashSet<ValueId>,
    /// Exact modeled owner of this procedure's by-value return type.
    return_model_type_id: Option<Box<str>>,
    /// One value per distinct constant subscript spelling in this procedure.
    ///
    /// An element location is identified by its base and index *values*, so
    /// two occurrences of `values[0]` must share one index value or they
    /// address two different elements. Java and C# canonicalize the same way.
    constant_index_values: HashMap<Box<str>, ValueId>,
    receiver: Option<ValueId>,
    is_c_source: bool,
    return_transfer_is_exact: bool,
    labels: HashMap<Box<str>, ProgramPointId>,
    switch_case_entries: HashMap<usize, ProgramPointId>,
    published_gaps: HashSet<GapFact>,
    root_body_id: usize,
    is_synthetic_procedure: bool,
    has_implicit_object_context: bool,
    raii_possible: bool,
    vla_possible: bool,
}

impl<'tree, 'targets> ProcedureWorkHandler<'tree> for LoweringContext<'tree, 'targets> {
    fn cancellation_token(&self) -> &CancellationToken {
        self.session.cancellation()
    }

    fn lower_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: ControlTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        self.session.record_statement_entry(builder, node, entry)?;
        self.statement(builder, node, entry, next, scope, stack)
    }

    fn lower_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: ControlTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        self.expression(builder, node, entry, next, scope, stack)
    }

    fn lower_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        targets: ConditionTargets,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        self.condition(
            builder,
            node,
            entry,
            targets.when_true,
            targets.when_false,
            scope,
            stack,
        )
    }
}

/// One structured heap location an access expression names, together with what
/// this file could establish about which declaration it addresses.
#[derive(Debug, Clone, Copy)]
struct MemoryTarget {
    location: MemoryLocationId,
    kind: MemoryAccessKind,
    identity: MemoryIdentity,
}

/// Why a structured access does or does not name a known declaration.
///
/// The two failing answers are different in kind, and the distinction is what a
/// consumer sees. `UserDefinedAccessor` is a decision: a C++ class-typed base
/// resolves its subscript through an `operator[]` this adapter does not lower,
/// and no amount of information about this program changes that. `Unresolved`
/// is missing information: the occurrence is well formed and the declaration
/// simply was not found here (#2666).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryIdentity {
    Resolved,
    UserDefinedAccessor,
    Unresolved,
}

#[derive(Debug, Clone, Copy)]
struct LocalBinding {
    declaration_start: usize,
    visible_from: usize,
    scope_start: usize,
    scope_end: usize,
    value: ValueId,
}

#[derive(Debug, Clone, Copy)]
struct ProofShadow {
    visible_from: usize,
    scope_start: usize,
    scope_end: usize,
}

#[derive(Debug, Clone)]
struct ExactModeledTransfer {
    source: ValueId,
    operation: ExactModeledOperation,
    kind: TransferKind,
    owner_id: Box<str>,
    member_id: Box<str>,
    parameter_count: u32,
}

/// The implicit value operation an exact modeled transfer lowers to.
/// Only operations this adapter can prove exactly are admitted; the selector
/// declines everything else into typed gaps rather than guessing between
/// overloads, conversions, and elision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExactModeledOperation {
    CopyConstructor,
    MoveConstructor,
    ValuePreservingConstructor,
    CopyAssignment,
    MoveAssignment,
}

impl ExactModeledOperation {
    fn implicit_operation(self) -> ImplicitOperation {
        match self {
            Self::CopyConstructor => ImplicitOperation::CopyConstructor,
            Self::MoveConstructor => ImplicitOperation::MoveConstructor,
            Self::ValuePreservingConstructor => ImplicitOperation::ValuePreservingConstructor,
            Self::CopyAssignment => ImplicitOperation::CopyAssignment,
            Self::MoveAssignment => ImplicitOperation::MoveAssignment,
        }
    }

    const fn transfer_kind(self) -> TransferKind {
        match self {
            Self::CopyConstructor | Self::CopyAssignment => TransferKind::Copy,
            Self::MoveConstructor | Self::MoveAssignment => TransferKind::Move {
                invalidation: MoveInvalidation::Invalidated,
            },
            Self::ValuePreservingConstructor => TransferKind::Conversion {
                preservation: ValuePreservation::Preserving,
            },
        }
    }

    /// Whether the operation takes the source's value away from it, so the
    /// owner's own move semantics have to prove the invalidation first.
    const fn is_move(self) -> bool {
        matches!(self, Self::MoveConstructor | Self::MoveAssignment)
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_procedure<'tree, 'targets>(
    analyzer: &'targets CppAnalyzer,
    file: &'targets ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    spec: &ProcedureSpec<'tree>,
    ancestry: &'targets ParentIndex<'tree>,
    member_declarations: &'targets MemberDeclarations,
    file_names: &'targets CppFileNames,
    trivial_types: &'targets TrivialTypeIndex,
    scalar_types: &'targets CppScalarTypeIndex,
    function_like_macros: &'targets HashSet<Box<str>>,
    object_like_macros: &'targets HashSet<Box<str>>,
    noreturn_function_names: &'targets HashSet<Box<str>>,
    resolved_call_ids: Arc<HashSet<usize>>,
    resolved_function_targets: Arc<HashMap<usize, CodeUnit>>,
    function_procedures: Arc<FunctionProcedureIndex>,
    budget: &'targets SemanticBudget,
    cancellation: &'targets CancellationToken,
) -> Result<(ProcedureSemanticsParts, SemanticWork), CppLoweringError> {
    let is_c_source = locator_is_c_source(&spec.locator);
    let mut parts = ProcedureSemanticsParts::new(
        spec.id,
        spec.locator.clone(),
        spec.kind,
        SourceMappingId::new(0),
        EvidenceId::new(0),
        spec.properties,
    );
    parts.lexical_parent = spec.lexical_parent;
    parts.properties = spec.properties;
    let (
        ProcedureLoweringStart {
            mut builder,
            session,
            entry,
            normal_exit,
            exceptional_exit,
            function_scope,
        },
        noexcept_termination,
    ) = ProcedureLoweringSession::start_with_function_throw_boundary(
        parts,
        budget,
        cancellation,
        spec.noexcept == NoexceptSpecification::Unconditional,
    )?;
    let mut context = LoweringContext {
        analyzer,
        file,
        source: prepared.source(),
        ancestry,
        session,
        expression_values: HashMap::default(),
        parameters: HashMap::default(),
        locals: HashMap::default(),
        proof_shadows: HashMap::default(),
        proof_unknown_shadows: Vec::new(),
        identity_bindings: HashSet::default(),
        fundamental_bindings: HashSet::default(),
        arithmetic_bindings: HashSet::default(),
        deduced_arithmetic_bindings: HashSet::default(),
        deduced_integral_bindings: HashSet::default(),
        member_declarations,
        file_names,
        trivial_types,
        scalar_types,
        function_like_macros,
        object_like_macros,
        scalar_bindings: HashMap::default(),
        pointer_bindings: HashSet::default(),
        array_bindings: HashSet::default(),
        variably_modified: false,
        shadowed_file_names: HashSet::default(),
        fundamental_storage_bindings: HashSet::default(),
        fundamental_auto_declarations: HashSet::default(),
        binding_type_names: HashMap::default(),
        binding_type_identities: HashMap::default(),
        binding_model_type_ids: HashMap::default(),
        function_procedures,
        noreturn_function_names,
        resolved_call_ids,
        resolved_function_targets,
        function_pointer_targets: HashMap::default(),
        prepared_tree: prepared,
        implicit_move_return_parameters: HashSet::default(),
        exact_copy_return_bindings: HashSet::default(),
        const_qualified_bindings: HashSet::default(),
        return_model_type_id: None,
        constant_index_values: HashMap::default(),
        receiver: None,
        is_c_source,
        return_transfer_is_exact: cpp_callable_return_transfer_is_exact(
            spec.callable,
            is_c_source,
            prepared.source(),
            scalar_types,
        ),
        labels: HashMap::default(),
        switch_case_entries: HashMap::default(),
        published_gaps: HashSet::default(),
        root_body_id: spec
            .body
            .child_by_field_name("body")
            .unwrap_or(spec.body)
            .id(),
        is_synthetic_procedure: spec.properties.is_synthetic,
        has_implicit_object_context: spec.has_implicit_object_context,
        raii_possible: spec.has_raii_boundaries,
        vla_possible: spec.has_vla_boundaries,
    };
    context.return_model_type_id = cpp_callable_declaration_return_type_identity(
        spec.callable,
        context.source,
        context.ancestry,
    )
    .and_then(|identity| context.resolved_model_owner(&identity));

    if !spec.properties.is_synthetic {
        context.emit_procedure_inputs(
            &mut builder,
            entry,
            spec.callable,
            spec.has_implicit_object_context,
        )?;
    }
    if !spec.properties.is_synthetic {
        context.emit_local_bindings(&mut builder, spec.body)?;
        context.derive_stable_function_pointer_targets(spec.body)?;
    }
    context.raii_possible |= spec
        .raii_declarations
        .iter()
        .any(|id| !context.fundamental_auto_declarations.contains(id));
    context.collect_shadowed_file_names(spec.body);
    context.variably_modified = context.procedure_has_variably_modified_declarator(spec.callable);
    context.register_labels(&mut builder, spec.body)?;

    if spec.properties.is_synthetic {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unknown,
            "translation-unit, static, and member initialization scheduling is not stitched across initializer fragments",
        )?;
    }
    if spec.has_preprocessing {
        for (capability, detail) in [
            (
                SemanticCapability::NormalControlFlow,
                "the active preprocessor branch depends on translation-unit configuration",
            ),
            (
                SemanticCapability::Calls,
                "macro expansion and conditionally compiled calls are unavailable without an exact preprocessing configuration",
            ),
            (
                SemanticCapability::CallableReferences,
                "macro-expanded callable references are not fabricated from source text",
            ),
        ] {
            let impacts = SemanticGapImpacts::for_gap(capability, SemanticGapSubject::Procedure);
            let impacts = if matches!(
                capability,
                SemanticCapability::Calls | SemanticCapability::CallableReferences
            ) {
                impacts.with(SemanticGapImpact::DispatchCoverage)
            } else {
                impacts
            };
            context.add_gap_with_impacts(
                &mut builder,
                entry,
                SemanticGapSubject::Procedure,
                capability,
                impacts,
                SemanticGapKind::Unsupported,
                detail,
            )?;
        }
    }
    if spec.has_syntax_errors {
        for (capability, detail) in [
            (
                SemanticCapability::NormalControlFlow,
                "tree-sitter retained an ERROR node in this callable, so omitted or misclassified control syntax may affect topology",
            ),
            (
                SemanticCapability::Calls,
                "calls nested in parser-error regions may not be retained as exact semantic call sites",
            ),
            (
                SemanticCapability::ResourceManagement,
                "object and VLA lifetimes across parser-error regions cannot be delimited exactly",
            ),
        ] {
            let impacts = SemanticGapImpacts::for_gap(capability, SemanticGapSubject::Procedure);
            context.add_gap_with_impacts(
                &mut builder,
                entry,
                SemanticGapSubject::Procedure,
                capability,
                impacts,
                SemanticGapKind::Unsupported,
                detail,
            )?;
        }
    }
    if spec.properties.is_async {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unsupported,
            "C++ coroutine invocation constructs a resumable frame; initial suspend and scheduler behavior are not stitched",
        )?;
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::AsyncSuspendResume,
            SemanticGapKind::Unsupported,
            "coroutine suspension, resumption, promise callbacks, and symmetric transfer are not lowered",
        )?;
    }
    if spec.properties.is_generator {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::GeneratorSuspension,
            SemanticGapKind::Unsupported,
            "co_yield promise interaction and repeated resumption are not lowered",
        )?;
    }

    match spec.noexcept {
        NoexceptSpecification::MayThrow => {}
        NoexceptSpecification::Unconditional => {
            let termination = noexcept_termination.expect("unconditional noexcept terminal");
            for (subject, point) in [
                (SemanticGapSubject::Procedure, entry),
                (SemanticGapSubject::Point, termination),
            ] {
                for (capability, detail) in [
                    (
                        SemanticCapability::ExceptionalControlFlow,
                        "an exception escaping an unconditional noexcept callable terminates instead of returning exceptionally",
                    ),
                    (
                        SemanticCapability::NonLocalControl,
                        "std::terminate ends ordinary control flow and its handler behavior is not expanded",
                    ),
                    (
                        SemanticCapability::Calls,
                        "the implicit std::terminate invocation and installed terminate handler are not fabricated as call sites",
                    ),
                ] {
                    context.add_gap(
                        &mut builder,
                        point,
                        subject,
                        capability,
                        SemanticGapKind::Unknown,
                        detail,
                    )?;
                }
            }
        }
        NoexceptSpecification::Conditional => {
            for (subject, point) in [
                (SemanticGapSubject::Procedure, entry),
                (SemanticGapSubject::Point, exceptional_exit),
            ] {
                for (capability, detail) in [
                    (
                        SemanticCapability::ExceptionalControlFlow,
                        "the conditional noexcept specification requires constant evaluation before deciding between exceptional return and termination",
                    ),
                    (
                        SemanticCapability::NonLocalControl,
                        "the conditionally possible std::terminate path is not selected without constant-evaluation refinement",
                    ),
                    (
                        SemanticCapability::Calls,
                        "a conditionally possible implicit std::terminate invocation and terminate handler are not fabricated as call sites",
                    ),
                ] {
                    context.add_gap(
                        &mut builder,
                        point,
                        subject,
                        capability,
                        SemanticGapKind::Unknown,
                        detail,
                    )?;
                }
            }
        }
    }

    if context.raii_possible {
        context.add_raii_gaps(
            &mut builder,
            normal_exit,
            "automatic objects may be destroyed at normal procedure exit",
        )?;
        context.add_raii_gaps(
            &mut builder,
            exceptional_exit,
            "automatic objects may be destroyed while unwinding from the procedure",
        )?;
    }
    if spec.has_vla_boundaries {
        context.add_vla_cleanup_gaps(
            &mut builder,
            normal_exit,
            SemanticGapSubject::Point,
            "normal procedure exit may end the lifetime of variably modified automatic arrays",
        )?;
        context.add_vla_cleanup_gaps(
            &mut builder,
            exceptional_exit,
            SemanticGapSubject::Point,
            "abnormal procedure exit may end the lifetime of variably modified automatic arrays",
        )?;
        context.add_vla_cleanup_gaps(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            "variably modified declarations require runtime storage and scope-exit refinement",
        )?;
    }
    if spec.kind == ProcedureKind::Constructor {
        context.add_implicit_lifetime_call_gaps(
            &mut builder,
            entry,
            "implicit base/member construction and default member initialization",
        )?;
    }
    if callable_name_node(spec.callable).is_some_and(|name| name.kind() == "destructor_name") {
        context.add_implicit_lifetime_call_gaps(
            &mut builder,
            entry,
            "implicit base/member destruction and virtual-destructor behavior",
        )?;
    }

    let body_entry = context
        .session
        .add_node_point(&mut builder, spec.body, Vec::new())?;
    context
        .session
        .add_target_edge(&mut builder, entry, EdgeTarget::normal(body_entry))?;
    let mut pending = vec![Work::Statement {
        node: spec.body,
        entry: body_entry,
        next: EdgeTarget::normal(normal_exit),
        scope: function_scope,
    }];

    drive_and_finish_procedure(
        builder,
        pending.drain(..).rev(),
        entry,
        normal_exit,
        exceptional_exit,
        cancellation,
        |builder, work, stack| dispatch_procedure_work(&mut context, builder, work, stack),
    )
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    /// Resolve a parser-derived type occurrence through the active generated
    /// header model. No model id is derived from rendered source text.
    fn resolved_model_owner(&self, identity: &StructuredTypeIdentity) -> Option<Box<str>> {
        let overlay = self.analyzer.semantic_model_overlay_read().published();
        match external_structured_type_model_resolution(
            self.analyzer,
            overlay.as_deref(),
            self.file,
            identity,
        ) {
            CppExternalTypeModelResolution::Unique(owner_id) => Some(owner_id.into_boxed_str()),
            CppExternalTypeModelResolution::Incomplete
            | CppExternalTypeModelResolution::Conflict => None,
        }
    }

    fn emit_procedure_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        callable: Node<'tree>,
        has_implicit_object_context: bool,
    ) -> Result<(), CppLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(CppLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let Some(slots) =
            formal_parameter_slots_for_owner_with_nodes(Language::Cpp, callable, self.source)
        else {
            if self.session.cancellation().is_cancelled() {
                return Err(CppLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Procedure,
                SemanticCapability::ParameterFlow,
                SemanticGapKind::Unknown,
                "C/C++ callable parameter layout is unavailable from source syntax",
            )?;
            return Ok(());
        };
        if self.session.cancellation().is_cancelled() {
            return Err(CppLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let mut ordinal = 0_u32;
        for (slot, declaration) in slots {
            if self.session.cancellation().is_cancelled() {
                return Err(CppLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            let mapping_node =
                cpp_formal_name_node(declaration, self.source, &slot.names).unwrap_or(declaration);
            let metadata = self.session.add_value_mapping(builder, mapping_node)?;
            let parameter_name = slot.unique_name().map(Box::<str>::from);
            let passing_mode = slot.passing_mode;
            let value = if slot.receiver {
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Receiver {
                        dispatch: true,
                        mode: Default::default(),
                    },
                )?;
                self.receiver = Some(value);
                self.identity_bindings.insert(value);
                value
            } else {
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Parameter {
                        ordinal,
                        multiplicity: formal_multiplicity(slot.variadic),
                        name: parameter_name,
                        passing_mode,
                    },
                )?;
                ordinal = ordinal.checked_add(1).ok_or_else(|| {
                    CppLoweringError::Invalid("too many C++ formal parameters".into())
                })?;
                if cpp_declaration_value_transfer_is_exact(
                    self.source,
                    declaration,
                    self.is_c_source,
                    self.scalar_types,
                ) || self
                    .trivial_types
                    .declaration_is_enum(self.source, declaration)
                {
                    self.identity_bindings.insert(value);
                }
                if cpp_declaration_binds_fundamental_value(declaration)
                    || self
                        .trivial_types
                        .declaration_is_enum(self.source, declaration)
                {
                    self.fundamental_bindings.insert(value);
                }
                if cpp_local_declarators(declaration)
                    .into_iter()
                    .any(|declarator| cpp_binding_is_arithmetic(declaration, declarator))
                {
                    self.arithmetic_bindings.insert(value);
                }
                if let Some(type_name) = declared_type_name(self.source, declaration) {
                    self.binding_type_names.insert(value, type_name);
                }
                if let Some(declarator) = declaration.child_by_field_name("declarator") {
                    if let Some(scalar_type) = cpp_scalar_type_for_declaration(
                        self.source,
                        declaration,
                        declarator,
                        self.scalar_types,
                    ) {
                        self.scalar_bindings.insert(value, scalar_type);
                        self.identity_bindings.insert(value);
                        self.fundamental_bindings.insert(value);
                    }
                    if cpp_parameter_is_nonconst_by_value(declaration, declarator, self.source) {
                        self.implicit_move_return_parameters.insert(value);
                    }
                    if let Some(identity) = cpp_declaration_type_identity(
                        declaration,
                        declarator,
                        self.source,
                        self.ancestry,
                    ) {
                        if let Some(owner_id) = self.resolved_model_owner(&identity) {
                            self.binding_model_type_ids.insert(value, owner_id);
                        }
                        if cpp_binding_return_selects_copy(
                            declaration,
                            declarator,
                            &identity,
                            self.source,
                        ) {
                            self.exact_copy_return_bindings.insert(value);
                        }
                        if cpp_declaration_is_const_qualified(declaration, self.source) {
                            self.const_qualified_bindings.insert(value);
                        }
                        self.binding_type_identities.insert(value, identity);
                    }
                    if cpp_declarator_contains_kind(declarator, "pointer_declarator") {
                        self.pointer_bindings.insert(value);
                    }
                    if cpp_declarator_contains_kind(declarator, "array_declarator") {
                        self.array_bindings.insert(value);
                    }
                }
                if declaration
                    .child_by_field_name("type")
                    .is_some_and(cpp_type_is_fundamental)
                {
                    self.fundamental_storage_bindings.insert(value);
                }
                // A defaulted parameter is bound by an expression the standard
                // evaluates at every call site that omits the argument. That
                // evaluation belongs to no procedure this lowering produces:
                // it is not part of this body, and the omitting call sites are
                // not visible from here. Both the value the parameter receives
                // and any call the default performs are unrepresented, so a
                // call that elides the argument must not read as complete.
                if cpp_parameter_default_value(declaration).is_some() {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Value(value),
                        SemanticCapability::ParameterFlow,
                        SemanticGapKind::Unsupported,
                        "a defaulted parameter is bound by a default argument evaluated at each omitting call site, which is not lowered",
                    )?;
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unsupported,
                        "a default argument may invoke callables at each omitting call site, and those invocations are not stitched into the ICFG",
                    )?;
                }
                value
            };
            for name in slot.names {
                self.parameters.insert(name.into_boxed_str(), value);
            }
        }

        if self.receiver.is_none() && has_implicit_object_context {
            let metadata = self.session.add_value_mapping(builder, callable)?;
            let receiver = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Receiver {
                    dispatch: true,
                    mode: Default::default(),
                },
            )?;
            self.receiver = Some(receiver);
            self.identity_bindings.insert(receiver);
        }
        if has_implicit_object_context && let Some(receiver) = self.receiver {
            self.parameters.insert("this".into(), receiver);
        }
        Ok(())
    }

    fn emit_local_bindings(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'tree>,
    ) -> Result<(), CppLoweringError> {
        try_walk_named_tree_preorder(body, true, |node| {
            if self.session.cancellation().is_cancelled() {
                return Err(CppLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if node.id() != body.id() && cpp_nested_execution_boundary(node) {
                return Ok(WalkControl::SkipChildren);
            }
            if matches!(
                node.kind(),
                "for_range_loop"
                    | "using_declaration"
                    | "type_definition"
                    | "alias_declaration"
                    | "namespace_alias_definition"
                    | "class_specifier"
                    | "struct_specifier"
                    | "union_specifier"
                    | "structured_binding_declarator"
                    | "ERROR"
            ) || (node.kind() == "enum_specifier" && node.child_by_field_name("name").is_some())
            {
                self.record_skipped_proof_declaration(node, body);
            }
            if matches!(node.kind(), "declaration" | "type_definition")
                && let Some((scope_start, scope_end)) = cpp_local_scope(node, body)
            {
                self.record_macro_declarator_shadows(node, scope_start, scope_end);
            }
            // A C++ class owns its enumerators. A C struct does not introduce
            // a scope for them. Neither prototypes nor scoped enums inject names.
            if (!self.is_c_source
                && matches!(
                    node.kind(),
                    "class_specifier" | "struct_specifier" | "union_specifier"
                ))
                || node.kind() == "parameter_list"
                || (node.kind() == "enum_specifier" && cpp_scoped_enum(node))
            {
                return Ok(WalkControl::SkipChildren);
            }
            if node.kind() == "enumerator" {
                if let Some(name_node) = node.child_by_field_name("name")
                    && let Some(name) = nonempty_node_text(self.source, name_node)
                    && let Some((scope_start, scope_end)) = cpp_local_scope(node, body)
                {
                    let metadata = self.session.add_value_mapping(builder, name_node)?;
                    let value = self.session.add_value_with_metadata(
                        builder,
                        metadata,
                        SemanticValueKind::Constant,
                    )?;
                    self.locals
                        .entry(name.into())
                        .or_default()
                        .push(LocalBinding {
                            declaration_start: name_node.start_byte(),
                            // The initializer can still refer to an outer namesake.
                            visible_from: node.end_byte(),
                            scope_start,
                            scope_end,
                            value,
                        });
                } else {
                    self.record_skipped_proof_declaration(node, body);
                }
                return Ok(WalkControl::Continue);
            }
            // A catch clause's parameter binds the in-flight exception object.
            // It is deliberately bound without an allocation and without any
            // producing effect: an undefined local read under a handler entry
            // is exactly what the shared handler-binding derivation (#2446)
            // resolves to the value the reaching `throw` carried. Publishing a
            // definition here would hide that origin behind a value nothing
            // threw.
            if node.kind() == "catch_clause" {
                if let Some(parameter) = catch_clause_parameter(node) {
                    self.bind_catch_parameter(builder, node, parameter)?;
                }
                return Ok(WalkControl::Continue);
            }
            if let Some(function_pointer) = cpp_function_pointer_assignment_declaration(node) {
                let Some((scope_start, scope_end)) = cpp_local_scope(node, body) else {
                    return Ok(WalkControl::Continue);
                };
                let Some(name) = nonempty_node_text(self.source, function_pointer.name) else {
                    return Ok(WalkControl::Continue);
                };
                let metadata = self
                    .session
                    .add_value_mapping(builder, function_pointer.name)?;
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Local,
                )?;
                self.identity_bindings.insert(value);
                self.pointer_bindings.insert(value);
                self.locals
                    .entry(name.into())
                    .or_default()
                    .push(LocalBinding {
                        declaration_start: function_pointer.name.start_byte(),
                        visible_from: function_pointer.name.end_byte(),
                        scope_start,
                        scope_end,
                        value,
                    });
                return Ok(WalkControl::SkipChildren);
            }
            if node.kind() != "declaration" {
                return Ok(WalkControl::Continue);
            }
            if has_storage_class(self.source, node, "extern") || cpp_declaration_is_function(node) {
                self.record_skipped_proof_declaration(node, body);
                return Ok(WalkControl::Continue);
            }
            let Some((scope_start, scope_end)) = cpp_local_scope(node, body) else {
                return Ok(WalkControl::Continue);
            };
            let declarators = cpp_local_declarators(node);
            let mut all_fundamental_auto = !declarators.is_empty();
            for declarator in declarators {
                let Some(name_node) = declarator_name_node(declarator) else {
                    self.record_skipped_proof_declaration(declarator, body);
                    all_fundamental_auto = false;
                    continue;
                };
                let Some(name) = nonempty_node_text(self.source, name_node) else {
                    self.record_skipped_proof_declaration(declarator, body);
                    all_fundamental_auto = false;
                    continue;
                };
                let metadata = self.session.add_value_mapping(builder, name_node)?;
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Local,
                )?;
                if cpp_value_transfer_is_exact(
                    self.source,
                    node,
                    declarator,
                    self.is_c_source,
                    self.scalar_types,
                ) || self.trivial_types.declaration_is_enum(self.source, node)
                {
                    self.identity_bindings.insert(value);
                }
                if cpp_binding_is_fundamental(node, declarator)
                    || self.trivial_types.declaration_is_enum(self.source, node)
                {
                    self.fundamental_bindings.insert(value);
                }
                if cpp_binding_is_arithmetic(node, declarator) {
                    self.arithmetic_bindings.insert(value);
                }
                if cpp_declarator_contains_kind(declarator, "array_declarator") {
                    self.array_bindings.insert(value);
                }
                if cpp_declarator_contains_kind(declarator, "pointer_declarator") {
                    self.pointer_bindings.insert(value);
                }
                if let Some(scalar_type) = cpp_scalar_type_for_declaration(
                    self.source,
                    node,
                    declarator,
                    self.scalar_types,
                ) {
                    self.scalar_bindings.insert(value, scalar_type);
                    self.identity_bindings.insert(value);
                    self.fundamental_bindings.insert(value);
                }
                if node
                    .child_by_field_name("type")
                    .is_some_and(cpp_type_is_fundamental)
                {
                    self.fundamental_storage_bindings.insert(value);
                }
                self.record_declared_binding_type(value, node, declarator);
                self.locals
                    .entry(name.into())
                    .or_default()
                    .push(LocalBinding {
                        declaration_start: name_node.start_byte(),
                        visible_from: name_node.end_byte(),
                        scope_start,
                        scope_end,
                        value,
                    });
                let fundamental_auto = self.plain_auto_fundamental_initializer(node, declarator);
                all_fundamental_auto &= fundamental_auto;
                if fundamental_auto {
                    if declarator
                        .child_by_field_name("value")
                        .is_some_and(|initializer| self.expression_is_builtin_integral(initializer))
                    {
                        self.deduced_integral_bindings.insert(value);
                    }
                    self.deduced_arithmetic_bindings.insert(value);
                }
            }
            if all_fundamental_auto {
                self.fundamental_auto_declarations.insert(node.id());
            }
            Ok(WalkControl::Continue)
        })
    }

    /// Prove the value type of a plain auto object without changing reference
    /// or class initialization. Register the binding first: its name is in
    /// scope in its own initializer and may shadow an outer binding or function.
    fn plain_auto_fundamental_initializer(
        &self,
        declaration: Node<'tree>,
        declarator: Node<'tree>,
    ) -> bool {
        let Some(ty) = declaration.child_by_field_name("type") else {
            return false;
        };
        if ty.kind() != "placeholder_type_specifier"
            || ty.child_by_field_name("constraint").is_some()
            || ty.named_child_count() != 1
            || ty.named_child(0).is_none_or(|child| child.kind() != "auto")
            // Lowering currently evaluates every initializer before publishing
            // any declaration transfer. A later initializer can read an
            // earlier declarator, so this order cannot prove a complete flow.
            || declaration.children(&mut declaration.walk()).any(|child| {
                child.id() != ty.id()
                    && child.id() != declarator.id()
                    && !matches!(child.kind(), "comment" | ";")
            })
            || declarator.kind() != "init_declarator"
            || declarator
                .child_by_field_name("declarator")
                .is_none_or(|name| name.kind() != "identifier")
        {
            return false;
        }
        let Some(initializer) = declarator.child_by_field_name("value") else {
            return false;
        };
        match initializer.kind() {
            "identifier" => self.expression_is_arithmetic_binding(initializer),
            "subscript_expression" if matches!(cpp_subscript_indices(initializer).as_slice(), [index] if self.expression_is_builtin_integral(*index)) => initializer
                .child_by_field_name("argument")
                .filter(|base| base.kind() == "identifier")
                .and_then(|base| {
                    let name = nonempty_node_text(self.source, base)?;
                    let binding = self.proof_binding_value(name, base.start_byte())?;
                    self.binding_type_identities.get(&binding)
                })
                .is_some_and(|identity| {
                    matches!(identity.view(identity.root_id()), Some(StructuredTypeNodeView::Array(element)) if cpp_structured_builtin_fundamental(identity.view(element)))
                }),
            "binary_expression"
                if initializer
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "+") =>
            {
                ["left", "right"].into_iter().all(|field| {
                    initializer
                        .child_by_field_name(field)
                        .is_some_and(|operand| match operand.kind() {
                            "identifier" => self.expression_is_arithmetic_binding(operand),
                            "number_literal" | "char_literal" | "true" | "false" => true,
                            _ => false,
                        })
                })
            }
            _ => false,
        }
    }

    fn expression_is_arithmetic_binding(&self, node: Node<'tree>) -> bool {
        nonempty_node_text(self.source, node)
            .and_then(|name| self.proof_binding_value(name, node.start_byte()))
            .is_some_and(|value| {
                self.arithmetic_bindings.contains(&value)
                    || self.deduced_arithmetic_bindings.contains(&value)
            })
    }

    /// A built-in subscript must not hide an index conversion or overloaded
    /// arithmetic. Unknown, class, pointer, floating and scoped-enum types
    /// remain open rather than being treated as integral.
    fn expression_is_builtin_integral(&self, node: Node<'tree>) -> bool {
        let mut pending = vec![node];
        while let Some(current) = pending.pop() {
            match current.kind() {
                "number_literal" => {
                    if nonempty_node_text(self.source, current)
                        .and_then(cpp_integer_literal_digits)
                        .is_none()
                    {
                        return false;
                    }
                }
                "char_literal" | "true" | "false" => {}
                "identifier" => {
                    let Some(value) = nonempty_node_text(self.source, current)
                        .and_then(|name| self.proof_binding_value(name, current.start_byte()))
                    else {
                        return false;
                    };
                    if self.deduced_integral_bindings.contains(&value) {
                        continue;
                    }
                    let Some(identity) = self.binding_type_identities.get(&value) else {
                        return false;
                    };
                    let mut ty = identity.view(identity.root_id());
                    if let Some(
                        StructuredTypeNodeView::Reference(inner)
                        | StructuredTypeNodeView::RvalueReference(inner),
                    ) = ty
                    {
                        ty = identity.view(inner);
                    }
                    if !cpp_structured_builtin_integral(ty) {
                        return false;
                    }
                }
                "parenthesized_expression" => {
                    let Some(inner) = first_runtime_named_child(current) else {
                        return false;
                    };
                    pending.push(inner);
                }
                "binary_expression" => {
                    if !current
                        .child_by_field_name("operator")
                        .is_some_and(|operator| {
                            matches!(
                                operator.kind(),
                                "+" | "-" | "*" | "/" | "%" | "<<" | ">>" | "&" | "|" | "^"
                            )
                        })
                    {
                        return false;
                    }
                    let (Some(left), Some(right)) = (
                        current.child_by_field_name("left"),
                        current.child_by_field_name("right"),
                    ) else {
                        return false;
                    };
                    pending.push(left);
                    pending.push(right);
                }
                "unary_expression" => {
                    if !current
                        .child_by_field_name("operator")
                        .is_some_and(|operator| matches!(operator.kind(), "+" | "-" | "~" | "!"))
                    {
                        return false;
                    }
                    let Some(argument) = current.child_by_field_name("argument") else {
                        return false;
                    };
                    pending.push(argument);
                }
                _ => return false,
            }
        }
        true
    }

    /// Compare tracked and skipped declarations in the same lexical ordering.
    /// A skipped declaration wins ties, so recovery never proves an outer type.
    fn proof_binding_value(&self, name: &str, byte: usize) -> Option<ValueId> {
        let tracked = self.locals.get(name).into_iter().flatten().map(|binding| {
            (
                binding.visible_from,
                binding.scope_start,
                binding.scope_end,
                Some(binding.value),
            )
        });
        let skipped = self
            .proof_shadows
            .get(name)
            .into_iter()
            .flatten()
            .chain(self.proof_unknown_shadows.iter())
            .map(|shadow| {
                (
                    shadow.visible_from,
                    shadow.scope_start,
                    shadow.scope_end,
                    None,
                )
            });
        let nearest = tracked
            .chain(skipped)
            .filter(|(visible, start, end, _)| *visible <= byte && *start <= byte && byte < *end)
            .min_by_key(|(visible, start, end, value)| {
                (
                    end.saturating_sub(*start),
                    std::cmp::Reverse(*visible),
                    value.is_some(),
                )
            });
        match nearest {
            Some((_, _, _, value)) => value,
            None => self.parameters.get(name).copied(),
        }
    }

    /// Keep names of declarations this lowering does not bind as scoped
    /// shadows. An unnameable declaration conservatively shadows every name.
    fn record_skipped_proof_declaration(&mut self, node: Node<'tree>, body: Node<'tree>) {
        let Some((scope_start, scope_end)) = (if node.kind() == "for_range_loop" {
            Some((node.start_byte(), node.end_byte()))
        } else {
            cpp_local_scope(node, body)
        }) else {
            return;
        };
        let mut roots = match node.kind() {
            "declaration" | "type_definition" => cpp_local_declarators(node),
            "for_range_loop" => node.child_by_field_name("declarator").into_iter().collect(),
            "alias_declaration"
            | "namespace_alias_definition"
            | "enumerator"
            | "class_specifier"
            | "struct_specifier"
            | "union_specifier"
            | "enum_specifier" => node.child_by_field_name("name").into_iter().collect(),
            _ => named_children(node),
        };
        let mut names = Vec::new();
        while let Some(root) = roots.pop() {
            if let Some(name) = declarator_name_node(root) {
                names.push(name);
            } else if matches!(root.kind(), "identifier" | "type_identifier") {
                names.push(root);
            } else {
                roots.extend(named_children(root));
            }
        }
        let unknown = names.is_empty()
            || node.kind() == "ERROR"
            || (node.kind() == "using_declaration"
                && (has_direct_token(node, "namespace") || has_direct_token(node, "enum")));
        if unknown {
            self.proof_unknown_shadows.push(ProofShadow {
                visible_from: node.start_byte(),
                scope_start,
                scope_end,
            });
        }
        for name in names {
            let Some(text) = nonempty_node_text(self.source, name) else {
                continue;
            };
            let visible_from = if node.kind() == "for_range_loop" {
                node.child_by_field_name("body")
                    .map_or(name.end_byte(), |body| body.start_byte())
            } else {
                name.end_byte()
            };
            self.proof_shadows
                .entry(text.into())
                .or_default()
                .push(ProofShadow {
                    visible_from,
                    scope_start,
                    scope_end,
                });
        }
    }

    /// Macros can rename a declaration's local to a different identifier than
    /// the syntax tree records. Record an unknown proof shadow at the raw
    /// declarator name for object-like macros and invoked function-like macros.
    /// A bare function-like macro name is still an ordinary declarator.
    fn record_macro_declarator_shadows(
        &mut self,
        declaration: Node<'tree>,
        scope_start: usize,
        scope_end: usize,
    ) {
        for name in cpp_local_declarators(declaration)
            .into_iter()
            .filter_map(declarator_name_node)
        {
            let Some(text) = nonempty_node_text(self.source, name) else {
                continue;
            };
            if self.object_like_macros.contains(text)
                || (self.function_like_macros.contains(text)
                    && std::iter::successors(name.next_sibling(), |n| n.next_sibling())
                        .find(|n| n.kind() != "comment")
                        .is_some_and(|n| matches!(n.kind(), "parameter_list" | "argument_list")))
            {
                self.proof_unknown_shadows.push(ProofShadow {
                    visible_from: name.end_byte(),
                    scope_start,
                    scope_end,
                });
            }
        }
    }

    /// Bind a catch clause's parameter as a local of the handler's scope.
    ///
    /// No allocation and no producing effect: see the call site.
    fn bind_catch_parameter(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        catch: Node<'tree>,
        parameter: Node<'tree>,
    ) -> Result<(), CppLoweringError> {
        let Some(declarator) = parameter.child_by_field_name("declarator") else {
            return Ok(());
        };
        let Some(name_node) = declarator_name_node(declarator) else {
            return Ok(());
        };
        let Some(name) = nonempty_node_text(self.source, name_node) else {
            return Ok(());
        };
        let metadata = self.session.add_value_mapping(builder, name_node)?;
        let value =
            self.session
                .add_value_with_metadata(builder, metadata, SemanticValueKind::Local)?;
        self.identity_bindings.insert(value);
        if let Some(scalar_type) =
            cpp_scalar_type_for_declaration(self.source, parameter, declarator, self.scalar_types)
        {
            self.scalar_bindings.insert(value, scalar_type);
            self.fundamental_bindings.insert(value);
        }
        if cpp_binding_is_fundamental(parameter, declarator)
            || self
                .trivial_types
                .declaration_is_enum(self.source, parameter)
        {
            self.fundamental_bindings.insert(value);
        }
        if cpp_binding_is_arithmetic(parameter, declarator) {
            self.arithmetic_bindings.insert(value);
        }
        self.record_declared_binding_type(value, parameter, declarator);
        self.locals
            .entry(name.into())
            .or_default()
            .push(LocalBinding {
                declaration_start: name_node.start_byte(),
                visible_from: name_node.end_byte(),
                scope_start: catch.start_byte(),
                scope_end: catch.end_byte(),
                value,
            });
        Ok(())
    }

    fn record_declared_binding_type(
        &mut self,
        value: ValueId,
        declaration: Node<'tree>,
        declarator: Node<'tree>,
    ) {
        if let Some(type_name) = declared_type_name(self.source, declaration) {
            self.binding_type_names.insert(value, type_name);
        }
        if let Some(identity) =
            cpp_declaration_type_identity(declaration, declarator, self.source, self.ancestry)
        {
            if let Some(owner_id) = self.resolved_model_owner(&identity) {
                self.binding_model_type_ids.insert(value, owner_id);
            }
            if cpp_binding_return_selects_copy(declaration, declarator, &identity, self.source) {
                self.exact_copy_return_bindings.insert(value);
            }
            if cpp_declaration_is_const_qualified(declaration, self.source) {
                self.const_qualified_bindings.insert(value);
            }
            self.binding_type_identities.insert(value, identity);
        }
    }

    fn local_at(&self, name: &str, byte: usize) -> Option<ValueId> {
        brokk_bifrost_analysis::analyzer::common::visible_local_binding(
            self.locals.get(name)?,
            byte,
            |binding| (binding.visible_from, binding.scope_start, binding.scope_end),
            |binding, (_, scope_start, scope_end)| {
                (
                    scope_end.saturating_sub(scope_start),
                    std::cmp::Reverse(binding.visible_from),
                )
            },
        )
        .map(|binding| binding.value)
    }

    fn local_declaration_value(&self, name: &str, declaration_start: usize) -> Option<ValueId> {
        brokk_bifrost_analysis::analyzer::common::local_value_for_declaration(
            self.locals
                .get(name)?
                .iter()
                .map(|binding| (binding.declaration_start, binding.value)),
            declaration_start,
        )
    }

    fn binding_value(&self, name: &str, byte: usize) -> Option<ValueId> {
        self.local_at(name, byte)
            .or_else(|| self.parameters.get(name).copied())
    }

    fn binding_flow_kind(&self, name: &str, byte: usize, value: ValueId) -> ValueFlowKind {
        brokk_bifrost_analysis::analyzer::semantic::lowering::binding_flow_kind(
            value,
            self.receiver,
            self.local_at(name, byte),
        )
    }

    fn scalar_binding_operand(
        &self,
        mut node: Node<'tree>,
    ) -> Option<(ValueId, DeclaredScalarType)> {
        while node.kind() == "parenthesized_expression" {
            node = first_named_child(node)?;
        }
        if node.kind() != "identifier" {
            return None;
        }
        let name = nonempty_node_text(self.source, node)?;
        let value = self.binding_value(name, node.start_byte())?;
        self.scalar_bindings
            .get(&value)
            .copied()
            .map(|scalar_type| (value, scalar_type))
    }

    fn normalize_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<(GuardPredicate, ValueId)>, CppLoweringError> {
        let scalar_binding = self.scalar_binding_operand(node);
        if scalar_binding
            .is_some_and(|(_, scalar_type)| matches!(scalar_type, DeclaredScalarType::Boolean))
        {
            let subject =
                self.expression_value(builder, node, cpp_expression_value_kind(self.source, node))?;
            return Ok(Some((GuardPredicate::Truthy { value: subject }, subject)));
        }
        if node.kind() != "binary_expression" {
            return Ok(None);
        }
        let (Some(operator), Some(raw_left), Some(raw_right)) = (
            node.child_by_field_name("operator"),
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return Ok(None);
        };
        let mut left = raw_left;
        let mut right = raw_right;
        while left.kind() == "parenthesized_expression" {
            left = first_named_child(left).ok_or(CppLoweringError::Invalid(
                "parenthesized C++ condition has no operand".into(),
            ))?;
        }
        while right.kind() == "parenthesized_expression" {
            right = first_named_child(right).ok_or(CppLoweringError::Invalid(
                "parenthesized C++ condition has no operand".into(),
            ))?;
        }
        let operator = operator.kind();
        let left_binding = self.scalar_binding_operand(left);
        let right_binding = self.scalar_binding_operand(right);
        if let (Some((left_value, left_type)), Some((right_value, right_type))) =
            (left_binding, right_binding)
            && left_value == right_value
            && left_type == right_type
        {
            let value = match operator {
                "<" | ">" | "!=" => false,
                "<=" | ">=" | "==" => true,
                _ => return Ok(None),
            };
            if matches!(
                left_type,
                DeclaredScalarType::Boolean
                    if !matches!(operator, "==" | "!=")
            ) {
                return Ok(None);
            }
            return Ok(Some((
                GuardPredicate::ConstantBoolean { value },
                self.expression_value(builder, left, cpp_expression_value_kind(self.source, left))?,
            )));
        }

        let (subject, subject_type, constant, reversed) = match (
            left_binding,
            right_binding,
            cpp_expression_value_kind(self.source, left),
            cpp_expression_value_kind(self.source, right),
        ) {
            (
                Some((_, subject_type)),
                None,
                _,
                SemanticValueKind::Boolean(_)
                | SemanticValueKind::UnsignedInteger(_)
                | SemanticValueKind::SignedInteger(_),
            ) => (left, subject_type, right, false),
            (
                None,
                Some((_, subject_type)),
                SemanticValueKind::Boolean(_)
                | SemanticValueKind::UnsignedInteger(_)
                | SemanticValueKind::SignedInteger(_),
                _,
            ) => (right, subject_type, left, true),
            _ => return Ok(None),
        };
        let constant_kind = cpp_expression_value_kind(self.source, constant);
        let subject_is_integer = matches!(
            subject_type,
            DeclaredScalarType::Signed(_) | DeclaredScalarType::Unsigned(_)
        );
        let subject_is_boolean = subject_type == DeclaredScalarType::Boolean;
        let constant_is_integer = constant_kind.is_represented_integer();
        let constant_is_boolean = matches!(constant_kind, SemanticValueKind::Boolean(_));
        let constant = self.expression_value(builder, constant, constant_kind)?;
        let predicate = if subject_is_boolean && constant_is_boolean {
            match operator {
                "==" => GuardPredicate::ConstantEquality {
                    negated: false,
                    constant,
                },
                "!=" => GuardPredicate::ConstantEquality {
                    negated: true,
                    constant,
                },
                _ => return Ok(None),
            }
        } else if subject_is_integer && constant_is_integer {
            let relation = IntegerComparison::from_operator(operator);
            match (relation, operator) {
                (Some(relation), _) => GuardPredicate::OrderedIntegerComparison {
                    relation: if reversed {
                        relation.reverse()
                    } else {
                        relation
                    },
                    constant,
                },
                (None, "==") => GuardPredicate::ConstantEquality {
                    negated: false,
                    constant,
                },
                (None, "!=") => GuardPredicate::ConstantEquality {
                    negated: true,
                    constant,
                },
                (None, _) => return Ok(None),
            }
        } else {
            return Ok(None);
        };
        let subject = self.expression_value(
            builder,
            subject,
            cpp_expression_value_kind(self.source, subject),
        )?;
        Ok(Some((predicate, subject)))
    }

    fn integral_update_target(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, ValueId, ValueFlowKind)> {
        if node.kind() != "update_expression" {
            return None;
        }
        let operand = node
            .child_by_field_name("argument")
            .or_else(|| first_named_child(node))?;
        let operand = {
            let mut current = operand;
            while current.kind() == "parenthesized_expression" {
                current = first_named_child(current)?;
            }
            current
        };
        let name = nonempty_node_text(self.source, operand)?;
        if operand.kind() != "identifier" {
            return None;
        }
        let target = self.binding_value(name, operand.start_byte())?;
        matches!(
            self.scalar_bindings.get(&target),
            Some(DeclaredScalarType::Signed(_) | DeclaredScalarType::Unsigned(_))
        )
        .then_some((
            operand,
            target,
            self.binding_flow_kind(name, operand.start_byte(), target),
        ))
    }

    fn fundamental_binding_target(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, ValueId, ValueFlowKind)> {
        let mut node = node;
        while node.kind() == "parenthesized_expression" {
            node = first_named_child(node)?;
        }
        if node.kind() != "identifier" {
            return None;
        }
        let name = nonempty_node_text(self.source, node)?;
        let target = self.binding_value(name, node.start_byte())?;
        self.fundamental_bindings.contains(&target).then_some((
            node,
            target,
            self.binding_flow_kind(name, node.start_byte(), target),
        ))
    }

    fn fundamental_update_target(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, ValueId, ValueFlowKind)> {
        if node.kind() != "update_expression" {
            return None;
        }
        let operand = node
            .child_by_field_name("argument")
            .or_else(|| first_named_child(node))?;
        self.fundamental_binding_target(operand)
    }

    fn integral_compound_offset(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, ValueId, ValueFlowKind, SignedIntegerMagnitude)> {
        if node.kind() != "assignment_expression" {
            return None;
        }
        let operator = assignment_operator(node)?;
        let subtract = match operator {
            "+=" => false,
            "-=" => true,
            _ => return None,
        };
        let left = node.child_by_field_name("left")?;
        let (left, target, flow_kind) = self.integral_binding_target(left)?;
        let right = node.child_by_field_name("right")?;
        let right_kind = cpp_expression_value_kind(self.source, right);
        let (rhs_negative, magnitude) = match right_kind {
            SemanticValueKind::UnsignedInteger(value) => (false, value),
            SemanticValueKind::SignedInteger(value) => (value < 0, value.unsigned_abs()),
            _ => return None,
        };
        Some((
            left,
            target,
            flow_kind,
            SignedIntegerMagnitude::new(subtract != rhs_negative, magnitude),
        ))
    }

    fn integral_binding_target(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, ValueId, ValueFlowKind)> {
        let mut node = node;
        while node.kind() == "parenthesized_expression" {
            node = first_named_child(node)?;
        }
        if node.kind() != "identifier" {
            return None;
        }
        let name = nonempty_node_text(self.source, node)?;
        let target = self.binding_value(name, node.start_byte())?;
        matches!(
            self.scalar_bindings.get(&target),
            Some(DeclaredScalarType::Signed(_) | DeclaredScalarType::Unsigned(_))
        )
        .then_some((
            node,
            target,
            self.binding_flow_kind(name, node.start_byte(), target),
        ))
    }

    fn integral_update(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let (operand, target, flow_kind) = self
            .integral_update_target(node)
            .expect("an integral update has a lowered scalar target");
        let operator = node
            .child_by_field_name("operator")
            .ok_or_else(|| missing_field(node, "operator"))?;
        let operation = self.session.add_node_point(builder, node, Vec::new())?;
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        let old = self.expression_value(builder, operand, SemanticValueKind::Temporary)?;
        let computed = self.value(builder, terminal, SemanticValueKind::Temporary)?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::IntegerOffset {
                    offset: SignedIntegerMagnitude::new(operator.kind() == "--", 1),
                },
                source: old,
                target: computed,
            },
        )?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target,
                value: computed,
            },
        )?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::ValueFlow {
                kind: flow_kind,
                source: computed,
                target,
            },
        )?;
        let postfix = operator.start_byte() > operand.start_byte();
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target: result,
                value: if postfix { old } else { computed },
            },
        )?;
        self.session
            .add_target_edge(builder, operation, EdgeTarget::normal(terminal))?;
        self.session.add_target_edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &[operand],
            EdgeTarget::normal(operation),
            scope,
            stack,
        )
    }

    fn fundamental_update(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let (operand, target, flow_kind) = self
            .fundamental_update_target(node)
            .expect("a fundamental update has a lowered binding target");
        let operator = node
            .child_by_field_name("operator")
            .ok_or_else(|| missing_field(node, "operator"))?;
        let operation = self.session.add_node_point(builder, node, Vec::new())?;
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        let old = self.expression_value(builder, operand, SemanticValueKind::Temporary)?;
        let computed = self.value(builder, terminal, SemanticValueKind::Temporary)?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::LanguageDefined,
                source: old,
                target: computed,
            },
        )?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target,
                value: computed,
            },
        )?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::ValueFlow {
                kind: flow_kind,
                source: computed,
                target,
            },
        )?;
        let postfix = operator.start_byte() > operand.start_byte();
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target: result,
                value: if postfix { old } else { computed },
            },
        )?;
        self.session
            .add_target_edge(builder, operation, EdgeTarget::normal(terminal))?;
        self.session.add_target_edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &[operand],
            EdgeTarget::normal(operation),
            scope,
            stack,
        )
    }

    /// Prove a local function-pointer binding denotes one exact function.
    ///
    /// The resolver proves the initializer's callable identity, and the
    /// declaration-path index joins that identity to one mounted procedure.
    /// The binding must have exactly one initializer and no same-procedure
    /// occurrence other than its declaration and invocation. Copies,
    /// address-taking, parameter passage, field storage, and reassignment all
    /// leave a typed unresolved target instead of entering this proof.
    fn derive_stable_function_pointer_targets(
        &mut self,
        body: Node<'tree>,
    ) -> Result<(), CppLoweringError> {
        let mut candidates = Vec::new();
        let mut pending = vec![body];
        while let Some(node) = pending.pop() {
            if self.session.cancellation().is_cancelled() {
                return Err(CppLoweringError::Cancelled(Box::default()));
            }
            if node.id() != body.id() && cpp_nested_execution_boundary(node) {
                continue;
            }
            if node.kind() == "declaration" {
                for declarator in cpp_local_declarators(node) {
                    let Some(initializer) = cpp_declarator_initializer(node, declarator) else {
                        continue;
                    };
                    let Some(target) = cpp_address_of_function_initializer(initializer) else {
                        continue;
                    };
                    if !cpp_declarator_contains_kind(declarator, "pointer_declarator")
                        || !cpp_declarator_contains_kind(declarator, "function_declarator")
                    {
                        continue;
                    }
                    let Some(name_node) = declarator_name_node(declarator) else {
                        continue;
                    };
                    let Some(name) = nonempty_node_text(self.source, name_node) else {
                        continue;
                    };
                    let Some(value) = self.local_declaration_value(name, name_node.start_byte())
                    else {
                        continue;
                    };
                    candidates.push((value, target));
                }
            } else if let Some(function_pointer) = cpp_function_pointer_assignment_declaration(node)
            {
                let Some(name) = nonempty_node_text(self.source, function_pointer.name) else {
                    pending.extend(named_children(node));
                    continue;
                };
                if let Some(value) =
                    self.local_declaration_value(name, function_pointer.name.start_byte())
                {
                    candidates.push((value, function_pointer.target));
                }
            }
            pending.extend(named_children(node));
        }

        for (value, target) in candidates {
            if !self.function_pointer_binding_is_stable(body, value) {
                continue;
            }
            let Some(target) = self.exact_function_target(target) else {
                continue;
            };
            self.function_pointer_targets.insert(value, target);
        }
        Ok(())
    }

    fn function_pointer_binding_is_stable(&self, body: Node<'tree>, value: ValueId) -> bool {
        let mut pending = vec![body];
        while let Some(node) = pending.pop() {
            if node.id() != body.id() && cpp_nested_execution_boundary(node) {
                if self.subtree_contains_binding(node, value) {
                    return false;
                }
                continue;
            }
            if node.kind() == "identifier"
                && self.binding_value_at(node, value)
                && !self.identifier_declares_binding(node, value)
                && !self.identifier_invokes_binding(node, value)
            {
                return false;
            }
            pending.extend(named_children(node));
        }
        true
    }

    fn subtree_contains_binding(&self, root: Node<'tree>, expected: ValueId) -> bool {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == "identifier" && self.binding_value_at(node, expected) {
                return true;
            }
            pending.extend(named_children(node));
        }
        false
    }

    fn binding_value_at(&self, node: Node<'tree>, expected: ValueId) -> bool {
        nonempty_node_text(self.source, node)
            .and_then(|name| self.binding_value(name, node.start_byte()))
            == Some(expected)
    }

    fn identifier_declares_binding(&self, node: Node<'tree>, value: ValueId) -> bool {
        let Some(name) = nonempty_node_text(self.source, node) else {
            return false;
        };
        let mut current = node.parent();
        while let Some(parent) = current {
            if let Some(function_pointer) = cpp_function_pointer_assignment_declaration(parent) {
                return function_pointer.name.id() == node.id()
                    && self.local_declaration_value(name, node.start_byte()) == Some(value);
            }
            if matches!(parent.kind(), "declaration" | "field_declaration") {
                return cpp_local_declarators(parent).into_iter().any(|declarator| {
                    declarator_name_node(declarator).is_some_and(|declaration_name| {
                        declaration_name.id() == node.id()
                            && self.local_declaration_value(name, declaration_name.start_byte())
                                == Some(value)
                    })
                });
            }
            current = parent.parent();
        }
        false
    }

    fn identifier_invokes_binding(&self, identifier: Node<'tree>, _value: ValueId) -> bool {
        let mut current = identifier;
        while let Some(parent) = current.parent() {
            if parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(current)
            {
                return true;
            }
            let can_wrap_call = match parent.kind() {
                "parenthesized_expression" => {
                    first_named_child(parent).is_some_and(|child| child.id() == current.id())
                }
                "pointer_expression" => {
                    has_direct_token(parent, "*")
                        && parent
                            .child_by_field_name("argument")
                            .is_some_and(|child| child.id() == current.id())
                }
                _ => false,
            };
            if !can_wrap_call {
                return false;
            }
            current = parent;
        }
        false
    }

    fn stable_local_function_target(&self, mut function: Node<'tree>) -> Option<ProcedureId> {
        loop {
            match function.kind() {
                "identifier" => {
                    let value = nonempty_node_text(self.source, function)
                        .and_then(|name| self.binding_value(name, function.start_byte()))?;
                    return self.function_pointer_targets.get(&value).copied();
                }
                "parenthesized_expression" => {
                    function = first_named_child(function)?;
                }
                "pointer_expression" if has_direct_token(function, "*") => {
                    function = function.child_by_field_name("argument")?;
                }
                _ => return None,
            }
        }
    }

    /// Resolve one initializer callable through the language's bounded
    /// structured resolver, then require it to be one exact mounted function.
    fn exact_function_target(&self, target: Node<'tree>) -> Option<ProcedureId> {
        let definition = self.exact_function_definition(target)?;
        self.function_procedures
            .exact_procedure(self.analyzer, self.file, &definition)
    }

    fn exact_noreturn_target(&self, call: Node<'tree>, target: Node<'tree>) -> Option<ProcedureId> {
        let name = nonempty_node_text(self.source, target)?;
        if target.kind() != "identifier" || !self.noreturn_function_names.contains(name) {
            return None;
        }
        // A local function-pointer parameter or variable shadows a same-named
        // no-return function. The bounded resolver must prove the declaration
        // target rather than letting the file-wide name prefilter decide it.
        if self.binding_value(name, target.start_byte()).is_some() {
            return None;
        }
        if self.is_c_source {
            let definition = self.resolved_function_targets.get(&call.id())?;
            self.function_procedures
                .exact_procedure(self.analyzer, self.file, definition)
        } else {
            self.exact_function_target(target)
        }
    }

    /// Whether a condition names an object-like macro declared in this
    /// translation unit. The replacement value is not present in the
    /// structured expression tree, so retaining the condition as exact would
    /// publish a branch fact for a value the adapter cannot prove.
    fn condition_uses_object_like_macro(&self, root: Node<'tree>) -> bool {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node.kind() == "identifier"
                && nonempty_node_text(self.source, node)
                    .is_some_and(|name| self.object_like_macros.contains(name))
            {
                return true;
            }
            stack.extend(named_children(node));
        }
        false
    }

    fn exact_function_definition(&self, target: Node<'tree>) -> Option<CodeUnit> {
        let text = nonempty_node_text(self.source, target)?.to_string();
        let start = target.start_byte();
        let end = target.end_byte();
        let line_starts = self.prepared_tree.line_starts();
        let site = ResolvedReferenceSite {
            path: brokk_bifrost_core::path_utils::rel_path_string(self.file),
            text,
            range: brokk_bifrost_core::analyzer::model::Range {
                start_byte: start,
                end_byte: end,
                start_line: find_line_index_for_offset(line_starts, start) + 1,
                end_line: find_line_index_for_offset(line_starts, end.saturating_sub(1)) + 1,
            },
            focus_start_byte: start,
            focus_end_byte: end,
        };
        let outcome = match resolve_cpp_bounded(
            self.analyzer,
            self.file,
            self.source,
            Some(self.prepared_tree.tree()),
            &site,
            ReceiverAnalysisBudget::default(),
            Some(self.session.cancellation()),
        ) {
            BoundedResolution::Complete { value, .. } => value,
            BoundedResolution::Exceeded { .. }
            | BoundedResolution::Unavailable { .. }
            | BoundedResolution::Cancelled { .. } => {
                return None;
            }
        };
        if outcome.status != DefinitionLookupStatus::Resolved || outcome.definitions.len() != 1 {
            return None;
        }
        outcome
            .definitions
            .into_iter()
            .next()
            .filter(CodeUnit::is_function)
    }

    /// Select an exact modeled value transfer from an identifier operand.
    ///
    /// This first tranche deliberately admits only an identifier lvalue. More
    /// complex expressions need their own value-category proof; treating a
    /// call or cast as a copy here would guess between copy, move, conversion,
    /// and elision. The source and target must resolve to the same exact model
    /// owner, and that owner must publish one complete operation record.
    fn exact_modeled_transfer(
        &self,
        target: ValueId,
        source_node: Node<'tree>,
        operation: ExactModeledOperation,
    ) -> Option<ExactModeledTransfer> {
        if source_node.kind() != "identifier" {
            return None;
        }
        let source_name = nonempty_node_text(self.source, source_node)?;
        let source = self.binding_value(source_name, source_node.start_byte())?;
        let owner_id = self.binding_model_type_ids.get(&target)?;
        if self.binding_model_type_ids.get(&source) != Some(owner_id) {
            return None;
        }
        // An expiring const object cannot bind the reviewed non-const move
        // formal. Its const-reference copy overload remains applicable.
        let operation = if self.const_qualified_bindings.contains(&source) {
            match operation {
                ExactModeledOperation::MoveConstructor => ExactModeledOperation::CopyConstructor,
                ExactModeledOperation::MoveAssignment => ExactModeledOperation::CopyAssignment,
                other => other,
            }
        } else {
            operation
        };
        self.exact_modeled_transfer_on_owner(source, owner_id, operation)
    }

    fn exact_modeled_transfer_on_owner(
        &self,
        source: ValueId,
        owner_id: &str,
        operation: ExactModeledOperation,
    ) -> Option<ExactModeledTransfer> {
        let overlay = self.analyzer.semantic_model_overlay_read().published()?;
        if operation.is_move() {
            let owners = overlay.symbols_with_id_in_family(owner_id, "cpp");
            let [owner] = owners.records.as_slice() else {
                return None;
            };
            if owner
                .value_semantics
                .as_ref()
                .and_then(|semantics| semantics.move_semantics)
                != Some(TypeMoveSemantics::Invalidating)
            {
                return None;
            }
        }
        let matched =
            overlay.implicit_member_target_on_owner(owner_id, &operation.implicit_operation());
        if matched.disposition != SemanticModelMemberTargetDisposition::Unique {
            return None;
        }
        let [member] = matched.records.as_slice() else {
            return None;
        };
        let parameter_count =
            u32::try_from(member.structured_signature.as_ref()?.parameters.len()).ok()?;
        Some(ExactModeledTransfer {
            source,
            operation,
            kind: operation.transfer_kind(),
            owner_id: owner_id.into(),
            member_id: member.id.clone().into_boxed_str(),
            parameter_count,
        })
    }

    /// Whether an operand's value is narrow character data.
    ///
    /// A literal is classified by the shared overload-resolution helper, so an
    /// encoded or wide literal never acquires the narrow operation by AST kind
    /// alone. A bound object is decided on its parser-derived declared type,
    /// which asks the same question of a name that the literal check asks of a
    /// spelling; anything else is not character data as far as this adapter
    /// can prove.
    fn expression_is_narrow_character_data(&self, node: Node<'tree>) -> bool {
        if let Some(literal) = cpp_literal_arg_type(node, self.source) {
            return literal.name == "char"
                && literal.unit.is_none()
                && literal.indirection == 1
                && literal.pointee_const;
        }
        let Some(identity) = self.expression_declared_type(node) else {
            return false;
        };
        let Some(StructuredTypeNodeView::Pointer(pointee)) = identity.view(identity.root_id())
        else {
            return false;
        };
        matches!(
            identity.view(pointee),
            Some(StructuredTypeNodeView::Named(pointee))
                if pointee.path() == ["char"] && pointee.lexical_scope().is_empty()
        )
    }

    /// Read the exact declared type of a binding or resolved call result.
    /// A user conversion is a separate operation; its result type cannot be
    /// substituted for the type of the expression that precedes it.
    fn expression_declared_type(&self, mut node: Node<'tree>) -> Option<StructuredTypeIdentity> {
        while node.kind() == "parenthesized_expression" {
            node = first_runtime_named_child(node)?;
        }
        match node.kind() {
            "identifier" => {
                let name = nonempty_node_text(self.source, node)?;
                let value = self.binding_value(name, node.start_byte())?;
                self.binding_type_identities.get(&value).cloned()
            }
            "call_expression" => {
                let function = cpp_member_call_callee(node.child_by_field_name("function")?);
                let definition = self.exact_function_definition(function)?;
                // Signature metadata answers "incomplete" whenever a provider
                // returns exactly the cap it was handed, because a capped
                // cursor cannot prove exhaustion: a store-backed read of a
                // declaration with two occurrence rows answers incomplete at
                // two rows, so this reader asks for one row beyond the pair it
                // decides and refuses any answer that still runs past it.
                let metadata = self
                    .analyzer
                    .signature_metadata_limited(&definition, DECIDABLE_OCCURRENCE_ROWS + 1);
                if !metadata.complete || metadata.rows.len() > DECIDABLE_OCCURRENCE_ROWS {
                    return None;
                }
                match metadata.rows.as_slice() {
                    [single] => single.return_type_identity().cloned(),
                    // Exactly two occurrence rows for the resolved declaration:
                    // an in-class member prototype and the out-of-line
                    // definition completing it inside one translation unit are
                    // two rows of a single callable (#3508), while an overload
                    // set publishes rows describing more than one. Only the
                    // first shape has a declared return type this reader can
                    // name.
                    [_, _] => {
                        let reports = callable_signature_reports(
                            "cpp-declared-call-type",
                            &definition,
                            &metadata.rows,
                        );
                        agreed_callable_identity(&reports)?;
                        // The body-bearing entry declares the return type in the
                        // scope that holds the body, which is the callable's own
                        // declaration context; a prototype states it in the
                        // scope that holds the class. Distinct bodies whose
                        // declared return types disagree are an unresolved
                        // overload set and decide nothing.
                        let mut bodies = metadata
                            .rows
                            .iter()
                            .filter(|entry| !entry.is_declaration_only());
                        let first = bodies.next()?;
                        let identity = first.return_type_identity()?;
                        if !bodies.all(|entry| entry.return_type_identity() == Some(identity)) {
                            return None;
                        }
                        Some(identity.clone())
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn exact_modeled_receiver_argument(&self, owner_id: &str, argument: Node<'tree>) -> bool {
        self.expression_is_narrow_character_data(argument)
            || self
                .expression_declared_type(argument)
                .and_then(|identity| self.resolved_model_owner(&identity))
                .is_some_and(|argument_owner| argument_owner.as_ref() == owner_id)
    }

    /// Select the canonical one-argument character-data constructor for narrow
    /// character data.
    fn exact_modeled_character_data_construction(
        &self,
        owner_id: &str,
        source_node: Node<'tree>,
        source: ValueId,
    ) -> Option<ExactModeledTransfer> {
        if !self.expression_is_narrow_character_data(source_node) {
            return None;
        }
        self.exact_modeled_transfer_on_owner(
            source,
            owner_id,
            ExactModeledOperation::ValuePreservingConstructor,
        )
    }

    /// Publish the value fact for a member operation the source spells on an
    /// exactly modeled receiver.
    ///
    /// The call site, its dispatch answer, and its gaps stay exactly what the
    /// ordinary call lowering produced. This adds only what the active model
    /// proved about the operation's effect on the receiver's and the result's
    /// values, and it names the receiver's *binding* rather than the value the
    /// call read out of it, so the fact is about the object the source named.
    fn emit_exact_modeled_receiver_operation(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        call_site: CallSiteId,
        call: Node<'tree>,
        arguments: &[ValueId],
        result: ValueId,
    ) -> Result<(), CppLoweringError> {
        if call.kind() != "call_expression" {
            return Ok(());
        }
        let function = required_field(call, "function")?;
        let Some(receiver_node) = cpp_call_receiver(function) else {
            return Ok(());
        };
        let Some(member) = function
            .child_by_field_name("field")
            .and_then(|field| nonempty_node_text(self.source, field))
        else {
            return Ok(());
        };
        let Some((receiver, owner_id)) = self.modeled_receiver_binding(receiver_node) else {
            return Ok(());
        };
        let written_arguments = call_arguments(call);
        if written_arguments
            .iter()
            .copied()
            .any(is_spread_argument_node)
        {
            return Ok(());
        }
        if let [argument] = written_arguments.as_slice()
            && !self.exact_modeled_receiver_argument(&owner_id, *argument)
        {
            return Ok(());
        }
        let Some(operation) =
            self.exact_modeled_member_operation(&owner_id, member, arguments.len())
        else {
            return Ok(());
        };
        // The written argument count is part of the lookup, so a role only
        // reaches the shape it was reviewed for. A pack that published a role
        // on a differently shaped member is rejected by pack validation rather
        // than reinterpreted here.
        match (operation, arguments) {
            (ExplicitValueOperation::ReceiverAssign, [argument]) => {
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::Assignment {
                        target: receiver,
                        value: *argument,
                    },
                )?;
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Transfer(ValueTransfer {
                            kind: TransferKind::Copy,
                            operation: TransferOperation::CallSite(call_site),
                        }),
                        source: *argument,
                        target: receiver,
                    },
                )?;
            }
            (ExplicitValueOperation::ReceiverExtend, [argument]) => {
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source: *argument,
                        target: receiver,
                    },
                )?;
            }
            (ExplicitValueOperation::ReceiverProjection, []) => {
                self.append_effect(
                    builder,
                    point,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::BackingStore {
                            offset: BackingStoreOffset::Zero,
                        },
                        source: receiver,
                        target: result,
                    },
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    /// The value operation an exact modeled owner performs for a member the
    /// source names with this many written arguments.
    ///
    /// Nothing here interprets the member's spelling. The name and the written
    /// argument count select declarations out of the active model, and the
    /// model's reviewed role is the operation; a name the model does not
    /// review, or whose declarations disagree, has no operation at all.
    fn exact_modeled_member_operation(
        &self,
        owner_id: &str,
        member: &str,
        argument_count: usize,
    ) -> Option<ExplicitValueOperation> {
        let overlay = self.analyzer.semantic_model_overlay_read().published()?;
        let matched = overlay.explicit_member_target_on_owner(owner_id, member, argument_count);
        if matched.disposition != SemanticModelMemberTargetDisposition::Unique {
            return None;
        }
        matched.operation
    }

    /// The bound object a written receiver names, together with the exact
    /// modeled owner of its declared type.
    fn modeled_receiver_binding(&self, receiver: Node<'tree>) -> Option<(ValueId, Box<str>)> {
        let (value, owner) = self.modeled_binding(receiver)?;
        Some((value, owner.into()))
    }

    /// A relative namespace name can be rebound by a local namespace or
    /// type alias. Inspect the enclosing declaration scopes before borrowing
    /// the generated header's global owner. Explicit global qualification
    /// bypasses those lexical declarations.
    fn namespace_name_is_shadowed(&self, function: Node<'tree>, name: &str) -> bool {
        let mut qualifier = function;
        while let Some(scope) = qualifier.child_by_field_name("scope") {
            qualifier = scope;
        }
        if qualifier.child(0).is_some_and(|child| child.kind() == "::") {
            return false;
        }
        if self.binding_value(name, function.start_byte()).is_some() {
            return true;
        }
        let mut current = self.ancestry.parent(function);
        while let Some(scope) = current {
            for declaration in named_children(scope) {
                if declaration.start_byte() >= function.start_byte() {
                    break;
                }
                if matches!(
                    declaration.kind(),
                    "namespace_alias_definition" | "alias_declaration"
                ) && declaration
                    .child_by_field_name("name")
                    .and_then(|node| nonempty_node_text(self.source, node))
                    == Some(name)
                {
                    return true;
                }
            }
            current = self.ancestry.parent(scope);
        }
        false
    }

    /// The object operand of a written expiring-value cast such as
    /// `std::move(source)`.
    ///
    /// The callee is proved through the active model rather than through its
    /// spelling: the written namespace path must resolve to one exact
    /// generated namespace the reached headers declare, and that namespace's
    /// declarations of this member name at this arity must all carry the
    /// expiring-cast role. A same-named user function, or the three-argument
    /// `<algorithm>` overload, therefore reaches no operation here.
    fn expiring_cast_operand(&self, call: Node<'tree>) -> Option<Node<'tree>> {
        if call.kind() != "call_expression" {
            return None;
        }
        let function = call.child_by_field_name("function")?;
        let path = cpp_structured_type_path(function, self.source)?;
        let (member, namespace_path) = path.split_last()?;
        let namespace = namespace_path.first()?;
        if self.namespace_name_is_shadowed(function, namespace) {
            return None;
        }
        let overlay = self.analyzer.semantic_model_overlay_read().published();
        let owner_id = external_namespace_model_resolution(
            self.analyzer,
            overlay.as_deref(),
            self.file,
            namespace_path,
        )?;
        let arguments = call_arguments(call);
        let [operand] = arguments.as_slice() else {
            return None;
        };
        (self.exact_modeled_member_operation(&owner_id, member, 1)
            == Some(ExplicitValueOperation::ArgumentExpiringCast))
        .then_some(*operand)
    }

    /// Select an exact modeled move constructor for
    /// `target = std::move(source)`.
    ///
    /// The cast leaves an expiring value that denotes `source`'s own object,
    /// so overload resolution selects the move constructor with no elision
    /// question to answer: initialization from an xvalue is never elided.
    fn exact_modeled_move_initialization(
        &self,
        target: ValueId,
        initializer: Node<'tree>,
    ) -> Option<ExactModeledTransfer> {
        let operand = self.expiring_cast_operand(initializer)?;
        self.exact_modeled_transfer(target, operand, ExactModeledOperation::MoveConstructor)
    }

    /// Select an exact modeled move assignment for `target = std::move(source)`.
    fn exact_modeled_move_assignment(
        &self,
        target: ValueId,
        source: Node<'tree>,
    ) -> Option<ExactModeledTransfer> {
        let operand = self.expiring_cast_operand(source)?;
        self.exact_modeled_transfer(target, operand, ExactModeledOperation::MoveAssignment)
    }

    /// Select an exact modeled copy constructor for `target = initializer`.
    fn exact_modeled_copy_initialization(
        &self,
        target: ValueId,
        initializer: Node<'tree>,
    ) -> Option<ExactModeledTransfer> {
        self.exact_modeled_transfer(target, initializer, ExactModeledOperation::CopyConstructor)
    }

    /// Select an exact modeled copy assignment for `target = source`.
    ///
    /// The caller has already established that the assignment operator is the
    /// direct `=` token and that its left operand is an identifier. Keeping the
    /// right operand gate here makes the exact transfer impossible to reach for
    /// a call, cast, member access, or other expression whose value category is
    /// not proved by this adapter.
    fn exact_modeled_copy_assignment(
        &self,
        target: ValueId,
        source: Node<'tree>,
    ) -> Option<ExactModeledTransfer> {
        self.exact_modeled_transfer(target, source, ExactModeledOperation::CopyAssignment)
    }

    /// Select the parameter arm of C++ implicit move for an exact modeled
    /// by-value return. Named locals are intentionally excluded because NRVO
    /// makes their object-transfer identity conditional.
    fn exact_modeled_parameter_return(
        &self,
        returned: Node<'tree>,
    ) -> Option<ExactModeledTransfer> {
        let source = self.returned_binding_of_model_return_type(returned)?;
        if !self.implicit_move_return_parameters.contains(&source) {
            return None;
        }
        self.exact_modeled_transfer(source, returned, ExactModeledOperation::MoveConstructor)
    }

    /// Select the copy constructor for a by-value return whose operand names a
    /// binding that C++ never treats as implicitly movable or elidable.
    ///
    /// The eligible shapes are fixed at binding time by
    /// [`cpp_binding_return_selects_copy`]; this only adds the requirement
    /// that the operand and the declared return type denote the same exact
    /// modeled owner, so a conversion between two modeled types cannot borrow
    /// the copy operation.
    fn exact_modeled_copy_return(&self, returned: Node<'tree>) -> Option<ExactModeledTransfer> {
        let source = self.returned_binding_of_model_return_type(returned)?;
        if !self.exact_copy_return_bindings.contains(&source) {
            return None;
        }
        let owner_id = self.binding_model_type_ids.get(&source)?;
        self.exact_modeled_transfer_on_owner(
            source,
            owner_id,
            ExactModeledOperation::CopyConstructor,
        )
    }

    /// The bound object a `return` operand names, when it names one and its
    /// declared type is the same exact modeled owner as the declared return
    /// type.
    fn returned_binding_of_model_return_type(&self, returned: Node<'tree>) -> Option<ValueId> {
        let (source, owner) = self.modeled_binding(returned)?;
        (self.return_model_type_id.as_deref() == Some(owner)).then_some(source)
    }

    fn modeled_binding(&self, node: Node<'tree>) -> Option<(ValueId, &str)> {
        if node.kind() != "identifier" {
            return None;
        }
        let name = nonempty_node_text(self.source, node)?;
        let value = self.binding_value(name, node.start_byte())?;
        Some((value, self.binding_model_type_ids.get(&value)?.as_ref()))
    }

    fn modeled_transfer_locator(
        &self,
        transfer: &ExactModeledTransfer,
    ) -> Result<SemanticLocator, CppLoweringError> {
        let position = SourcePosition::new(0, 0, 0);
        let anchor = SourceAnchor::new(
            SourceSpan::new(position, position)
                .map_err(|error| CppLoweringError::Invalid(error.to_string()))?,
            0,
        );
        let owner = DeclarationSegment::named(
            DeclarationSegmentKind::Type,
            transfer.owner_id.to_string(),
            anchor,
            0,
        )
        .map_err(|error| CppLoweringError::Invalid(error.to_string()))?;
        let member = DeclarationSegment::named(
            match transfer.operation {
                ExactModeledOperation::CopyConstructor
                | ExactModeledOperation::MoveConstructor
                | ExactModeledOperation::ValuePreservingConstructor => {
                    DeclarationSegmentKind::Constructor
                }
                ExactModeledOperation::CopyAssignment | ExactModeledOperation::MoveAssignment => {
                    DeclarationSegmentKind::Method
                }
            },
            transfer.member_id.to_string(),
            anchor,
            transfer.parameter_count,
        )
        .map_err(|error| CppLoweringError::Invalid(error.to_string()))?;
        let declaration = DeclarationLocator::new(vec![owner, member])
            .map_err(|error| CppLoweringError::Invalid(error.to_string()))?;
        Ok(SemanticLocator::new(
            unmaterialized_external_mount(),
            unmaterialized_external_path(),
            SemanticLanguage::Standard(Language::Cpp),
            declaration,
            SemanticRole::Procedure,
            anchor,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_exact_modeled_transfer(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        operation_node: Node<'tree>,
        target: ValueId,
        assignment_result: Option<ValueId>,
        transfer: ExactModeledTransfer,
    ) -> Result<(), CppLoweringError> {
        let locator = self.modeled_transfer_locator(&transfer)?;
        let resolution = CallableTargetResolution::Proven(CallableTarget::External(locator));
        let callee =
            self.session
                .add_node_value(builder, operation_node, SemanticValueKind::Callable)?;
        let thrown =
            self.session
                .add_node_value(builder, operation_node, SemanticValueKind::Exception)?;
        let exceptional = self
            .session
            .add_node_point(builder, operation_node, Vec::new())?;
        let metadata = self.metadata(point)?;
        let (callable_kind, bound_receiver) = match transfer.operation {
            ExactModeledOperation::CopyConstructor
            | ExactModeledOperation::MoveConstructor
            | ExactModeledOperation::ValuePreservingConstructor => {
                (CallableReferenceKind::Constructor, None)
            }
            ExactModeledOperation::CopyAssignment | ExactModeledOperation::MoveAssignment => {
                (CallableReferenceKind::BoundMethod, Some(target))
            }
        };
        self.append_effect(
            builder,
            point,
            SemanticEffect::CallableReference {
                result: callee,
                callable: CallableValue {
                    kind: callable_kind,
                    targets: resolution.clone(),
                    target_evidence: metadata.evidence,
                    bound_receiver,
                    environment: None,
                },
            },
        )?;
        let call_site = self.session.add_call_site(
            builder,
            CallSiteScaffold {
                point,
                callee,
                receiver: Some(target),
                member_selection: None,
                arguments: vec![SemanticCallArgument::direct(
                    transfer.source,
                    ArgumentDomain::Positional,
                )]
                .into_boxed_slice(),
                normal_results: Box::new([]),
                result: Some(target),
                thrown: Some(thrown),
                declared_targets: resolution,
                normal_continuation: next.point,
                exceptional_continuation: exceptional,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target,
                value: transfer.source,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Transfer(ValueTransfer {
                    kind: transfer.kind,
                    operation: TransferOperation::CallSite(call_site),
                }),
                source: transfer.source,
                target,
            },
        )?;
        if let Some(assignment_result) = assignment_result {
            self.append_effect(
                builder,
                point,
                SemanticEffect::Assignment {
                    target: assignment_result,
                    value: target,
                },
            )?;
        }
        self.session
            .add_target_edge(builder, point, EdgeTarget::exceptional(exceptional))?;
        self.abrupt(builder, exceptional, scope, CompletionKind::Throw, None)
    }

    fn expression_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        kind: SemanticValueKind,
    ) -> Result<ValueId, CppLoweringError> {
        let kind = if self.is_c_source
            && node.kind() == "identifier"
            && nonempty_node_text(self.source, node).is_some_and(|name| {
                self.binding_value(name, node.start_byte()).is_none()
                    && !self.shadowed_file_names.contains(name)
                    && !self.object_like_macros.contains(name)
                    && !self.function_like_macros.contains(name)
                    && self.file_names.lookup(name, node.start_byte())
                        == Some(CppFileNameKind::Function)
            }) {
            SemanticValueKind::Callable
        } else {
            kind
        };
        self.session.cached_node_value(
            builder,
            &mut self.expression_values,
            node,
            kind,
            |session, builder, node| session.add_value_mapping(builder, node),
        )
    }
    /// Whether every leaf of `node` is provably of fundamental type, so the
    /// whole expression is built out of built-in operators only.
    ///
    /// This is the C/C++ analogue of the C# predefined-type proof: it is what
    /// separates `(value * 3) + 7` on `int` locals -- where no user code can
    /// run and the result is a pure function of the operands -- from the same
    /// spelling over class types, where `operator*` and `operator+` may be
    /// user-defined, may throw, and may return an unrelated object.
    ///
    /// `allow_update` admits `++`/`--`, whose built-in form also writes its
    /// operand; callers that need an evaluation-order-immaterial operand pass
    /// `false`.
    fn expression_is_fundamental(&self, node: Node<'tree>, allow_update: bool) -> bool {
        let mut pending = vec![node];
        while let Some(current) = pending.pop() {
            match current.kind() {
                "number_literal" | "char_literal" | "true" | "false" => {}
                "identifier" => {
                    let proven = nonempty_node_text(self.source, current)
                        .and_then(|name| self.binding_value(name, current.start_byte()))
                        .is_some_and(|value| self.fundamental_bindings.contains(&value));
                    if !proven {
                        return false;
                    }
                }
                "parenthesized_expression" => {
                    let Some(inner) = first_named_child(current) else {
                        return false;
                    };
                    pending.push(inner);
                }
                "binary_expression" => {
                    for field in ["left", "right"] {
                        let Some(child) = current.child_by_field_name(field) else {
                            return false;
                        };
                        pending.push(child);
                    }
                }
                "unary_expression" => {
                    let Some(child) = current.child_by_field_name("argument") else {
                        return false;
                    };
                    pending.push(child);
                }
                "update_expression" if allow_update => {
                    let Some(child) = current.child_by_field_name("argument") else {
                        return false;
                    };
                    pending.push(child);
                }
                _ => return false,
            }
        }
        true
    }

    fn array_bound_is_constant(&self, node: Node<'tree>) -> bool {
        match node.kind() {
            "number_literal" => true,
            "identifier" => {
                self.is_c_source
                    && nonempty_node_text(self.source, node).is_some_and(|name| {
                        self.binding_value(name, node.start_byte()).is_none()
                            && !self.shadowed_file_names.contains(name)
                            && !self.object_like_macros.contains(name)
                            && !self.function_like_macros.contains(name)
                            && self.file_names.lookup(name, node.start_byte())
                                == Some(CppFileNameKind::Enumerator)
                    })
            }
            _ => false,
        }
    }

    fn collect_shadowed_file_names(&mut self, root: Node<'tree>) {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.id() != root.id() && cpp_nested_execution_boundary(node) {
                continue;
            }
            if matches!(node.kind(), "declaration" | "type_definition") {
                for name in cpp_local_declarators(node)
                    .into_iter()
                    .filter_map(declarator_name_node)
                {
                    if let Some(name) = nonempty_node_text(self.source, name) {
                        self.shadowed_file_names.insert(name.into());
                    }
                }
            }
            if node.kind() == "enumerator"
                && let Some(name) = node
                    .child_by_field_name("name")
                    .and_then(|n| nonempty_node_text(self.source, n))
            {
                self.shadowed_file_names.insert(name.into());
            }
            pending.extend(named_children(node));
        }
    }

    fn procedure_has_variably_modified_declarator(&self, root: Node<'tree>) -> bool {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.id() != root.id()
                && matches!(node.kind(), "function_definition" | "lambda_expression")
            {
                continue;
            }
            if matches!(
                node.kind(),
                "array_declarator" | "abstract_array_declarator"
            ) && node
                .child_by_field_name("size")
                .is_some_and(|size| !self.array_bound_is_constant(size))
            {
                return true;
            }
            // The C++ grammar recovers `int (*p)[n]` as a subscript of a
            // type-shaped call when the declaration appears in a block.
            // Its bound must still make size results fail closed.
            if node.kind() == "subscript_expression"
                && node.child_by_field_name("argument").is_some_and(|call| {
                    call.kind() == "call_expression"
                        && call
                            .child_by_field_name("function")
                            .is_some_and(|ty| is_type_syntax(ty.kind()))
                        && call.child_by_field_name("arguments").is_some_and(|args| {
                            args.named_child_count() == 1
                                && args.named_child(0).is_some_and(|arg| {
                                    arg.kind() == "pointer_expression" && has_direct_token(arg, "*")
                                })
                        })
                })
                && cpp_subscript_indices(node)
                    .iter()
                    .any(|size| !self.array_bound_is_constant(*size))
            {
                return true;
            }
            pending.extend(named_children(node));
        }
        false
    }

    /// Whether evaluating `node` can be observed by the evaluation of a
    /// sibling operand, so an unspecified relative operand order could change
    /// the program's values.
    ///
    /// Reading a named object or a literal cannot be; neither can an
    /// expression built only out of built-in operators over fundamental
    /// operands. Anything else -- a call, an assignment, an increment, an
    /// overloadable operator on a class type -- can be, and keeps the
    /// evaluation-order gap standing.
    fn operand_evaluation_is_observable(&self, node: Node<'tree>) -> bool {
        if matches!(
            node.kind(),
            "identifier"
                | "qualified_identifier"
                | "this"
                | "number_literal"
                | "char_literal"
                | "string_literal"
                | "raw_string_literal"
                | "concatenated_string"
                | "true"
                | "false"
                | "null"
                | "nullptr"
        ) {
            return false;
        }
        // Naming a member or an element evaluates its base and its subscript
        // and then computes an address. The address computation itself is not
        // an operation another operand can observe, so the access is observable
        // exactly when one of the expressions it evaluates is -- provided no
        // user code runs to produce the address. Class member access with `.`
        // never runs user code: `operator.` cannot be declared in C++ at all.
        // `->` and `[]` can be user-defined, so they qualify only where
        // `memory_access_target` would already prove the built-in operator.
        match node.kind() {
            "field_expression" => {
                let Some(base) = node.child_by_field_name("argument") else {
                    return true;
                };
                if has_direct_token(node, "->") && !self.pointer_access_is_builtin(base) {
                    return true;
                }
                return self.operand_evaluation_is_observable(base);
            }
            "subscript_expression" => {
                let Some(base) = node.child_by_field_name("argument") else {
                    return true;
                };
                if !self.base_is_array(base) {
                    return true;
                }
                return self.operand_evaluation_is_observable(base)
                    || cpp_subscript_indices(node)
                        .iter()
                        .any(|index| self.operand_evaluation_is_observable(*index));
            }
            _ => {}
        }
        !self.expression_is_fundamental(node, false)
    }

    /// Whether `base -> member` uses the built-in indirection operator.
    ///
    /// C has no `operator->` at all, and a C++ base declared with a pointer
    /// declarator is a raw pointer, whose `->` is built in. Anything else may
    /// resolve to a user-defined `operator->`, which is a call.
    fn pointer_access_is_builtin(&self, base: Node<'tree>) -> bool {
        if self.is_c_source {
            return true;
        }
        base.kind() == "identifier"
            && nonempty_node_text(self.source, base)
                .and_then(|name| self.binding_value(name, base.start_byte()))
                .is_some_and(|value| self.pointer_bindings.contains(&value))
    }

    /// Prove a scalar cast from a raw pointer without assuming class conversions.
    fn scalar_pointer_cast_is_builtin(&self, node: Node<'tree>) -> bool {
        if node.kind() != "cast_expression" {
            return false;
        }
        let Some(ty) = node.child_by_field_name("type") else {
            return false;
        };
        if ty.child_by_field_name("declarator").is_some() {
            return false;
        }
        let Some(base) = ty
            .child_by_field_name("type")
            .or_else(|| first_named_child(ty))
        else {
            return false;
        };
        if !matches!(base.kind(), "primitive_type" | "sized_type_specifier")
            || nonempty_node_text(self.source, base) == Some("void")
        {
            return false;
        }
        let Some(mut operand) = node.child_by_field_name("value") else {
            return false;
        };
        while operand.kind() == "parenthesized_expression" {
            let Some(inner) = first_named_child(operand) else {
                return false;
            };
            operand = inner;
        }
        if operand.kind() == "pointer_expression" && has_direct_token(operand, "&") {
            let Some(mut argument) = operand.child_by_field_name("argument") else {
                return false;
            };
            while argument.kind() == "parenthesized_expression" {
                let Some(inner) = first_named_child(argument) else {
                    return false;
                };
                argument = inner;
            }
            return argument.kind() == "identifier"
                && nonempty_node_text(self.source, argument)
                    .and_then(|name| self.binding_value(name, argument.start_byte()))
                    .is_some_and(|value| {
                        self.arithmetic_bindings.contains(&value)
                            || self.scalar_bindings.contains_key(&value)
                            || self.pointer_bindings.contains(&value)
                    });
        }
        self.pointer_access_is_builtin(operand)
    }

    /// Whether the unspecified relative evaluation order of `operands` can
    /// change the program's values: at most one observable operand pins the
    /// order down to a single meaning.
    fn operand_order_is_material(&self, operands: &[Node<'tree>]) -> bool {
        operands
            .iter()
            .filter(|operand| self.operand_evaluation_is_observable(**operand))
            .count()
            > 1
    }

    fn emit_lexical_input_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        target: ValueId,
    ) -> Result<(), CppLoweringError> {
        let name = if node.kind() == "this" {
            "this"
        } else {
            let Some(name) = nonempty_node_text(self.source, node) else {
                return Ok(());
            };
            name
        };
        let Some(source) = self.binding_value(name, node.start_byte()) else {
            if !self.is_c_source || self.shadowed_file_names.contains(name) {
                return Ok(());
            }
            if self.object_like_macros.contains(name) || self.function_like_macros.contains(name) {
                return Ok(());
            }
            match self.file_names.lookup(name, node.start_byte()) {
                Some(CppFileNameKind::Enumerator) => {
                    let source = self.value(builder, point, SemanticValueKind::Constant)?;
                    self.session.append_language_defined_value_flows(
                        builder,
                        point,
                        [source],
                        target,
                    )?;
                }
                Some(CppFileNameKind::Function) => {
                    let metadata = self.metadata(point)?;
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::CallableReference {
                            result: target,
                            callable: CallableValue {
                                kind: CallableReferenceKind::Function,
                                targets: CallableTargetResolution::Unknown,
                                target_evidence: metadata.evidence,
                                bound_receiver: None,
                                environment: None,
                            },
                        },
                    )?;
                    self.add_gap(
                        builder,
                        point,
                        SemanticGapSubject::Value(target),
                        SemanticCapability::CallableReferences,
                        SemanticGapKind::Unknown,
                        "same-file function designator target requires resolution",
                    )?;
                }
                None => {}
            }
            return Ok(());
        };
        self.session.append_value_flow_if_distinct(
            builder,
            point,
            self.binding_flow_kind(name, node.start_byte(), source),
            source,
            target,
        )?;
        Ok(())
    }

    /// The abstract location an access expression names, when this file can
    /// structure it (#2666, #2665).
    ///
    /// A member or element target is a write to a *location*, not to a value,
    /// so it publishes a `MemoryStore` and deliberately carries no
    /// `Assignment` or `ValueFlow` edge. That separation keeps the
    /// user-defined-conversion problem out of the heap stratum: the backward
    /// points-to trace in `workspace_oracle/heap.rs` follows only value edges,
    /// so a store cannot republish a pre-conversion object as the member's
    /// content the way an unguarded value assignment would. The identity
    /// question `cpp_identity_is_preserved` answers for a local therefore does
    /// not need re-asking here -- it is answered by construction.
    fn memory_access_target(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<Option<MemoryTarget>, CppLoweringError> {
        match access.kind() {
            "field_expression" => self.member_location(builder, point, access),
            "subscript_expression" => self.element_location(builder, point, access),
            _ => Ok(None),
        }
    }

    fn member_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<Option<MemoryTarget>, CppLoweringError> {
        let (Some(base), Some(name_node)) = (
            access.child_by_field_name("argument"),
            access.child_by_field_name("field"),
        ) else {
            return Ok(None);
        };
        // A `destructor_name`, `template_method`, or dependent field name does
        // not name a data member.
        if name_node.kind() != "field_identifier" {
            return Ok(None);
        }
        let Some(name) = nonempty_node_text(self.source, name_node).map(Box::<str>::from) else {
            return Ok(None);
        };
        let declaration = self
            .access_owner_type(base)
            .and_then(|owner| self.member_declaration_for(&owner, &name, access));
        if let Some(declaration) = declaration
            .as_ref()
            .filter(|declaration| declaration.is_static)
        {
            // The declaration anchor keeps one identity for every access in
            // this procedure; only identity across procedures is unmodeled,
            // and the location records its own gap for that (#22699).
            //
            // A template's static member is one slot per specialization, but
            // the owner type here is the template's name without arguments,
            // and arguments spelled differently can still name one type. So
            // each access gets its own location, and that location's gap
            // reports the specialization identity as unmodeled too (#22700).
            let (anchor, detail) = if declaration.in_template {
                (
                    source_anchor(name_node, 0).map_err(CppLoweringError::Invalid)?,
                    "C++ static member identity is not modeled across procedures or across specializations of a template",
                )
            } else {
                (
                    declaration.anchor,
                    "C++ static member identity across procedures is not modeled",
                )
            };
            let location = self
                .session
                .add_unmodeled_static_memory_location(builder, point, anchor, detail)?;
            return Ok(Some(MemoryTarget {
                location,
                kind: MemoryAccessKind::Static,
                identity: MemoryIdentity::Resolved,
            }));
        }
        // Without a base value this is not an instance access at all -- it
        // names a member of a type this file could not resolve. Inventing a
        // base object would invent an aliasing fact, so decline.
        let Some(base_value) = self.access_base_value(builder, base)? else {
            return Ok(None);
        };
        let member = self.member_locator(name_node, declaration.as_ref())?;
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Field {
                base: base_value,
                member,
            },
        )?;
        Ok(Some(MemoryTarget {
            location,
            kind: MemoryAccessKind::Field,
            identity: if declaration.is_some() {
                MemoryIdentity::Resolved
            } else {
                MemoryIdentity::Unresolved
            },
        }))
    }

    fn element_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<Option<MemoryTarget>, CppLoweringError> {
        let Some(base) = access.child_by_field_name("argument") else {
            return Ok(None);
        };
        let Some(base_value) = self.access_base_value(builder, base)? else {
            return Ok(None);
        };
        // One subscript is the element's own index. A multi-dimensional or
        // pack subscript names no single index expression, so the location
        // stays index-less rather than adopting the first as the whole address.
        let subscripts = cpp_subscript_indices(access);
        let subscript = match subscripts.as_slice() {
            [only] => Some(*only),
            _ => None,
        };
        let index = match subscript {
            Some(value) => Some(self.subscript_value(builder, value)?),
            None => None,
        };
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Index {
                base: base_value,
                index,
                constant_index: None,
                identity:
                    brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
            },
        )?;
        Ok(Some(MemoryTarget {
            location,
            kind: MemoryAccessKind::Index,
            // Two independent conditions, both required.
            //
            // The subscript must run no user code. C has no operator
            // overloading at all, and a C++ base declared with an array
            // declarator has no user-declarable `operator[]` either. Any other
            // C++ base may resolve to a user-defined subscript operator, and
            // nothing here proves which one runs.
            //
            // The index must also be a constant. A location is identified by
            // its index *value*, and only a constant subscript is canonicalized
            // to one value across occurrences -- so claiming resolution for
            // `values[i]` would let a store and a load address two different
            // elements while publishing no decline, and the solver would read
            // that disconnection as a proven absence rather than as missing
            // information. A confident wrong answer is worse than an honest
            // partial.
            //
            // The two failures are reported differently: a class-typed base is
            // a non-lowering this adapter decided on, a non-constant index is
            // information this file does not have.
            identity: if !self.base_is_array(base) {
                MemoryIdentity::UserDefinedAccessor
            } else if subscript.is_some_and(|subscript| {
                cpp_expression_value_kind(self.source, subscript).is_constant()
            }) {
                MemoryIdentity::Resolved
            } else {
                MemoryIdentity::Unresolved
            },
        }))
    }

    /// The value a subscript denotes, canonicalized when it is a constant so
    /// that every occurrence of `values[0]` names one element location.
    fn subscript_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<ValueId, CppLoweringError> {
        let kind = cpp_expression_value_kind(self.source, node);
        if !kind.is_constant() {
            return self.expression_value(builder, node, kind);
        }
        let Some(text) = nonempty_node_text(self.source, node) else {
            return self.expression_value(builder, node, kind);
        };
        if let Some(value) = self.constant_index_values.get(text).copied() {
            self.expression_values.insert(node.id(), value);
            return Ok(value);
        }
        let value = self.expression_value(builder, node, kind)?;
        self.constant_index_values.insert(text.into(), value);
        Ok(value)
    }

    /// Whether subscripting `base` is the built-in subscript operator.
    fn base_is_array(&self, base: Node<'tree>) -> bool {
        if self.is_c_source {
            return true;
        }
        base.kind() == "identifier"
            && nonempty_node_text(self.source, base)
                .and_then(|name| self.binding_value(name, base.start_byte()))
                .is_some_and(|value| self.array_bindings.contains(&value))
    }

    /// The value an access is addressed through, or `None` when the base names
    /// a type, a namespace, or an object this file does not bind.
    fn access_base_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        base: Node<'tree>,
    ) -> Result<Option<ValueId>, CppLoweringError> {
        if base.kind() == "this" {
            return Ok(self.receiver);
        }
        if base.kind() == "identifier"
            && let Some(name) = nonempty_node_text(self.source, base)
            && self.binding_value(name, base.start_byte()).is_none()
        {
            return Ok(None);
        }
        self.expression_value(builder, base, cpp_expression_value_kind(self.source, base))
            .map(Some)
    }

    /// The type that declares the member an access names, when this file knows
    /// it: the enclosing type for `this`, a bound object's declared type
    /// spelling, or the identifier itself for a qualified static access.
    fn access_owner_type(&self, base: Node<'tree>) -> Option<Box<str>> {
        match base.kind() {
            "this" => enclosing_type_node(base)
                .and_then(|owner| declaration_container_name(self.source, owner)),
            "parenthesized_expression" => self.access_owner_type(first_runtime_named_child(base)?),
            // `a.b.c` names the type `b` was declared with, which is what makes
            // an access path deeper than one hop resolve.
            "field_expression" => {
                let inner = base.child_by_field_name("argument")?;
                let name = nonempty_node_text(self.source, base.child_by_field_name("field")?)?;
                let owner = self.access_owner_type(inner)?;
                self.member_declaration_for(&owner, name, base)?.type_name
            }
            // `items[0].value` names the array's element type, which is the
            // base's declared type with its array declarator removed.
            "subscript_expression" => self.access_owner_type(base.child_by_field_name("argument")?),
            "identifier" => {
                let name = nonempty_node_text(self.source, base)?;
                if let Some(declared) = self.binding_type_name(name, base.start_byte()) {
                    return Some(declared);
                }
                if self.binding_value(name, base.start_byte()).is_some() {
                    // An object in scope whose declared type this file does not
                    // know. Its members belong to some type, but not a named one.
                    return None;
                }
                Some(Box::from(name))
            }
            _ => None,
        }
    }

    fn member_declaration_for(
        &self,
        owner: &str,
        name: &str,
        access: Node<'tree>,
    ) -> Option<MemberDeclaration> {
        let key = TypeMemberKey {
            namespace: enclosing_namespace_path(self.source, access),
            owner: Box::from(owner),
            name: Box::from(name),
        };
        unique_map_value(self.member_declarations, &key)
    }

    /// Anchor a member location to its *declaration* when one is known, so two
    /// occurrences of the same member agree on one identity, and to the
    /// occurrence otherwise.
    fn member_locator(
        &self,
        occurrence: Node<'tree>,
        declaration: Option<&MemberDeclaration>,
    ) -> Result<SemanticLocator, CppLoweringError> {
        let anchor = match declaration {
            Some(declaration) => declaration.anchor,
            None => source_anchor(occurrence, 0).map_err(CppLoweringError::Invalid)?,
        };
        let procedure = self.session.locator();
        Ok(procedure.memory_location_at(anchor))
    }

    /// Publish a read of a member or an element as a `MemoryLoad` into the
    /// access's own value, when the location can be structured.
    ///
    /// The load is the read-side symmetry of [`Self::emit_memory_store`]: a
    /// member's identity is a location, not a value, so a read of one is a
    /// load from that location rather than a value edge from a binding.
    fn emit_memory_load(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<(), CppLoweringError> {
        let Some(load) = self.memory_access_target(builder, point, access)? else {
            return self.decline_unstructured_access(builder, point, access);
        };
        let result = self.expression_value(
            builder,
            access,
            cpp_expression_value_kind(self.source, access),
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryLoad {
                kind: load.kind,
                location: load.location,
                result,
            },
        )?;
        self.add_memory_identity_gap(builder, point, load)
    }

    fn emit_memory_store(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        store: MemoryTarget,
        target: Node<'tree>,
        value: ValueId,
    ) -> Result<(), CppLoweringError> {
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryStore {
                kind: store.kind,
                location: store.location,
                value,
            },
        )?;
        // Writing through a parameter or `this` mutates storage this procedure
        // did not create, so the write is a procedure *effect* its callers
        // observe. This adapter publishes no such summary, and a caller that
        // reads the same member afterwards would otherwise see a store list
        // that is silently missing this write -- which the solver would read as
        // a proven absence rather than as missing information. The decline is
        // scoped to the location, so the value stratum is untouched, and it is
        // deliberately asymmetric: *reading* a caller-owned object at a point
        // is fully represented (#2665). A static location already records its
        // own gap, whatever object the write names it through.
        if store.kind != MemoryAccessKind::Static && !self.access_root_is_procedure_local(target) {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::MemoryLocation(store.location),
                match store.kind {
                    MemoryAccessKind::Index => SemanticCapability::IndexMemory,
                    _ => SemanticCapability::FieldMemory,
                },
                SemanticGapKind::Unsupported,
                "this write targets storage the procedure did not create, and writes through a parameter or receiver are not summarized as procedure effects",
            )?;
        }
        self.add_memory_identity_gap(builder, point, store)
    }

    /// Whether an access names storage this procedure itself created.
    ///
    /// The walk follows the address chain to its root name: parentheses,
    /// address-of and indirection, member access, and subscripting all address
    /// into whatever their base addresses. A root that is a local binding names
    /// storage of this frame; a parameter, `this`, or anything this file does
    /// not bind names storage that outlives the call.
    fn access_root_is_procedure_local(&self, node: Node<'tree>) -> bool {
        let mut current = node;
        loop {
            match current.kind() {
                "identifier" => {
                    let Some(name) = nonempty_node_text(self.source, current) else {
                        return false;
                    };
                    return self.local_at(name, current.start_byte()).is_some();
                }
                "new_expression" | "compound_literal_expression" => return true,
                "parenthesized_expression" => {
                    let Some(inner) = first_runtime_named_child(current) else {
                        return false;
                    };
                    current = inner;
                }
                "field_expression"
                | "subscript_expression"
                | "pointer_expression"
                | "cast_expression" => {
                    let Some(base) = current.child_by_field_name("argument") else {
                        return false;
                    };
                    current = base;
                }
                _ => return false,
            }
        }
    }

    /// Decline an access whose location this file could not structure at all,
    /// scoped to the access's own value rather than to the program point.
    fn decline_unstructured_access(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<(), CppLoweringError> {
        let result = self.expression_value(
            builder,
            access,
            cpp_expression_value_kind(self.source, access),
        )?;
        let (capability, detail) = if access.kind() == "subscript_expression" {
            (
                SemanticCapability::IndexMemory,
                "subscripted base is not a bound object, so no element location addresses this read",
            )
        } else {
            (
                SemanticCapability::FieldMemory,
                "member access base is not a bound object, so no field location addresses this read",
            )
        };
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Value(result),
            capability,
            SemanticGapKind::Unknown,
            detail,
        )
    }

    /// Publish the location's own identity gap when the occurrence was
    /// structured but its declaration was not resolved.
    ///
    /// The subject is the location, not the point: a
    /// [`SemanticGapSubject::MemoryLocation`] carries `MEMORY` impact and
    /// leaves the value stratum alone, which is the whole reason the heap
    /// stratum is separate from it.
    fn add_memory_identity_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: MemoryTarget,
    ) -> Result<(), CppLoweringError> {
        let capability = match access.kind {
            MemoryAccessKind::Index => SemanticCapability::IndexMemory,
            _ => SemanticCapability::FieldMemory,
        };
        let (kind, detail) = match access.identity {
            MemoryIdentity::Resolved => return Ok(()),
            MemoryIdentity::UserDefinedAccessor => (
                SemanticGapKind::Unsupported,
                "subscripting a class-typed base resolves through a user-defined subscript operator, which is not lowered",
            ),
            MemoryIdentity::Unresolved if access.kind == MemoryAccessKind::Index => (
                SemanticGapKind::Unknown,
                "subscripted access is structured, but a non-constant index leaves the element identity unresolved",
            ),
            MemoryIdentity::Unresolved => (
                SemanticGapKind::Unknown,
                "member access is structured, but its declaration identity is not resolved",
            ),
        };
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::MemoryLocation(access.location),
            capability,
            kind,
            detail,
        )
    }

    /// Whether writing `target` stores the very object the written expression
    /// denotes, so the assignment expression's own result is that object.
    ///
    /// This is the location-side half of [`cpp_identity_is_preserved`]: a
    /// member write asks its member's declared type, an element write asks the
    /// array's element type.
    fn assignment_target_identity_is_preserved(&self, target: Node<'tree>) -> bool {
        if self.is_c_source {
            return true;
        }
        match target.kind() {
            "field_expression" => {
                let (Some(base), Some(name_node)) = (
                    target.child_by_field_name("argument"),
                    target.child_by_field_name("field"),
                ) else {
                    return false;
                };
                let Some(name) = nonempty_node_text(self.source, name_node) else {
                    return false;
                };
                self.access_owner_type(base)
                    .and_then(|owner| self.member_declaration_for(&owner, name, target))
                    .is_some_and(|declaration| declaration.identity_preserved)
            }
            "subscript_expression" => target
                .child_by_field_name("argument")
                .filter(|base| base.kind() == "identifier")
                .and_then(|base| {
                    let name = nonempty_node_text(self.source, base)?;
                    self.binding_value(name, base.start_byte())
                })
                .is_some_and(|value| self.fundamental_storage_bindings.contains(&value)),
            _ => false,
        }
    }

    /// The declared type name of a bound object, when its declaration named a
    /// type by name.
    fn binding_type_name(&self, name: &str, byte: usize) -> Option<Box<str>> {
        let value = self.binding_value(name, byte)?;
        self.binding_type_names.get(&value).cloned()
    }

    fn emit_declaration_identity(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        declaration: Node<'tree>,
        terminal: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    ) -> Result<(), CppLoweringError> {
        for declarator in cpp_local_declarators(declaration) {
            let initializer = cpp_declarator_initializer(declaration, declarator);
            let target = declarator_name_node(declarator).and_then(|name_node| {
                let name = nonempty_node_text(self.source, name_node)?;
                self.local_declaration_value(name, name_node.start_byte())
            });
            let Some(target) = target else {
                // The declared object was never preindexed as a local, so no
                // effect can name it. Decline the transfer at the point.
                if initializer.is_some() {
                    self.declare_initializer_transfer_gap(builder, terminal, None)?;
                }
                continue;
            };
            if self.identity_bindings.contains(&target)
                || self
                    .fundamental_auto_declarations
                    .contains(&declaration.id())
            {
                if let Some(initializer) = initializer {
                    let source = self.expression_value(
                        builder,
                        initializer,
                        cpp_expression_value_kind(self.source, initializer),
                    )?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::Assignment {
                            target,
                            value: source,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source,
                            target,
                        },
                    )?;
                }
                if declarator_binds_reference(declarator)
                    && !initializer.is_some_and(cpp_initializer_is_prvalue)
                {
                    self.add_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Value(target),
                        SemanticCapability::Assignments,
                        SemanticGapKind::Unsupported,
                        "a reference declaration aliases its referent: writes through either name are not represented",
                    )?;
                }
                continue;
            }
            if let Some(kind) = cpp_local_allocation_kind(declaration, declarator) {
                let (source, evidence) = builder.value_provenance(target);
                self.session.add_allocation_at_mapping(
                    builder,
                    terminal,
                    target,
                    kind,
                    PointMetadata { source, evidence },
                )?;
            }
            if let Some(initializer) = initializer {
                let transfer = if let Some(transfer) =
                    self.exact_modeled_copy_initialization(target, initializer)
                {
                    Some(transfer)
                } else if let Some(transfer) =
                    self.exact_modeled_move_initialization(target, initializer)
                {
                    Some(transfer)
                } else if let Some(owner_id) = self.binding_model_type_ids.get(&target).cloned() {
                    // The operand's own cached expression value, not a fresh
                    // one: a bound `const char *` reaches this construction
                    // through the lexical read of its name, and a value minted
                    // here would be one nothing ever flowed into.
                    let source = self.expression_value(
                        builder,
                        initializer,
                        cpp_expression_value_kind(self.source, initializer),
                    )?;
                    self.exact_modeled_character_data_construction(&owner_id, initializer, source)
                } else {
                    None
                };
                if let Some(transfer) = transfer {
                    self.emit_exact_modeled_transfer(
                        builder,
                        terminal,
                        next,
                        scope,
                        initializer,
                        target,
                        None,
                        transfer,
                    )?;
                } else {
                    self.declare_initializer_transfer_gap(builder, terminal, Some(target))?;
                }
            }
        }
        Ok(())
    }

    /// Decline one declared object's initializer transfer, scoped to that
    /// object rather than to the whole declaration statement.
    ///
    /// A class-typed by-value initialization runs a constructor or a
    /// user-defined conversion, so the initializer expression's value is not
    /// the declared object and republishing it under the declared type would
    /// misattribute the object the points-to trace reaches.
    fn declare_initializer_transfer_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        terminal: ProgramPointId,
        target: Option<ValueId>,
    ) -> Result<(), CppLoweringError> {
        self.add_gap(
            builder,
            terminal,
            target.map_or(SemanticGapSubject::Point, SemanticGapSubject::Value),
            SemanticCapability::Assignments,
            // Not `Unknown`: this adapter resolves no overloads and no
            // user-defined conversions, by decision rather than for want of
            // information about this program. Naming that decision lets a
            // consumer report an explicit `unsupported (assignments)` decline
            // instead of an indistinct partial result (#2666).
            SemanticGapKind::Unsupported,
            "initializer-to-object value transfer and aliasing are not represented: a by-value initialization of a non-fundamental type may construct, convert, copy, or move a distinct object",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        if self.condition_uses_object_like_macro(node) {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unsupported,
                "object-like macro replacement may change the condition",
            )?;
        }
        // A folded literal keeps exactly one arm. Recording the guard is what
        // keeps the fold legible: nothing else in the frozen artifact says the
        // branch was constant (#2443).
        if let Some(value) = cpp_folded_boolean_constant(self.source, node) {
            self.session
                .fold_constant_condition(builder, entry, value, when_true, when_false)?;
            return Ok(());
        }
        match (node.kind(), binary_operator(node)) {
            ("binary_expression", Some(operator @ ("&&" | "||"))) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                let kind = match operator {
                    "&&" => ShortCircuitKind::And,
                    "||" => ShortCircuitKind::Or,
                    _ => unreachable!("the match arm selects C/C++ boolean operators"),
                };
                schedule_short_circuit_condition(
                    stack,
                    kind,
                    (left, entry),
                    (right, right_entry),
                    when_true,
                    when_false,
                    scope,
                    |node, entry, when_true, when_false, scope| Work::Condition {
                        node,
                        entry,
                        when_true,
                        when_false,
                        scope,
                    },
                );
                Ok(())
            }
            ("conditional_expression", _) => {
                let predicate = required_field(node, "condition")?;
                let consequence = node.child_by_field_name("consequence");
                let alternative = required_field(node, "alternative")?;
                let alternative_entry =
                    self.session
                        .add_node_point(builder, alternative, Vec::new())?;
                stack.push(Work::Condition {
                    node: alternative,
                    entry: alternative_entry,
                    when_true,
                    when_false,
                    scope,
                });
                let true_target = if let Some(consequence) = consequence {
                    let consequence_entry =
                        self.session
                            .add_node_point(builder, consequence, Vec::new())?;
                    stack.push(Work::Condition {
                        node: consequence,
                        entry: consequence_entry,
                        when_true,
                        when_false,
                        scope,
                    });
                    EdgeTarget::conditional_true(consequence_entry)
                } else {
                    // GNU's omitted middle operand reuses the already evaluated predicate.
                    when_true
                };
                stack.push(Work::Condition {
                    node: predicate,
                    entry,
                    when_true: true_target,
                    when_false: EdgeTarget::conditional_false(alternative_entry),
                    scope,
                });
                Ok(())
            }
            ("condition_clause", _) => {
                let value = required_field(node, "value")?;
                if let Some(initializer) = node.child_by_field_name("initializer") {
                    let value_entry = self.session.add_node_point(builder, value, Vec::new())?;
                    stack.push(Work::Condition {
                        node: value,
                        entry: value_entry,
                        when_true,
                        when_false,
                        scope,
                    });
                    stack.push(self.execution_work(
                        initializer,
                        entry,
                        EdgeTarget::normal(value_entry),
                        scope,
                    ));
                } else {
                    stack.push(Work::Condition {
                        node: value,
                        entry,
                        when_true,
                        when_false,
                        scope,
                    });
                }
                Ok(())
            }
            ("declaration", _) => {
                let decision = self.session.add_node_point(builder, node, Vec::new())?;
                if self.declaration_runs_lifetime_code(node) {
                    self.add_implicit_operator_gaps(
                        builder,
                        decision,
                        "contextual conversion of a condition-declared object to bool may invoke user-defined code",
                    )?;
                }
                self.session.add_target_edge(builder, decision, when_true)?;
                self.session
                    .add_target_edge(builder, decision, when_false)?;
                self.session.add_guard_for_targets(
                    builder,
                    decision,
                    GuardPredicate::Opaque {
                        digest: GuardConditionDigest::from_syntax_kind(node.kind()),
                    },
                    None,
                    Some(when_true),
                    Some(when_false),
                )?;
                stack.push(Work::Statement {
                    node,
                    entry,
                    next: EdgeTarget::normal(decision),
                    scope,
                });
                Ok(())
            }
            ("parenthesized_expression", _) => {
                let value = first_named_child(node).ok_or_else(|| missing_field(node, "value"))?;
                stack.push(Work::Condition {
                    node: value,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            ("unary_expression", _)
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "!")
                    && node
                        .child_by_field_name("argument")
                        .or_else(|| first_named_child(node))
                        .and_then(|operand| self.scalar_binding_operand(operand))
                        .is_some_and(|(_, scalar_type)| {
                            scalar_type == DeclaredScalarType::Boolean
                        }) =>
            {
                let operand = node
                    .child_by_field_name("argument")
                    .or_else(|| first_named_child(node))
                    .ok_or_else(|| missing_field(node, "argument"))?;
                stack.push(Work::Condition {
                    node: operand,
                    entry,
                    when_true: when_false,
                    when_false: when_true,
                    scope,
                });
                Ok(())
            }
            _ => {
                let decision = self.session.add_node_point(builder, node, Vec::new())?;
                self.session.add_target_edge(builder, decision, when_true)?;
                self.session
                    .add_target_edge(builder, decision, when_false)?;
                let (predicate, subject) =
                    if let Some(normalized) = self.normalize_condition(builder, node)? {
                        normalized
                    } else {
                        // The condition's own value is the one thing an
                        // unnormalized guard can honestly name: the decision
                        // tested it, whatever it means.
                        let subject = self.expression_value(
                            builder,
                            node,
                            cpp_expression_value_kind(self.source, node),
                        )?;
                        (
                            GuardPredicate::Opaque {
                                digest: GuardConditionDigest::from_syntax_kind(node.kind()),
                            },
                            subject,
                        )
                    };
                self.session.add_guard_for_targets(
                    builder,
                    decision,
                    predicate,
                    Some(subject),
                    Some(when_true),
                    Some(when_false),
                )?;
                stack.push(Work::Expression {
                    node,
                    entry,
                    next: EdgeTarget::normal(decision),
                    scope,
                });
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        match node.kind() {
            "function_definition" => {
                let executable = function_execution_nodes(node);
                self.schedule_execution_nodes(builder, entry, &executable, next, scope, stack)
            }
            "compound_statement" | "translation_unit" => {
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| is_statement_or_declaration(child.kind()))
                    .collect::<Vec<_>>();
                let nested_scope =
                    node.kind() == "compound_statement" && node.id() != self.root_body_id;
                let has_raii_cleanup = nested_scope
                    && !self.is_c_source
                    && block_has_automatic_object(
                        self.source,
                        self.trivial_types,
                        &self.fundamental_auto_declarations,
                        node,
                    );
                let has_vla_cleanup =
                    nested_scope && self.is_c_source && block_has_potential_vla(node);
                if has_raii_cleanup || has_vla_cleanup {
                    let scope_exit = self.session.add_node_point(builder, node, Vec::new())?;
                    if has_raii_cleanup {
                        self.add_raii_gaps(
                            builder,
                            scope_exit,
                            "normal block exit may destroy automatic objects declared in this lexical scope",
                        )?;
                    }
                    if has_vla_cleanup {
                        self.add_vla_cleanup_gaps(
                            builder,
                            scope_exit,
                            SemanticGapSubject::Point,
                            "normal block exit may release variably modified automatic array storage declared in this lexical scope",
                        )?;
                    }
                    self.session.add_target_edge(builder, scope_exit, next)?;
                    self.schedule_execution_nodes(
                        builder,
                        entry,
                        &children,
                        EdgeTarget::normal(scope_exit),
                        scope,
                        stack,
                    )
                } else {
                    self.schedule_execution_nodes(builder, entry, &children, next, scope, stack)
                }
            }
            "expression_statement" => {
                if let Some(expression) = first_named_child(node) {
                    if let Some(function_pointer) =
                        cpp_function_pointer_assignment_declaration(expression)
                    {
                        let name = nonempty_node_text(self.source, function_pointer.name)
                            .ok_or_else(|| missing_field(expression, "declarator name"))?;
                        let target = self
                            .local_declaration_value(name, function_pointer.name.start_byte())
                            .ok_or_else(|| missing_field(expression, "local binding"))?;
                        let terminal =
                            self.session
                                .add_node_point(builder, expression, Vec::new())?;
                        let value = self.expression_value(
                            builder,
                            function_pointer.initializer,
                            cpp_expression_value_kind(self.source, function_pointer.initializer),
                        )?;
                        self.append_effect(
                            builder,
                            terminal,
                            SemanticEffect::Assignment { target, value },
                        )?;
                        self.append_effect(
                            builder,
                            terminal,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::Local,
                                source: value,
                                target,
                            },
                        )?;
                        self.session.add_target_edge(builder, terminal, next)?;
                        stack.push(Work::Expression {
                            node: function_pointer.initializer,
                            entry,
                            next: EdgeTarget::normal(terminal),
                            scope,
                        });
                        return Ok(());
                    }
                    stack.push(Work::Expression {
                        node: expression,
                        entry,
                        next,
                        scope,
                    });
                    Ok(())
                } else {
                    self.session.add_target_edge(builder, entry, next)
                }
            }
            "init_statement" => {
                let children = initializer_values(node);
                self.schedule_execution_nodes(builder, entry, &children, next, scope, stack)
            }
            "declaration"
            | "field_declaration"
            | "field_initializer_list"
            | "field_initializer" => {
                let initializers = initializer_values(node);
                let values = declaration_runtime_expressions(node);
                let function_local_static = self.is_function_local_static(node, &values);
                // A plain `declaration` reaching the non-static branch below
                // publishes its transfers, or a decline scoped to the declared
                // object, from `emit_declaration_identity`. A member
                // declaration has no such lowering, and declining it is a
                // decision: a by-value member initialization may construct,
                // convert, copy, or move a distinct object.
                if !initializers.is_empty() && node.kind() == "field_declaration" {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::Assignments,
                        SemanticGapKind::Unsupported,
                        "initializer-to-object value transfer and aliasing are not represented",
                    )?;
                }
                // A function-local static is lowered by its own branch, which
                // models no initializer transfer at all. That is missing
                // information about this program rather than a decision, so it
                // stays `Unknown`.
                if !initializers.is_empty() && node.kind() == "declaration" && function_local_static
                {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::Assignments,
                        SemanticGapKind::Unknown,
                        "initializer-to-object value transfer and aliasing are not represented",
                    )?;
                }
                if node.kind() == "field_initializer_list" && initializers.len() > 1 {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                        SemanticGapKind::Unknown,
                        "constructor initializers execute in base/member declaration order, which is unavailable here; written order is only a bounded lowering order",
                    )?;
                }
                if self.declaration_runs_lifetime_code(node) {
                    self.add_implicit_lifetime_call_gaps(
                        builder,
                        entry,
                        "object initialization may invoke constructors or conversion functions",
                    )?;
                }
                if !self.is_c_source
                    && !initializers.is_empty()
                    && declaration_constructs_thread(self.source, node)
                {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::ConcurrentSpawn,
                        SemanticGapKind::Unknown,
                        "thread-object construction may spawn an execution context, but its entry, scheduling, lifetime, and join relation are not stitched into the ICFG",
                    )?;
                }
                if self.is_function_local_static(node, &values) {
                    self.function_local_static_declaration(
                        builder, node, entry, &values, next, scope, stack,
                    )
                } else {
                    let terminal = if node.kind() == "declaration" {
                        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                        self.emit_declaration_identity(builder, node, terminal, next, scope)?;
                        self.session.add_target_edge(builder, terminal, next)?;
                        Some(terminal)
                    } else {
                        None
                    };
                    self.schedule_expressions(
                        builder,
                        entry,
                        &values,
                        terminal.map_or(next, EdgeTarget::normal),
                        scope,
                        stack,
                    )
                }
            }
            "return_statement" | "co_return_statement" => {
                let value_node = first_runtime_named_child(node);
                let terminal = if let Some(value_node) = value_node {
                    let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                    let source = self.expression_value(
                        builder,
                        value_node,
                        cpp_expression_value_kind(self.source, value_node),
                    )?;
                    let value = self.value(builder, terminal, SemanticValueKind::Return)?;
                    // Only a `return` whose declared return type introduces a
                    // distinct result object can select an implicit operation:
                    // a pointer or reference return names the operand's own
                    // object, and a `co_return` operand is transferred by the
                    // coroutine promise rather than by a constructor.
                    let exact_return_transfer = (node.kind() == "return_statement"
                        && !self.return_transfer_is_exact)
                        .then(|| {
                            self.exact_modeled_parameter_return(value_node)
                                .or_else(|| self.exact_modeled_copy_return(value_node))
                                .or_else(|| {
                                    let owner_id = self.return_model_type_id.as_deref()?;
                                    self.exact_modeled_character_data_construction(
                                        owner_id, value_node, source,
                                    )
                                })
                        })
                        .flatten();
                    let expression_continuation = if let Some(transfer) = exact_return_transfer {
                        let transfer_point =
                            self.session
                                .add_node_point(builder, value_node, Vec::new())?;
                        let transferred =
                            self.value(builder, transfer_point, SemanticValueKind::Temporary)?;
                        self.emit_exact_modeled_transfer(
                            builder,
                            transfer_point,
                            EdgeTarget::normal(terminal),
                            scope,
                            value_node,
                            transferred,
                            None,
                            transfer,
                        )?;
                        self.session.add_target_edge(
                            builder,
                            transfer_point,
                            EdgeTarget::normal(terminal),
                        )?;
                        self.append_effect(
                            builder,
                            terminal,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::Return,
                                source: transferred,
                                target: value,
                            },
                        )?;
                        transfer_point
                    } else if node.kind() == "return_statement" && self.return_transfer_is_exact {
                        self.append_effect(
                            builder,
                            terminal,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::Return,
                                source,
                                target: value,
                            },
                        )?;
                        terminal
                    } else {
                        self.session.add_gap_with_impacts(
                            builder,
                            terminal,
                            SemanticGapSubject::Value(value),
                            SemanticCapability::Values,
                            SemanticGapImpacts::single(SemanticGapImpact::ReturnTransfer),
                            SemanticGapKind::Unsupported,
                            if node.kind() == "co_return_statement" {
                                "co_return value transfer is mediated by the coroutine promise"
                            } else {
                                "C++ by-value return may construct, convert, copy, or move a distinct result object"
                            },
                        )?;
                        terminal
                    };
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ProcedureReturn { value: Some(value) },
                    )?;
                    stack.push(Work::Expression {
                        node: value_node,
                        entry,
                        next: EdgeTarget::normal(expression_continuation),
                        scope,
                    });
                    terminal
                } else {
                    self.append_effect(
                        builder,
                        entry,
                        SemanticEffect::ProcedureReturn { value: None },
                    )?;
                    entry
                };
                if node.kind() == "co_return_statement" {
                    self.add_coroutine_gap(
                        builder,
                        terminal,
                        "co_return promise completion and final suspension are not lowered",
                    )?;
                }
                self.abrupt(builder, terminal, scope, CompletionKind::Return, None)
            }
            "throw_statement" => {
                let value_node = first_runtime_named_child(node);
                let terminal = if value_node.is_some() {
                    self.session.add_node_point(builder, node, Vec::new())?
                } else {
                    entry
                };
                let value = value_node
                    .map(|_| self.value(builder, terminal, SemanticValueKind::Exception))
                    .transpose()?;
                // The exception object is copy-initialized from the operand,
                // and its type *is* the operand's static type: unlike a
                // declaration's initializer, a throw admits no user-defined
                // conversion that could substitute an object of another type.
                // The operand's value therefore flows into the exception
                // object, which is what a handler's binding then observes.
                // A class-typed operand may still run a copy or move
                // constructor; that is declined below as an implicit lifetime
                // call, which leaves the value edge standing rather than
                // erasing it.
                if let (Some(value_node), Some(value)) = (value_node, value) {
                    let thrown = self.expression_value(
                        builder,
                        value_node,
                        cpp_expression_value_kind(self.source, value_node),
                    )?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source: thrown,
                            target: value,
                        },
                    )?;
                    if !self.is_c_source
                        && !self.expression_is_fundamental(value_node, false)
                        && !self.expression_type_is_trivial(value_node)
                    {
                        self.add_implicit_lifetime_call_gaps(
                            builder,
                            terminal,
                            "throwing copy-initializes the exception object, which may invoke a copy or move constructor",
                        )?;
                    }
                }
                self.append_effect(builder, terminal, SemanticEffect::Throw { value })?;
                if let Some(value_node) = value_node {
                    stack.push(Work::Expression {
                        node: value_node,
                        entry,
                        next: EdgeTarget::normal(terminal),
                        scope,
                    });
                }
                self.abrupt(builder, terminal, scope, CompletionKind::Throw, None)
            }
            "break_statement" | "continue_statement" => {
                let kind = if node.kind() == "break_statement" {
                    CompletionKind::Break
                } else {
                    CompletionKind::Continue
                };
                self.abrupt(builder, entry, scope, kind, None)
            }
            "goto_statement" => self.goto_statement(builder, node, entry),
            "labeled_statement" => {
                if self.is_cpp_access_specifier_label(node) {
                    let label = required_field(node, "label")?;
                    let body = named_children(node)
                        .into_iter()
                        .find(|child| child.id() != label.id());
                    if let Some(body) = body {
                        stack.push(self.execution_work(body, entry, next, scope));
                    } else {
                        self.session.add_target_edge(builder, entry, next)?;
                    }
                    return Ok(());
                }
                let label = required_field(node, "label")?;
                let label_name = node_text(self.source, label)
                    .ok_or_else(|| missing_field(node, "label text"))?;
                let target = self.labels.get(label_name).copied().ok_or_else(|| {
                    CppLoweringError::Invalid(format!(
                        "preallocated C/C++ label {label_name:?} is missing"
                    ))
                })?;
                self.session
                    .add_target_edge(builder, entry, EdgeTarget::normal(target))?;
                let body = named_children(node)
                    .into_iter()
                    .find(|child| child.id() != label.id())
                    .ok_or_else(|| missing_field(node, "body"))?;
                stack.push(self.execution_work(body, target, next, scope));
                Ok(())
            }
            "if_statement" => self.if_statement(builder, node, entry, next, scope, stack),
            "while_statement" => self.while_statement(builder, node, entry, next, scope, stack),
            "do_statement" => self.do_statement(builder, node, entry, next, scope, stack),
            "for_statement" => self.for_statement(builder, node, entry, next, scope, stack),
            "for_range_loop" => self.range_for_statement(builder, node, entry, next, scope, stack),
            "switch_statement" => self.switch_statement(builder, node, entry, next, scope, stack),
            "case_statement" => {
                let children = case_runtime_children(node);
                self.schedule_execution_nodes(builder, entry, &children, next, scope, stack)
            }
            "try_statement" => self.try_statement(builder, node, entry, next, scope, stack),
            "co_yield_statement" => {
                let value = first_runtime_named_child(node);
                let suspend = self.session.add_node_point(builder, node, Vec::new())?;
                self.add_coroutine_gap(
                    builder,
                    suspend,
                    "co_yield promise interaction, suspension, and resumption are not lowered",
                )?;
                self.add_gap(
                    builder,
                    suspend,
                    SemanticGapSubject::Point,
                    SemanticCapability::GeneratorSuspension,
                    SemanticGapKind::Unsupported,
                    "co_yield suspension and repeated resumption are not represented",
                )?;
                self.session.add_target_edge(builder, suspend, next)?;
                if let Some(value) = value {
                    stack.push(Work::Expression {
                        node: value,
                        entry,
                        next: EdgeTarget::normal(suspend),
                        scope,
                    });
                } else {
                    self.session
                        .add_target_edge(builder, entry, EdgeTarget::normal(suspend))?;
                }
                Ok(())
            }
            kind if kind.starts_with("preproc_") => {
                self.preprocessor_region(builder, node, entry, next, scope, stack)
            }
            "seh_try_statement" => self.seh_try_statement(builder, node, entry, next, scope, stack),
            "seh_leave_statement" => self.seh_leave_statement(builder, entry),
            "attributed_statement" | "else_clause" => {
                if let Some(body) = first_runtime_named_child(node) {
                    stack.push(self.execution_work(body, entry, next, scope));
                    Ok(())
                } else {
                    self.session.add_target_edge(builder, entry, next)
                }
            }
            "empty_statement"
            | "template_declaration"
            | "namespace_definition"
            | "class_specifier"
            | "struct_specifier"
            | "union_specifier"
            | "enum_specifier"
            | "type_definition"
            | "alias_declaration"
            | "using_declaration"
            | "static_assert_declaration"
            | "attribute_declaration" => self.session.add_target_edge(builder, entry, next),
            _ if is_cpp_expression(node.kind()) => {
                stack.push(Work::Expression {
                    node,
                    entry,
                    next,
                    scope,
                });
                Ok(())
            }
            _ => self.unhandled_control_syntax(builder, node, entry, next),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn if_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let condition = required_field(node, "condition")?;
        let completion = if !self.is_c_source
            && syntax_has_automatic_object(
                self.source,
                self.trivial_types,
                &self.fundamental_auto_declarations,
                condition,
            ) {
            EdgeTarget::normal(self.normal_cleanup_boundary(
                builder,
                condition,
                next,
                "normal if-statement completion may destroy objects declared by its initializer or condition",
            )?)
        } else {
            next
        };
        if has_direct_token(node, "constexpr") || has_direct_token(node, "consteval") {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unsupported,
                "if constexpr/consteval discarded-statement selection requires compile-time evaluation",
            )?;
        }
        let consequence = required_field(node, "consequence")?;
        let consequence_entry = self
            .session
            .add_node_point(builder, consequence, Vec::new())?;
        stack.push(self.execution_work(consequence, consequence_entry, completion, scope));
        let when_false = if let Some(alternative) = node.child_by_field_name("alternative") {
            let body = first_runtime_named_child(alternative).unwrap_or(alternative);
            let alternative_entry = self.session.add_node_point(builder, body, Vec::new())?;
            stack.push(self.execution_work(body, alternative_entry, completion, scope));
            EdgeTarget::conditional_false(alternative_entry)
        } else {
            EdgeTarget::conditional_false(completion.point)
        };
        stack.push(Work::Condition {
            node: condition,
            entry,
            when_true: EdgeTarget::conditional_true(consequence_entry),
            when_false,
            scope,
        });
        Ok(())
    }

    fn loop_condition_cleanup_targets(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        condition: Option<Node<'tree>>,
        exit: EdgeTarget,
        iteration: EdgeTarget,
        exit_reason: &str,
        iteration_reason: &str,
    ) -> Result<(EdgeTarget, EdgeTarget), CppLoweringError> {
        let Some(condition) = condition.filter(|condition| {
            !self.is_c_source
                && syntax_has_automatic_object(
                    self.source,
                    self.trivial_types,
                    &self.fundamental_auto_declarations,
                    *condition,
                )
        }) else {
            return Ok((exit, iteration));
        };
        let iteration_kind = iteration.kind;
        let exit = EdgeTarget::normal(self.normal_cleanup_boundary(
            builder,
            condition,
            exit,
            exit_reason,
        )?);
        let iteration = EdgeTarget {
            point: self.normal_cleanup_boundary(builder, condition, iteration, iteration_reason)?,
            kind: iteration_kind,
        };
        Ok((exit, iteration))
    }

    #[allow(clippy::too_many_arguments)]
    fn while_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let condition = required_field(node, "condition")?;
        let body = required_field(node, "body")?;
        let condition_entry = self
            .session
            .add_node_point(builder, condition, Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let (exit_target, iteration_target) = self.loop_condition_cleanup_targets(
            builder,
            Some(condition),
            next,
            EdgeTarget::loop_back(condition_entry),
            "leaving a while statement may destroy an object declared by its condition",
            "finishing a while iteration may destroy an object declared by its condition before reevaluation",
        )?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: None,
                break_target: exit_target.point,
                break_edge_kind: exit_target.kind,
                continue_target: iteration_target.point,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;
        stack.push(self.execution_work(body, body_entry, iteration_target, loop_scope));
        stack.push(Work::Condition {
            node: condition,
            entry: condition_entry,
            when_true: EdgeTarget::conditional_true(body_entry),
            when_false: EdgeTarget::conditional_false(exit_target.point),
            scope: loop_scope,
        });
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(condition_entry))
    }

    #[allow(clippy::too_many_arguments)]
    fn do_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let body = required_field(node, "body")?;
        let condition = required_field(node, "condition")?;
        let condition_entry = self
            .session
            .add_node_point(builder, condition, Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: None,
                break_target: next.point,
                break_edge_kind: next.kind,
                continue_target: condition_entry,
                continue_edge_kind: ControlEdgeKind::Normal,
            },
        )?;
        stack.push(Work::Condition {
            node: condition,
            entry: condition_entry,
            when_true: EdgeTarget::loop_back(body_entry),
            when_false: EdgeTarget::conditional_false(next.point),
            scope: loop_scope,
        });
        stack.push(self.execution_work(
            body,
            body_entry,
            EdgeTarget::normal(condition_entry),
            loop_scope,
        ));
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(body_entry))
    }

    #[allow(clippy::too_many_arguments)]
    fn for_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let body = required_field(node, "body")?;
        let initializer = node.child_by_field_name("initializer");
        let condition = node.child_by_field_name("condition");
        let update = node.child_by_field_name("update");
        let condition_entry =
            self.session
                .add_node_point(builder, condition.unwrap_or(node), Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let update_entry = update
            .map(|update| self.session.add_node_point(builder, update, Vec::new()))
            .transpose()?;
        let initializer_declares_object = !self.is_c_source
            && initializer.is_some_and(|initializer| {
                syntax_has_automatic_object(
                    self.source,
                    self.trivial_types,
                    &self.fundamental_auto_declarations,
                    initializer,
                )
            });
        let initializer_exit = if initializer_declares_object {
            EdgeTarget::normal(self.normal_cleanup_boundary(
                builder,
                initializer.expect("object declaration requires an initializer"),
                next,
                "leaving a for statement may destroy objects declared by its initializer",
            )?)
        } else {
            next
        };
        let update_target = update_entry.unwrap_or(condition_entry);
        let (loop_exit, iteration_target) = self.loop_condition_cleanup_targets(
            builder,
            condition,
            initializer_exit,
            EdgeTarget::loop_back(update_target),
            "leaving a for statement may destroy an object declared by its condition",
            "finishing a for iteration may destroy an object declared by its condition before update and reevaluation",
        )?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: None,
                break_target: loop_exit.point,
                break_edge_kind: loop_exit.kind,
                continue_target: iteration_target.point,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;
        if let Some(update) = update {
            stack.push(Work::Expression {
                node: update,
                entry: update_entry.expect("allocated update entry"),
                next: EdgeTarget::loop_back(condition_entry),
                scope: loop_scope,
            });
        }
        stack.push(self.execution_work(body, body_entry, iteration_target, loop_scope));
        if let Some(condition) = condition {
            stack.push(Work::Condition {
                node: condition,
                entry: condition_entry,
                when_true: EdgeTarget::conditional_true(body_entry),
                when_false: EdgeTarget::conditional_false(loop_exit.point),
                scope: loop_scope,
            });
        } else {
            self.session.add_target_edge(
                builder,
                condition_entry,
                EdgeTarget::conditional_true(body_entry),
            )?;
        }
        // When the initializer already establishes the condition, the first
        // test cannot fail, so the zero-trip path out of the loop does not
        // exist. Entering the body directly is what lets a consumer see that
        // the body definitely ran; every later iteration still reevaluates the
        // condition and keeps the exit edge.
        let first_arrival = if condition.is_some_and(|condition| {
            cpp_for_condition_starts_true(self.source, initializer, condition)
        }) {
            EdgeTarget::normal(body_entry)
        } else {
            EdgeTarget::normal(condition_entry)
        };
        if let Some(initializer) = initializer {
            stack.push(self.execution_work(initializer, entry, first_arrival, loop_scope));
            Ok(())
        } else {
            self.session.add_target_edge(builder, entry, first_arrival)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn range_for_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let range = required_field(node, "right")?;
        let body = required_field(node, "body")?;
        let initializer = node.child_by_field_name("initializer");
        let test = self.session.add_node_point(builder, node, Vec::new())?;
        let binding = self.session.add_node_point(builder, node, Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        let loop_exit = self.normal_cleanup_boundary(
            builder,
            node,
            next,
            "leaving a range-for statement may destroy its hidden range object and initializer-scoped objects",
        )?;
        let binding_requires_cleanup = node
            .child_by_field_name("type")
            .is_none_or(|ty| ty.kind() != "primitive_type");
        let iteration_target = if binding_requires_cleanup {
            EdgeTarget {
                point: self.normal_cleanup_boundary(
                    builder,
                    node,
                    EdgeTarget::loop_back(test),
                    "finishing a range-for iteration may destroy the per-iteration loop binding before increment and retest",
                )?,
                kind: ControlEdgeKind::LoopBack,
            }
        } else {
            EdgeTarget::loop_back(test)
        };
        let break_target = if binding_requires_cleanup {
            EdgeTarget::normal(self.normal_cleanup_boundary(
                builder,
                node,
                EdgeTarget::normal(loop_exit),
                "breaking from a range-for iteration may destroy the per-iteration loop binding before the hidden range object",
            )?)
        } else {
            EdgeTarget::normal(loop_exit)
        };
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: None,
                break_target: break_target.point,
                break_edge_kind: break_target.kind,
                continue_target: iteration_target.point,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;
        for (capability, detail) in [
            (
                SemanticCapability::Calls,
                "range-for begin/end, comparison, increment, and dereference operations may invoke user code and are not emitted as fabricated call sites",
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                "range-for protocol operations and hidden range binding can throw",
            ),
            (
                SemanticCapability::ResourceManagement,
                "the hidden range object's lifetime and destruction are not fully lowered",
            ),
        ] {
            self.add_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                capability,
                SemanticGapKind::Unknown,
                detail,
            )?;
        }
        self.session
            .add_target_edge(builder, test, EdgeTarget::conditional_true(binding))?;
        self.session
            .add_target_edge(builder, test, EdgeTarget::conditional_false(loop_exit))?;
        self.session
            .add_target_edge(builder, binding, EdgeTarget::normal(body_entry))?;
        stack.push(self.execution_work(body, body_entry, iteration_target, loop_scope));
        let range_entry = if let Some(initializer) = initializer {
            let range_entry = self.session.add_node_point(builder, range, Vec::new())?;
            stack.push(Work::Expression {
                node: range,
                entry: range_entry,
                next: EdgeTarget::normal(test),
                scope: loop_scope,
            });
            stack.push(self.execution_work(
                initializer,
                entry,
                EdgeTarget::normal(range_entry),
                loop_scope,
            ));
            return Ok(());
        } else {
            entry
        };
        stack.push(Work::Expression {
            node: range,
            entry: range_entry,
            next: EdgeTarget::normal(test),
            scope: loop_scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn switch_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let condition = required_field(node, "condition")?;
        let body = required_field(node, "body")?;
        let dispatch = self.session.add_node_point(builder, node, Vec::new())?;
        if !self.is_c_source
            && condition_value_declaration(condition).is_some_and(declaration_may_construct_object)
        {
            self.add_implicit_operator_gaps(
                builder,
                dispatch,
                "contextual integral or enumeration conversion of a switch condition-declared object may invoke user-defined code",
            )?;
        }
        let completion = if !self.is_c_source
            && syntax_has_automatic_object(
                self.source,
                self.trivial_types,
                &self.fundamental_auto_declarations,
                condition,
            ) {
            EdgeTarget::normal(self.normal_cleanup_boundary(
                builder,
                condition,
                next,
                "leaving a switch statement may destroy objects declared by its initializer or condition",
            )?)
        } else {
            next
        };
        let cases = switch_cases(body);
        if cases.is_empty() {
            self.session
                .add_target_edge(builder, dispatch, completion)?;
            stack.push(Work::Expression {
                node: condition,
                entry,
                next: EdgeTarget::normal(dispatch),
                scope,
            });
            return Ok(());
        }

        let switch_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Breakable {
                label: None,
                accepts_unlabeled: true,
                break_target: completion.point,
                break_edge_kind: completion.kind,
            },
        )?;
        let mut has_default = false;
        for case in &cases {
            has_default |= case.child_by_field_name("value").is_none();
            let case_entry = if let Some(entry) = self.switch_case_entries.get(&case.id()).copied()
            {
                entry
            } else {
                let entry = self.session.add_node_point(builder, *case, Vec::new())?;
                self.switch_case_entries.insert(case.id(), entry);
                entry
            };
            self.session.add_target_edge(
                builder,
                dispatch,
                EdgeTarget {
                    point: case_entry,
                    kind: ControlEdgeKind::SwitchCase,
                },
            )?;
        }
        if !has_default {
            self.session.add_target_edge(
                builder,
                dispatch,
                EdgeTarget::conditional_false(completion.point),
            )?;
        }
        // Lower the lexical switch body exactly once. The body entry is
        // intentionally detached from dispatch; reachability sealing removes
        // its synthetic edge to the first case while preserving the case
        // entries reached directly from the dispatcher.
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        stack.push(self.execution_work(body, body_entry, completion, switch_scope));
        stack.push(Work::Expression {
            node: condition,
            entry,
            next: EdgeTarget::normal(dispatch),
            scope: switch_scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn try_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let body = required_field(node, "body")?;
        let catches = named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "catch_clause")
            .collect::<Vec<_>>();
        let catch_bodies = catches
            .iter()
            .map(|catch| required_field(*catch, "body"))
            .collect::<Result<Vec<_>, _>>()?;
        let catch_entries = catches
            .iter()
            .map(|catch| self.session.add_node_point(builder, *catch, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let try_scope = if catch_entries.is_empty() {
            scope
        } else {
            let dispatcher = self.session.add_node_point(builder, node, Vec::new())?;
            self.add_gap(
                builder,
                dispatcher,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                // A deliberate non-lowering, not missing information: this
                // adapter performs no C++ type matching, so which handler a
                // thrown type selects is not decided here. It stays standing
                // wherever an abort path runs user code -- a handler body is
                // exactly such a path -- so naming it `Unsupported` surfaces the
                // decline without discharging it where it protects an answer.
                SemanticGapKind::Unsupported,
                "catch type matching, base conversions, catch-all selection, and exception copying are not lowered",
            )?;
            for catch_entry in &catch_entries {
                self.session.add_target_edge(
                    builder,
                    dispatcher,
                    EdgeTarget {
                        point: *catch_entry,
                        kind: ControlEdgeKind::SwitchCase,
                    },
                )?;
            }
            let unmatched = self.session.add_node_point(builder, node, Vec::new())?;
            self.session.add_target_edge(
                builder,
                dispatcher,
                EdgeTarget::exceptional(unmatched),
            )?;
            self.abrupt(builder, unmatched, scope, CompletionKind::Throw, None)?;
            builder.push_scope(Some(scope), ScopeBinding::Handler { entry: dispatcher })?
        };

        for ((catch, body), catch_entry) in catches.iter().zip(&catch_bodies).zip(&catch_entries) {
            if catch_clause_parameter(*catch)
                .is_some_and(|parameter| self.catch_parameter_runs_lifetime_code(parameter))
            {
                // The parameter itself is bound in `emit_local_bindings`, and
                // the shared handler-binding derivation (#2446) resolves that
                // undefined local to the value the reaching `throw` carried.
                // What is still unrepresented is the *construction* of the
                // binding -- a catch by value runs a copy constructor, a catch
                // of a base runs a derived-to-base conversion -- and that is a
                // lifetime call, not a missing value.
                self.add_implicit_lifetime_call_gaps(
                    builder,
                    *catch_entry,
                    "catch parameter construction and destruction",
                )?;
            }
            stack.push(self.execution_work(*body, *catch_entry, next, scope));
        }

        let mut try_parts = named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "field_initializer_list" || child.id() == body.id())
            .collect::<Vec<_>>();
        if try_parts.is_empty() {
            try_parts.push(body);
        }
        self.schedule_execution_nodes(builder, entry, &try_parts, next, try_scope, stack)
    }

    #[allow(clippy::too_many_arguments)]
    fn seh_try_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        for (capability, detail) in [
            (
                SemanticCapability::NormalControlFlow,
                "SEH filter selection, handler acceptance, and leave destinations are not fully lowered",
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                "Microsoft structured exception dispatch and continuation semantics are unsupported",
            ),
            (
                SemanticCapability::CleanupControlFlow,
                "SEH finally execution during every abrupt completion requires cleanup specialization",
            ),
            (
                SemanticCapability::Calls,
                "OS exception filters and termination/unwind callbacks may invoke code outside explicit source calls",
            ),
            (
                SemanticCapability::NonLocalControl,
                "SEH leave/filter/finally non-local routing is not fully represented",
            ),
            (
                SemanticCapability::ResourceManagement,
                "resource lifetime across SEH unwinding and abnormal termination requires platform semantics",
            ),
        ] {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                capability,
                SemanticGapKind::Unsupported,
                detail,
            )?;
        }

        let body = required_field(node, "body")?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(body_entry))?;
        let clause = named_children(node)
            .into_iter()
            .find(|child| matches!(child.kind(), "seh_except_clause" | "seh_finally_clause"));

        match clause.map(|clause| (clause.kind(), clause)) {
            Some(("seh_finally_clause", clause)) => {
                let finally_body = required_field(clause, "body")?;
                let finally_entry = self.session.add_node_point(builder, clause, Vec::new())?;
                stack.push(self.execution_work(finally_body, finally_entry, next, scope));
                stack.push(self.execution_work(
                    body,
                    body_entry,
                    EdgeTarget::normal(finally_entry),
                    scope,
                ));
                Ok(())
            }
            Some(("seh_except_clause", clause)) => {
                let handler_body = required_field(clause, "body")?;
                let dispatcher = self.session.add_node_point(builder, clause, Vec::new())?;
                let handler_entry =
                    self.session
                        .add_node_point(builder, handler_body, Vec::new())?;
                self.session.add_target_edge(
                    builder,
                    entry,
                    EdgeTarget::exceptional(dispatcher),
                )?;
                let try_scope =
                    builder.push_scope(Some(scope), ScopeBinding::Handler { entry: dispatcher })?;
                stack.push(self.execution_work(handler_body, handler_entry, next, scope));

                if let Some(filter) = clause.child_by_field_name("filter") {
                    let unmatched = self.session.add_node_point(builder, clause, Vec::new())?;
                    self.abrupt(builder, unmatched, scope, CompletionKind::Throw, None)?;
                    stack.push(Work::Condition {
                        node: filter,
                        entry: dispatcher,
                        when_true: EdgeTarget::conditional_true(handler_entry),
                        when_false: EdgeTarget::conditional_false(unmatched),
                        scope,
                    });
                } else {
                    self.session.add_target_edge(
                        builder,
                        dispatcher,
                        EdgeTarget {
                            point: handler_entry,
                            kind: ControlEdgeKind::SwitchCase,
                        },
                    )?;
                }
                stack.push(self.execution_work(body, body_entry, next, try_scope));
                Ok(())
            }
            Some(_) | None => {
                stack.push(self.execution_work(body, body_entry, next, scope));
                Ok(())
            }
        }
    }

    fn seh_leave_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
    ) -> Result<(), CppLoweringError> {
        for (capability, detail) in [
            (
                SemanticCapability::NonLocalControl,
                "SEH __leave destination and enclosing region selection are unsupported",
            ),
            (
                SemanticCapability::CleanupControlFlow,
                "SEH __leave must run applicable finally regions before reaching its destination",
            ),
            (
                SemanticCapability::NormalControlFlow,
                "SEH __leave is retained as a terminal typed boundary rather than falling through lexically",
            ),
        ] {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                capability,
                SemanticGapKind::Unsupported,
                detail,
            )?;
        }
        Ok(())
    }

    fn goto_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
    ) -> Result<(), CppLoweringError> {
        let Some(label) = node.child_by_field_name("label") else {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NonLocalControl,
                SemanticGapKind::Unsupported,
                "computed or malformed goto target cannot be resolved structurally",
            )?;
            return Ok(());
        };
        let Some(name) = node_text(self.source, label) else {
            return Err(missing_field(node, "label text"));
        };
        let Some(target) = self.labels.get(name).copied() else {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NonLocalControl,
                SemanticGapKind::Unknown,
                "goto target lies outside the represented callable or is syntactically unavailable",
            )?;
            return Ok(());
        };
        // The edge itself is represented. What is not is what a jump does to
        // object lifetimes: it can leave a scope holding automatic objects
        // whose destructors run, and it can jump over a variably modified
        // declaration. A procedure with neither has no such effect to declare.
        if self.raii_possible || self.vla_possible {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NonLocalControl,
                SemanticGapKind::Unknown,
                "goto edge is represented, but legality and variable-lifetime effects across the jump require semantic refinement",
            )?;
        }
        if self.raii_possible {
            self.add_raii_gaps(
                builder,
                entry,
                "goto may enter or leave scopes with automatic object lifetimes",
            )?;
        }
        if self.vla_possible {
            self.add_vla_cleanup_gaps(
                builder,
                entry,
                SemanticGapSubject::Point,
                "goto may enter or leave scopes containing variably modified automatic arrays",
            )?;
        }
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(target))
    }

    #[allow(clippy::too_many_arguments)]
    fn preprocessor_region(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        for (capability, detail) in [
            (
                SemanticCapability::NormalControlFlow,
                "preprocessor branch selection depends on an unavailable macro configuration",
            ),
            (
                SemanticCapability::Calls,
                "macro expansion may introduce calls that are absent from the parsed structured tree",
            ),
            (
                SemanticCapability::NonLocalControl,
                "macro expansion may introduce abrupt control that is absent from the parsed structured tree",
            ),
        ] {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                capability,
                SemanticGapKind::Unsupported,
                detail,
            )?;
        }
        let branches = named_children(node)
            .into_iter()
            .filter(|child| is_statement_or_declaration(child.kind()))
            .collect::<Vec<_>>();
        if branches.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        for branch in branches {
            let branch_entry = self.session.add_node_point(builder, branch, Vec::new())?;
            self.session.add_target_edge(
                builder,
                entry,
                EdgeTarget {
                    point: branch_entry,
                    kind: ControlEdgeKind::SwitchCase,
                },
            )?;
            stack.push(self.execution_work(branch, branch_entry, next, scope));
        }
        self.session
            .add_target_edge(builder, entry, EdgeTarget::conditional_false(next.point))
    }

    #[allow(clippy::too_many_arguments)]
    fn expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let result =
            self.expression_value(builder, node, cpp_expression_value_kind(self.source, node))?;
        if matches!(node.kind(), "identifier" | "this") {
            self.emit_lexical_input_flow(builder, node, entry, result)?;
        }
        match node.kind() {
            "call_expression"
                if !self.is_c_source && is_unevaluated_builtin_call(self.source, node) =>
            {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "tree-sitter recovered a C++ unevaluated builtin operand as call-shaped syntax; the operand is not executed without type refinement",
                )?;
                let builtin = node
                    .child_by_field_name("function")
                    .and_then(|function| nonempty_node_text(self.source, function));
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "calls nested in noexcept/typeid operands are intentionally not emitted as immediate call sites",
                )?;
                if builtin == Some("noexcept") {
                    let value = self.value(
                        builder,
                        entry,
                        SemanticValueKind::LanguageDefined("cpp.sizeof_result".into()),
                    )?;
                    self.session.append_language_defined_value_flows(
                        builder,
                        entry,
                        [value],
                        result,
                    )?;
                }
                self.session.add_target_edge(builder, entry, next)
            }
            "call_expression" | "new_expression" => {
                self.call_expression(builder, node, entry, next, scope, stack)
            }
            "lambda_expression" => {
                self.callable_expression(builder, node, entry, next, scope, stack)
            }
            "conditional_expression" => {
                let condition = required_field(node, "condition")?;
                let consequence = node.child_by_field_name("consequence");
                let alternative = required_field(node, "alternative")?;
                if consequence.is_none() {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        "GNU omitted-middle conditional result is not modeled",
                    )?;
                    let alternative_entry =
                        self.session
                            .add_node_point(builder, alternative, Vec::new())?;
                    stack.push(Work::Expression {
                        node: alternative,
                        entry: alternative_entry,
                        next,
                        scope,
                    });
                    stack.push(Work::Condition {
                        node: condition,
                        entry,
                        when_true: next,
                        when_false: EdgeTarget::conditional_false(alternative_entry),
                        scope,
                    });
                    return Ok(());
                }
                let proven = self.is_c_source
                    || (self.expression_is_fundamental(condition, true)
                        && consequence.is_none_or(|arm| self.expression_is_fundamental(arm, true))
                        && self.expression_is_fundamental(alternative, true));
                if !proven {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        "conditional conversion is not proven built-in",
                    )?;
                }
                let alt_entry = self
                    .session
                    .add_node_point(builder, alternative, Vec::new())?;
                let alt_terminal = self
                    .session
                    .add_node_point(builder, alternative, Vec::new())?;
                // A void conditional cannot be consumed, so unproven call arms may flow here.
                if proven && !cpp_expression_is_void_cast(self.source, alternative) {
                    let value = self.expression_value(
                        builder,
                        alternative,
                        cpp_expression_value_kind(self.source, alternative),
                    )?;
                    self.append_effect(
                        builder,
                        alt_terminal,
                        SemanticEffect::Assignment {
                            target: result,
                            value,
                        },
                    )?;
                    self.session.append_language_defined_value_flows(
                        builder,
                        alt_terminal,
                        [value],
                        result,
                    )?;
                }
                self.session.add_target_edge(builder, alt_terminal, next)?;
                stack.push(Work::Expression {
                    node: alternative,
                    entry: alt_entry,
                    next: EdgeTarget::normal(alt_terminal),
                    scope,
                });
                let true_node = consequence.unwrap_or(condition);
                let true_terminal = self
                    .session
                    .add_node_point(builder, true_node, Vec::new())?;
                if proven && !cpp_expression_is_void_cast(self.source, true_node) {
                    let value = self.expression_value(
                        builder,
                        true_node,
                        cpp_expression_value_kind(self.source, true_node),
                    )?;
                    self.append_effect(
                        builder,
                        true_terminal,
                        SemanticEffect::Assignment {
                            target: result,
                            value,
                        },
                    )?;
                    self.session.append_language_defined_value_flows(
                        builder,
                        true_terminal,
                        [value],
                        result,
                    )?;
                }
                self.session.add_target_edge(builder, true_terminal, next)?;
                let true_entry = if let Some(arm) = consequence {
                    let arm_entry = self.session.add_node_point(builder, arm, Vec::new())?;
                    stack.push(Work::Expression {
                        node: arm,
                        entry: arm_entry,
                        next: EdgeTarget::normal(true_terminal),
                        scope,
                    });
                    arm_entry
                } else {
                    true_terminal
                };
                let when_true = EdgeTarget::conditional_true(true_entry);
                let when_false = EdgeTarget::conditional_false(alt_entry);
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            "binary_expression" if matches!(binary_operator(node), Some("&&" | "||")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let proven = self.is_c_source || self.expression_is_fundamental(node, true);
                if !proven {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        "logical operator result is not proven built-in",
                    )?;
                }
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                if proven {
                    let value = self.value(
                        builder,
                        terminal,
                        SemanticValueKind::LanguageDefined("cpp.logical_result".into()),
                    )?;
                    self.session.append_language_defined_value_flows(
                        builder,
                        terminal,
                        [value],
                        result,
                    )?;
                }
                self.session.add_target_edge(builder, terminal, next)?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                let (when_true, when_false) = if binary_operator(node) == Some("&&") {
                    (
                        EdgeTarget::conditional_true(right_entry),
                        EdgeTarget::conditional_false(terminal),
                    )
                } else {
                    (
                        EdgeTarget::conditional_true(terminal),
                        EdgeTarget::conditional_false(right_entry),
                    )
                };
                stack.push(Work::Condition {
                    node: left,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            "comma_expression" => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                if self.is_c_source
                    || (self.expression_is_fundamental(left, true)
                        && self.expression_is_fundamental(right, true))
                {
                    let value = self.expression_value(
                        builder,
                        right,
                        cpp_expression_value_kind(self.source, right),
                    )?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::Assignment {
                            target: result,
                            value,
                        },
                    )?;
                    self.session.append_language_defined_value_flows(
                        builder,
                        terminal,
                        [value],
                        result,
                    )?;
                } else {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        "comma operator is not proven built-in",
                    )?;
                }
                self.session.add_target_edge(builder, terminal, next)?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                stack.push(Work::Expression {
                    node: left,
                    entry,
                    next: EdgeTarget::normal(right_entry),
                    scope,
                });
                Ok(())
            }
            "assignment_expression" => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let assignment = self.session.add_node_point(builder, node, Vec::new())?;
                let exact_modeled_assignment = (assignment_operator(node) == Some("=")
                    && left.kind() == "identifier")
                    .then(|| {
                        let name = nonempty_node_text(self.source, left)?;
                        let target = self.binding_value(name, left.start_byte())?;
                        let transfer = self
                            .exact_modeled_copy_assignment(target, right)
                            .or_else(|| self.exact_modeled_move_assignment(target, right))?;
                        Some((target, transfer))
                    })
                    .flatten();
                // A compound assignment invokes an operator the source names,
                // so it is bound the same way a named member call is: through
                // the receiver's exact modeled owner and the operator member's
                // reviewed role, never through the operator's spelling.
                let exact_modeled_compound = (left.kind() == "identifier")
                    .then(|| {
                        let operator = assignment_operator(node)?;
                        if operator == "=" {
                            return None;
                        }
                        let (target, owner_id) = self.modeled_receiver_binding(left)?;
                        if !self.exact_modeled_receiver_argument(&owner_id, right) {
                            return None;
                        }
                        let member = format!("operator{operator}");
                        (self.exact_modeled_member_operation(&owner_id, &member, 1)
                            == Some(ExplicitValueOperation::ReceiverExtend))
                        .then_some(target)
                    })
                    .flatten();
                let exact_target = (assignment_operator(node) == Some("=")
                    && left.kind() == "identifier")
                    .then(|| {
                        let name = nonempty_node_text(self.source, left)?;
                        let target = self.binding_value(name, left.start_byte())?;
                        self.identity_bindings
                            .contains(&target)
                            .then_some((name, target))
                    })
                    .flatten();
                let exact_scalar_compound = self.integral_compound_offset(node);
                let fundamental_compound = (assignment_operator(node) != Some("="))
                    .then(|| {
                        let left = node.child_by_field_name("left")?;
                        let right = node.child_by_field_name("right")?;
                        if !self.expression_is_fundamental(left, false)
                            || !self.expression_is_fundamental(right, false)
                        {
                            return None;
                        }
                        let (left, target, flow_kind) = self.fundamental_binding_target(left)?;
                        Some((left, target, flow_kind))
                    })
                    .flatten();
                // A direct identifier target is a binding write. Evaluating
                // that target must not publish a value read of the old
                // binding: `x = value` overwrites x without observing x.
                // Compound assignments still evaluate their left operand
                // below because they need its old value.
                let direct_binding_assignment =
                    exact_modeled_assignment.is_some() || exact_target.is_some();
                if let Some((target, transfer)) = exact_modeled_assignment {
                    self.emit_exact_modeled_transfer(
                        builder,
                        assignment,
                        next,
                        scope,
                        node,
                        target,
                        Some(result),
                        transfer,
                    )?;
                } else if let Some(target) = exact_modeled_compound {
                    // The operation adds the operand's value to what the
                    // receiver already holds, so it publishes dependence
                    // without replacing the receiver's value and without
                    // claiming the receiver now has the operand's class.
                    let value = self.expression_value(
                        builder,
                        right,
                        cpp_expression_value_kind(self.source, right),
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source: value,
                            target,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::Assignment {
                            target: result,
                            value: target,
                        },
                    )?;
                } else if let Some((left, target, flow_kind, offset)) = exact_scalar_compound {
                    let old = self.expression_value(
                        builder,
                        left,
                        cpp_expression_value_kind(self.source, left),
                    )?;
                    let computed = self.value(builder, assignment, SemanticValueKind::Temporary)?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::IntegerOffset { offset },
                            source: old,
                            target: computed,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::Assignment {
                            target,
                            value: computed,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::ValueFlow {
                            kind: flow_kind,
                            source: computed,
                            target,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::Assignment {
                            target: result,
                            value: computed,
                        },
                    )?;
                } else if let Some((left, target, flow_kind)) = fundamental_compound {
                    let old = self.expression_value(builder, left, SemanticValueKind::Temporary)?;
                    let right = self.expression_value(
                        builder,
                        right,
                        cpp_expression_value_kind(self.source, right),
                    )?;
                    let computed = self.value(builder, assignment, SemanticValueKind::Temporary)?;
                    compute_language_defined_compound_assignment(
                        &self.session,
                        builder,
                        assignment,
                        old,
                        right,
                        computed,
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::Assignment {
                            target,
                            value: computed,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::ValueFlow {
                            kind: flow_kind,
                            source: computed,
                            target,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::Assignment {
                            target: result,
                            value: computed,
                        },
                    )?;
                } else if let Some((name, target)) = exact_target {
                    let value = self.expression_value(
                        builder,
                        right,
                        cpp_expression_value_kind(self.source, right),
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::Assignment { target, value },
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::ValueFlow {
                            kind: self.binding_flow_kind(name, left.start_byte(), target),
                            source: value,
                            target,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        assignment,
                        SemanticEffect::Assignment {
                            target: result,
                            value: target,
                        },
                    )?;
                } else {
                    // A member or element target writes a *location*, so it
                    // becomes a `MemoryStore` against a structured location and
                    // deliberately carries no value edge (#2666, #2665).
                    let value = self.expression_value(
                        builder,
                        right,
                        cpp_expression_value_kind(self.source, right),
                    )?;
                    let store = if assignment_operator(node) == Some("=") {
                        self.memory_access_target(builder, assignment, left)?
                    } else {
                        None
                    };
                    if let Some(store) = store {
                        self.emit_memory_store(builder, assignment, store, left, value)?;
                    } else {
                        self.add_gap(
                            builder,
                            assignment,
                            SemanticGapSubject::Point,
                            SemanticCapability::Assignments,
                            SemanticGapKind::Unsupported,
                            "a dereference, a compound assignment, and an unbound target are not lowered into memory flow, so this write names no structured location",
                        )?;
                    }
                    // The value of an assignment expression is the value that
                    // was assigned, once no conversion can have replaced it --
                    // the same question a declaration with an initializer asks,
                    // put to the *target's* declared type. A statement-level
                    // write never reads this result, and declining it
                    // unconditionally opened the whole procedure's value-flow
                    // snapshot over a value nothing observes.
                    if self.assignment_target_identity_is_preserved(left) {
                        self.append_effect(
                            builder,
                            assignment,
                            SemanticEffect::Assignment {
                                target: result,
                                value,
                            },
                        )?;
                    } else {
                        self.add_gap(
                            builder,
                            assignment,
                            SemanticGapSubject::Value(result),
                            SemanticCapability::Values,
                            SemanticGapKind::Unsupported,
                            "assignment result identity is not represented: this adapter resolves no user-defined conversion or assignment operator",
                        )?;
                    }
                }
                if self.operand_order_is_material(&[left, right]) {
                    self.add_gap(
                        builder,
                        assignment,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                        SemanticGapKind::Unknown,
                        "assignment operand evaluation order is C/C++-standard dependent; RHS-first lowering is only a deterministic bounded order without a configured language standard",
                    )?;
                }
                if !self.is_c_source
                    && assignment_operator(node).is_some_and(|operator| operator != "=")
                    && !(self.expression_is_fundamental(left, false)
                        && self.expression_is_fundamental(right, false))
                {
                    self.add_implicit_operator_gaps(
                        builder,
                        assignment,
                        "compound assignment may invoke an overloaded operator",
                    )?;
                }
                self.session.add_target_edge(builder, assignment, next)?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                self.session
                    .add_target_edge(builder, entry, EdgeTarget::normal(right_entry))?;
                if direct_binding_assignment {
                    stack.push(Work::Expression {
                        node: right,
                        entry: right_entry,
                        next: EdgeTarget::normal(assignment),
                        scope,
                    });
                } else {
                    let left_entry = self.session.add_node_point(builder, left, Vec::new())?;
                    stack.push(Work::Expression {
                        node: left,
                        entry: left_entry,
                        next: EdgeTarget::normal(assignment),
                        scope,
                    });
                    stack.push(Work::Expression {
                        node: right,
                        entry: right_entry,
                        next: EdgeTarget::normal(left_entry),
                        scope,
                    });
                }
                Ok(())
            }
            "update_expression" if self.integral_update_target(node).is_some() => {
                self.integral_update(builder, node, entry, next, scope, stack)
            }
            "update_expression" if self.fundamental_update_target(node).is_some() => {
                self.fundamental_update(builder, node, entry, next, scope, stack)
            }
            "co_await_expression" => {
                let argument = required_field(node, "argument")?;
                let suspend = self.session.add_node_point(builder, node, Vec::new())?;
                self.add_coroutine_gap(
                    builder,
                    suspend,
                    "await transformation, awaiter calls, suspension, resumption, and symmetric transfer are not lowered",
                )?;
                self.session.add_target_edge(builder, suspend, next)?;
                stack.push(Work::Expression {
                    node: argument,
                    entry,
                    next: EdgeTarget::normal(suspend),
                    scope,
                });
                Ok(())
            }
            "sizeof_expression"
            | "alignof_expression"
            | "decltype"
            | "noexcept"
            | "offsetof_expression"
            | "requires_expression" => {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "unevaluated or compile-time operand semantics are retained without executing operand syntax",
                )?;
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "potential calls in unevaluated operands are intentionally not emitted as call sites; VLA and polymorphic typeid exceptions require refinement",
                )?;
                if node.kind() == "offsetof_expression"
                    || (self.variably_modified
                        && matches!(node.kind(), "sizeof_expression" | "alignof_expression"))
                {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        if node.kind() == "offsetof_expression" {
                            "offsetof result requires layout refinement"
                        } else {
                            "procedure contains a variably modified declarator"
                        },
                    )?;
                } else if node.kind() != "decltype" {
                    let value = self.value(
                        builder,
                        entry,
                        SemanticValueKind::LanguageDefined("cpp.sizeof_result".into()),
                    )?;
                    self.session.append_language_defined_value_flows(
                        builder,
                        entry,
                        [value],
                        result,
                    )?;
                }
                self.session.add_target_edge(builder, entry, next)
            }
            "generic_expression" => {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow,
                    SemanticGapKind::Unsupported,
                    "C _Generic association selection requires type refinement; unselected expressions are not executed",
                )?;
                self.session.add_target_edge(builder, entry, next)
            }
            "gnu_asm_expression" => {
                for (capability, detail) in [
                    (
                        SemanticCapability::NormalControlFlow,
                        "inline assembly may branch, loop, or terminate independently of the represented fallthrough edge",
                    ),
                    (
                        SemanticCapability::NonLocalControl,
                        "asm-goto labels and machine-level transfers are not expanded into structured CFG edges",
                    ),
                    (
                        SemanticCapability::Calls,
                        "inline assembly may invoke code without a source-level call expression",
                    ),
                    (
                        SemanticCapability::Values,
                        "register constraints, clobbers, and operand value transformations require target-specific assembly semantics",
                    ),
                    (
                        SemanticCapability::Assignments,
                        "output operands and memory clobbers may mutate state beyond explicit C/C++ assignments",
                    ),
                ] {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        capability,
                        SemanticGapKind::Unsupported,
                        detail,
                    )?;
                }
                let children = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "delete_expression" => {
                self.add_implicit_lifetime_call_gaps(
                    builder,
                    entry,
                    "delete may invoke a destructor and a deallocation function",
                )?;
                let children = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "parenthesized_expression" => {
                let Some(value_node) = first_runtime_named_child(node) else {
                    return self.session.add_target_edge(builder, entry, next);
                };
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                let value = self.expression_value(
                    builder,
                    value_node,
                    cpp_expression_value_kind(self.source, value_node),
                )?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::Assignment {
                        target: result,
                        value,
                    },
                )?;
                // Parentheses are pure grouping: the parenthesized expression
                // denotes the very value the enclosed expression denotes, so
                // the transfer is an exact flow, not only an assignment.
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source: value,
                        target: result,
                    },
                )?;
                self.session.add_target_edge(builder, terminal, next)?;
                stack.push(Work::Expression {
                    node: value_node,
                    entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                Ok(())
            }
            "compound_literal_expression" => {
                self.session
                    .add_allocation(builder, entry, result, AllocationKind::Object)?;
                let children = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            // A read of a member or an element is a load from a *location*,
            // not a value edge from a binding (#2666, #2665). The load is
            // published at a terminal point the base reaches first, so the
            // location's base value is already produced when the load runs.
            "field_expression" | "subscript_expression" => {
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                let children = runtime_expression_children(node);
                // `operator.` cannot be declared in C++, so a `.` member access
                // never runs user code. `->` on a raw pointer and `[]` on an
                // array are the built-in operators, which is the same proof
                // `memory_access_target` requires before it claims the location
                // is resolved.
                let base = node.child_by_field_name("argument");
                let may_invoke_overload = match (node.kind(), base) {
                    (_, None) => true,
                    ("field_expression", Some(base)) => {
                        has_direct_token(node, "->") && !self.pointer_access_is_builtin(base)
                    }
                    (_, Some(base)) => !self.base_is_array(base),
                };
                if !self.is_c_source && may_invoke_overload {
                    self.add_implicit_operator_gaps(
                        builder,
                        terminal,
                        "runtime operator or conversion may invoke user-defined code",
                    )?;
                }
                if node.kind() == "subscript_expression" && {
                    let mut operands = vec![base.unwrap_or(node)];
                    operands.extend(cpp_subscript_indices(node));
                    operands.len() > 1 && self.operand_order_is_material(&operands)
                } {
                    self.add_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                        SemanticGapKind::Unknown,
                        "relative operand evaluation order is unspecified or language-version dependent; source order is only a bounded lowering order",
                    )?;
                }
                self.emit_memory_load(builder, terminal, node)?;
                self.session.add_target_edge(builder, terminal, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "binary_expression" | "unary_expression" | "update_expression"
            | "pointer_expression" | "cast_expression" | "fold_expression" => {
                // Taking an object's address denotes that object: the pointer
                // value's pointees are exactly the operand's, which is what
                // makes `p = &original; p->f` and `original.f` name one
                // location. The transfer is published as both an `Assignment`
                // and an exact `LanguageDefined` flow, exactly as
                // parenthesization is: the assignment states the denotation is
                // the operand's, which is what the access-path resolver walks
                // to root `p->f` at the object rather than at the pointer, and
                // the flow states the transfer is language-defined rather than
                // a user-written copy.
                if node.kind() == "pointer_expression"
                    && has_direct_token(node, "&")
                    && let Some(operand) = node.child_by_field_name("argument")
                {
                    let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                    let source = self.expression_value(
                        builder,
                        operand,
                        cpp_expression_value_kind(self.source, operand),
                    )?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::Assignment {
                            target: result,
                            value: source,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source,
                            target: result,
                        },
                    )?;
                    self.session.add_target_edge(builder, terminal, next)?;
                    return self.schedule_expressions(
                        builder,
                        entry,
                        &[operand],
                        EdgeTarget::normal(terminal),
                        scope,
                        stack,
                    );
                }
                let built_in_operator = (self.is_c_source
                    && matches!(node.kind(), "binary_expression" | "unary_expression"))
                    || self.expression_is_fundamental(node, true)
                    || (!self.is_c_source && self.scalar_pointer_cast_is_builtin(node));
                if !self.is_c_source && expression_may_invoke_overload(node) && !built_in_operator {
                    self.add_implicit_operator_gaps(
                        builder,
                        entry,
                        "runtime operator or conversion may invoke user-defined code",
                    )?;
                }
                let children = runtime_expression_children(node);
                if matches!(
                    node.kind(),
                    "binary_expression" | "subscript_expression" | "fold_expression"
                ) && children.len() > 1
                    && self.operand_order_is_material(&children)
                {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                        SemanticGapKind::Unknown,
                        "relative operand evaluation order is unspecified or language-version dependent; source order is only a bounded lowering order",
                    )?;
                }
                if !built_in_operator {
                    if !self.is_c_source {
                        self.add_gap(
                            builder,
                            entry,
                            SemanticGapSubject::Value(result),
                            SemanticCapability::Values,
                            SemanticGapKind::Unknown,
                            "operator or conversion result is not proven to be built-in",
                        )?;
                    }
                    return self
                        .schedule_expressions(builder, entry, &children, next, scope, stack);
                }
                // A built-in operator over fundamental operands is a pure
                // function of them: the result carries exactly what the
                // operands carry, and no user code intervenes. The transfer
                // is published at a terminal point the operands reach first,
                // so the result is defined after every operand it derives from.
                //
                // The result is *derived from* every operand, not a copy of
                // any one of them, so this is a joining `LanguageDefined`
                // flow. An `Assignment` would be wrong twice over: it kills
                // the target, so a second operand would erase what the first
                // contributed, and it would claim the result is the operand
                // object for the points-to trace.
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                let operands = children
                    .iter()
                    .map(|child| {
                        self.expression_value(
                            builder,
                            *child,
                            cpp_expression_value_kind(self.source, *child),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.session
                    .append_language_defined_value_flows(builder, terminal, operands, result)?;
                self.session.add_target_edge(builder, terminal, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "condition_clause" => {
                let children = runtime_expression_children(node);
                self.schedule_execution_nodes(builder, entry, &children, next, scope, stack)
            }
            "initializer_list" => {
                let children = runtime_expression_children(node);
                if self.is_c_source
                    && children.len() > 1
                    && self.operand_order_is_material(&children)
                {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                        SemanticGapKind::Unknown,
                        "C does not specify the relative evaluation order of initializer-list expressions; source order is only a bounded lowering order",
                    )?;
                }
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "argument_list"
            | "field_initializer"
            | "field_initializer_list"
            | "init_declarator" => {
                let children = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "preproc_call" => {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "macro invocation expansion is unavailable and no textual mini-parser is used",
                )?;
                self.session.add_target_edge(builder, entry, next)
            }
            "lambda_capture_initializer" => {
                let children = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "function_definition" => self.session.add_target_edge(builder, entry, next),
            _ if is_runtime_leaf(node.kind()) || is_type_syntax(node.kind()) => {
                self.session.add_target_edge(builder, entry, next)
            }
            _ => {
                let children = runtime_expression_children(node);
                if children.is_empty() {
                    self.unhandled_expression_syntax(builder, node, entry, next)
                } else {
                    self.schedule_expressions(builder, entry, &children, next, scope, stack)
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let invoke = self.session.add_node_point(builder, node, Vec::new())?;
        let exceptional = self.session.add_node_point(builder, node, Vec::new())?;

        let function = if node.kind() == "new_expression" {
            required_field(node, "type")?
        } else {
            required_field(node, "function")?
        };
        let callee = self
            .session
            .add_node_value(builder, function, SemanticValueKind::Callable)?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let thrown =
            self.session
                .add_node_value(builder, function, SemanticValueKind::Exception)?;
        let receiver_node = cpp_call_receiver(function);
        let receiver = receiver_node
            .map(|receiver| {
                self.expression_value(
                    builder,
                    receiver,
                    cpp_expression_value_kind(self.source, receiver),
                )
            })
            .transpose()?;
        let constructor = node.kind() == "new_expression" || cpp_direct_constructor_call(function);
        let function_like_macro = !constructor
            && function.kind() == "identifier"
            && nonempty_node_text(self.source, function)
                .is_some_and(|name| self.function_like_macros.contains(name));
        let noreturn_target = (!constructor && !function_like_macro)
            .then(|| self.exact_noreturn_target(node, function))
            .flatten();
        let is_noreturn =
            noreturn_target.is_some_and(|target| self.function_procedures.is_noreturn(target));
        let indirect = !constructor && call_target_requires_dispatch_gap(function);
        let callable_kind = if constructor {
            CallableReferenceKind::Constructor
        } else if receiver.is_some() {
            CallableReferenceKind::BoundMethod
        } else {
            CallableReferenceKind::Function
        };
        let resolution = if function_like_macro {
            CallableTargetResolution::Unknown
        } else if let Some(target) = noreturn_target {
            CallableTargetResolution::Proven(CallableTarget::Local(target))
        } else if indirect {
            match self.stable_local_function_target(function) {
                Some(target) => CallableTargetResolution::Proven(CallableTarget::Local(target)),
                None => CallableTargetResolution::Unsupported,
            }
        } else {
            match self.stable_local_function_target(function) {
                Some(target) => CallableTargetResolution::Proven(CallableTarget::Local(target)),
                None => CallableTargetResolution::Unknown,
            }
        };
        let metadata = self.metadata(invoke)?;
        self.append_effect(
            builder,
            invoke,
            SemanticEffect::CallableReference {
                result: callee,
                callable: CallableValue {
                    kind: callable_kind,
                    targets: resolution.clone(),
                    target_evidence: metadata.evidence,
                    bound_receiver: receiver,
                    environment: None,
                },
            },
        )?;

        let arguments = call_arguments(node);
        let unresolved_local_argument = !self.resolved_call_ids.contains(&node.id())
            && matches!(
                resolution,
                CallableTargetResolution::Unknown | CallableTargetResolution::Unsupported
            )
            && arguments.iter().any(|argument| {
                argument.kind() == "identifier"
                    && nonempty_node_text(self.source, *argument).is_some_and(|name| {
                        self.binding_value(name, argument.start_byte()).is_some()
                    })
            });
        let call_arguments = arguments
            .iter()
            .map(|argument| {
                let spread = is_spread_argument_node(*argument);
                let value_node = if spread {
                    required_field(*argument, "pattern")?
                } else {
                    *argument
                };
                let value = self.expression_value(
                    builder,
                    value_node,
                    cpp_expression_value_kind(self.source, value_node),
                )?;
                Ok(SemanticCallArgument {
                    value,
                    expansion: if spread {
                        CallArgumentExpansion::Spread(ArgumentDomain::Positional)
                    } else {
                        CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                    },
                    keyword: None,
                })
            })
            .collect::<Result<Vec<_>, CppLoweringError>>()?;
        let argument_values = call_arguments
            .iter()
            .map(|argument| argument.value)
            .collect::<Vec<_>>();
        let call_site = if is_noreturn {
            self.session.add_diverging_call_site(
                builder,
                DivergingCallSiteScaffold {
                    point: invoke,
                    callee,
                    receiver,
                    member_selection: None,
                    arguments: call_arguments.clone().into(),
                    result: Some(result),
                    thrown: Some(thrown),
                    declared_targets: resolution.clone(),
                    exceptional_continuation: exceptional,
                },
            )?
        } else {
            let normal = self.session.add_node_point(builder, node, Vec::new())?;
            let call_site = self.session.add_call_site(
                builder,
                CallSiteScaffold {
                    point: invoke,
                    callee,
                    receiver,
                    member_selection: None,
                    arguments: call_arguments.into(),
                    normal_results: Box::new([]),
                    result: Some(result),
                    thrown: Some(thrown),
                    declared_targets: resolution.clone(),
                    normal_continuation: normal,
                    exceptional_continuation: exceptional,
                },
            )?;
            if constructor {
                self.session
                    .add_allocation(builder, normal, result, AllocationKind::Object)?;
            }
            self.emit_exact_modeled_receiver_operation(
                builder,
                normal,
                call_site,
                node,
                &argument_values,
                result,
            )?;
            self.session
                .add_target_edge(builder, invoke, EdgeTarget::normal(normal))?;
            self.session.add_target_edge(builder, normal, next)?;
            call_site
        };
        self.session
            .add_target_edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;
        self.abrupt(builder, exceptional, scope, CompletionKind::Throw, None)?;
        self.resolution_gaps(builder, invoke, callee, call_site, &resolution)?;

        if unresolved_local_argument {
            self.add_call_control_gap(
                builder,
                invoke,
                call_site,
                "an unresolved call with a local or parameter argument may be a macro or non-local control transfer",
            )?;
        }

        if function_like_macro {
            self.add_call_control_gap(
                builder,
                invoke,
                call_site,
                "function-like macro expansion may change normal control flow",
            )?;
        }

        if indirect && !matches!(resolution, CallableTargetResolution::Proven(_)) {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::CallableReferences,
                SemanticGapKind::Unsupported,
                "function-pointer, pointer-to-member, or callable-object target requires type/value refinement",
            )?;
        }
        let dynamic_dispatch_unproven = (receiver_node.is_some()
            && !member_dispatch_is_explicitly_qualified(function))
            || (receiver_node.is_none()
                && self.has_implicit_object_context
                && is_structurally_unqualified_call_target(function));
        if dynamic_dispatch_unproven {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::Point,
                SemanticCapability::DynamicDispatch,
                SemanticGapKind::Unknown,
                "member dispatch, including an implicit object call where applicable, may select a virtual override; object context, virtual status, and final-overrider identity require class-hierarchy refinement",
            )?;
        }
        if is_concurrent_spawn_call(self.source, function) {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::ConcurrentSpawn,
                SemanticGapKind::Unknown,
                "thread/task creation is an explicit call, but the spawned execution context is not stitched into the ICFG",
            )?;
        }
        if is_deferred_callback_call(self.source, function) {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::DeferredExecution,
                SemanticGapKind::Unknown,
                "registered callback or asynchronously scheduled callable does not execute immediately on this control edge",
            )?;
        }
        if is_non_local_runtime_call(self.source, function) {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::NonLocalControl,
                SemanticGapKind::Unsupported,
                "setjmp/longjmp-style non-local control and restored execution state are not lowered",
            )?;
        }
        if node.kind() == "new_expression" {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::Allocations,
                SemanticGapKind::Unknown,
                "allocation-function selection, placement-new storage, array cookies, and partial-construction cleanup are not represented",
            )?;
            self.add_implicit_lifetime_call_gaps(
                builder,
                invoke,
                "new-expression allocation and partial-construction cleanup",
            )?;
        } else if constructor {
            self.add_implicit_lifetime_call_gaps(
                builder,
                invoke,
                "temporary-object construction and full-expression cleanup",
            )?;
        }
        let evaluations = call_operand_evaluations(node, function);
        if evaluations.len() > 1 && self.operand_order_is_material(&evaluations) {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unknown,
                "relative evaluation order of the callable/receiver and arguments is language-version and construct dependent; source order is used only as a bounded traversal order",
            )?;
        }

        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(invoke),
            scope,
            stack,
        )
    }

    fn callable_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        let captures = lambda_capture_initializers(node);
        let creation = if captures.is_empty() {
            entry
        } else {
            self.session.add_node_point(builder, node, Vec::new())?
        };
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        let metadata = self.metadata(creation)?;
        self.append_effect(
            builder,
            creation,
            SemanticEffect::CallableCreation {
                result,
                callable: CallableValue::unknown_target(
                    CallableReferenceKind::Lambda,
                    metadata.evidence,
                ),
            },
        )?;
        self.add_gap(
            builder,
            creation,
            SemanticGapSubject::Value(result),
            SemanticCapability::CallableReferences,
            SemanticGapKind::Unknown,
            "lambda body target and closure-object identity require location-first callable refinement",
        )?;
        self.add_gap(
            builder,
            creation,
            SemanticGapSubject::Value(result),
            SemanticCapability::Captures,
            SemanticGapKind::Unknown,
            "lambda capture modes, lifetime extension, and closure storage are not represented",
        )?;
        self.session.add_target_edge(builder, creation, next)?;
        if captures.is_empty() {
            Ok(())
        } else {
            self.schedule_expressions(
                builder,
                entry,
                &captures,
                EdgeTarget::normal(creation),
                scope,
                stack,
            )
        }
    }

    fn register_labels(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        root: Node<'tree>,
    ) -> Result<(), CppLoweringError> {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if self.session.cancellation().is_cancelled() {
                return Err(CppLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if node != root && matches!(node.kind(), "function_definition" | "lambda_expression") {
                continue;
            }
            if node.kind() == "labeled_statement" {
                if self.is_cpp_access_specifier_label(node) {
                    stack.extend(named_children(node).into_iter().rev());
                    continue;
                }
                let label = required_field(node, "label")?;
                let name = node_text(self.source, label)
                    .ok_or_else(|| missing_field(node, "label text"))?;
                let point = self.session.add_node_point(builder, node, Vec::new())?;
                if self.labels.insert(Box::<str>::from(name), point).is_some() {
                    return Err(CppLoweringError::Invalid(format!(
                        "duplicate C/C++ label {name:?} in one callable"
                    )));
                }
            }
            stack.extend(named_children(node).into_iter().rev());
        }
        Ok(())
    }

    fn is_cpp_access_specifier_label(&self, node: Node<'tree>) -> bool {
        if self.is_c_source || node.kind() != "labeled_statement" {
            return false;
        }
        let Some(label) = node.child_by_field_name("label") else {
            return false;
        };
        if !matches!(
            node_text(self.source, label),
            Some("private") | Some("protected") | Some("public")
        ) {
            return false;
        }
        let mut current = self.ancestry.parent(node);
        while let Some(parent) = current {
            if matches!(
                parent.kind(),
                "class_specifier" | "struct_specifier" | "union_specifier"
            ) {
                return true;
            }
            if matches!(parent.kind(), "function_definition" | "lambda_expression") {
                return false;
            }
            current = self.ancestry.parent(parent);
        }
        false
    }

    fn execution_work(
        &self,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    ) -> Work<'tree> {
        if is_statement_or_declaration(node.kind()) {
            Work::Statement {
                node,
                entry,
                next,
                scope,
            }
        } else {
            Work::Expression {
                node,
                entry,
                next,
                scope,
            }
        }
    }

    /// Whether binding a catch clause's parameter runs user code.
    ///
    /// A handler that binds by reference or pointer binds the exception object
    /// itself and constructs nothing. A handler that binds by value
    /// copy-initializes from it, which runs a copy constructor unless the
    /// handler type is fundamental or a proved-trivial class.
    fn catch_parameter_runs_lifetime_code(&self, parameter: Node<'tree>) -> bool {
        if self.is_c_source {
            return false;
        }
        let Some(declarator) = parameter.child_by_field_name("declarator") else {
            return true;
        };
        if cpp_declarator_preserves_identity(declarator) {
            return false;
        }
        !parameter
            .child_by_field_name("type")
            .is_some_and(cpp_type_is_fundamental)
            && !self
                .trivial_types
                .declaration_is_trivial(self.source, parameter)
    }

    /// Whether an expression's static type is a class this file proved
    /// trivially constructible and destructible.
    fn expression_type_is_trivial(&self, node: Node<'tree>) -> bool {
        node.kind() == "identifier"
            && nonempty_node_text(self.source, node)
                .and_then(|name| self.binding_type_name(name, node.start_byte()))
                .is_some_and(|name| self.trivial_types.contains(&name))
    }

    /// Whether initializing or destroying the objects `node` declares can run
    /// user code.
    ///
    /// C has no constructors, destructors, or conversion functions at all, and
    /// a C++ object of a proved-trivial type has none either.
    fn declaration_runs_lifetime_code(&self, node: Node<'tree>) -> bool {
        !self.is_c_source
            && !self.fundamental_auto_declarations.contains(&node.id())
            && declaration_may_construct_object(node)
            && !self.trivial_types.declaration_is_trivial(self.source, node)
    }

    fn normal_cleanup_boundary(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        next: EdgeTarget,
        context: &str,
    ) -> Result<ProgramPointId, CppLoweringError> {
        let cleanup = self.session.add_cleanup_boundary_point(builder, node)?;
        self.add_raii_gaps(builder, cleanup, context)?;
        self.session.add_target_edge(builder, cleanup, next)?;
        Ok(cleanup)
    }

    fn execution_entry(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<ProgramPointId, CppLoweringError> {
        if node.kind() == "case_statement"
            && let Some(entry) = self.switch_case_entries.get(&node.id()).copied()
        {
            return Ok(entry);
        }
        self.session.add_node_point(builder, node, Vec::new())
    }

    fn schedule_execution_nodes(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        if children.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        let mut entries = Vec::with_capacity(children.len());
        for child in children {
            entries.push(self.execution_entry(builder, *child)?);
        }
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            children,
            &entries,
            next,
            scope,
            |_, node, entry, next, scope| self.execution_work(node, entry, next, scope),
        );
        Ok(())
    }

    fn is_function_local_static(&self, node: Node<'tree>, values: &[Node<'tree>]) -> bool {
        !self.is_synthetic_procedure
            && node.kind() == "declaration"
            && has_storage_class(self.source, node, "static")
            && (!values.is_empty() || (self.declaration_runs_lifetime_code(node)))
    }

    #[allow(clippy::too_many_arguments)]
    fn function_local_static_declaration(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        values: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        self.add_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unknown,
            "function-local static initialization is guarded and executes at most once rather than on every invocation",
        )?;
        self.add_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unknown,
            "the once-only initialization guard, concurrent initialization, recursive entry, and prior failure state are not modeled",
        )?;

        let initialize = self.session.add_node_point(builder, node, Vec::new())?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::conditional_true(initialize))?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::conditional_false(next.point))?;
        if values.is_empty() {
            self.session.add_target_edge(builder, initialize, next)
        } else {
            self.schedule_expressions(builder, initialize, values, next, scope, stack)
        }
    }

    fn schedule_expressions(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut WorkStack<'_, 'tree>,
    ) -> Result<(), CppLoweringError> {
        if children.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        let entries = children
            .iter()
            .map(|child| self.session.add_node_point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            children,
            &entries,
            next,
            scope,
            |_, node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
            },
        );
        Ok(())
    }

    fn unhandled_control_syntax(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), CppLoweringError> {
        self.session
            .add_unhandled_control_syntax_gap(builder, entry, node.kind())
            .map(|_| ())?;
        self.session.add_target_edge(builder, entry, next)
    }

    fn unhandled_expression_syntax(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), CppLoweringError> {
        let detail = format!(
            "{} expression semantics are retained as an opaque source-backed point",
            node.kind()
        );
        self.add_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::Values,
            SemanticGapKind::Unsupported,
            &detail,
        )?;
        self.session.add_target_edge(builder, entry, next)
    }

    fn abrupt(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        scope: ScopeFrameId,
        kind: CompletionKind,
        label: Option<&str>,
    ) -> Result<(), CppLoweringError> {
        let Some(route) =
            builder.resolve_completion(scope, &CompletionRequest::new(kind, label))?
        else {
            if matches!(kind, CompletionKind::Break | CompletionKind::Continue) {
                self.session.add_unmatched_completion_gap(
                    builder,
                    from,
                    kind,
                    SemanticCapability::NonLocalControl,
                )?;
                return Ok(());
            }
            return Err(CppLoweringError::Invalid(format!(
                "{} completion has no matching structured continuation",
                kind.label()
            )));
        };
        if self.raii_possible {
            self.add_raii_gaps(
                builder,
                from,
                "abrupt completion may leave scopes containing automatic objects",
            )?;
        }
        if self.vla_possible {
            self.add_vla_cleanup_gaps(
                builder,
                from,
                SemanticGapSubject::Point,
                "abrupt completion may leave scopes containing variably modified automatic arrays",
            )?;
        }
        emit_cleanup_completion_route(builder, &mut self.session, from, &route)
    }

    fn resolution_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callee: ValueId,
        call_site: CallSiteId,
        resolution: &CallableTargetResolution,
    ) -> Result<(), CppLoweringError> {
        self.session.add_callable_resolution_gaps(
            builder,
            point,
            callee,
            call_site,
            resolution,
            "callable target, including possible function-pointer or callable-object identity, requires translation-unit-aware C/C++ dispatch refinement",
            "call target, including possible indirect function-pointer dispatch and caller-side default-argument or conversion calls, requires translation-unit-aware C/C++ refinement",
        )
    }

    fn add_raii_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        context: &str,
    ) -> Result<(), CppLoweringError> {
        // Only the fabricated-call-site entry is a decision. The other three
        // depend on constructed-object state and destructor definitions this
        // file does not have, which is missing information, so they stay
        // `Unknown` (#2666).
        for (capability, kind, detail) in [
            (
                SemanticCapability::CleanupControlFlow,
                SemanticGapKind::Unknown,
                "destruction order and cleanup routing depend on constructed-object state",
            ),
            (
                SemanticCapability::ResourceManagement,
                SemanticGapKind::Unknown,
                "RAII release depends on inferred types, storage duration, and destructor definitions",
            ),
            (
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "implicit destructor invocations are not emitted as fabricated call sites",
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unknown,
                "destructor failure, noexcept termination, and unwinding interactions are not lowered",
            ),
        ] {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                capability,
                kind,
                &format!("{context}; {detail}"),
            )?;
        }
        Ok(())
    }

    fn add_vla_cleanup_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        context: &str,
    ) -> Result<(), CppLoweringError> {
        for (capability, detail) in [
            (
                SemanticCapability::CleanupControlFlow,
                "scope-sensitive VLA storage release and jumps across variably modified declarations require refinement",
            ),
            (
                SemanticCapability::ResourceManagement,
                "automatic variable-size storage lifetime is not represented as an explicit resource",
            ),
            (
                SemanticCapability::Allocations,
                "runtime stack allocation for a variably modified array is not emitted as an allocation row",
            ),
            (
                SemanticCapability::NormalControlFlow,
                "VLA bound evaluation failure and scope-entry legality depend on target and language semantics",
            ),
            (
                SemanticCapability::Calls,
                "calls in parameter VLA bounds and implicit storage-management operations are not fully lowered",
            ),
        ] {
            self.add_gap(
                builder,
                point,
                subject,
                capability,
                SemanticGapKind::Unknown,
                &format!("{context}; {detail}"),
            )?;
        }
        Ok(())
    }

    fn add_implicit_lifetime_call_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        context: &str,
    ) -> Result<(), CppLoweringError> {
        for (capability, kind, detail) in [
            (
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "implicit constructor/destructor/allocation calls are not fabricated",
            ),
            // The abort edge stays `Unknown`. Naming it `Unsupported` would make
            // it eligible for the implicit-abort discharge, and it is the only
            // decline standing where a lifetime operation's *normal* effect is
            // also unrepresented.
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unknown,
                "implicit lifetime operations may throw or terminate",
            ),
            (
                SemanticCapability::ResourceManagement,
                SemanticGapKind::Unknown,
                "object lifetime and partial construction/destruction require type refinement",
            ),
        ] {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                capability,
                kind,
                &format!("{context}; {detail}"),
            )?;
        }
        Ok(())
    }

    fn add_implicit_operator_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        context: &str,
    ) -> Result<(), CppLoweringError> {
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            &format!("{context}; overload resolution is not emitted as an implicit call site"),
        )?;
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unknown,
            &format!("{context}; user-defined operators and conversions may throw"),
        )
    }

    fn add_coroutine_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        detail: &str,
    ) -> Result<(), CppLoweringError> {
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::AsyncSuspendResume,
            SemanticGapKind::Unsupported,
            detail,
        )?;
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unsupported,
            "coroutine promise and frame callbacks may invoke user code not represented as immediate calls",
        )?;
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            "coroutine promise, awaiter, allocation, and frame callbacks are not emitted as fabricated call sites",
        )?;
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unknown,
            "coroutine callbacks, allocation, and resumption may fail or terminate",
        )
    }

    fn metadata(&self, point: ProgramPointId) -> Result<PointMetadata, CppLoweringError> {
        self.session.metadata(point)
    }

    fn value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: SemanticValueKind,
    ) -> Result<ValueId, CppLoweringError> {
        self.session.add_value(builder, point, kind)
    }

    fn append_effect(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        effect: SemanticEffect,
    ) -> Result<(), CppLoweringError> {
        self.session.append_effect(builder, point, effect)
    }

    fn add_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        kind: SemanticGapKind,
        detail: &str,
    ) -> Result<(), CppLoweringError> {
        self.add_gap_with_impacts(
            builder,
            point,
            subject,
            capability,
            SemanticGapImpacts::for_gap(capability, subject),
            kind,
            detail,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn add_gap_with_impacts(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        impacts: SemanticGapImpacts,
        kind: SemanticGapKind,
        detail: &str,
    ) -> Result<(), CppLoweringError> {
        if !self.published_gaps.insert(GapFact {
            point,
            subject,
            capability,
        }) {
            return Ok(());
        }
        self.session
            .add_gap_with_impacts(builder, point, subject, capability, impacts, kind, detail)?;
        Ok(())
    }

    fn add_call_control_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        call_site: CallSiteId,
        detail: &str,
    ) -> Result<(), CppLoweringError> {
        let subject = SemanticGapSubject::CallSite(call_site);
        if !self.published_gaps.insert(GapFact {
            point,
            subject,
            capability: SemanticCapability::NormalControlFlow,
        }) {
            return Ok(());
        }
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            point,
            subject,
            SemanticCapability::NormalControlFlow,
            SemanticGapImpacts::NONE,
            SemanticGapKind::Unknown,
            SemanticGapDischarge::CallResolution,
            detail,
        )?;
        Ok(())
    }
}

fn cpp_formal_name_node<'tree>(
    declaration: Node<'tree>,
    source: &str,
    names: &[String],
) -> Option<Node<'tree>> {
    let mut stack = vec![declaration];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "identifier" | "field_identifier" | "this")
            && node_text(source, node).is_some_and(|text| names.iter().any(|name| name == text))
        {
            return Some(node);
        }
        let children = named_children(node);
        stack.extend(children.into_iter().rev());
    }
    None
}

fn cpp_nested_execution_boundary(node: Node<'_>) -> bool {
    matches!(node.kind(), "function_definition" | "lambda_expression")
}

pub(crate) fn cpp_local_declarators(declaration: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = declaration.walk();
    let mut declarators = declaration
        .children_by_field_name("declarator", &mut cursor)
        .collect::<Vec<_>>();
    if declarators.is_empty() {
        declarators.extend(
            named_children(declaration)
                .into_iter()
                .filter(|child| child.kind() == "init_declarator"),
        );
    }
    declarators.sort_unstable_by_key(Node::start_byte);
    declarators.dedup_by_key(|node| node.id());
    declarators
}

pub(crate) fn cpp_declarator_contains_kind(mut node: Node<'_>, expected: &str) -> bool {
    loop {
        if node.kind() == expected {
            return true;
        }
        if let Some(inner) = node.child_by_field_name("declarator") {
            node = inner;
        } else if matches!(
            node.kind(),
            "reference_declarator" | "parenthesized_declarator"
        ) {
            let Some(inner) = first_named_child(node) else {
                return false;
            };
            node = inner;
        } else {
            return false;
        }
    }
}

/// Whether a reference initializer is syntax that can never denote an
/// existing object, so the reference binds a fresh temporary that no other
/// name reaches and the value snapshot of the initializer is exact.
///
/// This is deliberately the only exemption from the reference gap. Every
/// other shape can name existing storage, or can do so once overloads and
/// conversions are resolved: an identifier, a field, an element, a
/// dereference, a conditional, a cast, a call, and an operator expression
/// (an overloaded operator may return a reference). The adapter resolves no
/// overloads and no user-defined conversions, and a reference's declared type
/// does not prove its initializer is that object (a conversion function can
/// return a different one), so no exemption depends on a type or on overload
/// resolution. A parenthesis, brace, or argument list around the initializer
/// is looked through; an empty one value-initializes a temporary.
fn cpp_initializer_is_prvalue(initializer: Node<'_>) -> bool {
    let mut shape = initializer;
    while matches!(
        shape.kind(),
        "parenthesized_expression" | "initializer_list" | "argument_list"
    ) {
        match named_children(shape).as_slice() {
            [] => return true,
            [only] => shape = *only,
            _ => return false,
        }
    }
    matches!(
        shape.kind(),
        "number_literal"
            | "char_literal"
            | "string_literal"
            | "raw_string_literal"
            | "concatenated_string"
            | "true"
            | "false"
            | "nullptr"
            | "sizeof_expression"
            | "alignof_expression"
            | "lambda_expression"
            | "new_expression"
    )
}

fn cpp_declarator_preserves_identity(mut node: Node<'_>) -> bool {
    loop {
        if matches!(node.kind(), "pointer_declarator" | "reference_declarator") {
            return true;
        }
        if let Some(inner) = node.child_by_field_name("declarator") {
            node = inner;
        } else if node.kind() == "parenthesized_declarator" {
            let Some(inner) = first_named_child(node) else {
                return false;
            };
            node = inner;
        } else {
            return false;
        }
    }
}

/// Whether a declared base type is a fundamental C/C++ type: an arithmetic
/// type or an enumeration.
///
/// No user-defined constructor, conversion function, assignment operator, or
/// overloaded operator can be associated with such a type. Copying an object
/// of a fundamental type therefore transfers the value itself, and every
/// operator applied to operands of fundamental type is the built-in one.
pub(crate) fn cpp_type_is_fundamental(type_node: Node<'_>) -> bool {
    matches!(
        type_node.kind(),
        "primitive_type" | "sized_type_specifier" | "enum_specifier"
    )
}

/// The compile-time truth value a condition names, when the condition is a
/// literal this lowering decodes exactly.
///
/// `true` and `false` are literal node kinds in both dialects: C++ spells them
/// as keywords, and a C translation unit only parses them as literals once the
/// dialect actually has them, so neither spelling can be a rebindable name
/// here. An integer literal converts to `false` exactly when its value is
/// zero. Every other condition -- including a floating literal, a character
/// literal, and a macro name -- folds nothing.
fn cpp_folded_boolean_constant(source: &str, node: Node<'_>) -> Option<bool> {
    match node.kind() {
        "true" => Some(true),
        "false" => Some(false),
        "number_literal" => cpp_integer_literal_is_nonzero(nonempty_node_text(source, node)?),
        _ => None,
    }
}

/// The digit run and radix of an integer literal token, or `None` when the
/// token is not an integer literal this function decodes.
///
/// A width or signedness suffix carries no value and is dropped. A token whose
/// remainder after the digit run is not a suffix -- a fractional part, or a
/// decimal or binary exponent -- is a floating literal and is left undecoded
/// rather than guessed at.
fn cpp_integer_literal_digits(text: &str) -> Option<(&str, u32)> {
    const SUFFIX: &str = "uUlLzZ";
    let (body, radix) = text.strip_prefix('0').map_or((text, 10), |rest| {
        match rest.as_bytes().first().map(u8::to_ascii_lowercase) {
            Some(b'x') => (&rest[1..], 16),
            Some(b'b') => (&rest[1..], 2),
            // A leading `0` is octal, and is itself a digit of the value.
            _ => (text, 8),
        }
    });
    let digit_end = body
        .find(|character: char| !character.is_digit(radix) && character != '\'')
        .unwrap_or(body.len());
    let (digits, remainder) = body.split_at(digit_end);
    (!digits.is_empty()
        && remainder
            .chars()
            .all(|character| SUFFIX.contains(character)))
    .then_some((digits, radix))
}

/// Whether an integer literal token denotes a nonzero value.
///
/// Only the digits decide, whatever the base and whatever suffix the token
/// carries, so this answers for literals far wider than any Rust integer.
fn cpp_integer_literal_is_nonzero(text: &str) -> Option<bool> {
    let (digits, radix) = cpp_integer_literal_digits(text)?;
    Some(
        digits
            .chars()
            .any(|character| character.is_digit(radix) && character != '0'),
    )
}

/// The value of an integer literal token, when it fits an `i64`.
fn cpp_integer_literal_value(text: &str) -> Option<i64> {
    i64::try_from(brokk_bifrost_cpp::graph::resolver::parse_cpp_integer_literal(text)?).ok()
}

fn cpp_integer_literal_unsigned_value(text: &str) -> Option<u128> {
    let (digits, radix) = cpp_integer_literal_digits(text)?;
    u128::from_str_radix(&digits.replace('\'', ""), radix).ok()
}

/// Whether a C-style `for` condition is already true when the loop is first
/// reached, so the loop body definitely executes at least once.
///
/// The one shape recognized is the counted loop: a `<` or `<=` test whose left
/// operand is a counter the initializer declares with an integer-literal value
/// already satisfying an integer-literal limit. Every ingredient is a
/// tree-sitter field or a literal token; any other shape answers `false` and
/// keeps the zero-trip path.
fn cpp_for_condition_starts_true(
    source: &str,
    initializer: Option<Node<'_>>,
    condition: Node<'_>,
) -> bool {
    if condition.kind() != "binary_expression" {
        return false;
    }
    let Some(inclusive) = condition
        .child_by_field_name("operator")
        .and_then(|operator| match operator.kind() {
            "<" => Some(false),
            "<=" => Some(true),
            _ => None,
        })
    else {
        return false;
    };
    let Some(limit) = condition
        .child_by_field_name("right")
        .and_then(|right| nonempty_node_text(source, right))
        .and_then(cpp_integer_literal_value)
    else {
        return false;
    };
    let Some(counter) = condition
        .child_by_field_name("left")
        .filter(|left| left.kind() == "identifier")
        .and_then(|left| nonempty_node_text(source, left))
    else {
        return false;
    };
    let Some(initializer) = initializer.filter(|node| node.kind() == "declaration") else {
        return false;
    };
    cpp_local_declarators(initializer)
        .into_iter()
        .any(|declarator| {
            declarator_name_node(declarator).and_then(|name| nonempty_node_text(source, name))
                == Some(counter)
                && cpp_declarator_initializer(initializer, declarator)
                    .and_then(|value| nonempty_node_text(source, value))
                    .and_then(cpp_integer_literal_value)
                    .is_some_and(|start| {
                        if inclusive {
                            start <= limit
                        } else {
                            start < limit
                        }
                    })
        })
}

/// The default-argument expression of one formal parameter declaration.
///
/// C has no default arguments, so this only ever answers for a C++ callable.
fn cpp_parameter_default_value(declaration: Node<'_>) -> Option<Node<'_>> {
    (declaration.kind() == "optional_parameter_declaration")
        .then(|| declaration.child_by_field_name("default_value"))
        .flatten()
}

fn locator_is_c_source(locator: &SemanticLocator) -> bool {
    locator
        .path()
        .as_path()
        .extension()
        .and_then(|extension| extension.to_str())
        == Some("c")
}

fn cpp_structured_builtin_integral(ty: Option<StructuredTypeNodeView<'_>>) -> bool {
    matches!(ty, Some(StructuredTypeNodeView::Named(name))
        if matches!(name.path(), [name] if matches!(name.as_str(),
            "bool" | "_Bool" | "char" | "char8_t" | "char16_t" | "char32_t" | "wchar_t" | "short" | "int" | "long" | "signed" | "unsigned" | "__int8" | "__int16" | "__int32" | "__int64")))
}

fn cpp_structured_builtin_fundamental(ty: Option<StructuredTypeNodeView<'_>>) -> bool {
    matches!(ty, Some(StructuredTypeNodeView::Named(name))
        if matches!(name.path(), [name] if matches!(name.as_str(),
            "bool" | "char" | "char8_t" | "char16_t" | "char32_t" | "wchar_t" | "short" | "int" | "long" | "float" | "double")))
}

/// Whether a value transfer into the object `declarator` binds reproduces the
/// transferred value exactly: the bound object is the very object its
/// initializer, assigned expression, or returned expression denotes, with no
/// user-defined constructor or conversion able to substitute a distinct object.
///
/// Three independent structural proofs, any one of which suffices:
///
/// - a pointer or reference declarator binds the operand itself;
/// - a fundamental base type (arithmetic or enumeration) admits no
///   user-defined copy constructor, conversion function, or `operator=`;
/// - a C translation unit has no user-defined conversions at all.
///
/// An array declarator, and any declarator that `cpp_local_allocation_kind`
/// reports as introducing storage, is excluded: aggregate and class-typed
/// storage is modelled by allocations and the heap stratum, not by a scalar
/// value transfer, and a whole-object initializer is not one.
fn cpp_value_transfer_is_exact(
    source: &str,
    declaration: Node<'_>,
    declarator: Node<'_>,
    is_c_source: bool,
    scalar_types: &CppScalarTypeIndex,
) -> bool {
    if cpp_declarator_preserves_identity(declarator) {
        return true;
    }
    if cpp_declarator_contains_kind(declarator, "array_declarator")
        || cpp_local_allocation_kind(declaration, declarator).is_some()
    {
        return false;
    }
    is_c_source
        || declaration
            .child_by_field_name("type")
            .is_some_and(|type_node| {
                cpp_type_is_fundamental(type_node)
                    || scalar_types.scalar_type(source, type_node).is_some()
            })
}

/// Whether the value `declarator` binds always has a fundamental type, so
/// every built-in operator written over it resolves to the built-in operator
/// rather than to an overload or a user-defined conversion.
///
/// Pointer, array, and function declarators are excluded: they redeclare the
/// binding's type away from the fundamental base type, and operators over
/// pointers reach through to memory this predicate says nothing about.
fn cpp_binding_is_fundamental(declaration: Node<'_>, declarator: Node<'_>) -> bool {
    !cpp_declarator_contains_kind(declarator, "pointer_declarator")
        && !cpp_declarator_contains_kind(declarator, "array_declarator")
        && !cpp_declarator_contains_kind(declarator, "function_declarator")
        && !cpp_declarator_contains_kind(declarator, "reference_declarator")
        && declaration
            .child_by_field_name("type")
            .is_some_and(cpp_type_is_fundamental)
}

fn cpp_binding_is_arithmetic(declaration: Node<'_>, declarator: Node<'_>) -> bool {
    cpp_binding_is_fundamental(declaration, declarator)
        && declaration
            .child_by_field_name("type")
            .is_some_and(|ty| matches!(ty.kind(), "primitive_type" | "sized_type_specifier"))
}

fn cpp_declaration_value_transfer_is_exact(
    source: &str,
    declaration: Node<'_>,
    is_c_source: bool,
    scalar_types: &CppScalarTypeIndex,
) -> bool {
    cpp_local_declarators(declaration)
        .into_iter()
        .any(|declarator| {
            cpp_value_transfer_is_exact(source, declaration, declarator, is_c_source, scalar_types)
        })
}

fn cpp_declaration_binds_fundamental_value(declaration: Node<'_>) -> bool {
    cpp_local_declarators(declaration)
        .into_iter()
        .any(|declarator| cpp_binding_is_fundamental(declaration, declarator))
}

/// Whether one formal declares a by-value object, so the C++ rules for
/// returning a parameter's name apply to its object rather than through a
/// pointer, reference, array, or function declarator.
fn cpp_parameter_declares_object_by_value(declaration: Node<'_>, declarator: Node<'_>) -> bool {
    matches!(
        declaration.kind(),
        "parameter_declaration" | "optional_parameter_declaration"
    ) && !cpp_declarator_contains_kind(declarator, "pointer_declarator")
        && !cpp_declarator_contains_kind(declarator, "reference_declarator")
        && !cpp_declarator_contains_kind(declarator, "array_declarator")
        && !cpp_declarator_contains_kind(declarator, "function_declarator")
}

/// Whether a declaration writes the `const` qualifier on its declared type.
///
/// The decision comes from tree-sitter's `type_qualifier` node, not from
/// reparsing a rendered type.
fn cpp_declaration_is_const_qualified(declaration: Node<'_>, source: &str) -> bool {
    named_children(declaration)
        .into_iter()
        .any(|child| child.kind() == "type_qualifier" && node_text(source, child) == Some("const"))
}

/// Whether one formal is eligible for the parameter arm of C++ implicit move.
fn cpp_parameter_is_nonconst_by_value(
    declaration: Node<'_>,
    declarator: Node<'_>,
    source: &str,
) -> bool {
    cpp_parameter_declares_object_by_value(declaration, declarator)
        && !cpp_declaration_is_const_qualified(declaration, source)
}

/// Whether returning this binding's name by value selects the copy
/// constructor exactly.
///
/// A `return` copy-initializes the result object from the named operand
/// unless that operand is an implicitly movable entity, in which case
/// overload resolution first offers it as an rvalue and elision may remove
/// the operation altogether. Two declared shapes are never implicitly movable
/// and never elidable, so the copy constructor is the one selected operation:
///
/// - an lvalue reference binding, which names no automatic object of the
///   returned type at all; and
/// - a `const` by-value parameter, whose implicit-move overload resolution
///   offers a `const T&&` argument that no move constructor accepts.
///
/// A non-const automatic object is excluded because NRVO and implicit move
/// leave its selected operation and object identity conditional. An
/// rvalue-reference binding is excluded because C++20 made it an implicitly
/// movable entity while C++17 did not, and this adapter is not told which
/// language standard the translation unit is compiled under.
fn cpp_binding_return_selects_copy(
    declaration: Node<'_>,
    declarator: Node<'_>,
    identity: &StructuredTypeIdentity,
    source: &str,
) -> bool {
    if matches!(
        identity.view(identity.root_id()),
        Some(StructuredTypeNodeView::Reference(_))
    ) {
        return true;
    }
    cpp_parameter_declares_object_by_value(declaration, declarator)
        && cpp_declaration_is_const_qualified(declaration, source)
}

/// Whether a callable's return transfer reproduces the returned value exactly.
///
/// A callable is not a storage-introducing declaration, so this asks only the
/// type-and-dialect question: a pointer or reference return declarator names
/// the operand's own object, C has no user-defined conversions, and a C++
/// fundamental return type admits no copy constructor or conversion function.
/// A C++ class, template, or deduced return type keeps its conservative gap.
fn cpp_callable_return_transfer_is_exact(
    callable: Node<'_>,
    is_c_source: bool,
    source: &str,
    scalar_types: &CppScalarTypeIndex,
) -> bool {
    let Some(declarator) = callable.child_by_field_name("declarator") else {
        return false;
    };
    if cpp_declarator_preserves_identity(declarator) {
        return true;
    }
    if cpp_declarator_contains_kind(declarator, "array_declarator") {
        return false;
    }
    is_c_source
        || callable
            .child_by_field_name("type")
            .is_some_and(|type_node| {
                cpp_type_is_fundamental(type_node)
                    || scalar_types.scalar_type(source, type_node).is_some()
            })
}

fn cpp_declaration_is_function(declaration: Node<'_>) -> bool {
    cpp_local_declarators(declaration)
        .into_iter()
        .any(|declarator| cpp_declarator_contains_kind(declarator, "function_declarator"))
}

fn cpp_local_scope(node: Node<'_>, body: Node<'_>) -> Option<(usize, usize)> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "compound_statement"
                | "for_statement"
                | "for_range_loop"
                | "if_statement"
                | "switch_statement"
                | "while_statement"
                | "do_statement"
                | "catch_clause"
        ) {
            return Some((parent.start_byte(), parent.end_byte()));
        }
        if parent.id() == body.id() {
            return Some((body.start_byte(), body.end_byte()));
        }
        current = parent.parent();
    }
    (body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte())
        .then_some((body.start_byte(), body.end_byte()))
}

pub(crate) fn cpp_declarator_initializer<'tree>(
    declaration: Node<'tree>,
    declarator: Node<'tree>,
) -> Option<Node<'tree>> {
    if declarator.kind() == "init_declarator" {
        return declarator.child_by_field_name("value");
    }
    let declarators = cpp_local_declarators(declaration);
    (declarators.len() == 1)
        .then(|| {
            declaration
                .child_by_field_name("value")
                .or_else(|| declaration.child_by_field_name("default_value"))
        })
        .flatten()
}

#[derive(Clone, Copy)]
struct CppFunctionPointerAssignmentDeclaration<'tree> {
    name: Node<'tree>,
    initializer: Node<'tree>,
    target: Node<'tree>,
}

/// Recover the declaration identity from the exact tree-sitter shape used for
/// `void (*callback)() = &target;` inside a compound statement.
///
/// The C++ grammar currently represents this legal declaration as an
/// assignment expression whose left side retains every declarator component:
/// a type node, a `*` pointer node containing the name, and an empty function
/// parameter list. Matching those fields is a structured grammar adaptation,
/// not a source-text parser. Ordinary assignments and indirect initializers do
/// not satisfy this shape.
fn cpp_function_pointer_assignment_declaration<'tree>(
    node: Node<'tree>,
) -> Option<CppFunctionPointerAssignmentDeclaration<'tree>> {
    if node.kind() != "assignment_expression"
        || node
            .parent()
            .is_none_or(|parent| parent.kind() != "expression_statement")
        || assignment_operator(node) != Some("=")
    {
        return None;
    }
    let outer = node.child_by_field_name("left")?;
    if outer.kind() != "call_expression" {
        return None;
    }
    let parameters = outer.child_by_field_name("arguments")?;
    if parameters.kind() != "argument_list" || parameters.named_child_count() != 0 {
        return None;
    }
    let declarator = outer.child_by_field_name("function")?;
    if declarator.kind() != "call_expression" {
        return None;
    }
    let type_node = declarator.child_by_field_name("function")?;
    if !is_type_syntax(type_node.kind()) {
        return None;
    }
    let pointer_list = declarator.child_by_field_name("arguments")?;
    if pointer_list.kind() != "argument_list" || pointer_list.named_child_count() != 1 {
        return None;
    }
    let pointer = pointer_list.named_child(0)?;
    if pointer.kind() != "pointer_expression" || !has_direct_token(pointer, "*") {
        return None;
    }
    let name = pointer.child_by_field_name("argument")?;
    if name.kind() != "identifier" {
        return None;
    }
    let initializer = node.child_by_field_name("right")?;
    let target = cpp_address_of_function_initializer(initializer)?;
    Some(CppFunctionPointerAssignmentDeclaration {
        name,
        initializer,
        target,
    })
}

/// Return the callable operand of a direct address-of initializer.
///
/// This recognizes only the grammar's structured `&` expression and a named
/// callable operand. The resolver and the declaration-range join perform the
/// target identity checks; member pointers, casts, dereferences, and other
/// expression shapes remain outside this proof.
fn cpp_address_of_function_initializer<'tree>(mut initializer: Node<'tree>) -> Option<Node<'tree>> {
    while initializer.kind() == "parenthesized_expression" {
        initializer = initializer
            .child_by_field_name("argument")
            .or_else(|| first_named_child(initializer))?;
    }
    if initializer.kind() != "pointer_expression"
        || initializer
            .child_by_field_name("operator")
            .is_none_or(|operator| operator.kind() != "&")
    {
        return None;
    }
    let argument = initializer.child_by_field_name("argument")?;
    matches!(
        argument.kind(),
        "identifier" | "qualified_identifier" | "scoped_identifier" | "template_function"
    )
    .then_some(argument)
}

fn cpp_local_allocation_kind(
    declaration: Node<'_>,
    declarator: Node<'_>,
) -> Option<AllocationKind> {
    if cpp_declarator_preserves_identity(declarator) {
        return None;
    }
    // An array declarator introduces element storage whatever the element type
    // is: `int values[2]` is as much an addressable object as `Holder items[2]`,
    // and without its allocation row no element location has a base object to
    // resolve to (#2665).
    if cpp_declarator_contains_kind(declarator, "array_declarator") {
        return Some(AllocationKind::Array);
    }
    let type_node = declaration.child_by_field_name("type")?;
    if matches!(
        type_node.kind(),
        "primitive_type"
            | "sized_type_specifier"
            | "placeholder_type_specifier"
            | "decltype"
            | "enum_specifier"
    ) {
        return None;
    }
    Some(AllocationKind::Object)
}

/// The index expressions a subscript names.
///
/// The C grammar puts one index in the `index` field; the C++ grammar wraps
/// them in a `subscript_argument_list` under `indices`, which is why a walk
/// that only read named children saw one opaque node where the index is.
fn cpp_subscript_indices(access: Node<'_>) -> Vec<Node<'_>> {
    debug_assert_eq!(access.kind(), "subscript_expression");
    if let Some(indices) = access.child_by_field_name("indices") {
        return named_children(indices);
    }
    access.child_by_field_name("index").into_iter().collect()
}

fn cpp_expression_is_void_cast(source: &str, mut node: Node<'_>) -> bool {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = first_named_child(node) else {
            return false;
        };
        node = inner;
    }
    node.kind() == "cast_expression"
        && node
            .child_by_field_name("type")
            .is_some_and(|ty| ty.child_by_field_name("declarator").is_none())
        && node
            .child_by_field_name("type")
            .and_then(|ty| {
                ty.child_by_field_name("type")
                    .or_else(|| first_named_child(ty))
            })
            .is_some_and(|ty| {
                ty.kind() == "primitive_type" && nonempty_node_text(source, ty) == Some("void")
            })
}

fn cpp_expression_value_kind(source: &str, node: Node<'_>) -> SemanticValueKind {
    if node.kind() == "parenthesized_expression"
        && let Some(inner) = first_named_child(node)
    {
        return cpp_expression_value_kind(source, inner);
    }
    if node.kind() == "unary_expression"
        && let Some(operator) = node.child_by_field_name("operator")
        && let Some(argument) = node
            .child_by_field_name("argument")
            .or_else(|| first_named_child(node))
    {
        let inner = cpp_expression_value_kind(source, argument);
        return match (operator.kind(), inner) {
            ("-", SemanticValueKind::UnsignedInteger(value)) => i128::try_from(value)
                .ok()
                .and_then(i128::checked_neg)
                .map_or(
                    SemanticValueKind::Constant,
                    SemanticValueKind::SignedInteger,
                ),
            (
                "+",
                value @ (SemanticValueKind::UnsignedInteger(_)
                | SemanticValueKind::SignedInteger(_)),
            ) => value,
            _ => SemanticValueKind::Temporary,
        };
    }
    match node.kind() {
        "number_literal" => nonempty_node_text(source, node)
            .and_then(cpp_integer_literal_unsigned_value)
            .map_or(
                SemanticValueKind::Constant,
                SemanticValueKind::UnsignedInteger,
            ),
        "char_literal"
        | "string_literal"
        | "raw_string_literal"
        | "concatenated_string"
        | "null"
        | "nullptr" => SemanticValueKind::Constant,
        "true" => SemanticValueKind::Boolean(true),
        "false" => SemanticValueKind::Boolean(false),
        "lambda_expression" => SemanticValueKind::Callable,
        _ => SemanticValueKind::Temporary,
    }
}

fn cpp_direct_constructor_call(function: Node<'_>) -> bool {
    match function.kind() {
        "type_identifier" | "scoped_type_identifier" | "template_type" => true,
        "qualified_identifier" => function.child_by_field_name("name").is_some_and(|name| {
            matches!(
                name.kind(),
                "type_identifier" | "scoped_type_identifier" | "template_type"
            )
        }),
        _ => false,
    }
}

fn callable_name_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "function_definition" => node
            .child_by_field_name("declarator")
            .and_then(declarator_name_node),
        _ => None,
    }
}

fn function_execution_nodes(node: Node<'_>) -> Vec<Node<'_>> {
    let body = node.child_by_field_name("body");
    named_children(node)
        .into_iter()
        .filter(|child| {
            child.kind() == "field_initializer_list"
                || body.is_some_and(|body| child.id() == body.id())
        })
        .collect()
}

fn initializer_values(node: Node<'_>) -> Vec<Node<'_>> {
    match node.kind() {
        "init_declarator" => node.child_by_field_name("value").into_iter().collect(),
        "declaration" | "field_declaration" => {
            let mut values = node
                .child_by_field_name("default_value")
                .into_iter()
                .collect::<Vec<_>>();
            values.extend(node.child_by_field_name("value"));
            values.extend(
                named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() == "init_declarator")
                    .filter_map(|child| child.child_by_field_name("value")),
            );
            values
        }
        "field_initializer_list" => named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "field_initializer")
            .collect(),
        "field_initializer" => named_children(node)
            .into_iter()
            .filter(|child| {
                matches!(child.kind(), "argument_list" | "initializer_list")
                    || is_cpp_expression(child.kind())
            })
            .collect(),
        "init_statement" => named_children(node)
            .into_iter()
            .filter(|child| {
                is_statement_or_declaration(child.kind()) || is_cpp_expression(child.kind())
            })
            .collect(),
        _ => runtime_expression_children(node),
    }
}

fn declaration_runtime_expressions(node: Node<'_>) -> Vec<Node<'_>> {
    if !matches!(node.kind(), "declaration" | "field_declaration") {
        return initializer_values(node);
    }

    let mut expressions = declarator_bound_expressions(node);
    expressions.extend(initializer_values(node));
    expressions
}

fn declarator_bound_expressions(node: Node<'_>) -> Vec<Node<'_>> {
    let mut roots_cursor = node.walk();
    let roots = node
        .children_by_field_name("declarator", &mut roots_cursor)
        .collect::<Vec<_>>();
    let mut expressions = Vec::new();
    let mut stack = roots;
    while let Some(declarator) = stack.pop() {
        if declarator.kind() == "array_declarator"
            && let Some(size) = declarator.child_by_field_name("size")
        {
            expressions.push(size);
        }
        if let Some(inner) = declarator.child_by_field_name("declarator") {
            stack.push(inner);
        } else if matches!(
            declarator.kind(),
            "reference_declarator" | "parenthesized_declarator"
        ) && let Some(inner) = first_named_child(declarator)
        {
            stack.push(inner);
        }
    }
    expressions.sort_unstable_by_key(Node::start_byte);
    expressions
}

fn declaration_may_construct_object(node: Node<'_>) -> bool {
    if matches!(node.kind(), "field_initializer" | "field_initializer_list") {
        return true;
    }
    if !matches!(
        node.kind(),
        "declaration" | "field_declaration" | "parameter_declaration"
    ) {
        return false;
    }
    let type_node = node
        .child_by_field_name("type")
        .or_else(|| first_named_child(node));
    if type_node.is_some_and(cpp_type_is_fundamental) {
        return false;
    }

    let mut cursor = node.walk();
    let declarators = node
        .children_by_field_name("declarator", &mut cursor)
        .collect::<Vec<_>>();
    declarators.is_empty()
        || declarators.into_iter().any(|declarator| {
            let indirect = [
                "pointer_declarator",
                "reference_declarator",
                "abstract_pointer_declarator",
                "abstract_reference_declarator",
            ]
            .into_iter()
            .any(|kind| cpp_declarator_contains_kind(declarator, kind));
            !indirect
        })
}

fn condition_value_declaration(condition: Node<'_>) -> Option<Node<'_>> {
    let value = if condition.kind() == "condition_clause" {
        condition.child_by_field_name("value")?
    } else {
        condition
    };
    (value.kind() == "declaration").then_some(value)
}

fn syntax_has_automatic_object(
    source: &str,
    trivial: &TrivialTypeIndex,
    fundamental_auto: &HashSet<usize>,
    root: Node<'_>,
) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.id() != root.id()
            && matches!(node.kind(), "function_definition" | "lambda_expression")
        {
            continue;
        }
        if declaration_is_automatic_object(source, trivial, fundamental_auto, node) {
            return true;
        }
        stack.extend(named_children(node));
    }
    false
}

fn block_has_automatic_object(
    source: &str,
    trivial: &TrivialTypeIndex,
    fundamental_auto: &HashSet<usize>,
    block: Node<'_>,
) -> bool {
    let mut stack = named_children(block);
    while let Some(node) = stack.pop() {
        if declaration_is_automatic_object(source, trivial, fundamental_auto, node) {
            return true;
        }
        if matches!(
            node.kind(),
            "case_statement" | "labeled_statement" | "attributed_statement"
        ) || node.kind().starts_with("preproc_")
        {
            stack.extend(named_children(node));
        }
    }
    false
}

fn declaration_is_automatic_object(
    source: &str,
    trivial: &TrivialTypeIndex,
    fundamental_auto: &HashSet<usize>,
    declaration: Node<'_>,
) -> bool {
    !fundamental_auto.contains(&declaration.id())
        && matches!(declaration.kind(), "declaration" | "field_declaration")
        && declaration_may_construct_object(declaration)
        && !trivial.declaration_is_trivial(source, declaration)
        && !["static", "extern", "thread_local"]
            .into_iter()
            .any(|storage| has_storage_class(source, declaration, storage))
}

fn block_has_potential_vla(block: Node<'_>) -> bool {
    let mut stack = named_children(block);
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "declaration" | "field_declaration")
            && declarator_bound_expressions(node)
                .into_iter()
                .any(|bound| !matches!(bound.kind(), "number_literal" | "char_literal"))
        {
            return true;
        }
        if matches!(
            node.kind(),
            "case_statement" | "labeled_statement" | "attributed_statement"
        ) || node.kind().starts_with("preproc_")
        {
            stack.extend(named_children(node));
        }
    }
    false
}

fn switch_cases(body: Node<'_>) -> Vec<Node<'_>> {
    let mut cases = Vec::new();
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node != body
            && matches!(
                node.kind(),
                "switch_statement" | "function_definition" | "lambda_expression"
            )
        {
            continue;
        }
        if node != body && node.kind() == "case_statement" {
            cases.push(node);
        }
        stack.extend(named_children(node).into_iter().rev());
    }
    cases.sort_unstable_by_key(Node::start_byte);
    cases
}

fn case_runtime_children(node: Node<'_>) -> Vec<Node<'_>> {
    let value = node.child_by_field_name("value");
    named_children(node)
        .into_iter()
        .filter(|child| {
            value.is_none_or(|value| value.id() != child.id())
                && is_statement_or_declaration(child.kind())
        })
        .collect()
}

fn is_unevaluated_builtin_call(source: &str, node: Node<'_>) -> bool {
    node.kind() == "call_expression"
        && node
            .child_by_field_name("function")
            .filter(|function| function.kind() == "identifier")
            .and_then(|function| node_text(source, function))
            .is_some_and(|name| matches!(name, "noexcept" | "typeid"))
}

fn is_concurrent_spawn_call(source: &str, function: Node<'_>) -> bool {
    structured_call_target_name(source, function).is_some_and(|name| {
        matches!(
            name,
            "thread" | "jthread" | "async" | "pthread_create" | "thrd_create"
        )
    })
}

fn is_deferred_callback_call(source: &str, function: Node<'_>) -> bool {
    structured_call_target_name(source, function)
        .is_some_and(|name| matches!(name, "async" | "atexit" | "at_quick_exit"))
}

fn is_non_local_runtime_call(source: &str, function: Node<'_>) -> bool {
    structured_call_target_name(source, function)
        .is_some_and(|name| matches!(name, "setjmp" | "sigsetjmp" | "longjmp" | "siglongjmp"))
}

fn structured_call_target_name<'source>(
    source: &'source str,
    mut function: Node<'_>,
) -> Option<&'source str> {
    while function.kind() == "parenthesized_expression" {
        function = first_named_child(function)?;
    }
    declarator_name_node(function).and_then(|name| node_text(source, name))
}

fn declaration_constructs_thread(source: &str, declaration: Node<'_>) -> bool {
    declaration
        .child_by_field_name("type")
        .or_else(|| first_named_child(declaration))
        .and_then(declarator_name_node)
        .and_then(|name| node_text(source, name))
        .is_some_and(|name| matches!(name, "thread" | "jthread"))
}

fn lambda_capture_initializers(node: Node<'_>) -> Vec<Node<'_>> {
    node.child_by_field_name("captures")
        .map(named_children)
        .unwrap_or_default()
        .into_iter()
        .filter(|capture| capture.kind() == "lambda_capture_initializer")
        .filter_map(|capture| capture.child_by_field_name("right"))
        .collect()
}

fn call_operand_evaluations<'tree>(node: Node<'tree>, function: Node<'tree>) -> Vec<Node<'tree>> {
    let mut evaluations = Vec::new();
    if node.kind() == "new_expression" {
        if let Some(placement) = node.child_by_field_name("placement") {
            evaluations.extend(named_children(placement));
        }
    } else if let Some(receiver) = cpp_call_receiver(function) {
        evaluations.push(receiver);
    } else if call_target_requires_dispatch_gap(function) {
        evaluations.push(function);
    }
    evaluations.extend(call_arguments(node));
    evaluations
}

fn cpp_call_receiver(mut function: Node<'_>) -> Option<Node<'_>> {
    loop {
        match function.kind() {
            "field_expression" => return function.child_by_field_name("argument"),
            "parenthesized_expression" => function = first_named_child(function)?,
            _ => return None,
        }
    }
}

fn member_dispatch_is_explicitly_qualified(mut function: Node<'_>) -> bool {
    loop {
        match function.kind() {
            "field_expression" => {
                return function
                    .child_by_field_name("field")
                    .is_some_and(|field| field.kind() == "qualified_identifier");
            }
            "parenthesized_expression" => {
                let Some(inner) = first_named_child(function) else {
                    return false;
                };
                function = inner;
            }
            _ => return false,
        }
    }
}

fn is_structurally_unqualified_call_target(mut function: Node<'_>) -> bool {
    loop {
        match function.kind() {
            "identifier" | "field_identifier" | "operator_name" | "destructor_name"
            | "template_function" | "template_method" => return true,
            "parenthesized_expression" => {
                let Some(inner) = first_named_child(function) else {
                    return false;
                };
                function = inner;
            }
            // Qualified identifiers cover both `Base::method()` and
            // namespace-qualified free functions. Neither uses the implicit
            // object dispatch form at this exact syntax point.
            _ => return false,
        }
    }
}

fn call_target_requires_dispatch_gap(mut function: Node<'_>) -> bool {
    loop {
        match function.kind() {
            "identifier"
            | "field_identifier"
            | "namespace_identifier"
            | "type_identifier"
            | "qualified_identifier"
            | "dependent_name"
            | "template_function"
            | "template_method"
            | "operator_name"
            | "destructor_name"
            | "primitive_type"
            | "field_expression" => return false,
            "parenthesized_expression" => {
                let Some(child) = first_named_child(function) else {
                    return true;
                };
                function = child;
            }
            _ => return true,
        }
    }
}

fn expression_may_invoke_overload(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "binary_expression"
            | "unary_expression"
            | "update_expression"
            | "subscript_expression"
            | "field_expression"
            | "pointer_expression"
            | "cast_expression"
            | "fold_expression"
    )
}

fn runtime_expression_children(node: Node<'_>) -> Vec<Node<'_>> {
    match node.kind() {
        "binary_expression" | "assignment_expression" | "comma_expression" => ["left", "right"]
            .into_iter()
            .filter_map(|field| node.child_by_field_name(field))
            .collect(),
        "conditional_expression" => ["condition", "consequence", "alternative"]
            .into_iter()
            .filter_map(|field| node.child_by_field_name(field))
            .collect(),
        "field_expression" => node.child_by_field_name("argument").into_iter().collect(),
        "condition_clause" => ["initializer", "value"]
            .into_iter()
            .filter_map(|field| node.child_by_field_name(field))
            .collect(),
        "call_expression"
        | "new_expression"
        | "lambda_expression"
        | "sizeof_expression"
        | "alignof_expression"
        | "decltype"
        | "noexcept"
        | "offsetof_expression"
        | "requires_expression"
        | "generic_expression" => Vec::new(),
        _ => named_children(node)
            .into_iter()
            .filter(|child| !is_non_runtime_field(node, *child))
            .collect(),
    }
}

fn is_non_runtime_field(parent: Node<'_>, child: Node<'_>) -> bool {
    if is_type_syntax(child.kind()) || is_comment_kind(child.kind()) {
        return true;
    }
    for field in [
        "type",
        "declarator",
        "name",
        "field",
        "operator",
        "label",
        "constraint",
        "template_parameters",
        "parameters",
        "captures",
    ] {
        if parent
            .child_by_field_name(field)
            .is_some_and(|candidate| candidate.id() == child.id())
        {
            return true;
        }
    }
    matches!(
        child.kind(),
        "attribute_declaration"
            | "attribute_specifier"
            | "storage_class_specifier"
            | "type_qualifier"
            | "ms_declspec_modifier"
    )
}

fn first_runtime_named_child(node: Node<'_>) -> Option<Node<'_>> {
    named_children(node)
        .into_iter()
        .find(|child| !is_non_runtime_field(node, *child))
}

fn is_statement_or_declaration(kind: &str) -> bool {
    kind.ends_with("_statement")
        || matches!(
            kind,
            "compound_statement"
                | "translation_unit"
                | "declaration"
                | "field_declaration"
                | "field_initializer"
                | "field_initializer_list"
                | "init_statement"
                | "for_range_loop"
                | "try_statement"
                | "catch_clause"
                | "function_definition"
                | "template_declaration"
                | "namespace_definition"
                | "class_specifier"
                | "struct_specifier"
                | "union_specifier"
                | "enum_specifier"
                | "type_definition"
                | "alias_declaration"
                | "using_declaration"
                | "static_assert_declaration"
                | "attributed_statement"
        )
        || kind.starts_with("preproc_")
}

fn is_cpp_expression(kind: &str) -> bool {
    kind.ends_with("_expression")
        || matches!(
            kind,
            "identifier"
                | "field_identifier"
                | "qualified_identifier"
                | "dependent_name"
                | "template_function"
                | "template_method"
                | "operator_name"
                | "destructor_name"
                | "this"
                | "nullptr"
                | "true"
                | "false"
                | "number_literal"
                | "char_literal"
                | "string_literal"
                | "raw_string_literal"
                | "concatenated_string"
                | "user_defined_literal"
                | "initializer_list"
                | "argument_list"
                | "init_declarator"
                | "condition_clause"
                | "decltype"
                | "noexcept"
        )
}

fn is_runtime_leaf(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "field_identifier"
            | "qualified_identifier"
            | "dependent_name"
            | "template_function"
            | "template_method"
            | "operator_name"
            | "destructor_name"
            | "this"
            | "nullptr"
            | "null"
            | "true"
            | "false"
            | "number_literal"
            | "char_literal"
            | "string_literal"
            | "raw_string_literal"
            | "concatenated_string"
            | "user_defined_literal"
    )
}

fn is_type_syntax(kind: &str) -> bool {
    kind.ends_with("_type")
        || kind.ends_with("_specifier")
        || kind.ends_with("_declarator")
        || kind.ends_with("_parameter")
        || matches!(
            kind,
            "primitive_type"
                | "type_identifier"
                | "type_descriptor"
                | "sized_type_specifier"
                | "placeholder_type_specifier"
                | "decltype"
                | "auto"
                | "parameter_list"
                | "template_parameter_list"
                | "requires_clause"
                | "namespace_identifier"
                | "access_specifier"
        )
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::named_children_vec(node)
        .into_iter()
        .filter(|child| !is_comment_kind(child.kind()))
        .collect()
}

fn first_named_child(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching(node, |child| {
        !is_comment_kind(child.kind())
    })
}

use brokk_bifrost_core::analyzer::tree_walk::has_child_of_kind as has_direct_token;

fn required_field<'tree>(node: Node<'tree>, field: &str) -> Result<Node<'tree>, CppLoweringError> {
    brokk_bifrost_analysis::analyzer::semantic::lowering::required_field_or_else(
        node,
        field,
        missing_field,
    )
}

fn binary_operator(node: Node<'_>) -> Option<&'static str> {
    match node.child_by_field_name("operator")?.kind() {
        "&&" | "and" => Some("&&"),
        "||" | "or" => Some("||"),
        _ => None,
    }
}

fn assignment_operator(node: Node<'_>) -> Option<&str> {
    node.child_by_field_name("operator")
        .map(|operator| operator.kind())
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    use crate::analyzer::cpp::semantic::*;

    use brokk_bifrost_core::analyzer::model::LanguageDialect;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource;

    use brokk_bifrost_core::text_utils::compute_line_starts;

    /// Lower one C++ fixture and return the named procedure's parts.
    fn fixture_outcome(
        source: &str,
        inspect: impl FnOnce(&ProcedureEnumeration<'_>),
    ) -> SemanticOutcome<Vec<ProcedureSemanticsParts>> {
        fixture_outcome_with_extension(source, "cpp", inspect)
    }

    fn fixture_outcome_with_extension(
        source: &str,
        extension: &str,
        inspect: impl FnOnce(&ProcedureEnumeration<'_>),
    ) -> SemanticOutcome<Vec<ProcedureSemanticsParts>> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("C++ grammar is valid");
        let tree = parser.parse(source, None).expect("fixture parses");
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::<str>::from(source)),
            tree,
            compute_line_starts(source),
            LanguageDialect::Standard(Language::Cpp),
            PreparedSourceOrigin::Disk,
        );
        let root = tempfile::tempdir().expect("isolated C++ lowering project");
        let file = ProjectFile::new(root.path(), format!("fixture.{extension}"));
        std::fs::write(file.abs_path(), source).expect("write the C++ lowering input");
        let analyzer = CppAnalyzer::from_project(
            brokk_bifrost_core::analyzer::project::TestProject::new(root.path(), Language::Cpp),
        );
        let inventory = enumerate_procedures(
            &analyzer,
            &file,
            &prepared,
            &SemanticBudget::default(),
            &CancellationToken::default(),
        )
        .expect("C++ inventory succeeds");
        inspect(&inventory);
        CppSemanticLowerer::new(&analyzer)
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &CancellationToken::default(),
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .expect("C++ lowering succeeds")
    }

    fn lower_fixture(source: &str) -> Vec<ProcedureSemanticsParts> {
        let SemanticOutcome::Complete { value, .. } = fixture_outcome(source, |_| {}) else {
            panic!("C++ fixture lowering must complete");
        };
        value
    }

    fn lower_procedure_named(source: &str, procedure_name: &str) -> ProcedureSemanticsParts {
        lower_fixture(source)
            .into_iter()
            .find(|parts| {
                parts
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(procedure_name)
            })
            .unwrap_or_else(|| panic!("fixture declares procedure {procedure_name}"))
    }

    fn effects(parts: &ProcedureSemanticsParts) -> Vec<&SemanticEffect> {
        parts
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .map(|event| &event.effect)
            .collect()
    }

    #[test]
    #[hardwon(
        "#22007: two by-value declarators in one declaration shared one allocation identity and failed the taint run"
    )]
    fn declarator_allocations_have_distinct_sources_and_matching_events() {
        for (source, extension, expected) in [
            (
                r#"struct Box { int v; Box(int); }; int source();
void f() { Box a = source(), b = 1; Box c, d; Box e, *p; for (Box x, y; ; ) break; int arr[2] = {source()}, brr[2] = {1}; { Box a, b; } }"#,
                "cpp",
                vec!["a", "b", "c", "d", "e", "x", "y", "arr", "brr", "a", "b"],
            ),
            (
                "int source(); void f() { int a[2] = {source()}, b[2] = {1}; }",
                "c",
                vec!["a", "b"],
            ),
        ] {
            let SemanticOutcome::Complete { value, .. } =
                fixture_outcome_with_extension(source, extension, |_| {})
            else {
                panic!("fixture lowering must complete");
            };
            let procedure = value
                .iter()
                .find(|parts| {
                    parts
                        .locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("f")
                })
                .unwrap();
            if extension == "cpp" {
                for name in ["a", "b"] {
                    let allocation = procedure
                        .allocations
                        .iter()
                        .find(|allocation| {
                            let span = procedure.source_mappings[allocation.source.index()]
                                .locator
                                .anchor()
                                .span();
                            &source[span.start_byte() as usize..span.end_byte() as usize] == name
                        })
                        .unwrap();
                    assert!(procedure.gaps.iter().any(|gap| gap.capability == SemanticCapability::Assignments && gap.kind == SemanticGapKind::Unsupported && matches!(gap.subject, SemanticGapSubject::Value(id) if id == allocation.result)), "missing conversion gap for {name}: {:?}", procedure.gaps);
                }
            }
            assert_eq!(
                procedure.allocations.len(),
                expected.len(),
                "{:?}",
                procedure.allocations
            );
            let mut anchors = Vec::new();
            for allocation in &procedure.allocations {
                let locator = &procedure.source_mappings[allocation.source.index()].locator;
                let span = locator.anchor().span();
                let name = &source[span.start_byte() as usize..span.end_byte() as usize];
                anchors.push((span.start_byte(), name.to_owned()));
                assert_eq!(
                    allocation.kind,
                    if matches!(name, "arr" | "brr") || extension == "c" {
                        AllocationKind::Array
                    } else {
                        AllocationKind::Object
                    }
                );
                let point = &procedure.points[allocation.point.index()];
                let events: Vec<_> = point.events.iter().filter(|event| matches!(event.effect, SemanticEffect::Allocation { allocation: id } if id == allocation.id)).collect();
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].source, allocation.source);
                assert_eq!(events[0].evidence, allocation.evidence);
            }
            anchors.sort();
            assert_eq!(
                anchors
                    .iter()
                    .map(|(_, name)| name.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
            assert!(anchors.windows(2).all(|pair| pair[0].0 != pair[1].0));
        }
    }

    #[test]
    #[hardwon("#18959: pointer-to-scalar casts made a local self-initializer inconclusive")]
    fn scalar_pointer_cast_proof_preserves_gaps_for_unproven_casts() {
        const SOURCE: &str = r#"
struct Object {};
enum E { A };
enum class Scoped { A };
struct Proxy {};
Proxy operator&(E&);
Proxy operator&(Scoped&);
using Scalar = __int32;
void f(int *p, Object class_obj, E param) {
    E e;
    Scoped scoped;
    Scalar scalar = 0;
    int z = (int)&z;
    long a = (long)(&z);
    unsigned long b = (unsigned long)p;
    (void)&z;
    (int)&class_obj;
    (int)&e;
    (long)&param;
    (int)&scoped;
    (int)&scalar;
    (void *)p;
    (int *)p;
}
"#;
        let procedure = lower_procedure_named(SOURCE, "f");
        let text = |id: ValueId| {
            let span = procedure.source_mappings[procedure.values[id.index()].source.index()]
                .locator
                .anchor()
                .span();
            &SOURCE[span.start_byte() as usize..span.end_byte() as usize]
        };
        for (expr, proven) in [
            ("(int)&z", true),
            ("(long)(&z)", true),
            ("(unsigned long)p", true),
            ("(void)&z", false),
            ("(int)&class_obj", false),
            ("(int)&e", false),
            ("(long)&param", false),
            ("(int)&scoped", false),
            ("(int)&scalar", true),
            ("(void *)p", false),
            ("(int *)p", false),
        ] {
            let has_gap = procedure.gaps.iter().any(|gap| {
                matches!(gap.subject, SemanticGapSubject::Value(id) if text(id) == expr)
                    && gap.capability == SemanticCapability::Values
            });
            let has_flow = effects(&procedure).iter().any(|effect|
                matches!(effect, SemanticEffect::ValueFlow { kind: ValueFlowKind::LanguageDefined, target, .. } if text(*target) == expr));
            assert_eq!(has_gap, !proven, "{expr}: {:?}", procedure.gaps);
            assert_eq!(has_flow, proven, "{expr}");
            assert!(!effects(&procedure).iter().any(|effect|
                matches!(effect, SemanticEffect::Assignment { target, .. } if text(*target) == expr)));
        }
    }

    #[test]
    #[hardwon("#18959: consumed C and C++ temporaries lacked definitions")]
    fn expression_results_cover_consumers_and_preserve_uncertainty() {
        const C: &str = r#"
enum E { ENUM_VALUE = 3, SIZE = 2 };
int target(int x) { return x; }
int fallback(void); int side(void);
extern int (*callback)(int);
int yes(void) { return 1 ?: fallback(); }
int no(void) { return (0 && side()) ?: fallback(); }
int clean(void) { int a[SIZE]; return sizeof(a); }
int from_type(int n) { return sizeof(int[n]); }
int from_star(int a[*]) { return sizeof a; }
int from_typedef(int n) { typedef int Row[n]; return sizeof(Row); }
int from_pointer(int n, int (*p)[n]) { return sizeof *p; }
int from_local(int n) { int (*p)[n] = 0; return sizeof *p; }
void *pointer(int flag, void *p, void *q) { return flag ? p : q; }
void *cast_arm(int flag, void *p, void *q) { return flag ? (void *)p : q; }
int f(int a, int b, int *p) { int (*fn)(int) = target; int (*cb)(int) = callback; int logical = (a && b) || a; return logical ? (a,b) : ENUM_VALUE + target(a) + *p; }
"#;
        let SemanticOutcome::Complete {
            value: procedures, ..
        } = fixture_outcome_with_extension(C, "c", |_| {})
        else {
            panic!("C lowering incomplete")
        };
        let named = |name: &str| {
            procedures
                .iter()
                .find(|p| {
                    p.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap()
        };
        for name in [
            "from_type",
            "from_star",
            "from_typedef",
            "from_pointer",
            "from_local",
        ] {
            let procedure = named(name);
            assert!(
                procedure
                    .gaps
                    .iter()
                    .any(|g| matches!(g.subject, SemanticGapSubject::Value(_))
                        && g.capability == SemanticCapability::Values
                        && g.detail.as_ref()
                            == "procedure contains a variably modified declarator"),
                "{name}: {:?}",
                procedure.gaps
            );
        }
        assert!(named("clean").values.iter().any(|v| matches!(&v.kind, SemanticValueKind::LanguageDefined(name) if name.as_ref() == "cpp.sizeof_result")));
        for (name, expected) in [("yes", false), ("no", true)] {
            let procedure = named(name);
            let call = procedure
                .call_sites
                .iter()
                .find(|call| {
                    let span = procedure.source_mappings
                        [procedure.points[call.point.index()].source.index()]
                    .locator
                    .anchor()
                    .span();
                    C[span.start_byte() as usize..span.end_byte() as usize].contains("fallback")
                })
                .expect("fallback is lowered");
            let entry = procedure
                .points
                .iter()
                .find(|p| {
                    p.events
                        .iter()
                        .any(|event| matches!(event.effect, SemanticEffect::Entry))
                })
                .unwrap()
                .id;
            let mut seen = HashSet::default();
            let mut pending = vec![entry];
            while let Some(point) = pending.pop() {
                if seen.insert(point) {
                    pending.extend(
                        procedure
                            .control_edges
                            .iter()
                            .filter(|edge| edge.source_point == point)
                            .map(|edge| edge.target_point),
                    );
                }
            }
            assert_eq!(
                seen.contains(&call.point),
                expected,
                "{name}: fallback reachability"
            );
            let text = |id: ValueId| {
                let span = procedure.source_mappings[procedure.values[id.index()].source.index()]
                    .locator
                    .anchor()
                    .span();
                &C[span.start_byte() as usize..span.end_byte() as usize]
            };
            let expr = if name == "yes" {
                "1 ?: fallback()"
            } else {
                "(0 && side()) ?: fallback()"
            };
            assert!(procedure.gaps.iter().any(
                |gap| matches!(gap.subject, SemanticGapSubject::Value(id) if text(id) == expr)
                    && gap.capability == SemanticCapability::Values
            ));
            assert!(!effects(procedure).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { target, .. } if text(*target) == expr)));
            if name == "no" {
                let side = procedure
                    .call_sites
                    .iter()
                    .find(|call| {
                        let span = procedure.source_mappings
                            [procedure.points[call.point.index()].source.index()]
                        .locator
                        .anchor()
                        .span();
                        C[span.start_byte() as usize..span.end_byte() as usize].contains("side")
                    })
                    .expect("side is lowered");
                assert!(!seen.contains(&side.point));
            }
        }
        let pointer = named("pointer");
        let pointer_text = |id: ValueId| {
            let value = &pointer.values[id.index()];
            let span = pointer.source_mappings[value.source.index()]
                .locator
                .anchor()
                .span();
            &C[span.start_byte() as usize..span.end_byte() as usize]
        };
        for arm in ["p", "q"] {
            assert!(effects(pointer).iter().any(|effect| matches!(effect, SemanticEffect::Assignment { target, value } if pointer_text(*value) == arm && pointer_text(*target) == "flag ? p : q")));
        }
        let cast = named("cast_arm");
        let cast_text = |id: ValueId| {
            let span = cast.source_mappings[cast.values[id.index()].source.index()]
                .locator
                .anchor()
                .span();
            &C[span.start_byte() as usize..span.end_byte() as usize]
        };
        assert!(effects(cast).iter().any(|effect| matches!(effect, SemanticEffect::Assignment { target, value } if cast_text(*target) == "flag ? (void *)p : q" && cast_text(*value) == "(void *)p")));
        assert!(effects(cast).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { target, .. } if cast_text(*target) == "p")));
        assert!(!effects(cast).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { target, .. } | SemanticEffect::Assignment { target, .. } if cast_text(*target) == "(void *)p")));
        let f = named("f");
        let text = |id: ValueId| {
            let value = &f.values[id.index()];
            let span = f.source_mappings[value.source.index()]
                .locator
                .anchor()
                .span();
            &C[span.start_byte() as usize..span.end_byte() as usize]
        };
        assert!(f.values.iter().any(|v| matches!(&v.kind, SemanticValueKind::LanguageDefined(name) if name.as_ref() == "cpp.logical_result")));
        assert!(effects(f).iter().any(|effect| matches!(effect, SemanticEffect::CallableReference { result, .. } if text(*result) == "target")));
        assert!(f.values.iter().any(|v| text(v.id) == "callback"));
        assert!(!effects(f).iter().any(|effect| matches!(effect, SemanticEffect::CallableReference { result, .. } if text(*result) == "callback")));
        assert!(effects(f).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { source, target, .. } if text(*target) == "ENUM_VALUE" && matches!(f.values[source.index()].kind, SemanticValueKind::Constant))));
        assert!(!effects(f).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { source, target, .. } if text(*source) == "p" && text(*target) == "*p")));
        assert!(
            f.strict_temporary_census()
                .iter()
                .all(|read| text(read.value) == "*p")
        );

        const CPP: &str = "enum E { VALUE }; int target(int); struct X { int x; operator int(); }; int f(bool b, X obj) { auto p = target; return (b ? obj : 0) + VALUE; } int builtins() { return noexcept(1) + alignof(int) + requires { 1; }; } int gnu() { return 1 ?: target(0); }";
        let builtins = lower_procedure_named(CPP, "builtins");
        assert!(builtins.values.iter().filter(|v| matches!(&v.kind, SemanticValueKind::LanguageDefined(name) if name.as_ref() == "cpp.sizeof_result")).count() >= 3);
        let gnu = lower_procedure_named(CPP, "gnu");
        assert!(
            gnu.gaps
                .iter()
                .any(|gap| matches!(gap.subject, SemanticGapSubject::Value(_))
                    && gap.detail.as_ref()
                        == "GNU omitted-middle conditional result is not modeled")
        );
        assert!(gnu.guard_facts.iter().any(|guard| matches!(
            guard.predicate,
            GuardPredicate::ConstantBoolean { value: true }
        ) && guard.true_arm.is_some()
            && guard.false_arm.is_none()));
        let cpp = lower_procedure_named(CPP, "f");
        let text = |id: ValueId| {
            let value = &cpp.values[id.index()];
            let span = cpp.source_mappings[value.source.index()]
                .locator
                .anchor()
                .span();
            &CPP[span.start_byte() as usize..span.end_byte() as usize]
        };
        assert!(cpp.values.iter().any(|v| text(v.id) == "VALUE"));
        assert!(
            cpp.values
                .iter()
                .filter(|v| text(v.id) == "VALUE")
                .all(|v| !v.kind.is_constant())
        );
        assert!(cpp.values.iter().any(|v| text(v.id) == "target"));
        assert!(!effects(&cpp).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { source, target, .. } if text(*target) == "VALUE" && matches!(cpp.values[source.index()].kind, SemanticValueKind::Constant))));
        assert!(!effects(&cpp).iter().any(|effect| matches!(effect, SemanticEffect::CallableReference { result, .. } if text(*result) == "target")));
        assert!(cpp.gaps.iter().any(
            |g| matches!(g.subject, SemanticGapSubject::Value(id) if text(id) == "b ? obj : 0")
        ));
        assert!(!effects(&cpp).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { target, .. } if text(*target) == "b ? obj : 0")));
    }

    #[test]
    #[hardwon("#18959: selected pointer values retain object identity")]
    fn c_selected_pointer_results_preserve_identity() {
        const C: &str = "struct S { int field; }; void step(void); void conditional(int flag, int v) { struct S a, b; struct S *p = flag ? &a : &b; p->field = v; } void comma(int v) { struct S a; struct S *p = (step(), &a); p->field = v; }";
        let SemanticOutcome::Complete {
            value: procedures, ..
        } = fixture_outcome_with_extension(C, "c", |_| {})
        else {
            panic!("C lowering incomplete")
        };
        for (name, result, arms) in [
            ("conditional", "flag ? &a : &b", &["&a", "&b"][..]),
            ("comma", "step(), &a", &["&a"][..]),
        ] {
            let p = procedures
                .iter()
                .find(|p| {
                    p.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .unwrap();
            let text = |id: ValueId| {
                let span = p.source_mappings[p.values[id.index()].source.index()]
                    .locator
                    .anchor()
                    .span();
                &C[span.start_byte() as usize..span.end_byte() as usize]
            };
            for arm in arms {
                assert!(effects(p).iter().any(|effect| matches!(effect, SemanticEffect::Assignment { target, value } if text(*target) == result && text(*value) == *arm)), "{name}: {arm}");
            }
        }
    }

    #[test]
    #[hardwon("#18959: C calls and unbound update results must retain their semantics")]
    fn c_calls_and_updates_preserve_binding_boundaries() {
        const C: &str = "int noexcept(int); struct S { int count; }; int call(int x) { return noexcept(x); } int field(struct S *s) { return ++s->count; } int local(int i) { return ++i; }";
        let SemanticOutcome::Complete {
            value: procedures, ..
        } = fixture_outcome_with_extension(C, "c", |_| {})
        else {
            panic!("C lowering incomplete")
        };
        let named = |name: &str| {
            procedures
                .iter()
                .find(|p| {
                    p.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .unwrap()
        };
        let call = named("call");
        let text = |p: &ProcedureSemanticsParts, id: ValueId| {
            let span = p.source_mappings[p.values[id.index()].source.index()]
                .locator
                .anchor()
                .span();
            &C[span.start_byte() as usize..span.end_byte() as usize]
        };
        assert_eq!(call.call_sites.len(), 1);
        assert!(effects(call).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { kind: ValueFlowKind::Return, source, .. } if text(call, *source) == "noexcept(x)")));
        assert!(!call.values.iter().any(|v| matches!(&v.kind, SemanticValueKind::LanguageDefined(name) if name.as_ref() == "cpp.sizeof_result")));
        let field = named("field");
        assert!(
            field
                .values
                .iter()
                .any(|v| text(field, v.id) == "++s->count")
        );
        assert!(!effects(field).iter().any(|effect| matches!(effect, SemanticEffect::ValueFlow { target, .. } | SemanticEffect::Assignment { target, .. } if text(field, *target) == "++s->count")));
        let local = named("local");
        assert!(effects(local).iter().any(|effect| matches!(effect, SemanticEffect::Assignment { target, .. } if text(local, *target) == "++i")));
    }

    #[test]
    #[hardwon("#18959: block declarations must not invent file-scope values")]
    fn file_names_fail_closed() {
        const C: &str = r#"
int n; enum { E = 1, F = 2 }; struct S { int a[2]; };
int loop_shadow(void) { for (enum { n = 2 } i = 0; i < n; ++i) {} return n; }
int extern_shadow(void) { extern int E; return E; }
int enum_shadow(void) { enum { F = 3 }; return F; }
"#;
        let SemanticOutcome::Complete {
            value: procedures, ..
        } = fixture_outcome_with_extension(C, "c", |_| {})
        else {
            panic!("C lowering incomplete")
        };
        for name in ["loop_shadow", "extern_shadow", "enum_shadow"] {
            let p = procedures
                .iter()
                .find(|p| {
                    p.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .unwrap();
            let text = |id: ValueId| {
                let span = p.source_mappings[p.values[id.index()].source.index()]
                    .locator
                    .anchor()
                    .span();
                &C[span.start_byte() as usize..span.end_byte() as usize]
            };
            let identifier = match name {
                "loop_shadow" => "n",
                "extern_shadow" => "E",
                _ => "F",
            };
            assert!(p.values.iter().any(|v| text(v.id) == identifier));
            let constant_origins = effects(p)
                .iter()
                .filter_map(|effect| {
                    let SemanticEffect::ValueFlow { source, target, .. } = effect else {
                        return None;
                    };
                    let value = &p.values[source.index()];
                    (text(*target) == identifier
                        && matches!(value.kind, SemanticValueKind::Constant))
                    .then(|| {
                        p.source_mappings[value.source.index()]
                            .locator
                            .anchor()
                            .span()
                            .start_byte() as usize
                    })
                })
                .collect::<Vec<_>>();
            let expected = match name {
                "loop_shadow" => vec![C.find("n = 2").unwrap()],
                "enum_shadow" => vec![C.find("F = 3").unwrap()],
                _ => vec![],
            };
            assert_eq!(constant_origins, expected, "{name}");
        }
    }

    #[test]
    #[hardwon("#18801: C++ pack expansions have unknown positional width")]
    fn pack_expansion_call_arguments_are_spread() {
        let parts = lower_procedure_named(
            r#"
            template<class... Args> void run(Args... args) {
                f(); f(args...); f(1, args..., 2); f(args..., args...);
                f(g(args)...); f(std::forward<Args>(args)...);
                object.method(args...); f<int>(args...);
                new Thing(args...);
            }
        "#,
            "run",
        );
        let spreads = parts
            .call_sites
            .iter()
            .flat_map(|call| &call.arguments)
            .filter(|argument| {
                argument.expansion == CallArgumentExpansion::Spread(ArgumentDomain::Positional)
            })
            .count();
        assert_eq!(spreads, 9, "{:?}", parts.call_sites);
        let nested_results = parts
            .call_sites
            .iter()
            .flat_map(|call| &call.arguments)
            .filter(|argument| {
                argument.expansion == CallArgumentExpansion::Spread(ArgumentDomain::Positional)
            })
            .filter(|argument| {
                parts
                    .call_sites
                    .iter()
                    .any(|inner| inner.result == Some(argument.value))
            })
            .count();
        assert_eq!(
            nested_results, 2,
            "nested call results must be the spread values"
        );
        assert!(parts.call_sites.iter().any(|call| {
            call.arguments.iter().map(|arg| &arg.expansion).eq([
                &CallArgumentExpansion::Direct(ArgumentDomain::Positional),
                &CallArgumentExpansion::Spread(ArgumentDomain::Positional),
                &CallArgumentExpansion::Direct(ArgumentDomain::Positional),
            ])
        }));
    }

    #[test]
    #[hardwon("#16732: C++ initializer statement kinds follow their grammar children")]
    fn initializer_statement_kinds_follow_their_syntax() {
        let source = r#"
            struct C {
                int a, b;
                C() : a(1), b(2) {}
            };
            void f(int x) {
                if (int value = 1; value) {}
                if (/* leading comment */ x /* operand comment */ ++; x) {}
                if (using T = int; true) {}
                if (typedef int T; true) {}
            }
        "#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("C++ grammar is valid");
        let tree = parser.parse(source, None).expect("fixture parses");
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let descendants = brokk_bifrost_analysis::analyzer::tree_walk::descendants_of_kind;
        let initializers = descendants(tree.root_node(), "init_statement");
        assert_eq!(initializers.len(), 4);
        let kinds: Vec<_> = initializers
            .iter()
            .map(|node| {
                (
                    first_named_child(*node).expect("initializer child").kind(),
                    cpp_statement_kind(*node),
                )
            })
            .collect();
        assert!(kinds.contains(&("declaration", Some("local_declaration"))));
        assert!(kinds.contains(&("expression_statement", Some("expression"))));
        assert!(kinds.contains(&("alias_declaration", Some("declaration"))));
        assert!(kinds.contains(&("type_definition", Some("declaration"))));

        let lists = descendants(tree.root_node(), "field_initializer_list");
        let members = descendants(tree.root_node(), "field_initializer");
        assert_eq!(lists.len(), 1);
        assert_eq!(members.len(), 2);
        assert_eq!(cpp_statement_kind(lists[0]), None);
        assert!(
            members
                .iter()
                .all(|node| cpp_statement_kind(*node) == Some("expression"))
        );
    }

    #[test]
    fn function_pointer_initializer_has_the_required_structural_shape() {
        const SOURCE: &str =
            "void target() {}\nvoid caller() { void (*callback)() = &target; callback(); }\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("C++ grammar is valid");
        let tree = parser.parse(SOURCE, None).expect("fixture parses");
        let assignment = brokk_bifrost_analysis::analyzer::tree_walk::descendants_of_kind(
            tree.root_node(),
            "assignment_expression",
        )
        .into_iter()
        .find(|node| cpp_function_pointer_assignment_declaration(*node).is_some())
        .unwrap_or_else(|| {
            panic!(
                "fixture has structured function-pointer declaration: {}",
                tree.root_node().to_sexp()
            )
        });
        let declaration = cpp_function_pointer_assignment_declaration(assignment)
            .expect("the same assignment remains a declaration");
        assert_eq!(node_text(SOURCE, declaration.name), Some("callback"));
        assert_eq!(node_text(SOURCE, declaration.target), Some("target"));
    }

    /// A by-value scalar relay is a value transfer, not a decline (#2666, #2665).
    #[test]
    #[hardwon("#2666: by-value scalar returns and local initializers lost value flow")]
    fn by_value_scalar_return_and_local_publish_value_flow_without_a_gap() {
        const SOURCE: &str = r#"
int produce();

int relay(int value) {
    return value;
}

void run() {
    int result = relay(produce());
}
"#;

        let relay = lower_procedure_named(SOURCE, "relay");
        assert!(
            effects(&relay).iter().any(|effect| matches!(
                effect,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Return,
                    ..
                }
            )),
            "a by-value fundamental return transfers its operand into the returned value: {:#?}",
            relay.points
        );
        assert!(
            relay.gaps.is_empty(),
            "a fundamental-typed relay declines nothing: {:#?}",
            relay.gaps
        );

        let run = lower_procedure_named(SOURCE, "run");
        let run_effects = effects(&run);
        let assigned = run_effects
            .iter()
            .find_map(|effect| match effect {
                SemanticEffect::Assignment { target, value } => Some((*target, *value)),
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!("the declared local is written by its initializer: {run_effects:#?}")
            });
        assert!(
            run_effects.iter().any(|effect| matches!(
                effect,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source,
                    target,
                } if (*target, *source) == assigned
            )),
            "the initializer's value also flows into the local: {run_effects:#?}"
        );
        assert!(
            !run.gaps.iter().any(|gap| matches!(
                gap.capability,
                SemanticCapability::Values | SemanticCapability::Assignments
            )),
            "a fundamental-typed local initialized from a call declines no value or assignment; \
             only the call target itself stays open to refinement: {:#?}",
            run.gaps
        );
    }

    /// A class-typed by-value initialization may construct, convert, copy or
    /// move a distinct object, so it stays declined -- but the decline is this
    /// adapter's decision (`Unsupported`), it names the declared object rather
    /// than the statement, and it leaves the proven siblings alone (#2666).
    #[test]
    #[hardwon("#2666: a class initializer decline hid valid sibling value flow")]
    fn class_typed_by_value_initializer_declines_only_its_own_object() {
        const SOURCE: &str = r#"
struct Holder {
    int value;
};

Holder produce() {
    Holder made;
    return made;
}

void run() {
    Holder held = produce();
    int plain = 1;
}
"#;

        let run = lower_procedure_named(SOURCE, "run");
        let declines: Vec<&SemanticGap> = run
            .gaps
            .iter()
            .filter(|gap| gap.capability == SemanticCapability::Assignments)
            .collect();
        assert_eq!(
            declines.len(),
            1,
            "only the class-typed initializer declines: {:#?}",
            run.gaps
        );
        let decline = declines[0];
        assert_eq!(
            decline.kind,
            SemanticGapKind::Unsupported,
            "the conversion gate is a standing decision, not missing information: {decline:#?}"
        );
        assert!(
            matches!(decline.subject, SemanticGapSubject::Value(_)),
            "the decline names the declared object, not the whole point: {decline:#?}"
        );
        let run_effects = effects(&run);
        assert!(
            run_effects.iter().any(|effect| matches!(
                effect,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    ..
                }
            )),
            "the fundamental-typed sibling local is still written: {run_effects:#?}"
        );
    }

    /// An automatic object of a class that has no base, declares nothing but
    /// data members of trivial type, and default-initializes none of them
    /// runs no constructor and needs no destructor. Declining its cleanup or
    /// its lifetime calls would claim code exists where none does (#2666).
    #[test]
    #[hardwon("#2666: trivial C++ objects were incorrectly treated as RAII gaps")]
    fn a_trivially_destructible_automatic_object_opens_no_lifetime_decline() {
        const SOURCE: &str = r#"
struct Trivial {
    int value;
};

void run() {
    Trivial local;
    local.value = 1;
}
"#;

        let run = lower_procedure_named(SOURCE, "run");
        assert!(
            !run.gaps.iter().any(|gap| matches!(
                gap.capability,
                SemanticCapability::ResourceManagement | SemanticCapability::CleanupControlFlow
            )),
            "a trivially destructible automatic object opens no RAII boundary: {:#?}",
            run.gaps
        );
    }

    #[test]
    #[hardwon(
        "#18663: recovered macro classes became phantom procedures with duplicate access labels"
    )]
    fn recovered_class_inventory_is_unknown() {
        for source in [
            "class EXPORT_MACRO Foo { public: int a; private: int b; public: int d; void m() { return; } protected: int c; };",
            "class EXPORT_MACRO Foo { private: int a; private: int b; void m() { return; } };",
        ] {
            assert_recovered_inventory_unknown(source, false);
        }
    }

    #[test]
    #[hardwon("#18663: recovered namespace wrapper became a phantom procedure")]
    fn recovered_namespace_inventory_is_unknown() {
        assert_recovered_inventory_unknown(
            "FMT_BEGIN_NAMESPACE\nnamespace detail { int f() { return 1; } }\nFMT_END_NAMESPACE\n",
            false,
        );
    }

    #[test]
    #[hardwon("#18663: fragmented partial-specialization wrapper became a phantom procedure")]
    fn recovered_fragmented_specialization_inventory_is_unknown() {
        assert_recovered_inventory_unknown(
            r#"namespace base {
template <typename T> class GSL_POINTER complete<T*> {
 public:
  constexpr int member() const { return 1; }
};
constexpr int after_complete() { return 9; }
}"#,
            true,
        );
    }

    fn assert_recovered_inventory_unknown(source: &str, fragmented: bool) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let mut found = false;
        while let Some(node) = pending.pop() {
            if node.kind() == "function_definition"
                && is_recovered_declaration_scope_container(node, source)
                && (!fragmented || brokk_bifrost_cpp::declarations::is_recovered_fragmented_partial_specialization_container(node, source))
            { found = true; }
            pending.extend(named_children(node));
        }
        assert!(
            found,
            "fixture must contain the recovered wrapper: {source}"
        );
        assert!(matches!(
            fixture_outcome(source, |inventory| assert!(matches!(
                inventory,
                ProcedureInventoryOutcome::Unknown { .. }
            ))),
            SemanticOutcome::Unknown { .. }
        ));
    }

    #[test]
    #[hardwon("#18663: real functions returning elaborated classes must remain callable")]
    fn elaborated_return_type_remains_function() {
        let parts = lower_fixture("class Foo f() { return {}; }");
        assert_eq!(parts.len(), 1, "{parts:#?}");
        assert_eq!(parts[0].kind, ProcedureKind::Function);
    }

    #[test]
    fn local_class_access_specifiers_are_not_lowered_as_goto_labels() {
        const SOURCE: &str = r#"
void run() {
    class Local {
    public:
        int value;
    private:
        int hidden;
    protected:
        int guarded;
    public:
        int second;
    };
    int result = 1;
    result = result;
}
"#;

        let run = lower_procedure_named(SOURCE, "run");
        assert!(
            !run.points.is_empty(),
            "access specifiers must not prevent the local class procedure from lowering"
        );
    }
}
