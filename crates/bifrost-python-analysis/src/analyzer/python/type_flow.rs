//! Python class-set adapter: the per-language seeds and member lookup the
//! type-flow engine cannot derive from the language-neutral semantic IR.
//!
//! Every answer comes from structured sources: the semantic IR's exact source
//! mappings, the analyzer's prepared tree-sitter syntax, bounded direct-site type lookup
//! for callee and annotation resolution, the declaration index for class
//! members, and the active semantic-model overlay for external classes. No
//! source text is parsed or scanned here; reading a node's text at an
//! AST-provided span is structured access.

use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelNamespace;

use std::sync::{Arc, Mutex};

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_python::bindings::{
    PythonClassReferenceScope, PythonDirectScopeBindingKind, PythonLexicalNameResolution,
    python_comprehension_binds_name_at, python_comprehension_binds_name_at_bounded,
    python_direct_scope_bindings_bounded, python_module_or_class_scope_binds_name_bounded,
    python_type_parameter_binds_name_at_bounded, python_unambiguous_module_binding_bounded,
    python_unambiguous_module_class_binding_bounded,
};
use brokk_bifrost_python::declarations::{
    python_base_origin_node, python_first_parameter_name, python_function_has_property_decorator,
};
use brokk_bifrost_python::diagnostics::is_python_builtin_or_constant;
use brokk_bifrost_python::source_facts::python_module_binding_unmutated_at_bounded;
use brokk_bifrost_python::structural::python_unwrap_parenthesized;
use brokk_bifrost_python::syntax::{
    python_binding_operation, python_deferred_annotation_tree, python_plain_string_literal,
    python_static_attribute_pair, python_static_attribute_path,
};
use tree_sitter::Node;

use crate::analyzer::python::PythonAnalyzer;
use crate::analyzer::python::hierarchy::WalkRead;
use crate::analyzer::python::native_request::definition_lookup::{
    PythonReceiverRequest, definition_at_range_with_request, value_definition_at_range_with_request,
};
use crate::analyzer::python::{NativeImportedSymbol, python_native_imported_symbol};

use crate::analyzer::usages::get_definition::python::PythonDefinitionBatchOperation;
use crate::analyzer::usages::get_definition::python::python_class_candidate_for_name;
use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
use brokk_bifrost_analysis::analyzer::usages::get_definition::{
    DefinitionLookupOutcome, DefinitionLookupStatus,
};

use crate::analyzer::python::lexical_scope::python_lexical_scope_inventory_bounded;

use brokk_bifrost_analysis::analyzer::lexical_definitions::FormalVariadicKind;

use brokk_bifrost_analysis::analyzer::lexical_definitions::PythonMethodBinding;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner;

use brokk_bifrost_semantic::analyzer::semantic::cfg_algorithms::CfgAlgorithmBudget;

use brokk_bifrost_semantic::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest;

use brokk_bifrost_semantic::analyzer::semantic::cfg_algorithms::GenKillFacts;

use brokk_bifrost_semantic::analyzer::semantic::cfg_algorithms::reaching_definitions;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::CallGuardOutcome;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassBodyMemberBinding;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassHierarchy;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassIdentity;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassSeed;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::DynamicFieldNameSet;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::DynamicFieldWrite;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ExternalClassCache;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ExternalMemberDeclaration;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::MemberAccessKind;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::MemberAccessQuery;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::MemberDeclaration;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::MemberLookup;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::MemberLookupHit;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::MemberReceiverQuery;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::NarrowingVerdict;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::NormalReturnTypeConstraint;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::SourceSite;

use brokk_bifrost_analysis::analyzer::semantic::type_flow::TypeFlowAdapter;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::UnknownReason;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::analyzer_range_for_span;

use brokk_bifrost_analysis::analyzer::semantic::type_flow::class_seed_from_lookup_types;

use brokk_bifrost_analysis::analyzer::semantic::type_flow::external_class_identity;

use brokk_bifrost_analysis::analyzer::semantic::type_flow::external_member_lookup;

use brokk_bifrost_analysis::analyzer::semantic::type_flow::file_for_locator;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::source_span_for_node;

use brokk_bifrost_analysis::analyzer::semantic::AdapterSemanticsVersion;

use brokk_bifrost_analysis::analyzer::semantic::AllocationSite;

use brokk_bifrost_analysis::analyzer::semantic::BindingOriginIndex;

use brokk_bifrost_analysis::analyzer::semantic::CallSiteId;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::semantic::CandidateCoverage;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ConstructorResultEvidence;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ConstructorResultOrigin;

use brokk_bifrost_analysis::analyzer::semantic::GuardFact;

use brokk_bifrost_analysis::analyzer::semantic::GuardPredicate;

use brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity;

use brokk_bifrost_analysis::analyzer::semantic::MemoryLocation;

use brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind;

use brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle;

use brokk_bifrost_semantic::analyzer::semantic::ir::ProcedureKind;

use brokk_bifrost_analysis::analyzer::semantic::ProgramPointId;

use brokk_bifrost_analysis::analyzer::semantic::SemanticCallSite;

use brokk_bifrost_analysis::analyzer::semantic::SemanticEffect;

use brokk_bifrost_analysis::analyzer::semantic::SemanticValue;

use brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind;

use brokk_bifrost_analysis::analyzer::semantic::SourceMappingKind;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::SourceSiteKind;

use brokk_bifrost_analysis::analyzer::semantic::SourceSpan;

use brokk_bifrost_analysis::analyzer::semantic::ValueFlowKind;

use brokk_bifrost_analysis::analyzer::semantic::ValueId;

use brokk_bifrost_analysis::analyzer::semantic_model::ProcedureSummaryMemberKey;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMatchDisposition;

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

use brokk_bifrost_core::analyzer::usages::model::ImportKind;

use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

use crate::analyzer::usages::get_definition::python::PythonDefinitionProvider;

use crate::analyzer::usages::get_definition::python::python_attribute_names_nested_class_through_current_receiver_bounded;

use crate::analyzer::usages::get_definition::python::python_attribute_callee_uses_self_or_cls_bounded;

use crate::analyzer::usages::get_definition::python::python_external_imported_symbol_bounded;

use crate::analyzer::usages::get_definition::python::python_external_model_namespace_available;

use crate::analyzer::usages::get_definition::python::python_local_imported_symbol_bounded;

use crate::analyzer::usages::get_definition::python::python_namespace_imported_class_name_bounded;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;

use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_core::path_utils::rel_path_string;

/// The Python [`TypeFlowAdapter`]. Zero-sized: every method receives the
/// workspace it consults.
pub struct PythonTypeFlowAdapter;

brokk_bifrost_core::domain_memo_set! {
    /// Import names are syntax-only and shared by receiver probes in a query.
    struct PythonReceiverImportNamesMemo {
        names: brokk_bifrost_core::domain_memo::CertifyingRegion<
            ([u8; 32], usize),
            Option<HashSet<Box<str>>>,
            brokk_bifrost_core::domain_memo::DigestAuthority,
        >,
        ; test_only { collections: std::sync::atomic::AtomicUsize }
    }
}

// Outer None is cancellation and must be retried. Inner None is a
// deterministic size/work refusal, certified by the source digest and limit.
fn receiver_import_names(
    prepared: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limit: usize,
) -> Option<Option<HashSet<Box<str>>>> {
    let mut remaining = limit;
    let mut step = || {
        if cancellation.is_cancelled() {
            return None;
        }
        if remaining == 0 {
            return Some(false);
        }
        remaining -= 1;
        Some(true)
    };
    let mut names = HashSet::default();
    let mut pending = vec![prepared.tree().root_node()];
    while let Some(node) = pending.pop() {
        if !step()? {
            return Some(None);
        }
        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            // Bound the shared unmetered import interpreter even for one huge statement.
            let mut statement = vec![node];
            let mut visited = 0usize;
            while let Some(part) = statement.pop() {
                visited += 1;
                if visited > 512 {
                    return Some(None);
                }
                if !step()? {
                    return Some(None);
                }
                let mut cursor = part.walk();
                for child in part.named_children(&mut cursor) {
                    if visited + statement.len() >= 512 {
                        return Some(None);
                    }
                    if !step()? {
                        return Some(None);
                    }
                    statement.push(child);
                }
            }
            for import in brokk_bifrost_python::imports::python_import_infos_from_node(
                node,
                prepared.source(),
            ) {
                if !step()? {
                    return Some(None);
                }
                if let Some(name) = import.identifier {
                    names.insert(name.into_boxed_str());
                }
            }
        } else {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !step()? {
                    return Some(None);
                }
                pending.push(child);
            }
        }
    }
    if cancellation.is_cancelled() {
        None
    } else {
        Some(Some(names))
    }
}

impl PythonReceiverImportNamesMemo {
    fn contains(
        &self,
        prepared: &PreparedSyntaxTree,
        name: &str,
        cancellation: &CancellationToken,
        limit: usize,
    ) -> Option<bool> {
        if cancellation.is_cancelled() {
            return None;
        }
        let proof = brokk_bifrost_core::domain_memo::CertificationProof::from_witness(prepared);
        let key = (prepared.source_sha256(), limit);
        if let Some(names) = self.names.get(&key, &proof) {
            return (!cancellation.is_cancelled()).then(|| {
                names
                    .value()
                    .as_ref()
                    .is_some_and(|names| names.contains(name))
            });
        }
        #[cfg(test)]
        self.collections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let names = receiver_import_names(prepared, cancellation, limit)?;
        if cancellation.is_cancelled() {
            return None;
        }
        Some(
            self.names
                .insert(key, names, &proof)
                .as_ref()
                .is_some_and(|names| names.contains(name)),
        )
    }
}

fn receiver_may_be_imported(
    python: &PythonAnalyzer,
    prepared: &PreparedSyntaxTree,
    name: &str,
    cancellation: &CancellationToken,
    limit: usize,
) -> Option<bool> {
    let Some(memo) = python.active_query_request_memo::<PythonReceiverImportNamesMemo>() else {
        return Some(
            receiver_import_names(prepared, cancellation, limit)?
                .as_ref()
                .is_some_and(|names| names.contains(name)),
        );
    };
    memo.contains(prepared, name, cancellation, limit)
}

/// One name-resolution cache, local to a single adapter call.
pub(crate) fn python_analyzer(workspace: &WorkspaceAnalyzer) -> &PythonAnalyzer {
    resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
        .expect("PythonTypeFlowAdapter serves only workspaces that analyze Python")
}

pub(crate) fn prepared_for_procedure(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    file: &ProjectFile,
) -> Result<Arc<PreparedSyntaxTree>, UnknownReason> {
    let python = python_analyzer(workspace);
    let scope = AnalyzerQueryScope::new(python);
    let prepared = python.inner.prepared_syntax(scope.token(), file);
    brokk_bifrost_analysis::analyzer::semantic::type_flow::prepared_syntax_for_procedure(
        workspace, procedure, file, prepared,
    )
}

pub(crate) fn current_indexed_prepared(
    python: &PythonAnalyzer,
    file: &ProjectFile,
) -> Option<Arc<PreparedSyntaxTree>> {
    let scope = AnalyzerQueryScope::new(python);
    brokk_bifrost_semantic::analyzer::semantic::type_flow::current_indexed_prepared(
        python.inner.prepared_syntax(scope.token(), file),
        |prepared| python.indexed_source_matches(file, prepared.source()),
    )
}

pub(super) use brokk_bifrost_semantic::analyzer::semantic::type_flow::node_at_span;

fn node_text_at(prepared: &PreparedSyntaxTree, span: SourceSpan) -> Option<Box<str>> {
    let node = node_at_span(prepared, span)?;
    node.utf8_text(prepared.source().as_bytes())
        .ok()
        .map(Box::from)
}

fn span_for_node(node: Node<'_>) -> SourceSpan {
    source_span_for_node(node)
}

fn enclosing_workspace_class(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
) -> Option<CodeUnit> {
    let locator = procedure.semantics().locator();
    let file = file_for_locator(workspace, locator)?;
    brokk_bifrost_analysis::analyzer::semantic::type_flow::enclosing_workspace_class_unit(
        workspace.analyzer(),
        &file,
        locator.anchor().span(),
        |_| true,
    )
}

pub(crate) fn class_node_for_unit<'tree>(
    python: &PythonAnalyzer,
    prepared: &'tree PreparedSyntaxTree,
    unit: &CodeUnit,
) -> Option<Node<'tree>> {
    class_node_for_ranges(prepared, python.ranges(unit), &mut || true)
}

pub(crate) fn class_node_for_unit_in_session<'tree>(
    python: &PythonAnalyzer,
    prepared: &'tree PreparedSyntaxTree,
    unit: &CodeUnit,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    let ranges = session.query_limited_rows(|limit| python.ranges_limited(unit, limit));
    class_node_for_ranges(prepared, ranges, &mut || session.scope_step())
}

fn class_node_for_ranges<'tree>(
    prepared: &'tree PreparedSyntaxTree,
    ranges: impl IntoIterator<Item = brokk_bifrost_core::analyzer::model::Range>,
    step: &mut impl FnMut() -> bool,
) -> Option<Node<'tree>> {
    for range in ranges {
        if !step() {
            return None;
        }
        let Some(node) = prepared
            .tree()
            .root_node()
            .named_descendant_for_byte_range(range.start_byte, range.end_byte)
        else {
            continue;
        };
        let class = match node.kind() {
            "class_definition" => Some(node),
            "decorated_definition" => class_definition_node(node),
            _ => node
                .parent()
                .filter(|parent| parent.kind() == "class_definition"),
        };
        if class.is_some() {
            return class;
        }
    }
    None
}

/// The `decorated_definition` around a class that has decorators.
fn class_decoration(class: Node<'_>) -> Option<Node<'_>> {
    class
        .parent()
        .filter(|parent| parent.kind() == "decorated_definition")
}

fn definition_name<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    let definition = if node.kind() == "decorated_definition" {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .find(|child| child.kind() == "function_definition")?
    } else {
        node
    };
    definition
        .child_by_field_name("name")?
        .utf8_text(source.as_bytes())
        .ok()
}

fn assignment_name<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    let node = if node.kind() == "expression_statement" {
        node.named_child(0)?
    } else {
        node
    };
    if !matches!(node.kind(), "assignment" | "augmented_assignment") {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    (left.kind() == "identifier")
        .then(|| left.utf8_text(source.as_bytes()).ok())
        .flatten()
}

/// Whether a class installs members on its own instances at run time.
///
/// `setattr(self, name, value)` with a name the syntax does not spell, and
/// `self.__dict__[name] = value`, both add members no declaration shows.
/// mutagen's `StrictFileObject.__init__` installs `tell`, `seek` and five more
/// this way, so its declared surface bounds nothing.
fn class_installs_dynamic_members(python: &PythonAnalyzer, unit: &CodeUnit) -> bool {
    let Some(prepared) = current_indexed_prepared(python, unit.source()) else {
        return true;
    };
    let Some(class) = class_node_for_unit(python, &prepared, unit) else {
        return true;
    };
    let Some(body) = class.child_by_field_name("body") else {
        return false;
    };
    let source = prepared.source();
    let mut cursor = body.walk();
    for member in body.named_children(&mut cursor) {
        let function = match member.kind() {
            "function_definition" => member,
            "decorated_definition" => {
                let mut inner = member.walk();
                match member
                    .named_children(&mut inner)
                    .find(|child| child.kind() == "function_definition")
                {
                    Some(function) => function,
                    None => continue,
                }
            }
            _ => continue,
        };
        let Some(receiver) = python_first_parameter_name(function, source) else {
            continue;
        };
        if method_installs_dynamic_members(function, source, &receiver) {
            return true;
        }
    }
    false
}

/// Whether one method body installs a member on `receiver` under a name the
/// syntax does not spell.
fn method_installs_dynamic_members(function: Node<'_>, source: &str, receiver: &str) -> bool {
    let root_id = function.id();
    let mut stack = vec![function];
    while let Some(node) = stack.pop() {
        if node.id() != root_id
            && matches!(
                node.kind(),
                "function_definition" | "class_definition" | "lambda"
            )
        {
            continue;
        }
        let installs = match node.kind() {
            "call" => {
                (setattr_write(node, source)
                    .is_some_and(|name| matches!(name, DynamicMemberName::Any))
                    && call_receiver_argument_is(node, source, receiver))
                    || instance_dict_mutation(node, source, receiver)
            }
            "assignment" | "augmented_assignment" => {
                dictionary_write(node, source).is_some()
                    && dictionary_write_receiver_is(node, source, receiver)
            }
            _ => false,
        };
        if installs {
            return true;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

/// Whether a call mutates `receiver.__dict__`, which installs members under
/// names the syntax does not spell.
///
/// celery's `Context.update` is `self.__dict__.update(*args, **kwargs)`, so
/// every attribute a caller supplies becomes a member of that instance.
fn instance_dict_mutation(call: Node<'_>, source: &str, receiver: &str) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    if function.kind() != "attribute" {
        return false;
    }
    let mutates = function
        .child_by_field_name("attribute")
        .and_then(|member| member.utf8_text(source.as_bytes()).ok())
        .is_some_and(|member| matches!(member, "update" | "setdefault"));
    if !mutates {
        return false;
    }
    let Some(object) = function.child_by_field_name("object") else {
        return false;
    };
    object.kind() == "attribute"
        && object
            .child_by_field_name("attribute")
            .and_then(|member| member.utf8_text(source.as_bytes()).ok())
            == Some("__dict__")
        && object
            .child_by_field_name("object")
            .is_some_and(|base| names_receiver(base, source, receiver))
}

/// Whether an expression is the bare name `receiver`, parenthesized or not.
fn names_receiver(expression: Node<'_>, source: &str, receiver: &str) -> bool {
    let expression = python_unwrap_parenthesized(expression);
    expression.kind() == "identifier" && expression.utf8_text(source.as_bytes()) == Ok(receiver)
}

/// Whether a call's first positional argument names `receiver`.
fn call_receiver_argument_is(call: Node<'_>, source: &str, receiver: &str) -> bool {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .next()
        .is_some_and(|first| names_receiver(first, source, receiver))
}

/// Whether a `receiver.__dict__[...] = ...` assignment targets `receiver`.
fn dictionary_write_receiver_is(node: Node<'_>, source: &str, receiver: &str) -> bool {
    node.child_by_field_name("left")
        .and_then(|left| left.child_by_field_name("value"))
        .and_then(|value| value.child_by_field_name("object"))
        .is_some_and(|object| names_receiver(object, source, receiver))
}

#[derive(Clone)]
enum DynamicMemberName {
    Member(Box<str>),
    Exact(Vec<Box<str>>),
    Prefix(Box<str>),
    Any,
    None,
}

fn dynamic_member_name_affects(name: &DynamicMemberName, member: &str) -> bool {
    match name {
        DynamicMemberName::Member(name) => name.as_ref() == member,
        DynamicMemberName::Exact(names) => names.iter().any(|name| name.as_ref() == member),
        DynamicMemberName::Prefix(prefix) => member.starts_with(prefix.as_ref()),
        DynamicMemberName::Any => true,
        DynamicMemberName::None => false,
    }
}

fn setattr_write(node: Node<'_>, source: &str) -> Option<DynamicMemberName> {
    let function = node.child_by_field_name("function")?;
    if function.kind() != "identifier" || function.utf8_text(source.as_bytes()).ok()? != "setattr" {
        return None;
    }
    let arguments = node.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let actuals = arguments.named_children(&mut cursor).collect::<Vec<_>>();
    let Some(name) = actuals.get(1) else {
        return Some(DynamicMemberName::Any);
    };
    Some(
        python_plain_string_literal(*name, source)
            .map(|name| DynamicMemberName::Member(name.into()))
            .unwrap_or(DynamicMemberName::Any),
    )
}

fn dictionary_write(node: Node<'_>, source: &str) -> Option<DynamicMemberName> {
    let left = node.child_by_field_name("left")?;
    if left.kind() != "subscript" {
        return None;
    }
    let value = left.child_by_field_name("value")?;
    if value.kind() != "attribute" {
        return None;
    }
    let attribute = value.child_by_field_name("attribute")?;
    if attribute.utf8_text(source.as_bytes()).ok()? != "__dict__" {
        return None;
    }
    let subscript = left.child_by_field_name("subscript")?;
    Some(
        python_plain_string_literal(subscript, source)
            .map(|name| DynamicMemberName::Member(name.into()))
            .unwrap_or(DynamicMemberName::Any),
    )
}

fn dynamic_field_name_set(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    expression: Node<'_>,
    prepared: &PreparedSyntaxTree,
) -> DynamicFieldNameSet {
    dynamic_field_name_set_at(workspace, file, expression, prepared, 0)
}

fn dynamic_field_name_set_at(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    expression: Node<'_>,
    prepared: &PreparedSyntaxTree,
    depth: u8,
) -> DynamicFieldNameSet {
    if depth == 32 {
        return DynamicFieldNameSet::Any;
    }
    let expression = python_unwrap_parenthesized(expression);
    let source = prepared.source();
    if let Some(name) = python_plain_string_literal(expression, source) {
        return DynamicFieldNameSet::Exact(vec![name.into()]);
    }
    if let Some(names) = literal_string_sequence(expression, source) {
        return DynamicFieldNameSet::Exact(names);
    }
    match expression.kind() {
        "binary_operator" => {
            let Some(operator) = expression.child_by_field_name("operator") else {
                return DynamicFieldNameSet::Any;
            };
            if operator.utf8_text(source.as_bytes()).ok() != Some("+") {
                return DynamicFieldNameSet::Any;
            }
            let (Some(left), Some(right)) = (
                expression.child_by_field_name("left"),
                expression.child_by_field_name("right"),
            ) else {
                return DynamicFieldNameSet::Any;
            };
            let left_names = dynamic_field_name_set_at(workspace, file, left, prepared, depth + 1);
            let right_names =
                dynamic_field_name_set_at(workspace, file, right, prepared, depth + 1);
            match (left_names, right_names) {
                (DynamicFieldNameSet::Prefix(prefix), _) => DynamicFieldNameSet::Prefix(prefix),
                (DynamicFieldNameSet::Exact(mut left), DynamicFieldNameSet::Exact(right))
                    if left.len() == 1 && right.len() == 1 =>
                {
                    let left = left.pop().expect("one exact left string");
                    let right = &right[0];
                    DynamicFieldNameSet::Exact(vec![format!("{left}{right}").into()])
                }
                (DynamicFieldNameSet::Exact(mut left), _) if left.len() == 1 => {
                    let prefix = left.pop().expect("one exact left string");
                    if prefix.is_empty() {
                        DynamicFieldNameSet::Any
                    } else {
                        DynamicFieldNameSet::Prefix(prefix)
                    }
                }
                _ => DynamicFieldNameSet::Any,
            }
        }
        "string" | "concatenated_string" => string_expression_name_set(expression, source),
        "identifier" => {
            if let Some(loop_statement) = matching_for_loop(expression, source) {
                let Some(iterable) = loop_statement.child_by_field_name("right") else {
                    return DynamicFieldNameSet::Any;
                };
                if let Some(names) = literal_string_sequence(iterable, source) {
                    return DynamicFieldNameSet::Exact(names);
                }
                if let Some(value) = local_assignment_value(iterable, source) {
                    return dynamic_field_name_set_at(workspace, file, value, prepared, depth + 1);
                }
                return enum_member_names(workspace, file, iterable, prepared)
                    .map(DynamicFieldNameSet::Exact)
                    .unwrap_or(DynamicFieldNameSet::Any);
            }
            local_assignment_value(expression, source)
                .map(|value| dynamic_field_name_set_at(workspace, file, value, prepared, depth + 1))
                .unwrap_or(DynamicFieldNameSet::Any)
        }
        "attribute" => {
            let attribute = expression
                .child_by_field_name("attribute")
                .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok());
            let Some(object) = expression.child_by_field_name("object") else {
                return DynamicFieldNameSet::Any;
            };
            if attribute != Some("name") {
                return class_attribute_assignment_value(workspace, file, expression, prepared)
                    .map(|value| {
                        dynamic_field_name_set_at(workspace, file, value, prepared, depth + 1)
                    })
                    .unwrap_or(DynamicFieldNameSet::Any);
            }
            if object.kind() == "identifier" {
                let Some(loop_statement) = matching_for_loop(object, source) else {
                    return DynamicFieldNameSet::Any;
                };
                let Some(iterable) = loop_statement.child_by_field_name("right") else {
                    return DynamicFieldNameSet::Any;
                };
                return enum_member_names(workspace, file, iterable, prepared)
                    .map(DynamicFieldNameSet::Exact)
                    .unwrap_or(DynamicFieldNameSet::Any);
            }
            let Some(path) = python_static_attribute_path(object) else {
                return DynamicFieldNameSet::Any;
            };
            let Some(member) = path
                .last()
                .and_then(|node| node.utf8_text(source.as_bytes()).ok())
            else {
                return DynamicFieldNameSet::Any;
            };
            if path.len() < 2 {
                return DynamicFieldNameSet::Any;
            }
            let Some(class_reference) = object.child_by_field_name("object") else {
                return DynamicFieldNameSet::Any;
            };
            enum_member_names(workspace, file, class_reference, prepared)
                .filter(|members| members.iter().any(|name| name.as_ref() == member))
                .map(|_| DynamicFieldNameSet::Exact(vec![member.into()]))
                .unwrap_or(DynamicFieldNameSet::Any)
        }
        _ => DynamicFieldNameSet::Any,
    }
}

fn local_assignment_value<'tree>(reference: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let name = reference.utf8_text(source.as_bytes()).ok()?;
    let mut scopes = Vec::new();
    let mut current = reference;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "function_definition" | "lambda")
            && parent.child_by_field_name("body").is_some_and(|body| {
                body.start_byte() <= reference.start_byte()
                    && reference.end_byte() <= body.end_byte()
            })
        {
            scopes.push(parent);
        }
        if matches!(parent.kind(), "class_definition" | "module") {
            break;
        }
        current = parent;
    }
    for scope in scopes {
        let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
        let inventory =
            python_lexical_scope_inventory_bounded(scope, source, || session.scope_step())?;
        match inventory.name_resolution_at(name, reference) {
            PythonLexicalNameResolution::Unbound | PythonLexicalNameResolution::Nonlocal => {
                continue;
            }
            PythonLexicalNameResolution::Global => return None,
            PythonLexicalNameResolution::Local => {
                let (_, declaration) = inventory
                    .local_bindings()
                    .find(|(bound, _)| *bound == name)?;
                let assignment = declaration.parent()?;
                if assignment.kind() != "assignment"
                    || assignment
                        .child_by_field_name("left")
                        .is_none_or(|left| left.id() != declaration.id())
                {
                    return None;
                }
                return unique_local_assignment_value(scope, name, source);
            }
        }
    }
    None
}

fn unique_local_assignment_value<'tree>(
    scope: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let body = scope.child_by_field_name("body")?;
    let mut value = None;
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node != body
            && matches!(
                node.kind(),
                "function_definition" | "class_definition" | "lambda"
            )
        {
            continue;
        }
        let target = match node.kind() {
            "assignment" | "augmented_assignment" | "for_statement" | "delete_statement" => {
                node.child_by_field_name("left").or_else(|| {
                    node.named_child(0)
                        .filter(|_| node.kind() == "delete_statement")
                })
            }
            "named_expression" => node.child_by_field_name("name"),
            _ => None,
        };
        if target.is_some_and(|target| target_mentions_name(target, name, source)) {
            if node.kind() == "assignment"
                && target.is_some_and(|target| {
                    target.kind() == "identifier"
                        && target.utf8_text(source.as_bytes()).ok() == Some(name)
                })
                && value.is_none()
            {
                value = node.child_by_field_name("right");
                value?;
            } else {
                return None;
            }
        }
        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            return None;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    value
}

fn class_attribute_assignment_value<'tree>(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    expression: Node<'tree>,
    prepared: &PreparedSyntaxTree,
) -> Option<Node<'tree>> {
    let source = prepared.source();
    let path = python_static_attribute_path(expression)?;
    if path.len() < 2 {
        return None;
    }
    let member = path.last()?.utf8_text(source.as_bytes()).ok()?;
    let receiver = expression.child_by_field_name("object")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let receiver_name = receiver.utf8_text(source.as_bytes()).ok()?;
    let mut current = expression;
    let class = loop {
        let parent = current.parent()?;
        if parent.kind() == "class_definition" {
            break parent;
        }
        if parent.kind() == "module" {
            return None;
        }
        current = parent;
    };
    let body = class.child_by_field_name("body")?;
    let mut value = None;
    let mut method_context = false;
    for statement in named_children(body) {
        let function = match statement.kind() {
            "function_definition" => statement,
            "decorated_definition" => {
                let Some(function) = named_children(statement)
                    .into_iter()
                    .find(|child| child.kind() == "function_definition")
                else {
                    continue;
                };
                function
            }
            _ => continue,
        };
        if python_first_parameter_name(function, source).as_deref() != Some(receiver_name) {
            continue;
        }
        let Some(function_body) = function.child_by_field_name("body") else {
            continue;
        };
        method_context |= function_body.start_byte() <= expression.start_byte()
            && expression.end_byte() <= function_body.end_byte();
        let mut stack = vec![function_body];
        while let Some(node) = stack.pop() {
            if node != function_body
                && matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "lambda"
                )
            {
                continue;
            }
            if node.kind() == "attribute"
                && node
                    .child_by_field_name("object")
                    .is_some_and(|object| names_receiver(object, source, receiver_name))
                && node
                    .child_by_field_name("attribute")
                    .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
                    == Some(member)
                && let Some(operation) = python_binding_operation(node)
            {
                // Only a lone bare `self.member` target proves which value it gets.
                if operation.kind() != "assignment"
                    || operation.child_by_field_name("left") != Some(node)
                    || python_static_attribute_pair(node).is_none()
                    || value.is_some()
                {
                    return None;
                }
                value = operation.child_by_field_name("right");
                value?;
            }
            if node.kind() == "call"
                && dynamic_mutation_targets_receiver(node, source, receiver_name, member)
            {
                return None;
            }
            if matches!(node.kind(), "assignment" | "augmented_assignment")
                && dictionary_write(node, source).is_some_and(|name| {
                    dynamic_member_name_affects(&name, member)
                        && dictionary_write_receiver_is(node, source, receiver_name)
                })
            {
                return None;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
    }
    let value = value.filter(|_| method_context)?;
    let class_name = class.child_by_field_name("name")?;
    let ClassSeed::Class(ClassIdentity::Workspace(unit)) =
        resolve_class_at_span(workspace, file.clone(), span_for_node(class_name), prepared)
    else {
        return None;
    };
    let hierarchy =
        PythonTypeFlowAdapter.class_hierarchy(workspace, &ClassIdentity::Workspace(unit));
    ((hierarchy.descendants.is_complete() && hierarchy.descendants.edges.is_empty())
        && !hierarchy.unresolved_base
        && !hierarchy.dynamic_attributes)
        .then_some(value)
}

fn dynamic_mutation_targets_receiver(
    call: Node<'_>,
    source: &str,
    receiver: &str,
    member: &str,
) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    if function.kind() == "identifier" {
        let Some(function_name) = function.utf8_text(source.as_bytes()).ok() else {
            return false;
        };
        match function_name {
            "setattr" => {
                return call_receiver_argument_is(call, source, receiver)
                    && setattr_write(call, source)
                        .is_some_and(|name| dynamic_member_name_affects(&name, member));
            }
            "delattr" => return call_receiver_argument_is(call, source, receiver),
            _ => {}
        }
    }
    let Some(object) = function.child_by_field_name("object") else {
        return false;
    };
    if names_receiver(object, source, receiver)
        && let Some(method) = function
            .child_by_field_name("attribute")
            .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
    {
        if method == "__delattr__" {
            return true;
        }
        if method != "__setattr__" {
            return false;
        }
        return dynamic_call_write(call, source)
            .is_some_and(|name| dynamic_member_name_affects(&name, member));
    }
    (object.kind() == "attribute"
        && object
            .child_by_field_name("attribute")
            .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
            == Some("__dict__")
        && object
            .child_by_field_name("object")
            .is_some_and(|base| names_receiver(base, source, receiver))
        && dynamic_call_write(call, source).is_some())
        || (object.kind() == "call"
            && object
                .child_by_field_name("function")
                .is_some_and(|function| {
                    function.kind() == "identifier"
                        && function.utf8_text(source.as_bytes()).ok() == Some("vars")
                })
            && call_receiver_argument_is(object, source, receiver)
            && function
                .child_by_field_name("attribute")
                .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
                .is_some_and(|method| {
                    matches!(
                        method,
                        "update"
                            | "setdefault"
                            | "pop"
                            | "popitem"
                            | "clear"
                            | "__setitem__"
                            | "__delitem__"
                    )
                }))
}

fn string_expression_name_set(node: Node<'_>, source: &str) -> DynamicFieldNameSet {
    let parts = if node.kind() == "concatenated_string" {
        named_children(node)
    } else {
        vec![node]
    };
    let mut prefix = String::new();
    for part in parts {
        if let Some(value) = plain_string_segment(part, source) {
            prefix.push_str(value);
            continue;
        }
        let Some((literal, interpolated)) = f_string_literal_prefix(part, source) else {
            return DynamicFieldNameSet::Any;
        };
        prefix.push_str(&literal);
        if interpolated {
            return if prefix.is_empty() {
                DynamicFieldNameSet::Any
            } else {
                DynamicFieldNameSet::Prefix(prefix.into())
            };
        }
    }
    DynamicFieldNameSet::Exact(vec![prefix.into()])
}

fn plain_string_segment<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    if node.kind() != "string" {
        return None;
    }
    let mut content = None;
    for child in named_children(node) {
        match child.kind() {
            "string_start" | "string_end" => {
                let delimiter = child.utf8_text(source.as_bytes()).ok()?;
                if delimiter
                    .chars()
                    .any(|character| character != '\'' && character != '"')
                {
                    return None;
                }
            }
            "string_content" if child.named_child_count() == 0 && content.is_none() => {
                content = Some(child);
            }
            _ => return None,
        }
    }
    Some(content.map_or("", |child| {
        child
            .utf8_text(source.as_bytes())
            .expect("a tree-sitter node range is valid UTF-8 source")
    }))
}

fn f_string_literal_prefix(node: Node<'_>, source: &str) -> Option<(String, bool)> {
    if node.kind() != "string" {
        return None;
    }
    let children = named_children(node);
    let start = children
        .iter()
        .find(|child| child.kind() == "string_start")?;
    let prefix = start.utf8_text(source.as_bytes()).ok()?;
    if !prefix
        .chars()
        .any(|character| matches!(character, 'f' | 'F'))
    {
        return None;
    }
    let mut literal = String::new();
    for child in children {
        match child.kind() {
            "string_start" | "string_end" => {}
            "string_content" => {
                let content = child.utf8_text(source.as_bytes()).ok()?;
                if content
                    .chars()
                    .any(|character| matches!(character, '\\' | '{' | '}'))
                {
                    return None;
                }
                literal.push_str(content);
            }
            "interpolation" => return Some((literal, true)),
            _ => return None,
        }
    }
    Some((literal, false))
}

fn literal_string_sequence(node: Node<'_>, source: &str) -> Option<Vec<Box<str>>> {
    let node = python_unwrap_parenthesized(node);
    if !matches!(node.kind(), "list" | "tuple") {
        return None;
    }
    let mut values = Vec::new();
    let mut seen = HashSet::default();
    for child in named_children(node)
        .into_iter()
        .filter(|child| !child.is_extra())
    {
        let value = plain_string_segment(child, source)?;
        let value: Box<str> = value.into();
        if seen.insert(value.clone()) {
            values.push(value);
        }
    }
    Some(values)
}

fn matching_for_loop<'tree>(expression: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let name = expression.utf8_text(source.as_bytes()).ok()?;
    let mut current = expression;
    while let Some(parent) = current.parent() {
        if parent.kind() == "for_statement" {
            let left = parent.child_by_field_name("left")?;
            let body = parent.child_by_field_name("body")?;
            if left.kind() == "identifier"
                && left.utf8_text(source.as_bytes()).ok() == Some(name)
                && body.start_byte() <= expression.start_byte()
                && expression.end_byte() <= body.end_byte()
                && !loop_variable_reassigned(body, expression, name, source)
            {
                return Some(parent);
            }
        }
        if matches!(
            parent.kind(),
            "function_definition"
                | "class_definition"
                | "lambda"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
        ) {
            return None;
        }
        current = parent;
    }
    None
}

fn loop_variable_reassigned(
    body: Node<'_>,
    expression: Node<'_>,
    name: &str,
    source: &str,
) -> bool {
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= expression.start_byte() {
            continue;
        }
        if node != body
            && matches!(
                node.kind(),
                "function_definition" | "class_definition" | "lambda"
            )
        {
            continue;
        }
        let target = match node.kind() {
            "assignment" | "augmented_assignment" | "for_statement" => {
                node.child_by_field_name("left")
            }
            "named_expression" => node
                .child_by_field_name("name")
                .or_else(|| node.child_by_field_name("left")),
            "delete_statement" => node.named_child(0),
            _ => None,
        };
        if target.is_some_and(|target| target_mentions_name(target, name, source)) {
            return true;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

fn target_mentions_name(node: Node<'_>, name: &str, source: &str) -> bool {
    match node.kind() {
        "identifier" => node.utf8_text(source.as_bytes()).ok() == Some(name),
        "tuple" | "list" | "pattern_list" | "pattern_tuple" => named_children(node)
            .into_iter()
            .any(|child| target_mentions_name(child, name, source)),
        _ => false,
    }
}

fn enum_member_names(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    reference: Node<'_>,
    prepared: &PreparedSyntaxTree,
) -> Option<Vec<Box<str>>> {
    let seed = resolve_class_at_span(workspace, file.clone(), span_for_node(reference), prepared);
    let ClassSeed::Class(ClassIdentity::Workspace(unit)) = seed else {
        return None;
    };
    let python = python_analyzer(workspace);
    let class_file = unit.source();
    let class_prepared = current_indexed_prepared(python, class_file)?;
    let class = class_node_for_unit(python, &class_prepared, &unit)?;
    let bases = class.child_by_field_name("superclasses")?;
    let is_enum = named_children(bases).into_iter().any(|base| {
        native_external_symbol(python, class_file, &class_prepared, base)
            .is_some_and(|(module, member)| module == "enum" && member == "Enum")
    });
    if !is_enum {
        return None;
    }
    enum_class_member_names(class, class_prepared.source())
}

fn enum_class_member_names(class: Node<'_>, source: &str) -> Option<Vec<Box<str>>> {
    let body = class.child_by_field_name("body")?;
    let mut names = Vec::new();
    let mut values = HashSet::default();
    for statement in named_children(body)
        .into_iter()
        .filter(|node| !node.is_extra())
    {
        let assignment = match statement.kind() {
            "assignment" => statement,
            "expression_statement" => {
                let expression = statement.named_child(0)?;
                if expression.kind() == "string" {
                    continue;
                }
                if expression.kind() != "assignment" {
                    return None;
                }
                expression
            }
            "function_definition" | "pass_statement" | "comment" => continue,
            "decorated_definition" => {
                let children = named_children(statement);
                if !children
                    .iter()
                    .any(|child| child.kind() == "function_definition")
                {
                    return None;
                }
                continue;
            }
            _ => return None,
        };
        let name = assignment_name(assignment, source)?;
        if name.starts_with('_') || name.ends_with('_') {
            return None;
        }
        let value = assignment.child_by_field_name("right")?;
        let value = enum_literal_value_identity(value, source)?;
        if values.insert(value) {
            names.push(name.into());
        }
    }
    Some(names)
}

fn enum_literal_value_identity(node: Node<'_>, source: &str) -> Option<Box<str>> {
    let node = python_unwrap_parenthesized(node);
    if let Some(value) = python_plain_string_literal(node, source) {
        return Some(format!("str:{}:{value}", value.len()).into());
    }
    if node.kind() == "integer" {
        let value = node
            .utf8_text(source.as_bytes())
            .ok()?
            .parse::<i128>()
            .ok()?;
        return Some(format!("int:{value}").into());
    }
    (node.kind() == "none").then(|| "none".into())
}

fn dynamic_call_write_for_field(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    node: Node<'_>,
    prepared: &PreparedSyntaxTree,
) -> Option<DynamicMemberName> {
    if node.kind() != "call" {
        return None;
    }
    let source = prepared.source();
    let function = node.child_by_field_name("function")?;
    if function.kind() == "identifier" {
        let name = function.utf8_text(source.as_bytes()).ok()?;
        let arguments = node.child_by_field_name("arguments")?;
        let actuals = named_children(arguments);
        if name == "setattr" {
            let Some(attribute) = actuals.get(1).cloned() else {
                return Some(DynamicMemberName::Any);
            };
            return Some(dynamic_member_name(workspace, file, attribute, prepared));
        }
        if name == "delattr" {
            return Some(DynamicMemberName::None);
        }
        return None;
    }
    if function.kind() != "attribute" {
        return None;
    }
    let method = function
        .child_by_field_name("attribute")?
        .utf8_text(source.as_bytes())
        .ok()?;
    if matches!(
        method,
        "get"
            | "items"
            | "keys"
            | "values"
            | "copy"
            | "fromkeys"
            | "__contains__"
            | "__getitem__"
            | "__len__"
            | "__iter__"
            | "__reversed__"
            | "__or__"
            | "__ror__"
            | "__eq__"
            | "__ne__"
            | "__lt__"
            | "__le__"
            | "__gt__"
            | "__ge__"
            | "__repr__"
            | "__str__"
    ) {
        return None;
    }
    let object = function.child_by_field_name("object")?;
    if method == "__setattr__" {
        let arguments = node.child_by_field_name("arguments")?;
        return Some(
            named_children(arguments)
                .first()
                .cloned()
                .map(|name| dynamic_member_name(workspace, file, name, prepared))
                .unwrap_or(DynamicMemberName::Any),
        );
    }
    let dictionary = object.kind() == "attribute"
        && object
            .child_by_field_name("attribute")
            .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
            == Some("__dict__");
    let vars_call = object.kind() == "call"
        && object
            .child_by_field_name("function")
            .is_some_and(|function| {
                function.kind() == "identifier"
                    && function.utf8_text(source.as_bytes()) == Ok("vars")
                    // An interrupted proof cannot exclude a write through vars(obj).
                    && indexed_builtin_is_unshadowed(python_analyzer(workspace), function, prepared)
                        != Some(false)
            });
    if !dictionary && !vars_call {
        return None;
    }
    if matches!(method, "pop" | "popitem" | "clear" | "__delitem__") {
        return Some(DynamicMemberName::None);
    }
    let arguments = node.child_by_field_name("arguments")?;
    let actuals = named_children(arguments);
    match method {
        "__setitem__" => Some(
            actuals
                .first()
                .cloned()
                .map(|name| dynamic_member_name(workspace, file, name, prepared))
                .unwrap_or(DynamicMemberName::Any),
        ),
        "update" => Some(match mapping_literal_keys(&actuals, source) {
            Some(names) => DynamicMemberName::Exact(names),
            None => DynamicMemberName::Any,
        }),
        "setdefault" => Some(
            actuals
                .first()
                .cloned()
                .map(|name| dynamic_member_name(workspace, file, name, prepared))
                .unwrap_or(DynamicMemberName::Any),
        ),
        _ => Some(DynamicMemberName::Any),
    }
}

fn mapping_literal_keys(arguments: &[Node<'_>], source: &str) -> Option<Vec<Box<str>>> {
    let mut names = Vec::new();
    let mut seen = HashSet::default();
    for argument in arguments {
        match argument.kind() {
            "dictionary" => {
                for pair in named_children(*argument) {
                    if pair.kind() != "pair" {
                        return None;
                    }
                    let key = pair.child_by_field_name("key")?;
                    let key = plain_string_segment(key, source)?;
                    let key: Box<str> = key.into();
                    if seen.insert(key.clone()) {
                        names.push(key);
                    }
                }
            }
            "keyword_argument" => {
                let name = argument
                    .child_by_field_name("name")?
                    .utf8_text(source.as_bytes())
                    .ok()?;
                let name: Box<str> = name.into();
                if seen.insert(name.clone()) {
                    names.push(name);
                }
            }
            _ => return None,
        }
    }
    Some(names)
}

fn dynamic_member_name(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    expression: Node<'_>,
    prepared: &PreparedSyntaxTree,
) -> DynamicMemberName {
    if let Some(name) = python_plain_string_literal(expression, prepared.source()) {
        return DynamicMemberName::Member(name.into());
    }
    match dynamic_field_name_set(workspace, file, expression, prepared) {
        DynamicFieldNameSet::Exact(names) => DynamicMemberName::Exact(names),
        DynamicFieldNameSet::Prefix(prefix) => DynamicMemberName::Prefix(prefix),
        DynamicFieldNameSet::Any => DynamicMemberName::Any,
        DynamicFieldNameSet::None => DynamicMemberName::None,
    }
}

fn dictionary_write_for_field(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    node: Node<'_>,
    prepared: &PreparedSyntaxTree,
) -> Option<DynamicMemberName> {
    let left = node.child_by_field_name("left")?;
    if left.kind() != "subscript" {
        return None;
    }
    let value = left.child_by_field_name("value")?;
    if value.kind() != "attribute"
        || value
            .child_by_field_name("attribute")
            .and_then(|attribute| attribute.utf8_text(prepared.source().as_bytes()).ok())
            != Some("__dict__")
    {
        return None;
    }
    let key = left.child_by_field_name("subscript")?;
    Some(dynamic_member_name(workspace, file, key, prepared))
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .collect()
}

fn class_definition_node(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "class_definition" {
        return Some(node);
    }
    (node.kind() == "decorated_definition")
        .then(|| {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .find(|child| child.kind() == "class_definition")
        })
        .flatten()
}

fn writes_member_name(node: Node<'_>, source: &str, member: &str) -> bool {
    if matches!(node.kind(), "assignment" | "augmented_assignment") {
        if assignment_name(node, source) == Some(member) {
            return true;
        }
        if let Some(left) = node.child_by_field_name("left") {
            if left.kind() == "attribute"
                && left
                    .child_by_field_name("attribute")
                    .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
                    == Some(member)
            {
                return true;
            }
            if let Some(write) = dictionary_write(node, source) {
                return dynamic_member_name_affects(&write, member);
            }
        }
    }
    dynamic_call_write(node, source)
        .is_some_and(|write| dynamic_member_name_affects(&write, member))
}

/// Shared structured interpretation for member shadowing and the store survey.
fn dynamic_call_write(node: Node<'_>, source: &str) -> Option<DynamicMemberName> {
    if node.kind() != "call" {
        return None;
    }
    if let Some(write) = setattr_write(node, source) {
        return Some(write);
    }
    let function = node.child_by_field_name("function")?;
    if function.kind() != "attribute" {
        return None;
    }
    let attribute = function
        .child_by_field_name("attribute")?
        .utf8_text(source.as_bytes())
        .ok()?;
    if matches!(
        attribute,
        "get"
            | "items"
            | "keys"
            | "values"
            | "copy"
            | "fromkeys"
            | "__contains__"
            | "__getitem__"
            | "__len__"
            | "__iter__"
            | "__reversed__"
            | "__or__"
            | "__ror__"
            | "__eq__"
            | "__ne__"
            | "__lt__"
            | "__le__"
            | "__gt__"
            | "__ge__"
            | "__repr__"
            | "__str__"
    ) {
        return None;
    }
    if matches!(attribute, "pop" | "popitem" | "clear" | "__delitem__") {
        return Some(DynamicMemberName::None);
    }
    if attribute == "__setattr__" {
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return Some(DynamicMemberName::Any);
        };
        let mut cursor = arguments.walk();
        let name = arguments
            .named_children(&mut cursor)
            .next()
            .and_then(|name| python_plain_string_literal(name, source));
        return Some(
            name.map(|name| DynamicMemberName::Member(name.into()))
                .unwrap_or(DynamicMemberName::Any),
        );
    }
    // Calls through an instance dictionary can install unspelled members
    // without a MemoryStore event, for example self.__dict__.update(...).
    (function
        .child_by_field_name("object")
        .and_then(|object| object.child_by_field_name("attribute"))
        .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
        == Some("__dict__"))
    .then_some(DynamicMemberName::Any)
}

/// Keep the same AST interpretation for member shadowing and receiver scoping.
fn scoped_dynamic_write(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    node: Node<'_>,
    name: DynamicMemberName,
    prepared: &PreparedSyntaxTree,
) -> DynamicFieldWrite {
    let source = prepared.source();
    if let DynamicMemberName::Member(member) = name {
        return DynamicFieldWrite::Member(member);
    }
    let names = match name {
        DynamicMemberName::Exact(names) => DynamicFieldNameSet::Exact(names),
        DynamicMemberName::Prefix(prefix) => DynamicFieldNameSet::Prefix(prefix),
        DynamicMemberName::Any => DynamicFieldNameSet::Any,
        DynamicMemberName::None => DynamicFieldNameSet::None,
        DynamicMemberName::Member(_) => unreachable!("member writes returned above"),
    };
    let span = span_for_node(node);
    let semantics = procedure.semantics();
    let dictionary_owner =
        |dictionary: Node<'_>| dynamic_dictionary_receiver(procedure, dictionary, source);
    let receiver = if node.kind() == "call" {
        semantics
            .call_sites()
            .iter()
            .find(|call| {
                semantics
                    .source_mapping(call.source)
                    .is_some_and(|mapping| {
                        mapping.kind == SourceMappingKind::Exact
                            && mapping.locator.anchor().span() == span
                    })
            })
            .and_then(|call| {
                let function = node.child_by_field_name("function")?;
                if function.kind() == "identifier" {
                    call.arguments
                        .first()
                        .filter(|argument| !argument.expansion.is_spread())
                        .map(|argument| argument.value)
                } else {
                    let object = function.child_by_field_name("object")?;
                    if object
                        .child_by_field_name("attribute")
                        .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
                        == Some("__dict__")
                    {
                        dictionary_owner(object)
                    } else if object.kind() == "call"
                        && object
                            .child_by_field_name("function")
                            .is_some_and(|function| {
                                function.kind() == "identifier"
                                    && function.utf8_text(source.as_bytes()) == Ok("vars")
                            })
                    {
                        let vars_span = span_for_node(object);
                        semantics
                            .call_sites()
                            .iter()
                            .find(|vars_call| {
                                semantics
                                    .source_mapping(vars_call.source)
                                    .is_some_and(|mapping| {
                                        mapping.kind == SourceMappingKind::Exact
                                            && mapping.locator.anchor().span() == vars_span
                                    })
                            })
                            .and_then(|vars_call| vars_call.arguments.first())
                            .filter(|argument| !argument.expansion.is_spread())
                            .map(|argument| argument.value)
                    } else {
                        match semantics.proven_caller_receiver_binding(call.id) {
                            Some(
                                brokk_bifrost_analysis::analyzer::semantic::CallerReceiverBinding::TypeQualified(_),
                            ) => call
                                .arguments
                                .first()
                                .filter(|argument| !argument.expansion.is_spread())
                                .map(|argument| argument.value),
                            _ if matches!(
                                builtin_class_reference(
                                    python_analyzer(workspace),
                                    workspace.analyzer().semantic_model_overlay_read().published().as_deref(),
                                    object,
                                    prepared,
                                    &mut ExternalClassCache::default()
                                ),
                                Some(ClassSeed::Class(_))
                            ) =>
                            {
                                call.arguments
                                    .first()
                                    .filter(|argument| !argument.expansion.is_spread())
                                    .map(|argument| argument.value)
                            }
                            _ => call.receiver,
                        }
                    }
                }
            })
    } else {
        node.child_by_field_name("left")
            .and_then(|left| left.child_by_field_name("value"))
            .and_then(dictionary_owner)
    };
    DynamicFieldWrite::Scoped {
        names,
        receiver,
        span,
    }
}

enum RuntimeCreatedTypeCall {
    NotRuntimeCreated,
    RuntimeCreated,
}

fn node_children<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn resolved_class_bounds(seed: ClassSeed) -> Option<Vec<ClassIdentity>> {
    match seed {
        ClassSeed::Class(class) => Some(vec![class]),
        ClassSeed::Classes(classes) => Some(classes.into_vec()),
        ClassSeed::ClassWithOpenBound(_)
        | ClassSeed::ClassesWithOpenBound(_)
        | ClassSeed::Unknown(_)
        | ClassSeed::NotApplicable => None,
    }
}

fn require_complete_dynamic_receiver_bounds(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    classes: Vec<ClassIdentity>,
) -> Result<Vec<ClassIdentity>, UnknownReason> {
    if classes.is_empty()
        || classes
            .iter()
            .any(|class| adapter.class_hierarchy(workspace, class).unresolved_base)
    {
        return Err(UnknownReason::OpenTypeBound);
    }
    let mut unique = Vec::new();
    for class in classes {
        if !unique.contains(&class) {
            unique.push(class);
        }
    }
    Ok(unique)
}

fn runtime_created_type_call(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    call: Node<'_>,
) -> RuntimeCreatedTypeCall {
    if call.kind() != "call" {
        return RuntimeCreatedTypeCall::NotRuntimeCreated;
    }
    let Some(function) = call.child_by_field_name("function") else {
        return RuntimeCreatedTypeCall::NotRuntimeCreated;
    };
    let ClassSeed::Class(ClassIdentity::External { qualified_name, .. }) =
        callee_class_at_node(workspace, file, prepared, function)
    else {
        return RuntimeCreatedTypeCall::NotRuntimeCreated;
    };
    if qualified_name.as_ref() != "builtins.type" {
        return RuntimeCreatedTypeCall::NotRuntimeCreated;
    }

    let Some(arguments) = call.child_by_field_name("arguments") else {
        return RuntimeCreatedTypeCall::NotRuntimeCreated;
    };
    let arguments = node_children(arguments)
        .into_iter()
        .filter(|argument| argument.kind() != "comment")
        .collect::<Vec<_>>();
    if arguments.len() != 3
        || arguments.iter().any(|argument| {
            matches!(
                argument.kind(),
                "keyword_argument"
                    | "list_splat"
                    | "dictionary_splat"
                    | "list_splat_pattern"
                    | "dictionary_splat_pattern"
            )
        })
    {
        return RuntimeCreatedTypeCall::NotRuntimeCreated;
    }
    // The three-positional-argument builtin creates a new runtime class. Its
    // bases affect Python inheritance, but do not make instances of that new
    // class instances of any base's exact static class atom.
    RuntimeCreatedTypeCall::RuntimeCreated
}

fn target_contains_identifier(target: Node<'_>, name: &str, source: &str) -> bool {
    let mut pending = vec![target];
    while let Some(node) = pending.pop() {
        if node.kind() == "identifier" && node.utf8_text(source.as_bytes()).ok() == Some(name) {
            return true;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    false
}

fn syntax_binds_name(node: Node<'_>, name: &str, source: &str) -> bool {
    match node.kind() {
        "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => node
            .child_by_field_name("left")
            .is_some_and(|left| target_contains_identifier(left, name, source)),
        "named_expression" => ["left", "name"]
            .into_iter()
            .filter_map(|field| node.child_by_field_name(field))
            .any(|target| target_contains_identifier(target, name, source)),
        "with_item" | "except_clause" | "as_pattern" => ["alias", "name"]
            .into_iter()
            .filter_map(|field| node.child_by_field_name(field))
            .any(|target| target_contains_identifier(target, name, source)),
        "function_definition" | "class_definition" => node
            .child_by_field_name("name")
            .is_some_and(|binding| binding.utf8_text(source.as_bytes()).ok() == Some(name)),
        "global_statement"
        | "nonlocal_statement"
        | "import_statement"
        | "import_from_statement" => target_contains_identifier(node, name, source),
        _ => false,
    }
}

fn direct_local_assignment_rhs<'tree>(
    scope: Node<'tree>,
    reference: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if scope.kind() != "function_definition" {
        return None;
    }
    let name = reference.utf8_text(source.as_bytes()).ok()?;
    let mut block = reference;
    loop {
        let parent = block.parent()?;
        if parent.kind() == "block" {
            block = parent;
            break;
        }
        if parent == scope
            || matches!(
                parent.kind(),
                "function_definition" | "lambda" | "class_definition"
            )
        {
            return None;
        }
        block = parent;
    }

    let mut containing_statement = reference;
    while containing_statement.parent() != Some(block) {
        containing_statement = containing_statement.parent()?;
    }
    loop {
        let mut assignment = None;
        let mut pending = Vec::new();
        for statement in node_children(block) {
            if statement == containing_statement {
                break;
            }
            pending.push(statement);
            while let Some(node) = pending.pop() {
                if syntax_binds_name(node, name, source) {
                    if node.kind() == "assignment"
                        && assignment_name(node, source) == Some(name)
                        && node
                            .parent()
                            .is_some_and(|statement| statement.kind() == "expression_statement")
                        && node.parent().and_then(|statement| statement.parent()) == Some(block)
                    {
                        assignment = Some(node);
                    } else {
                        return None;
                    }
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
        }
        if let Some(rhs) = assignment.and_then(|node| node.child_by_field_name("right")) {
            return (rhs.end_byte() <= reference.start_byte()).then_some(rhs);
        }

        let mut container = block;
        let mut ancestor = block.parent()?;
        while ancestor != scope && ancestor.kind() != "block" {
            container = ancestor;
            if matches!(
                ancestor.kind(),
                "function_definition" | "lambda" | "class_definition"
            ) {
                return None;
            }
            ancestor = ancestor.parent()?;
        }
        if ancestor.kind() != "block" {
            return None;
        }
        let mut pending = vec![container];
        while let Some(node) = pending.pop() {
            if syntax_binds_name(node, name, source) {
                return None;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        containing_statement = container;
        block = ancestor;
    }
}

fn runtime_created_type_expression(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    scope: Node<'_>,
    expression: Node<'_>,
) -> bool {
    let mut pending = vec![expression];
    let mut visited = HashSet::default();
    while let Some(node) = pending.pop() {
        if matches!(
            runtime_created_type_call(workspace, file, prepared, node),
            RuntimeCreatedTypeCall::RuntimeCreated
        ) {
            return true;
        }
        if node.kind() == "identifier"
            && let Ok(name) = node.utf8_text(prepared.source().as_bytes())
            && visited.insert(Box::<str>::from(name))
            && let Some(rhs) = direct_local_assignment_rhs(scope, node, prepared.source())
        {
            pending.push(rhs);
        }
        match node.kind() {
            "call" => {
                if let Some(function) = node.child_by_field_name("function") {
                    pending.push(function);
                }
            }
            "parenthesized_expression" => {
                if let Some(child) = node.named_child(0) {
                    pending.push(child);
                }
            }
            _ => {}
        }
    }
    false
}

fn expression_dynamic_receiver_bounds(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    scope: Node<'_>,
    expression: Node<'_>,
) -> Result<Vec<ClassIdentity>, UnknownReason> {
    if runtime_created_type_expression(workspace, file, prepared, scope, expression) {
        return Ok(Vec::new());
    }
    let mut pending = vec![expression];
    let mut visited = HashSet::default();
    while let Some(node) = pending.pop() {
        // A call's function is pushed below; it names a class by what it
        // defines, not by what the call returns.
        let seed = if node.parent().is_some_and(|parent| {
            parent.kind() == "call" && parent.child_by_field_name("function") == Some(node)
        }) {
            callee_class_at_node(workspace, file, prepared, node)
        } else {
            resolve_class_at_span(workspace, file.clone(), span_for_node(node), prepared)
        };
        if let ClassSeed::Unknown(UnknownReason::SemanticBudget) = seed {
            return Err(UnknownReason::SemanticBudget);
        }
        if let Some(classes) = resolved_class_bounds(seed) {
            return require_complete_dynamic_receiver_bounds(adapter, workspace, classes);
        }
        if node.kind() == "identifier"
            && let Ok(name) = node.utf8_text(prepared.source().as_bytes())
            && visited.insert(Box::<str>::from(name))
            && let Some(rhs) = direct_local_assignment_rhs(scope, node, prepared.source())
        {
            pending.push(rhs);
        }
        match node.kind() {
            "call" => {
                if let Some(function) = node.child_by_field_name("function") {
                    pending.push(function);
                }
            }
            "parenthesized_expression" => {
                if let Some(child) = node.named_child(0) {
                    pending.push(child);
                }
            }
            _ => {}
        }
    }
    Err(UnknownReason::UnmodeledLoad)
}

fn dynamic_dictionary_receiver(
    procedure: &ProcedureHandle,
    dictionary: Node<'_>,
    source: &str,
) -> Option<ValueId> {
    let attribute = dictionary.child_by_field_name("attribute")?;
    let member_span = span_for_node(attribute);
    procedure
        .semantics()
        .memory_locations()
        .iter()
        .find_map(|location| {
            let MemoryLocationKind::Field { base, member } = &location.kind else {
                return None;
            };
            (member.anchor().span() == member_span
                && attribute.utf8_text(source.as_bytes()).ok() == Some("__dict__"))
            .then_some(*base)
        })
}

fn dynamic_write_receiver_expression<'tree>(
    procedure: &ProcedureHandle,
    prepared: &'tree PreparedSyntaxTree,
    receiver: ValueId,
    write_span: SourceSpan,
) -> Option<Node<'tree>> {
    let site = node_at_span(prepared, write_span)?;
    let semantics = procedure.semantics();
    if site.kind() == "call" {
        let call = semantics.call_sites().iter().find(|call| {
            semantics
                .source_mapping(call.source)
                .is_some_and(|mapping| {
                    mapping.kind == SourceMappingKind::Exact
                        && mapping.locator.anchor().span() == write_span
                })
        })?;
        let function = site.child_by_field_name("function")?;
        if setattr_write(site, prepared.source()).is_some() {
            if !call.arguments.first().is_some_and(|argument| {
                argument.value == receiver && !argument.expansion.is_spread()
            }) {
                return None;
            }
            let arguments = site.child_by_field_name("arguments")?;
            return node_children(arguments)
                .into_iter()
                .find(|argument| argument.kind() != "comment");
        }
        if dynamic_call_write(site, prepared.source()).is_some() {
            let dictionary = function.child_by_field_name("object")?;
            if dynamic_dictionary_receiver(procedure, dictionary, prepared.source())? == receiver {
                return dictionary.child_by_field_name("object");
            }
        }
        return None;
    }

    if matches!(site.kind(), "assignment" | "augmented_assignment")
        && dictionary_write(site, prepared.source()).is_some()
    {
        let dictionary = site
            .child_by_field_name("left")?
            .child_by_field_name("value")?;
        if dynamic_dictionary_receiver(procedure, dictionary, prepared.source())? == receiver {
            return dictionary.child_by_field_name("object");
        }
    }
    None
}

fn enclosing_function_definition<'tree>(mut node: Node<'tree>) -> Option<Node<'tree>> {
    loop {
        if node.kind() == "function_definition" {
            return Some(node);
        }
        node = node.parent()?;
    }
}

fn nested_helper_reference_runs_in_outer_scope<'tree>(
    mut node: Node<'tree>,
    outer: Node<'tree>,
) -> bool {
    while node != outer {
        if matches!(
            node.kind(),
            "function_definition" | "lambda" | "class_definition" | "generator_expression"
        ) {
            return false;
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        node = parent;
    }
    true
}

fn parameter_name_node<'tree>(parameter: Node<'tree>) -> Option<Node<'tree>> {
    if parameter.kind() == "identifier" {
        return Some(parameter);
    }
    parameter.child_by_field_name("name").or_else(|| {
        node_children(parameter)
            .into_iter()
            .find(|node| node.kind() == "identifier")
    })
}

fn nested_receiver_parameter(
    helper: Node<'_>,
    receiver: Node<'_>,
    source: &str,
) -> Option<(usize, Box<str>, bool)> {
    if receiver.kind() != "identifier" {
        return None;
    }
    let receiver_name = receiver.utf8_text(source.as_bytes()).ok()?;
    let parameters = helper.child_by_field_name("parameters")?;
    let mut positional_ordinal = 0;
    let mut keyword_only = false;
    for parameter in node_children(parameters) {
        if parameter.kind() == "keyword_separator" {
            keyword_only = true;
            continue;
        }
        if parameter.kind() == "list_splat_pattern" {
            keyword_only = true;
            continue;
        }
        if parameter.kind() == "dictionary_splat_pattern" {
            continue;
        }
        let Some(name) = parameter_name_node(parameter) else {
            continue;
        };
        let name_text = name.utf8_text(source.as_bytes()).ok()?;
        if name_text == receiver_name {
            return Some((positional_ordinal, Box::from(name_text), keyword_only));
        }
        if !keyword_only {
            positional_ordinal += 1;
        }
    }
    None
}

fn nested_helper_direct_calls<'tree>(
    outer: Node<'tree>,
    helper: Node<'tree>,
    source: &str,
) -> Result<Vec<Node<'tree>>, UnknownReason> {
    if helper
        .parent()
        .is_some_and(|parent| parent.kind() == "decorated_definition")
    {
        return Err(UnknownReason::UncertainFlow);
    }
    let Some(body) = outer.child_by_field_name("body") else {
        return Err(UnknownReason::UncertainFlow);
    };
    let helper_block = helper.parent();
    if helper_block.is_none_or(|block| block.parent() != Some(outer) || block != body) {
        return Err(UnknownReason::UncertainFlow);
    }
    let Some(name_node) = helper.child_by_field_name("name") else {
        return Err(UnknownReason::UncertainFlow);
    };
    let Ok(name) = name_node.utf8_text(source.as_bytes()) else {
        return Err(UnknownReason::UncertainFlow);
    };
    let mut calls = Vec::new();
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        if node == name_node {
            continue;
        }
        if node.kind() == "identifier" && node.utf8_text(source.as_bytes()).ok() == Some(name) {
            if enclosing_function_definition(node) != Some(outer)
                || !nested_helper_reference_runs_in_outer_scope(node, outer)
            {
                return Err(UnknownReason::UncertainFlow);
            }
            let direct_callee = node.parent().is_some_and(|parent| {
                parent.kind() == "call" && parent.child_by_field_name("function") == Some(node)
            });
            if !direct_callee {
                return Err(UnknownReason::UncertainFlow);
            }
            calls.push(node.parent().expect("a direct callee has a call parent"));
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    if calls.is_empty() {
        return Err(UnknownReason::UnmodeledLoad);
    }
    Ok(calls)
}

fn nested_helper_argument_expression<'tree>(
    call: Node<'tree>,
    parameter_name: &str,
    positional_ordinal: usize,
    keyword_only: bool,
    source: &str,
) -> Result<Node<'tree>, UnknownReason> {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Err(UnknownReason::UnmodeledLoad);
    };
    let mut positional = 0;
    let mut positional_match = None;
    let mut keyword_match = None;
    for argument in node_children(arguments) {
        match argument.kind() {
            "comment" => {}
            "keyword_argument" => {
                if argument
                    .child_by_field_name("name")
                    .and_then(|name| name.utf8_text(source.as_bytes()).ok())
                    == Some(parameter_name)
                {
                    keyword_match = argument.child_by_field_name("value");
                }
            }
            "list_splat" | "dictionary_splat" => {
                return Err(UnknownReason::UnmodeledLoad);
            }
            _ => {
                if positional == positional_ordinal {
                    positional_match = Some(argument);
                }
                positional += 1;
            }
        }
    }
    if keyword_only {
        keyword_match.ok_or(UnknownReason::UnmodeledLoad)
    } else if positional_match.is_some() && keyword_match.is_some() {
        Err(UnknownReason::UnmodeledLoad)
    } else {
        positional_match
            .or(keyword_match)
            .ok_or(UnknownReason::UnmodeledLoad)
    }
}

/// Whether a workspace class can shadow an inherited modeled member through
/// class state or an instance/dynamic write. This intentionally errs toward
/// no narrowing: an unnameable dynamic write is enough to invalidate the
/// external member contract.
fn python_class_member_shadowed_bounded(
    python: &PythonAnalyzer,
    owner: &CodeUnit,
    member: &str,
) -> Option<bool> {
    let prepared = current_indexed_prepared(python, owner.source())?;
    let class = class_node_for_unit(python, &prepared, owner)?;
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
    let mut stack = vec![class];
    while let Some(node) = stack.pop() {
        if !session.scope_step() {
            return None;
        }
        if node != class && class_definition_node(node).is_some() {
            continue;
        }
        if writes_member_name(node, prepared.source(), member) {
            return Some(true);
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    python
        .indexed_source_matches(owner.source(), prepared.source())
        .then_some(false)
}

fn python_class_hierarchy_member_unshadowed_bounded(
    python: &PythonAnalyzer,
    owner: &CodeUnit,
    member: &str,
) -> Option<bool> {
    let mut owners = vec![owner.clone()];
    let WalkRead::Ready { answer, .. } = python.validated_ancestors(owner) else {
        return None;
    };
    owners.extend(answer.edges);
    for owner in owners {
        match python_class_member_shadowed_bounded(python, &owner, member) {
            Some(false) => {}
            Some(true) => return Some(false),
            None => return None,
        }
    }
    Some(true)
}

fn external_instance_method_present_on_owner(
    overlay: &SemanticModelOverlay,
    owner_id: &str,
    member: &str,
) -> bool {
    let Some(record) = python_external_member_declaration(overlay, owner_id, member) else {
        return false;
    };
    record.language == Language::Python.config_label()
        && record.kind == SemanticModelSymbolKind::Method
        && !record.is_static()
        && record.has_receiver()
        && !record.provenance.ambiguous
        && record.provenance.completeness == SemanticModelCompleteness::Complete
}

fn complete_builtin_external_class(overlay: &SemanticModelOverlay, class: &ClassIdentity) -> bool {
    let ClassIdentity::External {
        qualified_name,
        symbol_id,
    } = class
    else {
        return false;
    };
    if !qualified_name.starts_with("builtins.") {
        return false;
    }
    let matched = overlay.symbols_with_id_for(symbol_id, "python");
    let [record] = matched.records.as_slice() else {
        return false;
    };
    record.language == Language::Python.config_label()
        && record.owner_id.is_none()
        && record.kind == SemanticModelSymbolKind::Class
        && record.qualified_name == qualified_name.as_ref()
        && !record.provenance.ambiguous
        && record.provenance.completeness == SemanticModelCompleteness::Complete
}

fn selected_definition_at_node(
    request: &mut PythonReceiverRequest<'_>,
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    node: Node<'_>,
    cancellation: Option<&CancellationToken>,
) -> Option<DefinitionLookupOutcome> {
    // A budget stop, a cancellation or a store error yields no outcome, which
    // the caller treats as no proof; the enclosing solve observes the same
    // cancellation token and stops.
    let (outcome, _) = value_definition_at_range_with_request(
        request,
        python,
        file,
        prepared.source(),
        prepared.tree(),
        node.start_byte()..node.end_byte(),
        cancellation,
    )
    .ok()??;
    Some(outcome)
}

/// A decorator can replace the class value even when its source declaration
/// has an ordinary metaclass. Only exact reviewed direct/factory contracts
/// establish that the declared identity survives every decorator application.
fn class_decorators_preserve_identity(
    workspace: &WorkspaceAnalyzer,
    python: &PythonAnalyzer,
    owner: &CodeUnit,
    prepared: &PreparedSyntaxTree,
    class: Node<'_>,
) -> Option<bool> {
    let Some(decorated) = class_decoration(class) else {
        return Some(true);
    };
    let snapshot = workspace.analyzer().active_semantic_model_snapshot()?;
    let overlay = snapshot.semantic_model_overlay()?;
    let active = snapshot.active_models();
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
    let mut cursor = decorated.walk();
    for decorator in decorated.named_children(&mut cursor) {
        if !session.scope_step() {
            return None;
        }
        if decorator.kind() != "decorator" {
            continue;
        }
        let mut decorator_cursor = decorator.walk();
        let mut expressions = decorator
            .named_children(&mut decorator_cursor)
            .filter(|node| !node.is_extra());
        let expression = expressions.next()?;
        if expressions.next().is_some() {
            return None;
        }
        let mut keywords = Vec::new();
        let callee = if expression.kind() == "call" {
            let arguments = expression.child_by_field_name("arguments")?;
            let mut names = HashSet::default();
            let mut argument_cursor = arguments.walk();
            for argument in arguments
                .named_children(&mut argument_cursor)
                .filter(|node| !node.is_extra())
            {
                if !session.scope_step() || argument.kind() != "keyword_argument" {
                    return None;
                }
                let name = argument
                    .child_by_field_name("name")?
                    .utf8_text(prepared.source().as_bytes())
                    .ok()?;
                let value = match argument.child_by_field_name("value")?.kind() {
                    "true" => true,
                    "false" => false,
                    _ => return None,
                };
                if !names.insert(name) {
                    return None;
                }
                keywords.push((name, value));
            }
            expression.child_by_field_name("function")?
        } else {
            expression
        };
        // An open or workspace decorator is unproven, so the identity stays open (#10484).
        let (module, member) = native_external_symbol(python, owner.source(), prepared, callee)?;
        let canonical = format!("{module}.{member}");
        let symbols = overlay.symbols_named_for(&canonical, "python");
        let [symbol] = symbols.records.as_slice() else {
            return None;
        };
        if symbol.qualified_name != canonical
            || symbol.language != Language::Python.config_label()
            || symbol.kind != SemanticModelSymbolKind::Function
            || symbol.has_receiver()
            || symbol.provenance.ambiguous
            || !symbol.has_complete_callable_shape_evidence()
            || symbol.structured_signature().is_none()
        {
            return None;
        }
        let arity = if expression.kind() == "call" {
            u32::try_from(keywords.len()).ok()?
        } else {
            1
        };
        let matched = active.procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
            Language::Python.config_label(),
            &module,
            &member,
            false,
            arity,
        ));
        if matched.disposition != SemanticModelMatchDisposition::Unique
            || matched.records.len() != 1
        {
            return None;
        }
        let selected = &matched.records[0];
        let provenance = selected.provenance(active);
        if provenance.ambiguous || provenance.completeness != SemanticModelCompleteness::Complete {
            return None;
        }
        let identity = selected.class_decorator_identity()?;
        if expression.kind() == "call" {
            let allowed = identity.factory_keywords.as_ref()?;
            if keywords.iter().any(|(name, value)| {
                !allowed
                    .iter()
                    .any(|keyword| keyword.name == *name && keyword.allowed_values.contains(value))
            }) {
                return None;
            }
        } else if !identity.direct {
            return None;
        }
    }
    (session.scope_step() && python.indexed_source_matches(owner.source(), prepared.source()))
        .then_some(true)
}

fn workspace_class_uses_ordinary_metaclass(
    workspace: &WorkspaceAnalyzer,
    python: &PythonAnalyzer,
    owner: &CodeUnit,
    overlay: Option<&SemanticModelOverlay>,
) -> bool {
    let Some(prepared) = current_indexed_prepared(python, owner.source()) else {
        return false;
    };
    let Some(class) = class_node_for_unit(python, &prepared, owner) else {
        return false;
    };
    if class.child_by_field_name("body").is_none() {
        return false;
    }
    if class_decorators_preserve_identity(workspace, python, owner, &prepared, class) != Some(true)
    {
        return false;
    }
    let Some(superclasses) = class.child_by_field_name("superclasses") else {
        return true;
    };
    let mut cursor = superclasses.walk();
    for base in superclasses.named_children(&mut cursor) {
        if base.kind() != "keyword_argument" {
            continue;
        }
        let Some(name) = base.child_by_field_name("name") else {
            return false;
        };
        let Ok(name) = name.utf8_text(prepared.source().as_bytes()) else {
            return false;
        };
        if name != "metaclass" {
            // Other class-header keyword arguments are also metaclass- or
            // class-construction behavior not represented by this proof.
            return false;
        }
        let Some(value) = base.child_by_field_name("value") else {
            return false;
        };
        let identity = match resolve_class_at_span(
            workspace,
            owner.source().clone(),
            span_for_node(value),
            &prepared,
        ) {
            ClassSeed::Class(identity) => identity,
            ClassSeed::Classes(_)
            | ClassSeed::ClassWithOpenBound(_)
            | ClassSeed::ClassesWithOpenBound(_)
            | ClassSeed::Unknown(_)
            | ClassSeed::NotApplicable => return false,
        };
        if identity.qualified_name() != "builtins.type"
            || overlay.is_none_or(|overlay| !complete_builtin_external_class(overlay, &identity))
        {
            return false;
        }
    }
    true
}

fn external_seed(
    overlay: Option<&SemanticModelOverlay>,
    name: &str,
    cache: &mut ExternalClassCache,
) -> ClassSeed {
    match external_class_identity(overlay, Language::Python, name, None, cache) {
        Some(identity) => ClassSeed::Class(identity),
        None => ClassSeed::Unknown(UnknownReason::ExternalNotModeled),
    }
}

fn external_module_value_seed(
    overlay: &SemanticModelOverlay,
    module: &str,
    member: &str,
) -> Option<ClassSeed> {
    let qualified_name = format!("{module}.{member}");
    let matched = overlay.symbols_named_for(&qualified_name, "python");
    if matched.disposition != SemanticModelOverlayDisposition::Unique {
        return Some(ClassSeed::Unknown(UnknownReason::AmbiguousCallee));
    }
    let [symbol] = matched.records.as_slice() else {
        return Some(ClassSeed::Unknown(UnknownReason::AmbiguousCallee));
    };
    if symbol.language != Language::Python.config_label()
        || symbol.kind != SemanticModelSymbolKind::Field
    {
        return None;
    }
    if symbol.provenance.ambiguous {
        return Some(ClassSeed::Unknown(UnknownReason::AmbiguousCallee));
    }
    if symbol.provenance.completeness != SemanticModelCompleteness::Complete
        && symbol.proxied_type.is_none()
        && symbol.value_type.is_none()
    {
        return Some(ClassSeed::Unknown(UnknownReason::PackIncomplete));
    }
    let Some(declared_type) = symbol.proxied_type.as_ref().or(symbol.value_type.as_ref()) else {
        return Some(ClassSeed::Unknown(UnknownReason::ExternalNotModeled));
    };
    let mut cache = ExternalClassCache::default();
    let identity = match declared_type {
        TypeRef::Named {
            name,
            arguments,
            nullable: false,
        } if arguments.is_empty() => {
            external_class_identity(Some(overlay), Language::Python, name, None, &mut cache)
        }
        TypeRef::Declared {
            id,
            arguments,
            nullable: false,
        } if arguments.is_empty() => {
            let target = overlay.symbols_with_id_in_family(id, "python");
            if target.disposition != SemanticModelOverlayDisposition::Unique {
                return Some(ClassSeed::Unknown(UnknownReason::AmbiguousCallee));
            }
            let [target] = target.records.as_slice() else {
                return Some(ClassSeed::Unknown(UnknownReason::ExternalNotModeled));
            };
            external_class_identity(
                Some(overlay),
                Language::Python,
                &target.qualified_name,
                Some(id),
                &mut cache,
            )
        }
        _ => return Some(ClassSeed::Unknown(UnknownReason::ExternalNotModeled)),
    };
    Some(match identity {
        Some(identity) => ClassSeed::Class(identity),
        None => ClassSeed::Unknown(UnknownReason::ExternalNotModeled),
    })
}

/// What the native definition lookup selects for `reference` (#5658).
///
/// One request per call: the probes here run from many unrelated entry points
/// that share no operation.
fn native_imported_symbol(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
) -> NativeImportedSymbol {
    native_imported_symbol_with(
        python,
        file,
        prepared,
        reference,
        python.inner.active_query_cancellation(),
    )
}

/// Whether `node` is a static name path: attributes (`object` followed) and parentheses
/// down to an identifier root. Any other root (call, subscript, await, literal,
/// conditional, lambda) is a computed value. Syntax only: no session, no store read.
fn is_static_name_path(node: Node<'_>) -> bool {
    let mut current = node;
    loop {
        match current.kind() {
            "identifier" => return true,
            // Each step is a plain `.name` access, as for the static value paths.
            "attribute" => match (
                current.child_by_field_name("attribute"),
                current.child_by_field_name("object"),
            ) {
                (Some(attribute), Some(object)) if attribute.kind() == "identifier" => {
                    current = object;
                }
                _ => return false,
            },
            // Comments inside the parentheses are extras, not operands: the same single
            // non-extra child rule as `python_parenthesized_expression_child`.
            "parenthesized_expression" => {
                let mut cursor = current.walk();
                let mut operands = current
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra());
                let (Some(inner), None) = (operands.next(), operands.next()) else {
                    return false;
                };
                current = inner;
            }
            _ => return false,
        }
    }
}

/// [`native_imported_symbol`] with the lookups stopped by `cancellation`. The only
/// early answer is syntactic: a node that is neither a name nor an attribute path names
/// nothing to look up. Every other reference is one native lookup, bounded by the
/// lookup budget and the token; a stop or failure is the lookup's own (open, and
/// execution dependent through the lookup's session).
fn native_imported_symbol_with(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
    cancellation: Option<CancellationToken>,
) -> NativeImportedSymbol {
    // An import-bound name is spelled by a name path. A computed receiver anywhere under
    // the path (a call or subscript, however many attributes follow it) needs step-wise
    // typing whose cost the lookup budget does not yet bound (#20514). The checks look at
    // node kinds only: no lookup, nothing that depends on cancellation.
    if !matches!(reference.kind(), "identifier" | "attribute") {
        return NativeImportedSymbol::Open("not a name or attribute node".to_owned());
    }
    if !is_static_name_path(reference) {
        return NativeImportedSymbol::Open("receiver is a computed value".to_owned());
    }
    // The operation lives on the heap: this frame sits under the type-flow solve and over
    // the whole native lookup, so it stays small.
    let mut operation =
        Box::new(PythonDefinitionBatchOperation::new(python).with_cancellation(cancellation));
    python_native_imported_symbol(
        python,
        file,
        prepared.source(),
        prepared.tree(),
        reference,
        &mut operation,
    )
}

/// Whether the lookup selects a module for the identifier `reference`: a modeled
/// module declaration, or a plain `import name` crossing an unindexed boundary
/// (no installed provider or model covers the module). The import form is the
/// reaching binding the lookup selected for this reference in its own scope: a
/// `from pkg import name` binding is not proof, since `name` may be a class or a
/// function. At most two native lookups run, each bounded by the lookup budget and
/// stopped by `cancellation`.
fn native_reference_selects_module(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
    cancellation: &CancellationToken,
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
    use brokk_bifrost_core::analyzer::resolution_facts::PythonNativeImportForm;
    if reference.kind() != "identifier" {
        return false;
    }
    let range = reference.start_byte()..reference.end_byte();
    let mut operation =
        PythonDefinitionBatchOperation::new(python).with_cancellation(Some(cancellation.clone()));
    let Ok(Some(answer)) = operation.definition_at_range(
        python,
        file,
        prepared.source(),
        prepared.tree(),
        range.clone(),
    ) else {
        return false;
    };
    let outcome = answer.0;
    if !outcome.definitions.is_empty() || outcome.lexical_definition.is_some() {
        return false;
    }
    match outcome.status {
        DefinitionLookupStatus::Resolved => matches!(
            outcome.modeled_definitions.as_slice(),
            [symbol] if symbol.kind == SemanticModelSymbolKind::Module
        ),
        DefinitionLookupStatus::UnresolvableImportBoundary => matches!(
            operation
                .selected_import_facts_at_range(
                    python,
                    file,
                    prepared.source(),
                    prepared.tree(),
                    range,
                )
                .as_deref(),
            Ok([facts]) if facts.form == PythonNativeImportForm::Module && facts.unique
        ),
        _ => false,
    }
}

/// What an attribute callee denotes, from the native selection.
///
/// `Open` is neither a method nor a value: the lookup could not decide, as for a
/// descriptor field or a member a dynamic write may replace (#10345).
#[derive(Debug, PartialEq, Eq)]
enum AttributeCalleeKind {
    Class,
    Function,
    Value,
    Open,
    NotBound,
}

fn native_attribute_callee_kind(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    callee: Node<'_>,
) -> AttributeCalleeKind {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind as Kind;
    // The lookup is bounded by the lookup budget and stopped by the active query's token.
    match native_imported_symbol_with(
        python,
        file,
        prepared,
        callee,
        python.inner.active_query_cancellation(),
    ) {
        NativeImportedSymbol::Workspace(unit) if unit.is_class() => AttributeCalleeKind::Class,
        NativeImportedSymbol::Workspace(unit) if unit.is_function() => {
            AttributeCalleeKind::Function
        }
        NativeImportedSymbol::Workspace(_) => AttributeCalleeKind::Value,
        NativeImportedSymbol::External { kind, .. } => match kind {
            Some(
                Kind::Class
                | Kind::Enum
                | Kind::Struct
                | Kind::Record
                | Kind::Interface
                | Kind::Trait,
            ) => AttributeCalleeKind::Class,
            Some(Kind::Function | Kind::Method | Kind::Constructor) => {
                AttributeCalleeKind::Function
            }
            Some(_) => AttributeCalleeKind::Value,
            None => AttributeCalleeKind::Open,
        },
        NativeImportedSymbol::Open(_) => AttributeCalleeKind::Open,
        NativeImportedSymbol::NotBound => AttributeCalleeKind::NotBound,
    }
}

/// The module and member the native lookup selects for `reference` as an
/// import-bound external symbol: a module-level declaration named through an
/// import. A member the lookup reached through a value's type (`server.serve`
/// for `server = Server()`) is not one, and neither are a workspace
/// declaration, an unbound name and an open lookup. A positive caller treats
/// them alike; a caller that must tell them apart reads [`native_imported_symbol`].
fn native_external_symbol(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
) -> Option<(String, String)> {
    match native_imported_symbol(python, file, prepared, reference) {
        NativeImportedSymbol::External {
            module,
            member,
            class_member: false,
            ..
        } => Some((module, member)),
        NativeImportedSymbol::External { .. }
        | NativeImportedSymbol::Workspace(_)
        | NativeImportedSymbol::Open(_)
        | NativeImportedSymbol::NotBound => None,
    }
}

/// Whether the selected import spells the pair the lookup declared for `reference`. The
/// mutation guard of the module-value caller keys on this pair, and workspace writes use
/// the spelling the selected import gives (`io.BytesIO = fake`). A declaration the lookup
/// reached through a re-export names its declaring module, which a write through the
/// spelled name does not touch, so a differing pair is open. The spelling is the selected
/// binding's own, in this reference's scope; no other import is read. A failed or
/// stopped read proves nothing.
fn declared_pair_is_spelled(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
    module: &str,
    member: &str,
) -> bool {
    let mut operation = PythonDefinitionBatchOperation::new(python)
        .with_cancellation(python.inner.active_query_cancellation());
    let Ok(facts) = operation.selected_import_facts_at_range(
        python,
        file,
        prepared.source(),
        prepared.tree(),
        reference.start_byte()..reference.end_byte(),
    ) else {
        return false;
    };
    let [selected] = facts.as_slice() else {
        return false;
    };
    let [spelled_module @ .., spelled_member] = selected.spelled.as_slice() else {
        return false;
    };
    selected.unique && spelled_module.join(".") == module && spelled_member == member
}

/// The module, member and class seed of the module value an import binds
/// `reference` to: `os.environ` after `import os`, or `environ` after
/// `from os import environ`.
///
/// The import binder proves the module and member by identity, so a shadowed or
/// rebound module name never reaches the declared field.
fn imported_external_module_value(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
) -> Option<(String, String, ClassSeed)> {
    let python = python_analyzer(workspace);
    let (module, member) = native_external_symbol(python, file, prepared, reference)?;
    if !declared_pair_is_spelled(python, file, prepared, reference, &module, &member) {
        return None;
    }
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()?;
    let seed = external_module_value_seed(&overlay, &module, &member)?;
    Some((module, member, seed))
}

/// The exact external classes a module value seed names, as an access-chain origin.
fn exact_external_module_value(seed: ClassSeed) -> Option<PythonExactResultValue> {
    match seed {
        ClassSeed::Class(class @ ClassIdentity::External { .. }) => Some(
            PythonExactResultValue::Classes(vec![class].into_boxed_slice()),
        ),
        ClassSeed::Classes(classes)
            if classes
                .iter()
                .all(|class| matches!(class, ClassIdentity::External { .. })) =>
        {
            Some(PythonExactResultValue::Classes(classes))
        }
        _ => None,
    }
}

/// The exact external classes of an attribute-form module value such as
/// `os.environ`, while the field still holds the module's own value.
///
/// A declared field type describes the module's own value, so a workspace write
/// to that member (`os.environ = fake`), or a module object that escapes to an
/// unseen writer, withholds the class instead of publishing it.
fn unreplaced_external_module_value(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
) -> Option<PythonExactResultValue> {
    let (module, member, seed) =
        imported_external_module_value(workspace, file, prepared, reference)?;
    let value = exact_external_module_value(seed)?;
    python_analyzer(workspace)
        .cached_module_member_mutation_free(&module, &member, || {
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::python_workspace_module_member_mutation_free(
                workspace.analyzer(),
                &module,
                &member,
                200_000,
                &|| true,
            )
        })
        .then_some(value)
}

fn imported_external_callable_binding(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
) -> Option<Result<(String, String), UnknownReason>> {
    // The builtin fallback needs the lookup's own decided NotBound plus the syntactic
    // unshadowed check. An open lookup (stopped, unavailable, ambiguous), a workspace
    // binding and a class member give no builtin.
    match native_imported_symbol(python, file, prepared, reference) {
        NativeImportedSymbol::External {
            module,
            member,
            class_member: false,
            ..
        } => return Some(Ok((module, member))),
        NativeImportedSymbol::NotBound => {}
        NativeImportedSymbol::External { .. }
        | NativeImportedSymbol::Workspace(_)
        | NativeImportedSymbol::Open(_) => return None,
    }
    if reference.kind() != "identifier" {
        return None;
    }
    let member = reference.utf8_text(prepared.source().as_bytes()).ok()?;
    match indexed_builtin_is_unshadowed(python, reference, prepared) {
        Some(true) => Some(Ok(("builtins".to_owned(), member.to_owned()))),
        Some(false) => None,
        None => Some(Err(UnknownReason::SemanticBudget)),
    }
}

/// Resolve an imported external function's return. An explicit exact class
/// set closes the result; a complete return annotation alone keeps its
/// ordinary open type bound. A typing.Any return stays an unknown value
/// because Any is not a runtime class.
fn imported_external_function_result_seed(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    expression: Node<'_>,
) -> Option<ClassSeed> {
    let python = python_analyzer(workspace);
    let (module, member) =
        match imported_external_callable_binding(python, file, prepared, expression)? {
            Ok(pair) => pair,
            Err(reason) => return Some(ClassSeed::Unknown(reason)),
        };
    let canonical = format!("{module}.{member}");
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()?;
    let symbols = overlay.symbols_named_for(&canonical, "python");
    if let [symbol] = symbols.records.as_slice() {
        if symbol.qualified_name != canonical
            || symbol.language != Language::Python.config_label()
            || symbol.kind != SemanticModelSymbolKind::Function
            || symbol.has_receiver()
            || symbol.provenance.ambiguous
            || (symbol.exact_return_classes.is_empty()
                && !symbol.has_complete_callable_shape_evidence())
        {
            return None;
        }
        let mut cache = ExternalClassCache::default();
        if !symbol.exact_return_classes.is_empty() {
            let classes = symbol
                .exact_return_classes
                .iter()
                .map(|class| match class {
                    brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named {
                        name,
                        nullable: false,
                        ..
                    } => external_class_identity(
                        Some(&overlay),
                        Language::Python,
                        name,
                        None,
                        &mut cache,
                    ),
                    brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared {
                        id,
                        nullable: false,
                        ..
                    } => external_class_identity(
                        Some(&overlay),
                        Language::Python,
                        "",
                        Some(id),
                        &mut cache,
                    ),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            return Some(python_dynamic_any_seed(ClassSeed::classes(classes)));
        }
        let returns = symbol.structured_signature()?.returns.as_ref()?;
        if python_type_ref_contains_any(&overlay, returns) {
            return Some(ClassSeed::Unknown(UnknownReason::UncertainFlow));
        }
        let class = match returns {
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named {
                name,
                nullable: false,
                ..
            } => external_class_identity(Some(&overlay), Language::Python, name, None, &mut cache),
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared {
                id,
                nullable: false,
                ..
            } => {
                external_class_identity(Some(&overlay), Language::Python, "", Some(id), &mut cache)
            }
            _ => None,
        }?;
        return Some(python_dynamic_any_seed(ClassSeed::ClassWithOpenBound(
            class,
        )));
    }
    if matches!(
        symbols.disposition,
        SemanticModelOverlayDisposition::Open(_)
    ) || brokk_bifrost_analysis::analyzer::semantic_model::overlay::runtime_slot_family_id(
        &symbols.records,
    )
    .is_none()
        || symbols.records.iter().any(|symbol| {
            symbol.qualified_name != canonical
                || symbol.language != Language::Python.config_label()
                || symbol.kind != SemanticModelSymbolKind::Function
                || symbol.has_receiver()
                || symbol.owner_id.is_none()
                || (symbol.exact_return_classes.is_empty()
                    && !symbol.has_complete_callable_shape_evidence())
        })
    {
        return None;
    }
    let mut cache = ExternalClassCache::default();
    let mut classes = Vec::new();
    let mut open = symbols.records.len() > 1;
    for symbol in &symbols.records {
        let returns = if symbol.exact_return_classes.is_empty() {
            open = true;
            std::slice::from_ref(symbol.structured_signature()?.returns.as_ref()?)
        } else {
            &symbol.exact_return_classes
        };
        for result in returns {
            if python_type_ref_contains_any(&overlay, result) {
                return Some(ClassSeed::Unknown(UnknownReason::UncertainFlow));
            }
            let class = match result {
                TypeRef::Named {
                    name,
                    nullable: false,
                    ..
                } => external_class_identity(
                    Some(&overlay),
                    Language::Python,
                    name,
                    None,
                    &mut cache,
                ),
                TypeRef::Declared {
                    id,
                    nullable: false,
                    ..
                } => external_class_identity(
                    Some(&overlay),
                    Language::Python,
                    "",
                    Some(id),
                    &mut cache,
                ),
                _ => None,
            }?;
            classes.push(class);
        }
    }
    Some(python_dynamic_any_seed(if open {
        match ClassSeed::classes_with_open_bound(classes) {
            ClassSeed::ClassesWithOpenBound(classes) if classes.len() == 1 => {
                ClassSeed::ClassWithOpenBound(classes.into_vec().remove(0))
            }
            seed => seed,
        }
    } else {
        ClassSeed::classes(classes)
    }))
}

/// Whether a base spelling names a typing marker rather than a class that
/// contributes members.
///
/// `Generic` and `Protocol` exist to carry type parameters. Typeshed spells
/// `Generic` as a variable annotated `type[_Generic]` and `Protocol` as a
/// `_SpecialForm`, so neither resolves as a class at all, and a class that
/// names one would otherwise have a base nothing can resolve. The stub
/// producer already drops both when it records a hierarchy; this is the same
/// rule on the workspace side.
fn python_typing_marker_base(python: &PythonAnalyzer, owner: &CodeUnit, raw: &str) -> bool {
    let raw = raw.trim();
    let Some(prepared) = current_indexed_prepared(python, owner.source()) else {
        return false;
    };
    let Some(class) = class_node_for_unit(python, &prepared, owner) else {
        return false;
    };
    let Some(bases) = class.child_by_field_name("superclasses") else {
        return false;
    };
    let mut cursor = bases.walk();
    let Some(base) = bases
        .named_children(&mut cursor)
        .filter(|base| base.kind() != "keyword_argument")
        .map(python_base_origin_node)
        .find(|base| base.utf8_text(prepared.source().as_bytes()) == Ok(raw))
    else {
        return false;
    };
    let Some((module, member)) = native_external_symbol(python, owner.source(), &prepared, base)
    else {
        return false;
    };
    matches!(
        format!("{module}.{member}").as_str(),
        "typing.Protocol"
            | "typing.Generic"
            | "typing_extensions.Protocol"
            | "typing_extensions.Generic"
    )
}

fn python_class_has_protocol_base(python: &PythonAnalyzer, owner: &CodeUnit) -> bool {
    let Some(prepared) = current_indexed_prepared(python, owner.source()) else {
        return true;
    };
    let Some(class) = class_node_for_unit(python, &prepared, owner) else {
        return true;
    };
    let Some(bases) = class.child_by_field_name("superclasses") else {
        return false;
    };
    let mut cursor = bases.walk();
    bases
        .named_children(&mut cursor)
        .filter(|base| base.kind() != "keyword_argument")
        .map(python_base_origin_node)
        .any(|base| {
            // An open lookup might be `Protocol`; only a decided answer clears the base.
            match native_imported_symbol(python, owner.source(), &prepared, base) {
                NativeImportedSymbol::External { module, member, .. } => matches!(
                    format!("{module}.{member}").as_str(),
                    "typing.Protocol" | "typing_extensions.Protocol"
                ),
                NativeImportedSymbol::Open(_) => true,
                NativeImportedSymbol::Workspace(_) | NativeImportedSymbol::NotBound => false,
            }
        })
}

fn python_class_declares_abstract_members(
    python: &PythonAnalyzer,
    owner: &CodeUnit,
) -> Option<HashMap<String, bool>> {
    let prepared = current_indexed_prepared(python, owner.source())?;
    let class = class_node_for_unit(python, &prepared, owner)?;
    let body = class.child_by_field_name("body")?;
    let mut members = HashMap::default();
    let mut cursor = body.walk();
    for declaration in body.named_children(&mut cursor) {
        let (definition, decorated) = match declaration.kind() {
            "decorated_definition" => {
                let mut cursor = declaration.walk();
                let Some(definition) = declaration
                    .named_children(&mut cursor)
                    .find(|child| child.kind() == "function_definition")
                else {
                    continue;
                };
                (definition, Some(declaration))
            }
            "function_definition" => (declaration, None),
            _ => continue,
        };
        let Some(name) = definition
            .child_by_field_name("name")
            .and_then(|name| name.utf8_text(prepared.source().as_bytes()).ok())
        else {
            continue;
        };
        let is_abstract = decorated.is_some_and(|decorated| {
            let mut cursor = decorated.walk();
            decorated
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "decorator")
                .filter_map(|decorator| decorator.named_child(0))
                .any(|expression| {
                    let target = if expression.kind() == "call" {
                        expression
                            .child_by_field_name("function")
                            .unwrap_or(expression)
                    } else {
                        expression
                    };
                    // An open decorator might be an abstract marker.
                    match native_imported_symbol(python, owner.source(), &prepared, target) {
                        NativeImportedSymbol::External { module, member, .. } => {
                            module == "abc"
                                && matches!(
                                    member.as_str(),
                                    "abstractmethod"
                                        | "abstractclassmethod"
                                        | "abstractstaticmethod"
                                        | "abstractproperty"
                                )
                        }
                        NativeImportedSymbol::Open(_) => true,
                        NativeImportedSymbol::Workspace(_) | NativeImportedSymbol::NotBound => {
                            false
                        }
                    }
                })
        });
        members.insert(name.to_owned(), is_abstract);
    }
    Some(members)
}

fn python_class_hierarchy_has_abstract_members(python: &PythonAnalyzer, class: &CodeUnit) -> bool {
    let WalkRead::Ready {
        direct_by_owner, ..
    } = python.validated_ancestors(class)
    else {
        return true;
    };
    let mut frontier = vec![class.clone()];
    let mut seen = HashSet::default();
    let mut nearest_members: HashMap<String, (usize, bool)> = HashMap::default();
    let mut distance = 0;
    while !frontier.is_empty() {
        let mut next = Vec::new();
        for owner in frontier {
            if !seen.insert(owner.clone()) {
                continue;
            }
            let Some(declarations) = python_class_declares_abstract_members(python, &owner) else {
                return true;
            };
            for (name, is_abstract) in declarations {
                match nearest_members.entry(name) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert((distance, is_abstract));
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry)
                        if entry.get().0 == distance =>
                    {
                        entry.get_mut().1 |= is_abstract;
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {}
                }
            }
            let Some(direct) = direct_by_owner.get(&owner) else {
                return true;
            };
            next.extend(direct.edges.iter().cloned());
        }
        frontier = next;
        distance += 1;
    }
    nearest_members
        .values()
        .any(|(_, is_abstract)| *is_abstract)
}

fn external_hierarchy_has_protocol_or_abstract_members(
    workspace: &WorkspaceAnalyzer,
    ancestors: &[ClassIdentity],
) -> bool {
    let Some(overlay) = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()
    else {
        return ancestors
            .iter()
            .any(|ancestor| matches!(ancestor, ClassIdentity::External { .. }));
    };
    for ancestor in ancestors {
        let ClassIdentity::External { symbol_id, .. } = ancestor else {
            continue;
        };
        let matched = overlay.symbols_with_id_in_family(symbol_id, "python");
        let [_symbol] = matched.records.as_slice() else {
            return true;
        };
        let Some(mro) = python_external_class_mro(&overlay, symbol_id) else {
            return true;
        };
        if mro.iter().any(|id| {
            let records = python_external_class_records(&overlay, id);
            records.is_empty()
                || records.iter().any(|owner| {
                    !overlay.owner_surface(owner).gaps.is_empty()
                        || owner.declaration_is_abstract()
                        || matches!(
                            owner.qualified_name.as_str(),
                            "typing.Protocol" | "typing_extensions.Protocol"
                        )
                })
                || records.iter().any(|owner| {
                    overlay
                        .members_of_in_family(&owner.id, "python")
                        .records
                        .iter()
                        .any(|member| member.declaration_is_abstract())
                })
        }) {
            return true;
        }
    }
    false
}

fn declared_parameter_annotation_at_span(
    prepared: &PreparedSyntaxTree,
    span: SourceSpan,
) -> Option<(Node<'_>, Node<'_>)> {
    let mut node = node_at_span(prepared, span)?;
    while !matches!(node.kind(), "function_definition" | "lambda") {
        node = node.parent()?;
    }
    let layout = formal_parameter_slots_for_owner(Language::Python, node, prepared.source())?;
    let mut slots = layout.slots.iter().filter(|slot| {
        slot.declaration_range.start_byte <= span.start_byte() as usize
            && span.end_byte() as usize <= slot.declaration_range.end_byte
    });
    let slot = slots.next()?;
    if slots.next().is_some() {
        return None;
    }
    let declaration = node.named_descendant_for_byte_range(
        slot.declaration_range.start_byte,
        slot.declaration_range.end_byte,
    )?;
    let annotation = match declaration.kind() {
        "typed_parameter" | "typed_default_parameter" => declaration.child_by_field_name("type")?,
        _ => return None,
    };
    Some((node, annotation))
}

/// Whether this exact base expression is an unshadowed intrinsic builtin
/// root with no source declaration in the active workspace.
pub(crate) fn python_intrinsic_base_is_unshadowed(
    python: &PythonAnalyzer,
    owner: &CodeUnit,
    raw: &str,
) -> bool {
    let name = raw.trim();
    if name != "object" && crate::analyzer::python::python_builtin_exception_name(name).is_none() {
        return false;
    }
    let Some(prepared) = current_indexed_prepared(python, owner.source()) else {
        return false;
    };
    let Some(class) = class_node_for_unit(python, &prepared, owner) else {
        return false;
    };
    let Some(bases) = class.child_by_field_name("superclasses") else {
        return false;
    };
    let mut cursor = bases.walk();
    let Some(base) = bases
        .named_children(&mut cursor)
        .filter(|base| base.kind() != "keyword_argument")
        .map(python_base_origin_node)
        .find(|base| base.utf8_text(prepared.source().as_bytes()) == Ok(name))
    else {
        return false;
    };
    base.kind() == "identifier"
        && base.utf8_text(prepared.source().as_bytes()) == Ok(name)
        // The proof is "nothing is bound here", so it needs the lookup's own
        // NotBound. A workspace or external binding, or an open lookup, is not it.
        && matches!(
            native_imported_symbol(python, owner.source(), &prepared, base),
            NativeImportedSymbol::NotBound
        )
        && indexed_builtin_is_unshadowed(python, base, &prepared) == Some(true)
}

/// Python supplies the default `object` behavior even when the active pack
/// omits the builtin's declaration.
fn python_default_object_base(python: &PythonAnalyzer, owner: &CodeUnit, raw: &str) -> bool {
    raw.trim() == "object" && python_intrinsic_base_is_unshadowed(python, owner, raw)
}

/// The active model's class for one canonical dotted name.
///
/// The name index admits aliases and simple-name postings, so a match is a
/// proof of this name only when the record's own qualified name is the name
/// asked for, or when the name is one of the record's exact exported aliases.
/// A terminal-name posting alone is not proof of a base.
pub(crate) fn exact_external_class_name(
    overlay: Option<&SemanticModelOverlay>,
    qualified_name: &str,
    cache: &mut ExternalClassCache,
) -> Option<ClassIdentity> {
    exact_external_class_name_with_visits(overlay, qualified_name, cache, &mut || {
        Ok::<_, std::convert::Infallible>(())
    })
    .unwrap_or_else(|never| match never {})
}

pub(crate) fn exact_external_class_name_with_visits<E>(
    overlay: Option<&SemanticModelOverlay>,
    qualified_name: &str,
    cache: &mut ExternalClassCache,
    visit: &mut impl FnMut() -> Result<(), E>,
) -> Result<Option<ClassIdentity>, E> {
    brokk_bifrost_analysis::analyzer::semantic_model::python_runtime_bases::exact_external_class_name_with_visits(
        overlay, qualified_name, cache, visit,
    )
}

// Capture the complete reconciliation of one owner, including source reads.
fn with_owner_reconciliation<T>(
    python: &PythonAnalyzer,
    reconcile: impl FnOnce() -> T,
) -> Result<T, QueryReadIncomplete> {
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(python);
    let value = reconcile();
    let causes = scope.captured_read_incompleteness();
    let cancelled = python
        .inner
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled());
    if cancelled
        || causes
            .iter()
            .any(QueryReadIncomplete::belongs_to_leader_request)
    {
        return Err(QueryReadIncomplete::Cancelled);
    }
    if let Some(stop) = causes
        .into_iter()
        .find(QueryReadIncomplete::is_execution_dependent)
    {
        return Err(stop);
    }
    Ok(value)
}

fn with_owner_raw_bases<T>(
    python: &PythonAnalyzer,
    owner: &CodeUnit,
    reconcile: impl FnOnce(Vec<String>) -> T,
) -> Result<T, QueryReadIncomplete> {
    with_owner_reconciliation(python, || {
        let raw = python.inner.declared_raw_supertypes(owner);
        #[cfg(test)]
        crate::analyzer::python::hierarchy::WALK_TEST_MODE.with(|mode| {
            use brokk_bifrost_analysis::IAnalyzer;
            match mode.get() {
                Some("raw-stop") => {
                    python.record_query_incomplete(QueryReadIncomplete::BudgetRefusal)
                }
                Some("raw-cancel") => {
                    python.record_query_incomplete(QueryReadIncomplete::Cancelled)
                }
                Some("raw-store") => {
                    assert!(
                        raw.is_some(),
                        "the failed raw read must still return a value"
                    );
                    python.record_query_failure(
                        brokk_bifrost_analysis::analyzer::store::StoreError::new(
                            "injected raw store failure",
                        ),
                    );
                }
                _ => {}
            }
        });
        raw.map(reconcile)
    })?
    .ok_or(QueryReadIncomplete::ProviderNotPrepared)
}

/// Raw supertypes retain source spelling, not a resolved import identity. A
/// base spelling therefore resolves only through one of the base expression's
/// own bindings: the import binder for a name an import statement owns, or
/// the builtin surface for an unshadowed builtin name. A bare name that the
/// binder proves is an imported symbol resolves to that dependency's class;
/// the active model must confirm the class, and a name the model does not
/// model stays unresolved rather than falling back to a spelling match.
fn exact_external_base(
    python: &PythonAnalyzer,
    owner: &CodeUnit,
    overlay: Option<&SemanticModelOverlay>,
    raw: &str,
    cache: &mut ExternalClassCache,
) -> Option<ClassIdentity> {
    exact_external_base_with_lookup(python, owner, raw, &mut |name| {
        Ok::<_, std::convert::Infallible>(exact_external_class_name(overlay, name, cache))
    })
    .unwrap_or_else(|never| match never {})
}

/// Shared structural binding path. The runtime hierarchy supplies a budgeted
/// lookup; existing typing consumers supply the ordinary canonical lookup.
/// Failure to find a model never substitutes a name-only base proof.
pub(crate) fn exact_external_base_with_lookup<E>(
    python: &PythonAnalyzer,
    owner: &CodeUnit,
    raw: &str,
    lookup: &mut impl FnMut(&str) -> Result<Option<ClassIdentity>, E>,
) -> Result<Option<ClassIdentity>, E> {
    let raw = raw.trim();
    let Some(prepared) = current_indexed_prepared(python, owner.source()) else {
        return Ok(None);
    };
    let Some(class) = class_node_for_unit(python, &prepared, owner) else {
        return Ok(None);
    };
    let Some(bases) = class.child_by_field_name("superclasses") else {
        return Ok(None);
    };
    let mut cursor = bases.walk();
    let Some(base) = bases
        .named_children(&mut cursor)
        .filter(|base| base.kind() != "keyword_argument")
        .map(python_base_origin_node)
        .find(|base| base.utf8_text(prepared.source().as_bytes()) == Ok(raw))
    else {
        return Ok(None);
    };
    let cancellation = python.inner.active_query_cancellation();
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, cancellation.as_ref());
    let support = PythonDefinitionProvider::new(python, &session);
    exact_external_base_node_with_lookup(&support, owner, &prepared, base, lookup)
}

/// Selected-node binding shares the caller's resolver session. No raw spelling
/// search or new per-base session occurs on the runtime hierarchy route.
/// `base` may be a transported module-assignment RHS: use its actual lexical
/// position rather than locating the expression again in the owner's header.
pub(crate) fn exact_external_base_node_with_lookup<E>(
    support: &PythonDefinitionProvider<'_>,
    owner: &CodeUnit,
    prepared: &PreparedSyntaxTree,
    base: Node<'_>,
    lookup: &mut impl FnMut(&str) -> Result<Option<ClassIdentity>, E>,
) -> Result<Option<ClassIdentity>, E> {
    let python = support.analyzer();
    let session = support.session();
    if !session.scope_step() {
        return Ok(None);
    }
    let Ok(raw) = base.utf8_text(prepared.source().as_bytes()) else {
        return Ok(None);
    };
    let scope = AnalyzerQueryScope::new(python);
    let Some(local) = python_local_imported_symbol_bounded(
        support,
        scope.token(),
        owner.source(),
        prepared.source(),
        prepared.tree().root_node(),
        base,
    ) else {
        return Ok(None);
    };
    // The source route may have refused this module binding. Do not recover
    // the same uncertain lexical root through namespace/named/builtin lookup.
    // A proven function-local import is a different binding and bypasses this
    // caller-module check; source export admission still checks its owner.
    if local.is_none() {
        let Some(path) =
            brokk_bifrost_python::syntax::python_static_value_path_bounded(base, || {
                session.scope_step()
            })
            .flatten()
        else {
            return Ok(None);
        };
        let Some(root) = path.first() else {
            return Ok(None);
        };
        let Ok(name) = root.utf8_text(prepared.source().as_bytes()) else {
            return Ok(None);
        };
        if support.module_binding_unmutated_at_bounded(owner.source(), prepared, name, base)
            != Some(true)
        {
            return Ok(None);
        }
    }
    let identity = if let Some(selected) = local {
        let Some((module, member)) = selected.external_symbol_bounded(support) else {
            return Ok(None);
        };
        lookup(&format!("{module}.{member}"))?
    } else if base.kind() == "attribute" {
        let Some(canonical) = python_namespace_imported_class_name_bounded(
            support,
            scope.token(),
            owner.source(),
            prepared.source(),
            prepared.tree().root_node(),
            base,
        ) else {
            return Ok(None);
        };
        if canonical != raw {
            return Ok(None);
        }
        let Some((module, member)) = canonical.rsplit_once('.') else {
            return Ok(None);
        };
        if !python_external_model_namespace_available(support, module, member) {
            return Ok(None);
        }
        lookup(&canonical)?
    } else {
        let imported = if let Some((module, member)) = python_external_imported_symbol_bounded(
            support,
            scope.token(),
            owner.source(),
            prepared.source(),
            prepared.tree().root_node(),
            base,
        ) {
            lookup(&format!("{module}.{member}"))?
        } else {
            None
        };
        match imported {
            Some(identity) => Some(identity),
            None => {
                if base.kind() != "identifier" {
                    return Ok(None);
                }
                let Ok(name) = base.utf8_text(prepared.source().as_bytes()) else {
                    return Ok(None);
                };
                if !is_python_builtin_or_constant(name)
                    || builtin_base_is_unshadowed_with_module_admission_bounded(
                        base,
                        prepared.source(),
                        session,
                        |_, name, reference| {
                            support.module_binding_unmutated_at_bounded(
                                owner.source(),
                                prepared,
                                name,
                                reference,
                            )
                        },
                    ) != Some(true)
                {
                    return Ok(None);
                }
                let qualified = format!("builtins.{name}");
                // The supplied exact Python lookup proves exported alias
                // ownership; retain its canonical class identity.
                lookup(&qualified)?
            }
        }
    };
    Ok(identity.filter(|_| python.indexed_source_matches(owner.source(), prepared.source())))
}

/// Flatten the classes a guard names into one node per class.
///
/// `isinstance` accepts a tuple of classes and, since Python 3.10, a `|` union
/// of them. Both spell the same set. Returns false for a shape that is neither
/// a class reference nor a way of combining them, which leaves the guard
/// unresolved rather than half-read.
fn collect_guard_class_nodes<'tree>(node: Node<'tree>, nodes: &mut Vec<Node<'tree>>) -> bool {
    match node.kind() {
        "tuple" => {
            let mut cursor = node.walk();
            let children = node.named_children(&mut cursor).collect::<Vec<_>>();
            children
                .into_iter()
                .all(|child| collect_guard_class_nodes(child, nodes))
        }
        "binary_operator" => {
            let Some(operator) = node.child_by_field_name("operator") else {
                return false;
            };
            if operator.kind() != "|" {
                return false;
            }
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return false;
            };
            collect_guard_class_nodes(left, nodes) && collect_guard_class_nodes(right, nodes)
        }
        _ => {
            nodes.push(node);
            true
        }
    }
}

/// The class one guard class expression names: a workspace class by its
/// declaration, or a bare unshadowed builtin name through the builtin table.
fn guard_class_identity(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    class: Node<'_>,
) -> Result<ClassIdentity, UnknownReason> {
    let unmodeled = || UnknownReason::UnmodeledGuard {
        class: class
            .utf8_text(prepared.source().as_bytes())
            .expect("a class expression is within its prepared source")
            .into(),
    };
    match resolve_class_at_span(workspace, file.clone(), span_for_node(class), prepared) {
        ClassSeed::Class(identity) => Ok(identity),
        ClassSeed::Unknown(UnknownReason::SemanticBudget) => Err(UnknownReason::SemanticBudget),
        // The span lookup already tried builtin_class_reference on this identifier.
        ClassSeed::NotApplicable
        | ClassSeed::Classes(_)
        | ClassSeed::ClassWithOpenBound(_)
        | ClassSeed::ClassesWithOpenBound(_)
        | ClassSeed::Unknown(_) => Err(unmodeled()),
    }
}

brokk_bifrost_core::domain_memo_set! {
    /// Completed lexical facts are independent of models and workspace bindings.
    /// Exact source bytes and the reference position determine the answer. Keep
    /// them for one query only; an interrupted bounded walk never supplies a fact.
    struct PythonBuiltinShadowRequestMemo {
        // Certifying: exact source bytes (the prepared tree's digest) determine
        // the answer, and the caller holds that tree.
        answers: brokk_bifrost_core::domain_memo::CertifyingRegion<
            ([u8; 32], SourceSpan),
            bool,
            brokk_bifrost_core::domain_memo::DigestAuthority,
        >,
        ; test_only { walks: std::sync::atomic::AtomicUsize }
    }
}

impl PythonBuiltinShadowRequestMemo {
    fn unshadowed_with_module_admission(
        &self,
        reference: Node<'_>,
        prepared: &PreparedSyntaxTree,
        session: &ResolutionSession,
        module_admission: impl FnMut(Node<'_>, &str, Node<'_>) -> Option<bool>,
    ) -> Option<bool> {
        use brokk_bifrost_core::domain_memo::CertificationProof;
        if !session.scope_step() {
            return None;
        }
        let proof = CertificationProof::from_witness(prepared);
        let key = (prepared.source_sha256(), span_for_node(reference));
        if let Some(answer) = self.answers.get(&key, &proof).map(|hit| *hit.value()) {
            return session.scope_step().then_some(answer);
        }
        #[cfg(test)]
        self.walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let answer = builtin_base_is_unshadowed_with_module_admission_bounded(
            reference,
            prepared.source(),
            session,
            module_admission,
        )?;
        if !session.scope_step() {
            return None;
        }
        // A refused or closed region returns the complete answer anyway.
        drop(self.answers.insert(key, answer, &proof));
        session.scope_step().then_some(answer)
    }

    #[cfg(test)]
    fn unshadowed(
        &self,
        reference: Node<'_>,
        prepared: &PreparedSyntaxTree,
        session: &ResolutionSession,
    ) -> Option<bool> {
        self.unshadowed_with_module_admission(
            reference,
            prepared,
            session,
            |root, name, reference| {
                python_module_binding_unmutated_at_bounded(
                    root,
                    prepared.source(),
                    name,
                    reference,
                    || session.scope_step(),
                )
            },
        )
    }
}

pub(crate) fn indexed_builtin_is_unshadowed(
    python: &PythonAnalyzer,
    reference: Node<'_>,
    prepared: &PreparedSyntaxTree,
) -> Option<bool> {
    let cancellation = python.inner.active_query_cancellation();
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, cancellation.as_ref());
    let memo = python.active_query_request_memo::<super::module_binding_mutation::PythonModuleMutationRequestMemo>()
        .unwrap_or_else(|| python.standalone_request_memo());
    let module_admission = |_: Node<'_>, name: &str, reference: Node<'_>| {
        super::module_binding_mutation::module_binding_unmutated_in_prepared_bounded(
            &memo, prepared, name, reference, &session,
        )
    };
    if let Some(memo) = python.active_query_request_memo::<PythonBuiltinShadowRequestMemo>() {
        memo.unshadowed_with_module_admission(reference, prepared, &session, module_admission)
    } else {
        builtin_base_is_unshadowed_with_module_admission_bounded(
            reference,
            prepared.source(),
            &session,
            module_admission,
        )
    }
}

pub(crate) fn builtin_base_is_unshadowed(reference: Node<'_>, source: &str) -> Option<bool> {
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
    builtin_base_is_unshadowed_bounded(reference, source, &session)
}

fn builtin_base_is_unshadowed_bounded(
    reference: Node<'_>,
    source: &str,
    session: &ResolutionSession,
) -> Option<bool> {
    // Raw syntax-only callers have no owning analyzer/prepared source. Keep
    // their bounded adapter on the same low-level collector/evaluator.
    builtin_base_is_unshadowed_with_module_admission_bounded(
        reference,
        source,
        session,
        |root, name, reference| {
            python_module_binding_unmutated_at_bounded(root, source, name, reference, || {
                session.scope_step()
            })
        },
    )
}

fn builtin_base_is_unshadowed_with_module_admission_bounded(
    reference: Node<'_>,
    source: &str,
    session: &ResolutionSession,
    mut module_admission: impl FnMut(Node<'_>, &str, Node<'_>) -> Option<bool>,
) -> Option<bool> {
    let name = reference.utf8_text(source.as_bytes()).ok()?;
    if python_comprehension_binds_name_at_bounded(name, reference, source, || session.scope_step())?
        || python_type_parameter_binds_name_at_bounded(name, reference, source, || {
            session.scope_step()
        })?
    {
        return Some(false);
    }
    let mut current = reference;
    let mut crossed_callable_body = false;
    while let Some(scope) = current.parent() {
        if !session.scope_step() {
            return None;
        }
        let body = scope.child_by_field_name("body");
        let inside_body = body.is_some_and(|body| {
            body.start_byte() <= reference.start_byte() && reference.end_byte() <= body.end_byte()
        });
        if inside_body && matches!(scope.kind(), "function_definition" | "lambda") {
            let inventory =
                python_lexical_scope_inventory_bounded(scope, source, || session.scope_step())?;
            if inventory.name_resolution_at_bounded(name, reference, || session.scope_step())?
                != PythonLexicalNameResolution::Unbound
            {
                return Some(false);
            }
            crossed_callable_body = true;
        } else if scope.kind() == "module" {
            if !module_admission(scope, name, reference)? {
                return Some(false);
            }
            if python_module_or_class_scope_binds_name_bounded(scope, name, source, || {
                session.scope_step()
            })? {
                return Some(false);
            }
        } else if !crossed_callable_body && inside_body && scope.kind() == "class_definition" {
            let class_scope =
                PythonClassReferenceScope::new_bounded(scope, reference, || session.scope_step())?;
            let inventory = class_scope.collect_bounded(source, || session.scope_step())?;
            if inventory.name_resolution_at_bounded(name, reference, || session.scope_step())?
                == PythonLexicalNameResolution::Nonlocal
                || class_scope.binds_name_bounded(name, source, || session.scope_step())?
            {
                return Some(false);
            }
            // A nested class body cannot capture an outer class namespace.
            crossed_callable_body = true;
        }
        current = scope;
    }
    Some(true)
}

/// Whether an external class is `builtins.type` or derives from it.
///
/// Its instances are class objects, so their member surface is whatever class
/// each one is, not what this class declares.
fn external_class_derives_from_type(
    overlay: Option<&SemanticModelOverlay>,
    class: &ClassIdentity,
) -> bool {
    if class.qualified_name() == "builtins.type" {
        return true;
    }
    let ClassIdentity::External { symbol_id, .. } = class else {
        return false;
    };
    external_class_hierarchy(overlay, symbol_id)
        .ancestors
        .iter()
        .any(|ancestor| ancestor.qualified_name() == "builtins.type")
}

/// The modeled ancestry of an external class.
///
/// Without this every external class answered `unresolved_base`, so an
/// `isinstance(value, dict)` guard could never drop `builtins.list` and the
/// excluded classes survived into the narrowed arm. The active model publishes
/// the ancestry and says when it is incomplete, which is exactly the proof
/// `instance_relation` needs.
///
/// The descendant inventory stays unavailable and dynamic attributes stay
/// possible: a dependency's subclasses are not enumerable from a pack, and a
/// modeled surface is not evidence about attribute hooks. Consumers that prove
/// a closed member surface require both, so they are unaffected.
fn external_class_hierarchy(
    overlay: Option<&SemanticModelOverlay>,
    symbol_id: &str,
) -> ClassHierarchy {
    let Some(overlay) = overlay else {
        return ClassHierarchy::unknown();
    };
    let matched = overlay.symbols_with_id_in_family(symbol_id, "python");
    let [symbol] = matched.records.as_slice() else {
        return ClassHierarchy::unknown();
    };
    let mro = python_external_class_mro(overlay, symbol_id);
    let mut cache = ExternalClassCache::default();
    let mut ancestors = mro
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|record_id| record_id.as_str() != symbol.id)
        .filter_map(|record_id| {
            let record = exact_python_model_class(overlay, record_id)?;
            external_class_identity(
                Some(overlay),
                Language::Python,
                &record.qualified_name,
                Some(&record.id),
                &mut cache,
            )
        })
        .collect::<Vec<_>>();
    ancestors.sort_by(|left, right| left.qualified_name().cmp(right.qualified_name()));
    ancestors.dedup();
    ClassHierarchy {
        ancestors,
        descendants: brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::incomplete(brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable),
        unresolved_base: mro.as_ref().is_none_or(|classes| {
            classes.iter().any(|class_id| {
                exact_python_model_class(overlay, class_id)
                    .is_none_or(|class| overlay.gapped(&class.qualified_name).is_some())
            })
        }),
        dynamic_attributes: true,
    }
}

/// What the callee of a call that seeds a class says about reading a value.
enum CalleeRead {
    /// Neither proof decides: the seed stands.
    NotAValue,
    /// A proven non-class value: the seed is dropped.
    Value,
    /// The lookup cannot decide, as for a descriptor field or a member a
    /// dynamic write may replace: the seed becomes an explicit Unknown.
    Open,
}

/// Whether a call's callee reads a value rather than naming a class.
///
/// Calling a class constructs an instance of it; calling anything else runs
/// that value's `__call__` and produces a value this adapter cannot name. A
/// type lookup reports the same class for both shapes, so seeding a
/// constructed class needs the distinction made here. Only a proven value
/// rejects the seed, and an open lookup keeps the doubt as `Open`.
fn callee_read_proof(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    span: SourceSpan,
) -> CalleeRead {
    let Some(callee) = node_at_span(prepared, span) else {
        return CalleeRead::NotAValue;
    };
    match callee.kind() {
        "attribute" => {
            match native_attribute_callee_kind(python_analyzer(workspace), file, prepared, callee) {
                AttributeCalleeKind::Value => CalleeRead::Value,
                AttributeCalleeKind::Open => CalleeRead::Open,
                AttributeCalleeKind::Class
                | AttributeCalleeKind::Function
                | AttributeCalleeKind::NotBound => CalleeRead::NotAValue,
            }
        }
        _ => CalleeRead::NotAValue,
    }
}

brokk_bifrost_core::domain_memo_set! {
    /// Successful syntax-only answers retained for one active query. Exact source
    /// bytes determine these bindings; workspace/model identities do not. A stopped
    /// walk is never cached, and hits still check the current session for stopping.
    struct PythonModuleBindingRequestMemo {
        bindings: brokk_bifrost_core::domain_memo::CertifyingRegion<
            ([u8; 32], Box<str>),
            Option<PythonDirectScopeBindingKind>,
            brokk_bifrost_core::domain_memo::DigestAuthority,
        >,
    }
}

fn resolve_module_binding(
    prepared: &PreparedSyntaxTree,
    name: &str,
    session: &ResolutionSession,
) -> Option<Option<PythonDirectScopeBindingKind>> {
    python_unambiguous_module_binding_bounded(
        prepared.tree().root_node(),
        prepared.source(),
        name,
        || session.scope_step(),
    )
}

impl PythonModuleBindingRequestMemo {
    fn binding(
        &self,
        prepared: &PreparedSyntaxTree,
        name: &str,
        session: &ResolutionSession,
    ) -> Option<Option<PythonDirectScopeBindingKind>> {
        if !session.scope_step() {
            return None;
        }
        let proof = brokk_bifrost_core::domain_memo::CertificationProof::from_witness(prepared);
        let key = (prepared.source_sha256(), Box::<str>::from(name));
        if let Some(binding) = self.bindings.get(&key, &proof).map(|hit| *hit.value()) {
            return Some(binding);
        }
        let binding = resolve_module_binding(prepared, name, session)?;
        drop(self.bindings.insert(key, binding, &proof));
        Some(binding)
    }
}

fn module_binding(
    workspace: &WorkspaceAnalyzer,
    prepared: &PreparedSyntaxTree,
    name: &str,
    session: &ResolutionSession,
) -> Option<Option<PythonDirectScopeBindingKind>> {
    if let Some(memo) =
        python_analyzer(workspace).active_query_request_memo::<PythonModuleBindingRequestMemo>()
    {
        memo.binding(prepared, name, session)
    } else {
        resolve_module_binding(prepared, name, session)
    }
}

/// The seed for a bare name that denotes a module-level declaration or import.
///
/// A name that denotes a class evaluates to the class object itself, not to an
/// instance of it, and a name that denotes a function evaluates to the function
/// object. Answering `NotApplicable` contributed no atom at all, so such a
/// value reaching a parameter let that parameter's class set close without it
/// and the absent-member policy proved a member absent on the classes that did
/// survive (issue #3282).
///
/// The class-set domain cannot name a class object's member surface -- its
/// metaclass's members plus the class's own class-level attributes -- which is
/// what `ClassObject` says. A function object's class is likewise not a class
/// this domain names, and no reason states that specifically, so it keeps the
/// unnamed-flow remainder. An import whose target neither the workspace nor the
/// active model names keeps that remainder too: what it binds is unknown, which
/// is not the same as binding nothing.
///
/// The name denotes that declaration only when this module binds it exactly
/// once and nothing between the reference and that binding rebinds it. A name
/// a closer binding holds is a value read rather than a seed site: the flow
/// engine already carries whatever atoms that value has. A `global`
/// declaration does not shadow, it names the module binding, so a read under
/// one is seeded like any other.
fn declaration_reference_seed(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
) -> ClassSeed {
    debug_assert_eq!(
        reference.kind(),
        "identifier",
        "a declaration reference seed reads a bare name"
    );
    let source = prepared.source();
    let Ok(name) = reference.utf8_text(source.as_bytes()) else {
        return ClassSeed::NotApplicable;
    };
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
    let binding = match module_binding(workspace, prepared, name, &session) {
        None => return ClassSeed::Unknown(UnknownReason::SemanticBudget),
        binding => binding,
    };
    match module_binding_reaches_reference(reference, name, source, &session) {
        None => return ClassSeed::Unknown(UnknownReason::SemanticBudget),
        // A closer binding holds the name, so this reference reads that local,
        // parameter or comprehension target rather than the module's. That is
        // an ordinary value read and not a seed site: whatever produced the
        // closer binding already supplies the value's atoms through dataflow,
        // and an atom added here would only turn an exact row partial.
        Some(false) => return ClassSeed::NotApplicable,
        Some(true) => {}
    }
    if matches!(
        binding,
        Some(Some(PythonDirectScopeBindingKind::Other)) | Some(None)
    ) {
        if !python_reference_in_deferred_scope(reference) {
            return ClassSeed::NotApplicable;
        }
        return module_global_initializer_seed(workspace, file, prepared, name, &session);
    }
    let Some(Some(
        binding @ (PythonDirectScopeBindingKind::ClassDeclaration
        | PythonDirectScopeBindingKind::FunctionDeclaration
        | PythonDirectScopeBindingKind::Import),
    )) = binding
    else {
        return ClassSeed::NotApplicable;
    };
    if binding == PythonDirectScopeBindingKind::FunctionDeclaration {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    }
    if binding == PythonDirectScopeBindingKind::Import
        && import_binds_a_module(workspace, file, name)
    {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    }
    match resolve_class_at_span(workspace, file.clone(), span_for_node(reference), prepared) {
        ClassSeed::Class(_)
        | ClassSeed::Classes(_)
        | ClassSeed::ClassWithOpenBound(_)
        | ClassSeed::ClassesWithOpenBound(_) => ClassSeed::Unknown(UnknownReason::ClassObject),
        ClassSeed::Unknown(reason) => ClassSeed::Unknown(reason),
        ClassSeed::NotApplicable
            if binding == PythonDirectScopeBindingKind::Import
                && imported_external_class(workspace, file, prepared, reference).is_some() =>
        {
            ClassSeed::Unknown(UnknownReason::ClassObject)
        }
        ClassSeed::NotApplicable => ClassSeed::Unknown(UnknownReason::UncertainFlow),
    }
}

fn python_reference_in_deferred_scope(reference: Node<'_>) -> bool {
    let mut current = reference;
    while let Some(scope) = current.parent() {
        if matches!(
            scope.kind(),
            "function_definition" | "lambda" | "class_definition"
        ) && scope.child_by_field_name("body").is_some_and(|body| {
            body.start_byte() <= reference.start_byte() && reference.end_byte() <= body.end_byte()
        }) {
            return true;
        }
        current = scope;
    }
    false
}

fn module_global_initializer_seed(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    name: &str,
    session: &ResolutionSession,
) -> ClassSeed {
    let python = python_analyzer(workspace);
    let Some(facts) = python.module_global_source_facts(file, prepared, &|| session.scope_step())
    else {
        return ClassSeed::Unknown(UnknownReason::SemanticBudget);
    };
    if !facts.module_binds_name(name) {
        return ClassSeed::NotApplicable;
    }
    let Some(range) = facts.initializer_range(name) else {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    };
    let Some(selected_module) = super::mutation_facts::selected_module_name(python, file) else {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    };
    if !python.cached_module_member_mutation_free(
        &selected_module,
        name,
        || {
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::python_workspace_module_member_mutation_free(
                workspace.analyzer(),
                &selected_module,
                name,
                200_000,
                // A free stop check: the proof's own checks must not charge
                // this session, which the caller bounds by its own work.
                &|| session.observe_cancellation(),
            )
        },
    ) {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    }
    let Some(value) = prepared
        .tree()
        .root_node()
        .descendant_for_byte_range(range.start_byte, range.end_byte)
    else {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    };
    match resolve_class_at_span(workspace, file.clone(), span_for_node(value), prepared) {
        ClassSeed::Class(class) => ClassSeed::Class(class),
        ClassSeed::ClassWithOpenBound(class) => ClassSeed::ClassWithOpenBound(class),
        ClassSeed::Unknown(reason) => ClassSeed::Unknown(reason),
        ClassSeed::NotApplicable | ClassSeed::Classes(_) | ClassSeed::ClassesWithOpenBound(_) => {
            ClassSeed::Unknown(UnknownReason::UncertainFlow)
        }
    }
}

/// Whether the import that binds `name` binds a module object.
///
/// `import os`, `import pkg.child as alias`, and a `from pkg import child`
/// whose target is itself a module all record `ImportKind::Namespace`, and what
/// they bind is a module, which is never a class. Reading the binder's kind
/// settles that without the bounded type lookup and overlay read a class
/// reference needs. The saving is the point: `logging.getLogger` and
/// `os.path.join` put a namespace-bound base on a large share of the lines in a
/// real repository, and the binder is memoized per file while each lookup is
/// not.
fn import_binds_a_module(workspace: &WorkspaceAnalyzer, file: &ProjectFile, name: &str) -> bool {
    let python = python_analyzer(workspace);
    let scope = AnalyzerQueryScope::new(python);
    python
        .import_binder_of(scope.token(), file)
        .bindings
        .get(name)
        .is_some_and(|binding| binding.kind == ImportKind::Namespace)
}

/// The modeled external class an import-bound name denotes.
///
/// A dependency's class has no workspace declaration, so the type lookup in
/// [`resolve_class_at_span`] answers nothing for `JSONDecoder` in `from json
/// import JSONDecoder`. The import binder is what names the module and the
/// member the statement binds, and the active model is what says whether that
/// pair is a class; this is the route the adapter already uses for external
/// callees and bases.
fn imported_external_class(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
) -> Option<ClassIdentity> {
    let (module, member) =
        native_external_symbol(python_analyzer(workspace), file, prepared, reference)?;
    external_class_identity(
        workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published()
            .as_deref(),
        Language::Python,
        &format!("{module}.{member}"),
        None,
        &mut ExternalClassCache::default(),
    )
}

/// Expand a callee source node to its complete dotted attribute path before
/// asking the import binder for an external class. Semantic call lowering can
/// anchor a module-qualified constructor at either the module identifier or
/// the final member, while the binder needs the whole `module.Class` node.
fn imported_external_class_callee(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    callee: Node<'_>,
) -> Option<ClassIdentity> {
    let python = python_analyzer(workspace);
    imported_external_class_callee_for_python(
        python,
        file,
        prepared,
        callee,
        workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published()
            .as_deref(),
    )
}

/// Whether the module-scope binding of `name` is what `reference` reads.
///
/// A closer binding defeats the proof: a local, a parameter, a `nonlocal` that
/// names an enclosing callable's binding, a comprehension target, a type
/// parameter, or a class body that binds the name -- the last only while no
/// callable body has been crossed, because a class scope is invisible to a
/// callable nested inside it.
///
/// A `global` declaration is the opposite: it says the module binding is
/// exactly what this reference reads, whatever any enclosing scope binds, so it
/// proves the question outright.
fn module_binding_reaches_reference(
    reference: Node<'_>,
    name: &str,
    source: &str,
    session: &ResolutionSession,
) -> Option<bool> {
    if python_comprehension_binds_name_at(name, reference, source)
        || python_type_parameter_binds_name_at_bounded(name, reference, source, || {
            session.scope_step()
        })?
    {
        return Some(false);
    }
    let mut current = reference;
    let mut crossed_callable_body = false;
    while let Some(scope) = current.parent() {
        if !session.scope_step() {
            return None;
        }
        let inside_body = scope.child_by_field_name("body").is_some_and(|body| {
            body.start_byte() <= reference.start_byte() && reference.end_byte() <= body.end_byte()
        });
        if inside_body && matches!(scope.kind(), "function_definition" | "lambda") {
            let inventory =
                python_lexical_scope_inventory_bounded(scope, source, || session.scope_step())?;
            match inventory.name_resolution_at(name, reference) {
                PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal => {
                    return Some(false);
                }
                PythonLexicalNameResolution::Global => return Some(true),
                PythonLexicalNameResolution::Unbound => {}
            }
            crossed_callable_body = true;
        } else if inside_body
            && !crossed_callable_body
            && scope.kind() == "class_definition"
            && python_module_or_class_scope_binds_name_bounded(scope, name, source, || {
                session.scope_step()
            })?
        {
            return Some(false);
        }
        current = scope;
    }
    Some(true)
}

/// The builtin class a Python string literal produces.
///
/// The grammar gives `"text"` and `b"text"` the same `string` kind and carries
/// the prefix on the literal's `string_start` token, so the opening token is
/// the only structure that separates `bytes` from `str`. A concatenation takes
/// its class from its first literal, which the grammar requires every part to
/// agree with.
fn python_string_literal_class(node: Node<'_>, prepared: &PreparedSyntaxTree) -> &'static str {
    let literal = if node.kind() == "concatenated_string" {
        let mut cursor = node.walk();
        match node
            .named_children(&mut cursor)
            .find(|child| child.kind() == "string")
        {
            Some(first) => first,
            None => return "builtins.str",
        }
    } else {
        node
    };
    let mut cursor = literal.walk();
    let Some(start) = literal
        .named_children(&mut cursor)
        .find(|child| child.kind() == "string_start")
    else {
        return "builtins.str";
    };
    let Ok(prefix) = start.utf8_text(prepared.source().as_bytes()) else {
        return "builtins.str";
    };
    if prefix.contains('b') || prefix.contains('B') {
        "builtins.bytes"
    } else {
        "builtins.str"
    }
}

/// Python's implicit builtin namespace is a lexical binding source, even
/// when no workspace declaration exists for the referenced class.
fn builtin_class_reference(
    python: &PythonAnalyzer,
    overlay: Option<&SemanticModelOverlay>,
    reference: Node<'_>,
    prepared: &PreparedSyntaxTree,
    cache: &mut ExternalClassCache,
) -> Option<ClassSeed> {
    let source = prepared.source();
    if reference.kind() != "identifier" {
        return None;
    }
    let name = reference.utf8_text(source.as_bytes()).ok()?;
    if !is_python_builtin_or_constant(name) {
        return None;
    }
    match indexed_builtin_is_unshadowed(python, reference, prepared) {
        Some(false) => None,
        None => Some(ClassSeed::Unknown(UnknownReason::SemanticBudget)),
        Some(true) => {
            let qualified_name = format!("builtins.{name}");
            Some(
                match exact_external_class_name(overlay, &qualified_name, cache) {
                    Some(identity) => ClassSeed::Class(identity),
                    None => ClassSeed::Unknown(UnknownReason::ExternalNotModeled),
                },
            )
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct PythonClassLookupKey {
    file: ProjectFile,
    source: [u8; 32],
    span: SourceSpan,
    probe: PythonClassProbe,
    language_content: brokk_bifrost_analysis::analyzer::semantic::StableDigest,
    project_generation: u64,
    semantic_overlay: Option<Box<str>>,
}

/// What a memoized class lookup asks at a span. The same span answers
/// differently as a type reference and as a constructor's callee.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PythonClassProbe {
    TypeReference,
    ConstructorCallee,
}

/// A completed lookup with the receipt of the build that produced it.
#[derive(Clone)]
struct PythonClassLookupEntry {
    answer: ClassSeed,
    receipt: Arc<brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt>,
}
impl brokk_bifrost_core::domain_memo::ReplayEntry for PythonClassLookupEntry {}

brokk_bifrost_core::domain_memo_set! {
    #[derive(Default)]
    struct PythonClassLookupRequestMemo {
        answers: brokk_bifrost_core::domain_memo::ReplayingStore<
            Mutex<HashMap<PythonClassLookupKey, PythonClassLookupEntry>>,
        >,
        ; test_only { lookups: std::sync::atomic::AtomicUsize }
    }
}

/// Resolve the expression at `span` in `file` and interpret it as a class seed.
fn resolve_class_at_span(
    workspace: &WorkspaceAnalyzer,
    file: ProjectFile,
    span: SourceSpan,
    prepared: &PreparedSyntaxTree,
) -> ClassSeed {
    resolve_class_at_span_with_native(
        workspace,
        file,
        span,
        prepared,
        &mut PythonDefinitionBatchOperation::new(python_analyzer(workspace)),
    )
}

fn resolve_class_at_span_with_native<'a>(
    workspace: &'a WorkspaceAnalyzer,
    file: ProjectFile,
    span: SourceSpan,
    prepared: &PreparedSyntaxTree,
    native: &mut PythonDefinitionBatchOperation<'a>,
) -> ClassSeed {
    memoized_class_seed(
        workspace,
        &file,
        span,
        prepared,
        PythonClassProbe::TypeReference,
        || resolve_indexed_class_at_span(workspace, file.clone(), span, prepared, native),
    )
}

/// The class a constructor call's callee names, decided from the callee's
/// native definition (#5658).
fn constructor_callee_class_at_span(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    span: SourceSpan,
    prepared: &PreparedSyntaxTree,
    callee: Node<'_>,
    native: &mut PythonDefinitionBatchOperation<'_>,
) -> ClassSeed {
    if python_attribute_names_nested_class_through_current_receiver_bounded(
        prepared.source(),
        callee,
    ) {
        // A nested class reached through self/cls can be shadowed by
        // instance writes or subclass overrides.
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    }
    memoized_class_seed(
        workspace,
        file,
        span,
        prepared,
        PythonClassProbe::ConstructorCallee,
        || {
            builtin_class_reference(
                python_analyzer(workspace),
                workspace
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published()
                    .as_deref(),
                callee,
                prepared,
                &mut ExternalClassCache::default(),
            )
            .unwrap_or_else(|| {
                native.constructed_class_definition(workspace, file, prepared, callee)
            })
        },
    )
}

/// The class a call's callee defines, for a caller that has no request-wide
/// native query to share.
fn callee_class_at_node(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    callee: Node<'_>,
) -> ClassSeed {
    constructor_callee_class_at_span(
        workspace,
        file,
        span_for_node(callee),
        prepared,
        callee,
        &mut PythonDefinitionBatchOperation::new(python_analyzer(workspace)),
    )
}

fn memoized_class_seed(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    span: SourceSpan,
    prepared: &PreparedSyntaxTree,
    probe: PythonClassProbe,
    resolve: impl FnOnce() -> ClassSeed,
) -> ClassSeed {
    let indexed_source = prepared.source();
    if !workspace
        .analyzer()
        .indexed_source_matches(file, indexed_source)
    {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    }
    let python = python_analyzer(workspace);
    if python
        .inner
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled())
    {
        return ClassSeed::Unknown(UnknownReason::SemanticBudget);
    }
    let Some(memo) = python.active_query_request_memo::<PythonClassLookupRequestMemo>() else {
        return resolve();
    };
    let key = PythonClassLookupKey {
        file: file.clone(),
        source: prepared.source_sha256(),
        span,
        probe,
        language_content: python.inner.language_content_identity(),
        project_generation: workspace.analyzer().project().analysis_generation(),
        semantic_overlay: workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published()
            .map(|overlay| Box::from(overlay.active_model_set_hash())),
    };
    let cached = memo
        .answers
        .lock()
        .expect("class lookup memo lock poisoned")
        .get(&key)
        .cloned();
    if let Some(PythonClassLookupEntry { answer, receipt }) = cached {
        receipt.replay();
        return answer;
    }
    #[cfg(test)]
    memo.lookups
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (answer, receipt) = brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
        workspace.analyzer(),
        resolve,
    );
    // A stopped lookup is not a completed answer. Later work must retain the
    // opportunity to resolve it, rather than inherit a prior exhausted walk.
    if answer != ClassSeed::Unknown(UnknownReason::SemanticBudget)
        && !receipt.has_execution_dependences()
    {
        memo.answers
            .lock()
            .expect("class lookup memo lock poisoned")
            .insert(
                key,
                PythonClassLookupEntry {
                    answer: answer.clone(),
                    receipt: Arc::new(receipt),
                },
            );
    }
    answer
}

fn resolve_indexed_class_at_span<'a>(
    workspace: &'a WorkspaceAnalyzer,
    file: ProjectFile,
    span: SourceSpan,
    prepared: &PreparedSyntaxTree,
    native: &mut PythonDefinitionBatchOperation<'a>,
) -> ClassSeed {
    let indexed_source = prepared.source();
    if let Some(reference) = node_at_span(prepared, span)
        && let Some(seed) = builtin_class_reference(
            python_analyzer(workspace),
            workspace
                .analyzer()
                .semantic_model_overlay_read()
                .published()
                .as_deref(),
            reference,
            prepared,
            &mut ExternalClassCache::default(),
        )
    {
        return seed;
    }
    let Some(site) = class_reference_site(&file, indexed_source, span) else {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    };
    let outcome = native.resolve(workspace, &file, indexed_source, prepared.tree(), &site);
    class_seed_from_type_outcome(workspace, &file, indexed_source, &outcome)
}

fn class_reference_site(
    file: &ProjectFile,
    indexed_source: &str,
    span: SourceSpan,
) -> Option<ResolvedReferenceSite> {
    let range = analyzer_range_for_span(span);
    let text = indexed_source.get(range.start_byte..range.end_byte)?;
    Some(ResolvedReferenceSite {
        path: rel_path_string(file),
        text: text.to_string(),
        focus_start_byte: range.start_byte,
        focus_end_byte: range.end_byte,
        range,
    })
}

/// Interpret a type lookup outcome as a class seed.
fn class_seed_from_type_outcome(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    indexed_source: &str,
    outcome: &brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome,
) -> ClassSeed {
    if !workspace
        .analyzer()
        .indexed_source_matches(file, indexed_source)
    {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    }
    match outcome.status {
        TypeLookupStatus::InvalidLocation => {
            debug_assert!(false, "invalid internal type reference site: {outcome:?}");
            return ClassSeed::Unknown(UnknownReason::UncertainFlow);
        }
        TypeLookupStatus::Unavailable => return ClassSeed::Unknown(UnknownReason::UncertainFlow),
        TypeLookupStatus::Cancelled => {
            return ClassSeed::Unknown(UnknownReason::UncertainFlow);
        }
        // The interactive receiver-resolution budget bounds analyzer-side
        // semantic work (scope and definition walks), not the dataflow
        // solver, so its exhaustion is a semantic-budget fact.
        TypeLookupStatus::ExceededBudget(_) => {
            return ClassSeed::Unknown(UnknownReason::SemanticBudget);
        }
        // Seed only from proofs. An open point answer contributes nothing:
        // NotApplicable gives no seed, and type flow still reports its own
        // unknowns with its own reasons, as legacy NoType did. A real engine
        // failure (Unavailable, Cancelled) fails closed above.
        TypeLookupStatus::Incomplete | TypeLookupStatus::Ambiguous => {
            return ClassSeed::NotApplicable;
        }
        TypeLookupStatus::Resolved
        | TypeLookupStatus::NoType
        | TypeLookupStatus::UnsupportedLanguage
        | TypeLookupStatus::NotFound => {}
    }
    class_seed_from_lookup_types(
        workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published()
            .as_deref(),
        Language::Python,
        &outcome.types,
    )
}

// A refused identifier lookup remains local to this seed, not the whole
// type-flow run. This event does not establish type-only import provenance.
fn identifier_lookup_open(file: &ProjectFile, site: Node<'_>, prior: ClassSeed) -> ClassSeed {
    let was_open = matches!(prior, ClassSeed::Unknown(_));
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "identifier_lookup_open file={:?} start={} prior={}",
            file.rel_path(),
            site.start_byte(),
            if was_open { "open" } else { "not_applicable" }
        )
    });
    if was_open {
        prior
    } else {
        ClassSeed::Unknown(UnknownReason::UncertainFlow)
    }
}

fn python_workspace_class_candidate(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
) -> Option<ClassIdentity> {
    let name = python_simple_type_identifier(reference, prepared.source())?;
    python_workspace_class_candidate_named(workspace, file, prepared, reference, &name)
}

fn python_workspace_class_candidate_named(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
    name: &str,
) -> Option<ClassIdentity> {
    let python = python_analyzer(workspace);
    python_workspace_class_candidate_named_for_python(python, file, prepared, reference, name)
}

fn python_workspace_class_candidate_named_for_python(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
    name: &str,
) -> Option<ClassIdentity> {
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
    let scope = AnalyzerQueryScope::new(python);
    let support = PythonDefinitionProvider::new(python, &session);
    // The legacy quoted route only accepts an unconditional module import;
    // type-only imports are refused by its unique import admission.
    if reference.kind() == "string_content" {
        return python_class_candidate_for_name(
            &support,
            scope.token(),
            file,
            prepared.source(),
            reference,
            name,
        )
        .map(ClassIdentity::Workspace);
    }
    let cancellation = python.inner.active_query_cancellation();
    let mut request =
        PythonReceiverRequest::open(python, &cancellation.clone().unwrap_or_default());
    let outcome = selected_definition_at_node(
        &mut request,
        python,
        file,
        prepared,
        reference,
        cancellation.as_ref(),
    )?;
    if outcome.status == DefinitionLookupStatus::Resolved {
        if !outcome.modeled_definitions.is_empty() || outcome.lexical_definition.is_some() {
            return None;
        }
        let [definition] = outcome.definitions.as_slice() else {
            return None;
        };
        return definition
            .is_class()
            .then(|| ClassIdentity::Workspace(definition.clone()));
    }
    None
}

fn python_forward_module_class_candidate(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    name: &str,
) -> Option<ClassIdentity> {
    let python = python_analyzer(workspace);
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
    let support = PythonDefinitionProvider::new(python, &session);
    let mut candidates = support
        .file_identifier(file, name)
        .into_iter()
        .filter(CodeUnit::is_class);
    let candidate = candidates.next()?;
    if candidates.next().is_some()
        || python_unambiguous_module_class_binding_bounded(
            prepared.tree().root_node(),
            prepared.source(),
            name,
            || session.scope_step(),
        ) != Some(true)
    {
        return None;
    }
    Some(ClassIdentity::Workspace(candidate))
}

fn python_future_annotations_enabled(prepared: &PreparedSyntaxTree) -> bool {
    let root = prepared.tree().root_node();
    let mut cursor = root.walk();
    for statement in root
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "future_import_statement")
    {
        let mut pending = vec![statement];
        while let Some(node) = pending.pop() {
            if node.named_child_count() == 0
                && node.utf8_text(prepared.source().as_bytes()).ok() == Some("annotations")
            {
                return true;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
    }
    false
}

fn python_ancestor_hierarchy(
    workspace: &WorkspaceAnalyzer,
    unit: &CodeUnit,
) -> (
    Vec<CodeUnit>,
    Vec<ClassIdentity>,
    bool,
    Option<QueryReadIncomplete>,
) {
    let python = python_analyzer(workspace);
    let walk = python.validated_ancestors(unit);
    let (workspace_ancestors, direct_by_owner, mut unresolved_base, mut stop_reason) = match walk {
        WalkRead::Ready {
            answer,
            direct_by_owner,
        } => (answer.edges, direct_by_owner, false, None),
        WalkRead::Partial(partial) => (
            partial.positive_edges().to_vec(),
            HashMap::default(),
            true,
            None,
        ),
        WalkRead::Truncated(stop) => (Vec::new(), HashMap::default(), true, Some(stop)),
    };
    let mut ancestors = workspace_ancestors
        .iter()
        .cloned()
        .map(ClassIdentity::Workspace)
        .collect::<Vec<_>>();
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published();
    let mut external_cache = ExternalClassCache::default();
    for owner in std::iter::once(unit).chain(workspace_ancestors.iter()) {
        let Some(direct) = direct_by_owner.get(owner) else {
            unresolved_base = true;
            break;
        };
        let reconciled = with_owner_raw_bases(python, owner, |raw_bases| {
            let mut resolved = Vec::new();
            let mut missing = false;
            for raw in raw_bases {
                if direct.edges.iter().any(|ancestor| {
                    ancestor.terminal_name() == raw || ancestor.fq_name_str() == raw
                }) {
                    continue;
                }
                match exact_external_base(
                    python,
                    owner,
                    overlay.as_deref(),
                    &raw,
                    &mut external_cache,
                ) {
                    Some(identity)
                        if !ancestors.contains(&identity) && !resolved.contains(&identity) =>
                    {
                        resolved.push(identity)
                    }
                    Some(_) => {}
                    None if python_typing_marker_base(python, owner, &raw) => {}
                    None => missing = true,
                }
            }
            (resolved, missing)
        });
        match reconciled {
            Ok((resolved, missing)) => {
                ancestors.extend(resolved);
                unresolved_base |= missing;
            }
            Err(stop) => {
                unresolved_base = true;
                stop_reason = Some(stop);
                break;
            }
        }
    }

    (workspace_ancestors, ancestors, unresolved_base, stop_reason)
}

impl PythonTypeFlowAdapter {
    fn class_hierarchy_with_cancelled(
        &self,
        workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
    ) -> (ClassHierarchy, bool) {
        let unit = match class {
            ClassIdentity::Workspace(unit) => unit,
            ClassIdentity::External { symbol_id, .. } => {
                return (
                    external_class_hierarchy(
                        workspace
                            .analyzer()
                            .semantic_model_overlay_read()
                            .published()
                            .as_deref(),
                        symbol_id,
                    ),
                    false,
                );
            }
            ClassIdentity::Intrinsic { .. } => {
                return (ClassHierarchy {
                    ancestors: Vec::new(),
                    descendants: brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::incomplete(brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable),
                    unresolved_base: false,
                    dynamic_attributes: true,
                }, false);
            }
        };
        let python = python_analyzer(workspace);
        let (workspace_ancestors, mut ancestors, mut unresolved_base, stop) =
            python_ancestor_hierarchy(workspace, unit);
        let cancelled = stop.is_some_and(|stop| stop.belongs_to_leader_request());

        let descendants = {
            use brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer;
            let mut answer = HierarchyAnswer::complete(Vec::new());
            let mut seen = HashSet::default();
            let mut pending = vec![unit.clone()];
            while let Some(owner) = pending.pop() {
                if !seen.insert(owner.clone()) {
                    continue;
                }
                let direct = python.get_direct_descendants(&owner);
                pending.extend(direct.edges.iter().cloned());
                answer
                    .edges
                    .extend(direct.edges.into_iter().map(ClassIdentity::Workspace));
                answer.ambiguous.extend(
                    direct
                        .ambiguous
                        .into_iter()
                        .map(|group| group.into_iter().map(ClassIdentity::Workspace).collect()),
                );
                for reason in direct.open {
                    if !answer.open.contains(&reason) {
                        answer.open.push(reason);
                    }
                }
            }
            answer
                .edges
                .sort_by(|left, right| left.qualified_name().cmp(right.qualified_name()));
            answer.edges.dedup();
            answer
        };

        let dynamic_attributes =
            std::iter::once(unit)
                .chain(workspace_ancestors.iter())
                .any(|owner| {
                    python.direct_children(owner).iter().any(|child| {
                        matches!(
                            child.terminal_name(),
                            "__getattr__" | "__getattribute__" | "__setattr__"
                        )
                    })
                });
        ancestors.sort_by(|left, right| left.qualified_name().cmp(right.qualified_name()));
        let cancelled = cancelled
            || python
                .inner
                .active_query_cancellation()
                .is_some_and(|token| token.is_cancelled());
        unresolved_base |= cancelled;
        (
            ClassHierarchy {
                ancestors,
                descendants,
                unresolved_base,
                dynamic_attributes,
            },
            cancelled,
        )
    }

    fn guard_value_node<'tree>(
        &self,
        procedure: &ProcedureHandle,
        value: ValueId,
        prepared: &'tree PreparedSyntaxTree,
    ) -> Option<Node<'tree>> {
        let value = procedure.semantics().value(value)?;
        let mapping = procedure.semantics().source_mapping(value.source)?;
        if mapping.kind != SourceMappingKind::Exact {
            return None;
        }
        node_at_span(prepared, mapping.locator.anchor().span())
    }

    fn guard_classes(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        value: ValueId,
    ) -> Result<Vec<ClassIdentity>, UnknownReason> {
        let semantic_value = procedure
            .semantics()
            .value(value)
            .expect("a guard class value is retained");
        let mapping = procedure
            .semantics()
            .source_mapping(semantic_value.source)
            .expect("a guard class value has a source mapping");
        if mapping.kind != SourceMappingKind::Exact {
            return Err(UnknownReason::UncertainFlow);
        }
        let file =
            file_for_locator(workspace, &mapping.locator).ok_or(UnknownReason::UncertainFlow)?;
        let prepared = prepared_for_procedure(workspace, procedure, &file)?;
        let node = self
            .guard_value_node(procedure, value, &prepared)
            .ok_or(UnknownReason::UncertainFlow)?;
        let unmodeled = |class: Node<'_>| UnknownReason::UnmodeledGuard {
            class: class
                .utf8_text(prepared.source().as_bytes())
                .expect("a class expression is within its prepared source")
                .into(),
        };
        // A tuple and a PEP 604 `|` union spell the same set. A shape that is
        // neither is a guard this adapter does not model, which is what
        // `unmodeled` names.
        let mut nodes = Vec::new();
        if !collect_guard_class_nodes(node, &mut nodes) {
            return Err(unmodeled(node));
        }
        if nodes.is_empty() {
            return Err(unmodeled(node));
        }
        nodes
            .into_iter()
            .map(|class| guard_class_identity(workspace, &file, &prepared, class))
            .collect()
    }

    /// The class a predicate's target expression names, with the same proof an
    /// `isinstance` class needs. A target that names no such class is an error
    /// here, which the caller reports as an unmodeled target.
    pub(crate) fn guard_class_expression(
        &self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        class: Node<'_>,
    ) -> Result<ClassIdentity, UnknownReason> {
        guard_class_identity(workspace, file, prepared, class)
    }

    pub(crate) fn guard_classes_have_supported_instance_checks(
        &self,
        workspace: &WorkspaceAnalyzer,
        classes: &[ClassIdentity],
        overlay: Option<&SemanticModelOverlay>,
    ) -> bool {
        let python = python_analyzer(workspace);
        for class in classes {
            match class {
                ClassIdentity::External { .. } => {
                    if overlay
                        .is_none_or(|overlay| !complete_builtin_external_class(overlay, class))
                    {
                        return false;
                    }
                }
                ClassIdentity::Workspace(_) => {
                    let hierarchy = self.class_hierarchy(workspace, class);
                    if hierarchy.unresolved_base {
                        return false;
                    }
                    for ancestor in std::iter::once(class).chain(hierarchy.ancestors.iter()) {
                        match ancestor {
                            ClassIdentity::Workspace(owner) => {
                                if !workspace_class_uses_ordinary_metaclass(
                                    workspace, python, owner, overlay,
                                ) {
                                    return false;
                                }
                            }
                            ClassIdentity::External { .. } => {
                                if overlay.is_none_or(|overlay| {
                                    !complete_builtin_external_class(overlay, ancestor)
                                }) {
                                    return false;
                                }
                            }
                            ClassIdentity::Intrinsic { .. } => {
                                // Neither a workspace metaclass declaration
                                // nor model evidence makes this root ordinary.
                                return false;
                            }
                        }
                    }
                }
                ClassIdentity::Intrinsic { .. } => return false,
            }
        }
        true
    }

    pub(crate) fn instance_relation(
        &self,
        workspace: &WorkspaceAnalyzer,
        atom: &ClassIdentity,
        expected: &[ClassIdentity],
    ) -> Option<bool> {
        let (hierarchy, cancelled) = self.class_hierarchy_with_cancelled(workspace, atom);
        if cancelled {
            return None;
        }
        if expected
            .iter()
            .any(|class| class == atom || hierarchy.ancestors.contains(class))
        {
            return Some(true);
        }
        (!hierarchy.unresolved_base).then_some(false)
    }

    /// Whether a declared class states the runtime class of every value that
    /// satisfies it.
    ///
    /// Only a workspace class with an enumerated and empty descendant
    /// inventory does. An external class has no descendant inventory here, so
    /// a workspace subclass of it is not excluded.
    fn declared_class_is_closed(
        &self,
        workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
    ) -> bool {
        if !matches!(class, ClassIdentity::Workspace(_)) {
            return false;
        }
        let hierarchy = self.class_hierarchy(workspace, class);
        (hierarchy.descendants.is_complete() && hierarchy.descendants.edges.is_empty())
            && !hierarchy.unresolved_base
            && !hierarchy.dynamic_attributes
    }

    fn annotation_class_seed(
        &self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        context: Node<'_>,
        annotation: Node<'_>,
    ) -> ClassSeed {
        let Some(annotation) = python_annotation_expression(annotation) else {
            return ClassSeed::NotApplicable;
        };
        let quoted_annotation = annotation;
        let deferred_annotation = if annotation.kind() == "string" {
            python_deferred_annotation_tree(annotation, prepared.source(), None)
        } else {
            None
        };
        let is_deferred_annotation = deferred_annotation.is_some();
        if annotation.kind() == "string" && deferred_annotation.is_none() {
            return ClassSeed::NotApplicable;
        }
        let deferred_content = deferred_annotation.as_ref().and_then(|_| {
            let mut cursor = quoted_annotation.walk();
            quoted_annotation
                .named_children(&mut cursor)
                .find(|content| content.kind() == "string_content")
        });
        let annotation = if let Some(tree) = deferred_annotation.as_ref() {
            let mut expression = tree.root_node();
            while !matches!(
                expression.kind(),
                "identifier" | "attribute" | "generic_type" | "subscript"
            ) {
                if expression.named_child_count() != 1 {
                    return ClassSeed::NotApplicable;
                }
                let Some(child) = expression.named_child(0) else {
                    return ClassSeed::NotApplicable;
                };
                expression = child;
            }
            expression
        } else {
            annotation
        };
        if !is_deferred_annotation
            && python_annotation_contains_any(workspace, file, prepared, annotation)
        {
            return ClassSeed::Unknown(UnknownReason::UncertainFlow);
        }
        let forward_reference_site = deferred_content
            .or_else(|| python_future_annotations_enabled(prepared).then_some(annotation));
        let forward_class_name = python_simple_type_identifier(annotation, prepared.source());
        if let Some(seed) =
            python_type_variable_bound_seed(workspace, file, prepared, context, annotation)
        {
            return seed;
        }
        if let Some(seed) =
            python_type_object_argument_bound_seed(workspace, file, prepared, context, annotation)
        {
            return seed;
        }
        if !matches!(
            annotation.kind(),
            "identifier" | "attribute" | "member_type" | "string_content"
        ) {
            return ClassSeed::NotApplicable;
        }
        let has_deferred_name_candidate =
            forward_reference_site.is_some() && forward_class_name.is_some();
        let deferred_workspace_class = match (forward_reference_site, forward_class_name) {
            (Some(site), Some(name)) => {
                python_workspace_class_candidate_named(workspace, file, prepared, site, &name)
                    .or_else(|| {
                        python_forward_module_class_candidate(workspace, file, prepared, &name)
                    })
                    .and_then(|class| match class {
                        ClassIdentity::Workspace(unit) => Some(unit),
                        ClassIdentity::External { .. } | ClassIdentity::Intrinsic { .. } => None,
                    })
            }
            _ => None,
        };
        let resolved = deferred_workspace_class
            .map(|unit| ClassSeed::Class(ClassIdentity::Workspace(unit)))
            .unwrap_or_else(|| {
                resolve_class_at_span(workspace, file.clone(), span_for_node(annotation), prepared)
            });
        let resolved = if has_deferred_name_candidate
            && matches!(resolved, ClassSeed::NotApplicable | ClassSeed::Unknown(_))
        {
            identifier_lookup_open(
                file,
                forward_reference_site.expect("candidate has a site"),
                resolved,
            )
        } else {
            resolved
        };
        match python_dynamic_any_seed(resolved) {
            ClassSeed::Class(class) if class.qualified_name() == "builtins.object" => {
                ClassSeed::ClassWithOpenBound(class)
            }
            ClassSeed::Class(class)
                if is_builtin_value_class(&class)
                    || self.declared_class_is_closed(workspace, &class) =>
            {
                ClassSeed::Class(class)
            }
            ClassSeed::Class(class) => ClassSeed::ClassWithOpenBound(class),
            seed => seed,
        }
    }

    fn iteration_element_class_seed(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        target: Node<'_>,
    ) -> ClassSeed {
        let Some(loop_statement) = target
            .parent()
            .filter(|node| node.kind() == "for_statement")
        else {
            return ClassSeed::NotApplicable;
        };
        if loop_statement.child_by_field_name("left") != Some(target) {
            return ClassSeed::NotApplicable;
        }
        let semantics = procedure.semantics();
        let Some(callable) = node_at_span(prepared, semantics.locator().anchor().span()) else {
            return ClassSeed::NotApplicable;
        };
        let Some(receiver_name) = python_first_parameter_name(callable, prepared.source()) else {
            return ClassSeed::NotApplicable;
        };
        let Some(iterable) = loop_statement.child_by_field_name("right") else {
            return ClassSeed::NotApplicable;
        };
        if iterable.kind() != "identifier"
            || iterable.utf8_text(prepared.source().as_bytes()).ok() != Some(receiver_name.as_str())
        {
            return ClassSeed::NotApplicable;
        }
        let Some(ClassIdentity::Workspace(owner)) = self.enclosing_class(workspace, procedure)
        else {
            return ClassSeed::NotApplicable;
        };
        let Some(class) = class_node_for_unit(python_analyzer(workspace), prepared, &owner) else {
            return ClassSeed::NotApplicable;
        };
        let Some(body) = class.child_by_field_name("body") else {
            return ClassSeed::NotApplicable;
        };
        let mut cursor = body.walk();
        let iterator = body.named_children(&mut cursor).find_map(|member| {
            let definition = if member.kind() == "decorated_definition" {
                let mut cursor = member.walk();
                member
                    .named_children(&mut cursor)
                    .find(|child| child.kind() == "function_definition")?
            } else {
                member
            };
            (definition.kind() == "function_definition"
                && definition
                    .child_by_field_name("name")
                    .and_then(|name| name.utf8_text(prepared.source().as_bytes()).ok())
                    == Some("__iter__"))
            .then_some(definition)
        });
        let Some(return_type) =
            iterator.and_then(|iterator| iterator.child_by_field_name("return_type"))
        else {
            return ClassSeed::NotApplicable;
        };
        let Some((iterator_type, _)) = python_first_generic_type_argument(return_type) else {
            return ClassSeed::NotApplicable;
        };
        let Some((module, member)) =
            native_external_symbol(python_analyzer(workspace), file, prepared, iterator_type)
        else {
            return ClassSeed::NotApplicable;
        };
        if !matches!(
            (module.as_str(), member.as_str()),
            ("collections.abc", "Iterator") | ("typing", "Iterator")
        ) {
            return ClassSeed::NotApplicable;
        }
        let Some((_, element_type)) = python_first_generic_type_argument(return_type) else {
            return ClassSeed::NotApplicable;
        };
        self.annotation_class_seed(workspace, file, prepared, class, element_type)
    }

    fn workspace_member_lookup(
        &self,
        workspace: &WorkspaceAnalyzer,
        python: &PythonAnalyzer,
        unit: &CodeUnit,
        member: &str,
    ) -> MemberLookup {
        let WalkRead::Ready {
            answer,
            direct_by_owner,
        } = python.validated_ancestors(unit)
        else {
            return MemberLookup::Unknown(UnknownReason::UnresolvedBase);
        };
        let ancestors = answer.edges;
        // A dynamic-attribute hook anywhere on the hierarchy means no static
        // member list is complete. A declared `__new__` says the same about
        // instance creation: it chooses what to return and may install
        // attributes on it, as caikit's `ApiFieldNames` singleton does with
        // `cls._instance.service_pb2_modules = []`.
        for owner in std::iter::once(unit).chain(ancestors.iter()) {
            if python
                .direct_children(owner)
                .iter()
                .any(|child| matches!(child.terminal_name(), "__getattribute__" | "__new__"))
            {
                return MemberLookup::Unknown(UnknownReason::DynamicAttributes);
            }
        }
        // A raw base the hierarchy resolver did not enter must be answered by
        // the pack overlay or the member list is not known to be complete.
        let overlay = workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published();
        let mut cache = ExternalClassCache::default();
        let mut external_bases = Vec::new();
        for owner in std::iter::once(unit).chain(ancestors.iter()) {
            let Some(direct) = direct_by_owner.get(owner) else {
                return MemberLookup::Unknown(UnknownReason::UnresolvedBase);
            };
            let reconciled = with_owner_raw_bases(python, owner, |raw_bases| {
                for raw in raw_bases {
                    if direct.edges.iter().any(|ancestor| {
                        ancestor.terminal_name() == raw || ancestor.fq_name_str() == raw
                    }) {
                        continue;
                    }
                    match exact_external_base(python, owner, overlay.as_deref(), &raw, &mut cache) {
                        Some(identity) if !external_bases.contains(&identity) => {
                            external_bases.push(identity)
                        }
                        Some(_) => {}
                        None if python_typing_marker_base(python, owner, &raw) => {}
                        None => return false,
                    }
                }
                true
            });
            if !matches!(reconciled, Ok(true)) {
                return MemberLookup::Unknown(UnknownReason::UnresolvedBase);
            }
        }
        for owner in std::iter::once(unit).chain(ancestors.iter()) {
            if let Some(declaration) = python
                .direct_children(owner)
                .into_iter()
                .find(|child| child.terminal_name() == member)
            {
                return MemberLookup::Present(MemberLookupHit::new(
                    MemberDeclaration::Workspace(declaration),
                    CandidateCoverage::Exhaustive,
                ));
            }
        }
        for base in &external_bases {
            let ClassIdentity::External { symbol_id, .. } = base else {
                unreachable!("external_bases holds only external identities")
            };
            let Some(overlay) = overlay.as_deref() else {
                unreachable!("an external base resolved only through the overlay")
            };
            match external_member_lookup(overlay, symbol_id, member) {
                present @ MemberLookup::Present(_) => return present,
                MemberLookup::Unknown(reason) => return MemberLookup::Unknown(reason),
                MemberLookup::Absent => {}
                MemberLookup::DeclarationAbsent => {
                    unreachable!("external model lookup is declaration-complete or unknown")
                }
            }
        }
        // Every Python class inherits `object` whether or not it names a base,
        // so `__class__`, `__dict__`, `__hash__` and the rest of that surface
        // are declared by no workspace or named base and are still present.
        // `object` declares only dunders, which is a fact about the language
        // rather than about any model, so a plain name needs no lookup.
        if is_python_dunder(member) {
            let Some(overlay) = overlay.as_deref() else {
                return MemberLookup::Unknown(UnknownReason::ExternalNotModeled);
            };
            match object_member_lookup(overlay, &mut cache, member) {
                present @ MemberLookup::Present(_) => return present,
                MemberLookup::Unknown(reason) => return MemberLookup::Unknown(reason),
                MemberLookup::Absent | MemberLookup::DeclarationAbsent => {}
            }
        }
        // A fallback hook can supply a missing name but cannot replace a
        // member found by ordinary lookup above.
        if std::iter::once(unit).chain(ancestors.iter()).any(|owner| {
            python
                .direct_children(owner)
                .iter()
                .any(|child| child.terminal_name() == "__getattr__")
        }) {
            return MemberLookup::Unknown(UnknownReason::DynamicAttributes);
        }
        // A class that installs members on its own instances at run time has no
        // bounded member list. `dynamic_field_writes` reports the same writes
        // per procedure for field slots; a member proof needs them per class.
        for owner in std::iter::once(unit).chain(ancestors.iter()) {
            if class_installs_dynamic_members(python, owner) {
                return MemberLookup::Unknown(UnknownReason::DynamicAttributes);
            }
        }
        // A class deriving from `type` has class objects for instances, and a
        // class object's members are the attributes of whatever class it is.
        // The metaclass declaration bounds only what the metaclass itself
        // adds, so `cls.protocol` inside a metaclass method is not absent.
        if external_bases
            .iter()
            .any(|base| external_class_derives_from_type(overlay.as_deref(), base))
        {
            return MemberLookup::Unknown(UnknownReason::ClassCreation);
        }
        // Class creation can install members the declaration does not show: a
        // metaclass writes them in its own `__init__`, another class-header
        // keyword configures the same machinery, and a class decorator can
        // return a different class outright. A class this proof does not cover
        // is not bounded by its declared body and its ancestors.
        for owner in std::iter::once(unit).chain(ancestors.iter()) {
            if !workspace_class_uses_ordinary_metaclass(
                workspace,
                python,
                owner,
                overlay.as_deref(),
            ) {
                return MemberLookup::Unknown(UnknownReason::ClassCreation);
            }
        }
        MemberLookup::DeclarationAbsent
    }
}

/// Whether a member name is one Python reserves for the language.
///
/// `object` declares only these, so a name outside the form cannot come from
/// the inherited object surface no matter what any model says.
fn is_python_dunder(member: &str) -> bool {
    member.len() > 4 && member.starts_with("__") && member.ends_with("__")
}

/// The `builtins.object` member surface, which every Python class inherits.
fn object_member_lookup(
    overlay: &SemanticModelOverlay,
    cache: &mut ExternalClassCache,
    member: &str,
) -> MemberLookup {
    let Some(ClassIdentity::External { symbol_id, .. }) = external_class_identity(
        Some(overlay),
        Language::Python,
        "builtins.object",
        None,
        cache,
    ) else {
        return MemberLookup::Unknown(UnknownReason::PackIncomplete);
    };
    external_member_lookup(overlay, &symbol_id, member)
}

fn is_builtin_value_class(class: &ClassIdentity) -> bool {
    brokk_bifrost_python::intrinsics::has_fixed_value_class_surface(class.qualified_name())
}

/// A partial model can prove a direct positive member declaration even when
/// its class surface cannot prove absence. Use this only after the shared
/// receiver-origin proof has established a direct exact result or stable local.
fn external_direct_member_lookup(
    overlay: &SemanticModelOverlay,
    owner_id: &str,
    member: &str,
) -> MemberLookup {
    let Some(symbol) = python_external_member_declaration(overlay, owner_id, member) else {
        return MemberLookup::Unknown(UnknownReason::PackIncomplete);
    };
    MemberLookup::Present(MemberLookupHit::new(
        MemberDeclaration::External(ExternalMemberDeclaration::new([Box::from(
            symbol.id.as_str(),
        )])),
        CandidateCoverage::Open,
    ))
}

pub(crate) fn python_external_value_member_on_workspace_class(
    python: &PythonAnalyzer,
    receiver_class: &CodeUnit,
    member: &str,
    overlay: &SemanticModelOverlay,
) -> Result<Option<Arc<SemanticModelSymbol>>, QueryReadIncomplete> {
    let mut cache = ExternalClassCache::default();
    let (answer, direct_by_owner) = match python.validated_ancestors(receiver_class) {
        WalkRead::Ready {
            answer,
            direct_by_owner,
        } => (answer, direct_by_owner),
        WalkRead::Partial(_) => return Err(QueryReadIncomplete::ProviderNotPrepared),
        WalkRead::Truncated(stop) => return Err(stop),
    };
    let ancestors = answer.edges;
    let mut raw_by_owner = HashMap::default();
    for owner in std::iter::once(receiver_class).chain(ancestors.iter()) {
        if !owner.is_synthetic() {
            if !direct_by_owner.contains_key(owner) {
                return Err(QueryReadIncomplete::ProviderNotPrepared);
            }
            let raw = with_owner_raw_bases(python, owner, |raw| raw)?;
            raw_by_owner.insert(owner.clone(), raw);
        }
    }
    for owner in std::iter::once(receiver_class).chain(ancestors.iter()) {
        if owner.is_synthetic() {
            continue;
        }
        if python.direct_children(owner).iter().any(|child| {
            matches!(
                child.terminal_name(),
                name if name == member || name == "__getattribute__" || name == "__getattr__"
            )
        }) {
            return Ok(None);
        }
        let decision = with_owner_reconciliation(python, || {
            let workspace_bases = &direct_by_owner.get(owner)?.edges;
            for raw in raw_by_owner.get(owner)?.iter().cloned() {
                if workspace_bases.iter().any(|base| {
                    !base.is_synthetic()
                        && (base.terminal_name() == raw || base.fq_name_str() == raw)
                }) {
                    continue;
                }
                let base = exact_external_base(python, owner, Some(overlay), &raw, &mut cache);
                let symbol_id = match base {
                    Some(ClassIdentity::External { symbol_id, .. }) => symbol_id,
                    Some(ClassIdentity::Workspace(_)) => return Some(None),
                    Some(ClassIdentity::Intrinsic { .. }) => {
                        unreachable!("external base resolution returns external classes")
                    }
                    None if python_default_object_base(python, owner, &raw)
                        || python_typing_marker_base(python, owner, &raw) =>
                    {
                        continue;
                    }
                    None => return Some(None),
                };
                let matched = overlay.members_named_in_family(
                    &symbol_id,
                    member,
                    Language::Python.config_label(),
                );
                if matched.disposition == SemanticModelOverlayDisposition::Empty {
                    continue;
                }
                let [symbol] = matched.records.as_slice() else {
                    return Some(None);
                };
                if matched.disposition != SemanticModelOverlayDisposition::Unique
                    || symbol.owner_id.as_deref() != Some(symbol_id.as_ref())
                    || symbol.language != Language::Python.config_label()
                    || !matches!(
                        symbol.kind,
                        SemanticModelSymbolKind::Field | SemanticModelSymbolKind::Property
                    )
                    || symbol.name != member
                    || symbol.provenance.ambiguous
                {
                    return Some(None);
                }
                return Some(Some((*symbol).clone()));
            }
            None
        })?;
        if let Some(decision) = decision {
            return Ok(decision);
        }
    }
    Ok(None)
}

pub(crate) fn python_external_field_read_discharges_gap(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    gap: &brokk_bifrost_analysis::analyzer::semantic::SemanticGap,
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic::{
        MemoryLocationKind, SemanticCapability, SemanticEffect, SemanticGapDischarge,
        SemanticGapSubject, SourceMappingKind,
    };

    if procedure.artifact().key().language().language() != Language::Python
        || gap.capability != SemanticCapability::Calls
        || gap.discharge != SemanticGapDischarge::RuntimeReadBehavior
    {
        return false;
    }
    let SemanticGapSubject::Value(result) = gap.subject else {
        return false;
    };
    let Some(mapping) = procedure.semantics().source_mapping(gap.source) else {
        return false;
    };
    if mapping.kind != SourceMappingKind::Exact {
        return false;
    }
    let Some(file) = file_for_locator(workspace, &mapping.locator) else {
        return false;
    };
    let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
        return false;
    };
    let Some(access) = node_at_span(&prepared, mapping.locator.anchor().span()) else {
        return false;
    };
    if access.kind() != "attribute" {
        return false;
    }
    let Some(object) = access.child_by_field_name("object") else {
        return false;
    };
    if object.kind() != "identifier" {
        return false;
    }
    let Ok(object_name) = object.utf8_text(prepared.source().as_bytes()) else {
        return false;
    };
    let Some(member_node) = access.child_by_field_name("attribute") else {
        return false;
    };
    let Ok(member) = member_node.utf8_text(prepared.source().as_bytes()) else {
        return false;
    };
    let member_span = source_span_for_node(member_node);

    let mut loads = procedure.semantics().points().iter().flat_map(|point| {
        point.events.iter().filter_map(move |event| {
            let SemanticEffect::MemoryLoad {
                location,
                result: loaded,
                ..
            } = event.effect
            else {
                return None;
            };
            (loaded == result).then_some((location, event.source))
        })
    });
    let Some((location, load_source)) = loads.next() else {
        return false;
    };
    if loads.next().is_some() {
        return false;
    }
    let Some(load_mapping) = procedure.semantics().source_mapping(load_source) else {
        return false;
    };
    if load_mapping.kind != SourceMappingKind::Exact
        || load_mapping.locator.anchor().span() != mapping.locator.anchor().span()
    {
        return false;
    }
    let Some(location) = procedure.semantics().memory_location(location) else {
        return false;
    };
    let MemoryLocationKind::Field {
        base,
        member: field,
    } = &location.kind
    else {
        return false;
    };
    if field.anchor().span() != member_span {
        return false;
    }
    let Some(base_value) = procedure.semantics().value(*base) else {
        return false;
    };
    let Some(base_mapping) = procedure.semantics().source_mapping(base_value.source) else {
        return false;
    };
    if base_mapping.kind != SourceMappingKind::Exact
        || file_for_locator(workspace, &base_mapping.locator).as_ref() != Some(&file)
        || base_mapping.locator.anchor().span() != source_span_for_node(object)
    {
        return false;
    }
    // A declared module value such as `os.environ` is read from the module's
    // own namespace, which runs no descriptor, so the declaration retires the
    // claim for as long as the import binder proves the module and no
    // workspace source can replace the field.
    if unreplaced_external_module_value(workspace, &file, &prepared, access).is_some() {
        return true;
    }
    let Some(method) = node_at_span(&prepared, procedure.semantics().locator().anchor().span())
    else {
        return false;
    };
    let Some(parameters) =
        formal_parameter_slots_for_owner(Language::Python, method, prepared.source())
    else {
        return false;
    };
    if parameters.python_binding != Some(PythonMethodBinding::Instance)
        || parameters.slots.first().and_then(|slot| slot.unique_name()) != Some(object_name)
    {
        return false;
    }
    let Some(ClassIdentity::Workspace(owner)) =
        PythonTypeFlowAdapter.enclosing_class(workspace, procedure)
    else {
        return false;
    };
    let Some(overlay) = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()
    else {
        return false;
    };
    let python = python_analyzer(workspace);
    let Some(symbol) =
        python_external_value_member_on_workspace_class(python, &owner, member, &overlay)
            .ok()
            .flatten()
    else {
        return false;
    };
    symbol.kind == SemanticModelSymbolKind::Field
        && !symbol.is_static
        && symbol.name == member
        && symbol.language == Language::Python.config_label()
        && !symbol.provenance.ambiguous
}

pub(crate) fn python_attribute_value_terminal_range(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    source: &str,
    start_byte: usize,
    end_byte: usize,
) -> Option<(usize, usize)> {
    let prepared = current_indexed_prepared(python, file)?;
    if prepared.source().as_bytes() != source.as_bytes() {
        return None;
    }
    let mut focus = prepared
        .tree()
        .root_node()
        .named_descendant_for_byte_range(start_byte, end_byte)?;
    while let Some(parent) = focus.parent() {
        if parent.kind() == "attribute" && parent.child_by_field_name("attribute") == Some(focus) {
            focus = parent;
        } else {
            break;
        }
    }
    if focus.kind() != "attribute" {
        return None;
    }
    let terminal = focus.child_by_field_name("attribute")?;
    Some((terminal.start_byte(), terminal.end_byte()))
}

/// Prove the external class still exposes its declared method by scanning the
/// current workspace for exact imported-class assignments and setattr calls.
fn external_class_member_mutation_free(
    workspace: &WorkspaceAnalyzer,
    class: &ClassIdentity,
    declaration: &ExternalMemberDeclaration,
    member: &str,
) -> bool {
    let ClassIdentity::External {
        qualified_name,
        symbol_id,
    } = class
    else {
        return false;
    };
    let Some(overlay) = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()
    else {
        return false;
    };
    let mut class_ids = HashSet::from_iter([symbol_id.to_string()]);
    for member_id in declaration.symbol_ids() {
        let matched = overlay.symbols_with_id_in_family(member_id, "python");
        let [member] = matched.records.as_slice() else {
            return false;
        };
        let Some(owner_id) = member.owner_id.as_deref() else {
            return false;
        };
        class_ids.insert(owner_id.to_owned());
    }
    let mut class_records = Vec::with_capacity(class_ids.len());
    for class_id in class_ids {
        let matched = overlay.symbols_with_id_for(&class_id, "python");
        let [class_record] = matched.records.as_slice() else {
            return false;
        };
        if class_record.kind != SemanticModelSymbolKind::Class
            || class_record.language != Language::Python.config_label()
            || class_record.provenance.ambiguous
            || (class_id == symbol_id.as_ref()
                && class_record.qualified_name != qualified_name.as_ref())
        {
            return false;
        }
        class_records.push(Arc::clone(class_record));
    }
    let mut identity_groups = class_records
        .iter()
        .map(|class| {
            std::iter::once(class.qualified_name.as_str())
                .chain(class.aliases.iter().map(String::as_str))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    for identities in &mut identity_groups {
        identities.sort_unstable();
        identities.dedup();
    }
    identity_groups.sort_unstable();
    identity_groups.dedup();
    python_analyzer(workspace).cached_class_member_mutation_free(&identity_groups, member, || {
        super::mutation_facts::class_groups_mutation_free(
            workspace.analyzer(),
            &identity_groups,
            member,
        )
    })
}

pub(crate) fn python_external_class_call_identity(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
) -> Option<ClassIdentity> {
    python_external_class_call_identity_with_request(
        &mut PythonDefinitionBatchOperation::new(python_analyzer(workspace)),
        workspace,
        procedure,
        call,
    )
}

pub(crate) fn python_external_class_call_identity_with_request(
    native: &mut PythonDefinitionBatchOperation<'_>,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
) -> Option<ClassIdentity> {
    match python_constructed_class(native, workspace, procedure, call) {
        ClassSeed::Class(class @ ClassIdentity::External { .. }) => Some(class),
        ClassSeed::Class(_)
        | ClassSeed::ClassWithOpenBound(_)
        | ClassSeed::Classes(_)
        | ClassSeed::ClassesWithOpenBound(_)
        | ClassSeed::NotApplicable
        | ClassSeed::Unknown(_) => None,
    }
}

/// Find one exact effective Python member using the active pack's declared C3 order.
/// A direct member is already the first C3 candidate and needs complete
/// callable-shape evidence only. Inherited members use unique, unambiguous
/// class and base declarations from a complete C3 order.
#[doc(hidden)]
pub fn python_external_member_declaration(
    overlay: &SemanticModelOverlay,
    owner_id: &str,
    member: &str,
) -> Option<Arc<SemanticModelSymbol>> {
    let owner = exact_python_model_class(overlay, owner_id)?;
    if python_external_declares_member(overlay, owner_id, member) {
        if overlay
            .gapped_member_surface(&owner.qualified_name, member)
            .is_some()
            || overlay
                .gapped_member_surface(&owner.qualified_name, "__getattribute__")
                .is_some()
            || python_external_declares_member(overlay, owner_id, "__getattribute__")
        {
            return None;
        }
        let mut has_declared_bases = false;
        for owner in python_external_class_records(overlay, owner_id) {
            let relations = overlay.relations_from_for(&owner.id, "python");
            // An open read proves neither a declared base nor its absence.
            if matches!(
                relations.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ) {
                return None;
            }
            has_declared_bases |= relations
                .records
                .iter()
                .any(|relation| relation.kind == "extends");
        }
        if has_declared_bases {
            let mro = python_external_class_mro(overlay, owner_id)?;
            for class_id in mro.iter().skip(1) {
                let class = exact_python_model_class(overlay, class_id)?;
                if overlay
                    .gapped_member_surface(&class.qualified_name, "__getattribute__")
                    .is_some()
                    || (class.qualified_name != "builtins.object"
                        && python_external_declares_member(overlay, class_id, "__getattribute__"))
                {
                    return None;
                }
            }
        }
        return exact_python_method_declaration(overlay, owner_id, member);
    }

    let mro = python_external_class_mro(overlay, owner_id)?;
    for class_id in &mro {
        let class = exact_python_model_class(overlay, class_id)?;
        if overlay
            .gapped_member_surface(&class.qualified_name, member)
            .is_some()
            || overlay
                .gapped_member_surface(&class.qualified_name, "__getattribute__")
                .is_some()
            || overlay
                .gapped_member_surface(&class.qualified_name, "__getattr__")
                .is_some()
        {
            return None;
        }
    }
    let has_custom_getattribute = mro.iter().any(|class_id| {
        exact_python_model_class(overlay, class_id)
            .is_some_and(|class| class.qualified_name != "builtins.object")
            && python_external_declares_member(overlay, class_id, "__getattribute__")
    });
    if has_custom_getattribute {
        return None;
    }
    let declares_member = mro
        .iter()
        .any(|class_id| python_external_declares_member(overlay, class_id, member));
    let has_getattr = mro.iter().any(|class_id| {
        exact_python_model_class(overlay, class_id)
            .is_some_and(|class| class.qualified_name != "builtins.object")
            && python_external_declares_member(overlay, class_id, "__getattr__")
    });
    if has_getattr && !declares_member {
        return None;
    }
    if python_external_declares_member(overlay, owner_id, member) {
        return exact_python_method_declaration(overlay, owner_id, member);
    }
    for declaring_id in mro.into_iter().skip(1) {
        if python_external_declares_member(overlay, &declaring_id, member) {
            exact_python_model_class(overlay, &declaring_id)?;
            return exact_python_method_declaration(overlay, &declaring_id, member);
        }
    }
    None
}

fn imported_external_class_callee_for_python(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    callee: Node<'_>,
    overlay: Option<&SemanticModelOverlay>,
) -> Option<ClassIdentity> {
    let mut expression = callee;
    let mut has_attribute_path = callee.kind() == "attribute";
    while let Some(parent) = expression.parent() {
        if parent.kind() != "attribute"
            || (parent.child_by_field_name("object") != Some(expression)
                && parent.child_by_field_name("attribute") != Some(expression))
        {
            break;
        }
        expression = parent;
        has_attribute_path = true;
    }
    has_attribute_path
        .then(|| imported_external_class_for_python(python, file, prepared, expression, overlay))
        .flatten()
}

fn imported_external_class_for_python(
    python: &PythonAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    reference: Node<'_>,
    overlay: Option<&SemanticModelOverlay>,
) -> Option<ClassIdentity> {
    let (module, member) = native_external_symbol(python, file, prepared, reference)?;
    external_class_identity(
        overlay,
        Language::Python,
        &format!("{module}.{member}"),
        None,
        &mut ExternalClassCache::default(),
    )
}

fn python_external_declares_member(
    overlay: &SemanticModelOverlay,
    owner_id: &str,
    member: &str,
) -> bool {
    python_external_class_records(overlay, owner_id)
        .iter()
        .any(|owner| {
            overlay
                .members_of_for(&owner.id, "python")
                .records
                .into_iter()
                .any(|symbol| {
                    symbol.owner_id.as_deref() == Some(owner.id.as_str())
                        && symbol.name == member
                        && symbol.language == Language::Python.config_label()
                })
        })
}

fn python_external_class_records(
    overlay: &SemanticModelOverlay,
    id: &str,
) -> Vec<Arc<SemanticModelSymbol>> {
    let Some(class) = exact_python_model_class(overlay, id) else {
        return Vec::new();
    };
    overlay
        .symbols_named_for(&class.qualified_name, "python")
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.qualified_name == class.qualified_name
                && symbol.language == Language::Python.config_label()
                && symbol.owner_id.is_none()
                && symbol.kind == SemanticModelSymbolKind::Class
                && !symbol.provenance.ambiguous
        })
        .collect()
}

fn exact_python_model_class(
    overlay: &SemanticModelOverlay,
    id: &str,
) -> Option<Arc<SemanticModelSymbol>> {
    let matched = overlay.symbols_with_id_for(id, "python");
    let [symbol] = matched.records.as_slice() else {
        return None;
    };
    (symbol.id == id
        && symbol.language == Language::Python.config_label()
        && symbol.kind == SemanticModelSymbolKind::Class
        && !symbol.provenance.ambiguous)
        .then_some(symbol.clone())
}

fn exact_python_method_declaration(
    overlay: &SemanticModelOverlay,
    owner_id: &str,
    member: &str,
) -> Option<Arc<SemanticModelSymbol>> {
    let mut records = python_external_class_records(overlay, owner_id)
        .into_iter()
        .flat_map(|owner| {
            overlay
                .members_of_for(&owner.id, "python")
                .records
                .into_iter()
                .filter(|symbol| {
                    symbol.owner_id.as_deref() == Some(owner.id.as_str())
                        && symbol.name == member
                        && symbol.language == Language::Python.config_label()
                        && symbol.kind == SemanticModelSymbolKind::Method
                        && symbol.has_receiver()
                        && !symbol.provenance.ambiguous
                        && symbol.has_complete_callable_shape_evidence()
                        && symbol.structured_signature().is_some()
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    records.sort_by(|left, right| {
        let left_owner = left
            .owner_id
            .as_deref()
            .and_then(|id| exact_python_model_class(overlay, id));
        let right_owner = right
            .owner_id
            .as_deref()
            .and_then(|id| exact_python_model_class(overlay, id));
        (right_owner.is_some_and(|owner| {
            owner.provenance.completeness == SemanticModelCompleteness::Complete
        }))
        .cmp(
            &(left_owner.is_some_and(|owner| {
                owner.provenance.completeness == SemanticModelCompleteness::Complete
            })),
        )
        .then_with(|| left.id.cmp(&right.id))
    });
    records.dedup_by(|left, right| left.id == right.id);
    let symbol = records.first().cloned()?;
    Some(symbol)
}

/// The declared active Python model hierarchy as a supertype source: each
/// class's ordered bases come from the same selected model overlay the
/// workspace walk reads, and an owner the overlay cannot name stops the order.
struct PythonModelBases<'a>(&'a SemanticModelOverlay);

impl brokk_bifrost_resolution::resolution::SupertypeSource<String> for PythonModelBases<'_> {
    fn bases(&mut self, class_id: &String) -> Option<Vec<String>> {
        let class = exact_python_model_class(self.0, class_id)?;
        python_external_direct_bases(self.0, &class)
    }
}

/// C3 linearization over the declared active Python model hierarchy, run by
/// the shared cursor. A partial member surface can still provide useful base
/// identities; callers retain the surface gap separately when deciding whether
/// absence is provable.
fn python_external_class_mro(overlay: &SemanticModelOverlay, root_id: &str) -> Option<Vec<String>> {
    brokk_bifrost_resolution::solver_operation::python_model_c3(
        &root_id.to_owned(),
        &mut PythonModelBases(overlay),
        crate::analyzer::python::hierarchy::MAX_PYTHON_C3_WORK,
    )
    .ok()
}

fn python_external_direct_bases(
    overlay: &SemanticModelOverlay,
    class: &SemanticModelSymbol,
) -> Option<Vec<String>> {
    if class.qualified_name == "builtins.object" {
        return Some(Vec::new());
    }
    let mut declared = Vec::new();
    for record in python_external_class_records(overlay, &class.id) {
        let relations = overlay.relations_from_for(&record.id, "python");
        if matches!(
            relations.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        if relations
            .records
            .iter()
            .any(|relation| relation.kind == "extends")
        {
            declared.push(python_external_direct_bases_for_record(overlay, &record)?);
        }
    }
    if declared.is_empty() {
        return Some(Vec::new());
    }
    let bases = declared.remove(0);
    declared
        .iter()
        .all(|candidate| *candidate == bases)
        .then_some(bases)
}

fn python_external_direct_bases_for_record(
    overlay: &SemanticModelOverlay,
    class: &SemanticModelSymbol,
) -> Option<Vec<String>> {
    if class.qualified_name == "builtins.object" {
        return Some(Vec::new());
    }
    let relations = overlay.relations_from_for(&class.id, "python");
    if matches!(
        relations.disposition,
        SemanticModelOverlayDisposition::Open(_)
    ) {
        return None;
    }
    let relations = relations
        .records
        .into_iter()
        .filter(|relation| relation.kind == "extends")
        .collect::<Vec<_>>();
    if relations.is_empty() {
        return Some(Vec::new());
    }
    let mut ordered = relations;
    if ordered.len() > 1
        && ordered
            .iter()
            .any(|relation| relation.declaration_ordinal.is_none())
    {
        return None;
    }
    ordered.sort_by_key(|relation| relation.declaration_ordinal.unwrap_or(0));
    if ordered
        .windows(2)
        .any(|pair| pair[0].declaration_ordinal == pair[1].declaration_ordinal)
        || ordered.iter().any(|relation| relation.provenance.ambiguous)
    {
        return None;
    }
    let mut bases = Vec::with_capacity(ordered.len());
    for relation in ordered {
        let by_id = overlay.symbols_with_id_in_family(&relation.to, "python");
        let records = if by_id.records.is_empty() {
            if relation.to == "builtins.object" {
                continue;
            }
            overlay
                .symbols_named_in_family(&relation.to, "python", SemanticModelNamespace::Unknown)
                .records
                .into_iter()
                .filter(|symbol| {
                    symbol.qualified_name == relation.to
                        || symbol.aliases.iter().any(|alias| alias == &relation.to)
                })
                .collect::<Vec<_>>()
        } else {
            by_id.records
        };
        if records.is_empty() && !relation.to.contains('.') {
            let local_name = overlay.ancestry_target_name(class, &relation.to);
            if let Some(ClassIdentity::External { symbol_id, .. }) = external_class_identity(
                Some(overlay),
                Language::Python,
                &local_name,
                None,
                &mut ExternalClassCache::default(),
            ) {
                bases.push(symbol_id.into_string());
                continue;
            }
        }
        let [base] = records.as_slice() else {
            return None;
        };
        if base.language != Language::Python.config_label()
            || base.kind != SemanticModelSymbolKind::Class
            || base.provenance.ambiguous
            || base.provenance.completeness != SemanticModelCompleteness::Complete
        {
            return None;
        }
        let identity = external_class_identity(
            Some(overlay),
            Language::Python,
            &base.qualified_name,
            Some(&base.id),
            &mut ExternalClassCache::default(),
        )?;
        let ClassIdentity::External { symbol_id, .. } = identity else {
            unreachable!("external class lookup returns an external identity")
        };
        bases.push(symbol_id.into_string());
    }
    Some(bases)
}

fn python_exact_result_origin_classes_in_query<'a>(
    workspace: &'a WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    origin: &ConstructorResultOrigin,
    query: &mut PythonExactResultQuery<'a>,
) -> Option<Box<[ClassIdentity]>> {
    let semantics = procedure.semantics();
    match &origin.producer {
        brokk_bifrost_semantic::analyzer::semantic::type_flow::ExactResultProducer::Call(call_id)
            if matches!(
                origin.source.kind,
                SourceSiteKind::ConstructorCall | SourceSiteKind::ExactCallResult
            ) =>
        {
            let calls = semantics
                .call_sites()
                .iter()
                .filter(|call| call.id == *call_id)
                .collect::<Vec<_>>();
            let [call] = calls.as_slice() else {
                return None;
            };
            let mapping = semantics.source_mapping(call.source)?;
            if mapping.kind != SourceMappingKind::Exact
                || mapping.locator.anchor().span() != origin.source.span
                || file_for_locator(workspace, &mapping.locator).as_ref()
                    != Some(&origin.source.file)
            {
                return None;
            }
            let results = call.normal_result_values().collect::<Vec<_>>();
            let [result] = results.as_slice() else {
                return None;
            };
            if *result != origin.result {
                return None;
            }
            if origin.source.kind == SourceSiteKind::ExactCallResult {
                query.exact_call_classes(call)
            } else {
                match query.constructed_seed(workspace, procedure, call)? {
                    ClassSeed::Class(class) => Some(vec![class].into_boxed_slice()),
                    _ => None,
                }
            }
        }
        brokk_bifrost_semantic::analyzer::semantic::type_flow::ExactResultProducer::MemoryLoad { point, location }
            if origin.source.kind == SourceSiteKind::ExactAccessResult =>
        {
            let rows = semantics
                .point(*point)?
                .events
                .iter()
                .filter_map(|event| {
                    let SemanticEffect::MemoryLoad {
                        location: found_location,
                        result,
                        ..
                    } = event.effect
                    else {
                        return None;
                    };
                    (found_location == *location && result == origin.result)
                        .then_some((event.source, found_location))
                })
                .collect::<Vec<_>>();
            let [(source, found_location)] = rows.as_slice() else {
                return None;
            };
            let mapping = semantics.source_mapping(*source)?;
            if mapping.kind != SourceMappingKind::Exact
                || mapping.locator.anchor().span() != origin.source.span
                || file_for_locator(workspace, &mapping.locator).as_ref()
                    != Some(&origin.source.file)
            {
                return None;
            }
            let location = semantics.memory_location(*found_location)?;
            match python_memory_load_result_class_in_query(
                workspace,
                procedure,
                location,
                origin.result,
                query,
            ) {
                ClassSeed::Class(class @ ClassIdentity::External { .. }) => {
                    Some(vec![class].into_boxed_slice())
                }
                ClassSeed::Classes(classes)
                    if classes
                        .iter()
                        .all(|class| matches!(class, ClassIdentity::External { .. })) =>
                {
                    Some(classes)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether the receiver's exact source mapping is a local identifier.
fn constructor_receiver_is_local_identifier(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    receiver: ValueId,
) -> bool {
    let semantics = procedure.semantics();
    let Some(receiver_value) = semantics.value(receiver) else {
        return false;
    };
    let Some(mapping) = semantics.source_mapping(receiver_value.source) else {
        return false;
    };
    if mapping.kind != SourceMappingKind::Exact {
        return false;
    }
    let Some(file) = file_for_locator(workspace, &mapping.locator) else {
        return false;
    };
    let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
        return false;
    };
    node_at_span(&prepared, mapping.locator.anchor().span())
        .is_some_and(|node| node.kind() == "identifier")
}

fn python_external_receiver_call_member(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
) -> Option<String> {
    let semantics = procedure.semantics();
    let callee = semantics.value(call.callee)?;
    let mapping = semantics.source_mapping(callee.source)?;
    if mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let file = file_for_locator(workspace, &mapping.locator)?;
    let prepared = prepared_for_procedure(workspace, procedure, &file).ok()?;
    let node = node_at_span(&prepared, mapping.locator.anchor().span())?;
    if node.kind() != "attribute" {
        return None;
    }
    node.child_by_field_name("attribute")
        .and_then(|member| member.utf8_text(prepared.source().as_bytes()).ok())
        .map(str::to_owned)
}

/// Whether the constructor result reaches this call through one local
/// definition and direct receiver reads, without rebinding, aliasing, capture, or escape.
fn constructor_result_has_stable_local_receiver_in_query<'a>(
    workspace: &'a WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    receiver: ValueId,
    method_call: &SemanticCallSite,
    origin: &ConstructorResultOrigin,
    query: &mut PythonExactResultQuery<'a>,
) -> bool {
    macro_rules! reject {
        ($reason:literal) => {{
            return false;
        }};
    }
    if method_call.receiver != Some(receiver)
        || matches!(
            &origin.producer,
            brokk_bifrost_analysis::analyzer::semantic::ExactResultProducer::Call(call) if *call == method_call.id
        )
    {
        reject!("receiver/call identity mismatch");
    }
    if python_exact_result_origin_classes_in_query(workspace, procedure, origin, query).as_deref()
        != Some(origin.classes.as_ref())
    {
        reject!("result producer no longer proves the exact class");
    }
    if !constructor_receiver_is_local_identifier(workspace, procedure, receiver) {
        reject!("receiver is not a local identifier");
    }
    let semantics = procedure.semantics();
    let Some(method_source) = semantics.source_mapping(method_call.source) else {
        reject!("method call has no source mapping");
    };
    if method_source.kind != SourceMappingKind::Exact {
        reject!("method call mapping is inexact");
    }
    let method_start = usize::try_from(method_source.locator.anchor().span().start_byte())
        .expect("source byte offsets fit usize");
    let bindings = BindingOriginIndex::new(procedure);
    let Some(binding) = bindings.unique_binding_origin(receiver) else {
        reject!("receiver has no unique binding");
    };
    if !matches!(
        semantics.value(binding).map(|value| &value.kind),
        Some(SemanticValueKind::Local)
    ) || bindings.address_taken_binding_set().contains(&binding)
    {
        reject!("receiver binding is not a stable local");
    }

    if python_local_binding_deleted_before_call(workspace, procedure, receiver, method_start) {
        reject!("receiver binding is deleted before the call");
    }
    if python_local_special_attribute_access_before_call(
        workspace,
        procedure,
        receiver,
        method_start,
    ) {
        reject!("receiver __dict__ or __class__ is accessed");
    }

    let reaching_origin =
        python_unique_reaching_binding_assignment(procedure, binding, method_call);
    if reaching_origin != Some(origin.result) {
        reject!("reaching assignment differs from constructor result");
    }
    let mut receiver_reads = 0usize;
    for event in semantics
        .points()
        .iter()
        .flat_map(|point| point.events.iter())
    {
        match event.effect {
            SemanticEffect::ValueFlow { source, target, .. } if source == binding => {
                if !constructor_receiver_is_local_identifier(workspace, procedure, target) {
                    reject!("binding value flows to a nonlocal expression");
                }
                receiver_reads += 1;
            }
            SemanticEffect::ValueFlow { source, target, .. }
                if target == binding && source != origin.result =>
            {
                reject!("a different value flows into the receiver binding");
            }
            SemanticEffect::Assignment { target, value } if target != binding => {
                if bindings.unique_binding_origin(value) == Some(binding) {
                    reject!("receiver binding is copied into another assignment");
                }
            }
            SemanticEffect::MemoryStore {
                location, value, ..
            } => {
                if bindings.unique_binding_origin(value) == Some(binding) {
                    reject!("receiver binding is stored into memory");
                }
                let Some(location) = semantics.memory_location(location) else {
                    reject!("memory store has no classified location");
                };
                if matches!(
                    &location.kind,
                    MemoryLocationKind::Field { base, .. }
                        if bindings.unique_binding_origin(*base) == Some(binding)
                ) {
                    reject!("receiver binding is stored into an instance field");
                }
            }
            SemanticEffect::MemoryLoad { location, .. } => {
                let Some(location) = semantics.memory_location(location) else {
                    reject!("memory load has no classified location");
                };
                if let MemoryLocationKind::Field { base, member } = &location.kind
                    && bindings.unique_binding_origin(*base) == Some(binding)
                    && member
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        .is_some_and(|name| matches!(name, "__dict__" | "__class__"))
                {
                    reject!("receiver __dict__ or __class__ is accessed");
                }
            }
            SemanticEffect::AggregateInitializer { value, .. }
                if bindings.unique_binding_origin(value) == Some(binding) =>
            {
                reject!("receiver binding enters an aggregate");
            }
            SemanticEffect::ProcedureReturn { value: Some(value) }
            | SemanticEffect::Throw { value: Some(value) }
                if bindings.unique_binding_origin(value) == Some(binding) =>
            {
                reject!("receiver binding is returned or thrown");
            }
            _ => {}
        }
    }
    // Multiple direct reads preserve the same binding origin. Any read that
    // flows into another value was rejected above as an alias.
    if receiver_reads == 0 {
        reject!("no direct receiver reads were found");
    }
    for call in semantics.call_sites() {
        if call.id != method_call.id {
            let escapes_binding = call
                .arguments
                .iter()
                .map(|argument| argument.value)
                .any(|value| bindings.unique_binding_origin(value) == Some(binding))
                || (call.receiver.is_none()
                    && bindings.unique_binding_origin(call.callee) == Some(binding));
            if escapes_binding {
                reject!("receiver binding is passed as an argument or callee");
            }
            if call
                .receiver
                .is_some_and(|value| bindings.unique_binding_origin(value) == Some(binding))
            {
                let Some(mapping) = semantics.source_mapping(call.source) else {
                    reject!("receiver method call has no source mapping");
                };
                if mapping.kind != SourceMappingKind::Exact {
                    reject!("receiver method call has an inexact source mapping");
                }
                let earlier_start = usize::try_from(mapping.locator.anchor().span().start_byte())
                    .expect("source byte offsets fit usize");
                if earlier_start < method_start {
                    if python_unique_reaching_binding_assignment(procedure, binding, call)
                        != Some(origin.result)
                    {
                        reject!("earlier receiver call has a different reaching origin");
                    }
                    let Some(member_name) =
                        python_external_receiver_call_member(workspace, procedure, call)
                    else {
                        reject!("earlier receiver call has no exact member name");
                    };
                    if matches!(
                        member_name.as_str(),
                        "__setattr__" | "__delattr__" | "__setstate__" | "__init__"
                    ) {
                        reject!("earlier receiver call can mutate class state");
                    }
                    let Some(overlay) = workspace
                        .analyzer()
                        .semantic_model_overlay_read()
                        .published()
                    else {
                        reject!("active semantic model is unavailable");
                    };
                    for class in origin.classes.iter() {
                        let ClassIdentity::External { symbol_id, .. } = class else {
                            reject!("exact return origin contains a non-external class");
                        };
                        let Some(declaration) =
                            python_external_member_declaration(&overlay, symbol_id, &member_name)
                        else {
                            reject!("earlier receiver call is not a uniquely declared pack method");
                        };
                        if declaration.kind != SemanticModelSymbolKind::Method
                            || !declaration.has_receiver()
                            || !declaration.has_complete_callable_shape_evidence()
                            || declaration.structured_signature().is_none()
                            || !external_class_member_mutation_free(
                                workspace,
                                class,
                                &ExternalMemberDeclaration::new([Box::from(
                                    declaration.id.as_str(),
                                )]),
                                &member_name,
                            )
                        {
                            reject!(
                                "earlier receiver method is not closed by the pack declaration"
                            );
                        }
                    }
                }
            }
        } else if call.receiver != Some(receiver)
            || call
                .arguments
                .iter()
                .any(|argument| bindings.unique_binding_origin(argument.value) == Some(binding))
        {
            reject!("method call receiver or arguments differ from the proven binding");
        }
    }
    true
}

fn python_local_binding_deleted_before_call(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    receiver: ValueId,
    method_start: usize,
) -> bool {
    let semantics = procedure.semantics();
    let Some(value) = semantics.value(receiver) else {
        return true;
    };
    let Some(mapping) = semantics.source_mapping(value.source) else {
        return true;
    };
    let Some(file) = file_for_locator(workspace, &mapping.locator) else {
        return true;
    };
    let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
        return true;
    };
    let Some(receiver_node) = node_at_span(&prepared, mapping.locator.anchor().span()) else {
        return true;
    };
    let Some(scope) = python_enclosing_function(receiver_node) else {
        return true;
    };
    let receiver_name = match receiver_node.utf8_text(prepared.source().as_bytes()) {
        Ok(name) if receiver_node.kind() == "identifier" => name,
        _ => return true,
    };
    let mut stack = vec![scope];
    while let Some(node) = stack.pop() {
        if node != scope
            && matches!(
                node.kind(),
                "function_definition" | "lambda" | "class_definition"
            )
        {
            continue;
        }
        if matches!(node.kind(), "delete" | "delete_statement") && node.start_byte() < method_start
        {
            let mut names = vec![node];
            while let Some(candidate) = names.pop() {
                if candidate.kind() == "identifier"
                    && candidate.utf8_text(prepared.source().as_bytes()).ok() == Some(receiver_name)
                {
                    return true;
                }
                let mut cursor = candidate.walk();
                names.extend(candidate.named_children(&mut cursor));
            }
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

fn python_local_special_attribute_access_before_call(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    receiver: ValueId,
    method_start: usize,
) -> bool {
    const MAX_SCOPE_NODES: usize = 65_536;

    let semantics = procedure.semantics();
    let Some(value) = semantics.value(receiver) else {
        return true;
    };
    let Some(mapping) = semantics.source_mapping(value.source) else {
        return true;
    };
    let Some(file) = file_for_locator(workspace, &mapping.locator) else {
        return true;
    };
    let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
        return true;
    };
    let Some(receiver_node) = node_at_span(&prepared, mapping.locator.anchor().span()) else {
        return true;
    };
    let Some(scope) = python_enclosing_function(receiver_node) else {
        return true;
    };
    let Ok(receiver_name) = receiver_node.utf8_text(prepared.source().as_bytes()) else {
        return true;
    };
    let Some(inventory) = python_lexical_scope_inventory_bounded(scope, prepared.source(), || true)
    else {
        return true;
    };
    let mut remaining = MAX_SCOPE_NODES;
    let mut stack = vec![scope];
    while let Some(node) = stack.pop() {
        if remaining == 0 {
            return true;
        }
        remaining -= 1;
        if node != scope
            && matches!(
                node.kind(),
                "function_definition" | "lambda" | "class_definition"
            )
        {
            continue;
        }
        if node.kind() == "attribute" && node.start_byte() < method_start {
            let Some(object) = node.child_by_field_name("object") else {
                return true;
            };
            let Some(attribute) = node.child_by_field_name("attribute") else {
                return true;
            };
            if object.kind() == "identifier"
                && object.utf8_text(prepared.source().as_bytes()).ok() == Some(receiver_name)
                && !python_comprehension_binds_name_at(receiver_name, object, prepared.source())
                && inventory.name_resolution_at(receiver_name, object)
                    == PythonLexicalNameResolution::Local
                && attribute
                    .utf8_text(prepared.source().as_bytes())
                    .is_ok_and(|name| matches!(name, "__dict__" | "__class__"))
            {
                return true;
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

fn python_enclosing_function(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if matches!(parent.kind(), "function_definition" | "lambda") {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn python_unique_reaching_binding_assignment(
    procedure: &ProcedureHandle,
    binding: ValueId,
    method_call: &SemanticCallSite,
) -> Option<ValueId> {
    let call_point = procedure.semantics().point(method_call.point)?;
    let invoke_index = call_point.events.iter().position(|event| {
        matches!(
            event.effect,
            SemanticEffect::Invoke { call_site } if call_site == method_call.id
        )
    })?;
    python_unique_reaching_binding_assignment_at(
        procedure,
        binding,
        method_call.point,
        invoke_index,
    )
}

fn python_unique_reaching_binding_assignment_at(
    procedure: &ProcedureHandle,
    binding: ValueId,
    use_point: ProgramPointId,
    use_event_index: usize,
) -> Option<ValueId> {
    const MAX_REACHING_SET_WORDS: usize = 65_536;

    let semantics = procedure.semantics();
    let point_count = semantics.points().len();
    let use_point_index = use_point.index();
    semantics.point(use_point)?;
    let mut assignments = Vec::<(usize, ValueId)>::new();
    let mut assignments_by_point = vec![Vec::<usize>::new(); point_count];
    for (point_index, point) in semantics.points().iter().enumerate() {
        for (event_index, event) in point.events.iter().enumerate() {
            if let SemanticEffect::Assignment { target, value } = event.effect
                && target == binding
            {
                let assignment_id = assignments.len() + 1;
                assignments.push((event_index, value));
                assignments_by_point[point_index].push(assignment_id);
            }
        }
    }
    let definition_count = assignments.len().saturating_add(1);
    let words = definition_count.div_ceil(64);
    if assignments.is_empty()
        || point_count
            .checked_mul(words)
            .is_none_or(|words| words > MAX_REACHING_SET_WORDS)
    {
        return None;
    }

    let mut facts = GenKillFacts::new(point_count, definition_count);
    for (point_index, point) in semantics.points().iter().enumerate() {
        let local = &assignments_by_point[point_index];
        if let Some(generated) = local.last().cloned() {
            for killed in 0..definition_count {
                facts.record_killed(point_index, killed);
            }
            facts.record_generated(point_index, generated);
        } else if point.id == semantics.entry_point() {
            facts.record_generated(point_index, 0);
        }
    }

    let mut budget = CfgAlgorithmBudget::uniform(16_384);
    let cancellation = CancellationToken::new();
    let mut request = CfgAlgorithmRequest::new(&mut budget, &cancellation);
    let reaching =
        reaching_definitions(semantics, semantics.entry_point(), &facts, &mut request).ok()?;

    let same_point = assignments_by_point.get(use_point_index)?;
    let before_call = same_point
        .iter()
        .cloned()
        .filter(|definition| assignments[*definition - 1].0 < use_event_index)
        .collect::<Vec<_>>();
    let reaching_here = if let Some(last) = before_call.last().cloned() {
        vec![last]
    } else {
        reaching.reaching_in(use_point_index).collect::<Vec<_>>()
    };
    let [definition] = reaching_here.as_slice() else {
        return None;
    };
    (*definition > 0)
        .then(|| assignments.get(*definition - 1).map(|(_, value)| *value))
        .flatten()
}

fn python_exact_result_origin_for_value_in_query<'a>(
    workspace: &'a WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    result: ValueId,
    query: &mut PythonExactResultQuery<'a>,
) -> Option<ConstructorResultOrigin> {
    let semantics = procedure.semantics();
    let calls = semantics
        .call_sites()
        .iter()
        .filter(|call| call.normal_result_values().any(|value| value == result))
        .collect::<Vec<_>>();
    if let [call] = calls.as_slice() {
        // Preserve the constructor provenance used by the class-set solver,
        // including workspace constructors. Imported result models can also
        // describe a constructor, but must not change that origin's kind.
        let (classes, kind) =
            if let ClassSeed::Class(class) = query.constructed_seed(workspace, procedure, call)? {
                (
                    vec![class].into_boxed_slice(),
                    SourceSiteKind::ConstructorCall,
                )
            } else {
                let result_value = query.call_result(call)?;
                let PythonExactResultValue::Classes(classes) = result_value.value else {
                    return None;
                };
                (classes, result_value.kind)
            };
        let results = call.normal_result_values().collect::<Vec<_>>();
        let [only_result] = results.as_slice() else {
            return None;
        };
        if *only_result != result {
            return None;
        }
        let mapping = semantics.source_mapping(call.source)?;
        if mapping.kind != SourceMappingKind::Exact {
            return None;
        }
        let file = file_for_locator(workspace, &mapping.locator)?;
        return Some(ConstructorResultOrigin {
            classes,
            producer:
                brokk_bifrost_semantic::analyzer::semantic::type_flow::ExactResultProducer::Call(
                    call.id,
                ),
            result,
            source: SourceSite {
                file,
                span: mapping.locator.anchor().span(),
                kind,
            },
        });
    }
    if !calls.is_empty() {
        return None;
    }
    let loads =
        semantics
            .points()
            .iter()
            .flat_map(|point| {
                point
                    .events
                    .iter()
                    .enumerate()
                    .filter_map(move |(event_index, event)| {
                        let SemanticEffect::MemoryLoad {
                            location,
                            result: found,
                            ..
                        } = event.effect
                        else {
                            return None;
                        };
                        (found == result && !is_module_global_load(semantics, location))
                            .then_some((point.id, event_index, location, event.source))
                    })
            })
            .collect::<Vec<_>>();
    let [(point, _event_index, location, source)] = loads.as_slice() else {
        return None;
    };
    let mapping = semantics.source_mapping(*source)?;
    if mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let file = file_for_locator(workspace, &mapping.locator)?;
    let memory_location = semantics.memory_location(*location)?;
    let seed = python_memory_load_result_class_in_query(
        workspace,
        procedure,
        memory_location,
        result,
        query,
    );
    let classes = match seed {
        ClassSeed::Class(class @ ClassIdentity::External { .. }) => vec![class].into_boxed_slice(),
        ClassSeed::Classes(classes)
            if classes
                .iter()
                .all(|class| matches!(class, ClassIdentity::External { .. })) =>
        {
            classes
        }
        _ => return None,
    };
    let origin = ConstructorResultOrigin {
        classes,
        producer:
            brokk_bifrost_semantic::analyzer::semantic::type_flow::ExactResultProducer::MemoryLoad {
                point: *point,
                location: *location,
            },
        result,
        source: SourceSite {
            file,
            span: mapping.locator.anchor().span(),
            kind: SourceSiteKind::ExactAccessResult,
        },
    };
    (python_exact_result_origin_classes_in_query(workspace, procedure, &origin, query).as_deref()
        == Some(origin.classes.as_ref()))
    .then_some(origin)
}

/// Select the exact result consumed directly or through a stable local receiver.
/// Both dispatch identity and class-set receiver proof use this acceptance rule.
fn python_exact_receiver_origin_in_query<'a>(
    workspace: &'a WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    method_call: &SemanticCallSite,
    query: &mut PythonExactResultQuery<'a>,
) -> Option<ConstructorResultOrigin> {
    let receiver = method_call.receiver?;
    let semantics = procedure.semantics();
    if constructor_receiver_is_local_identifier(workspace, procedure, receiver) {
        let bindings = BindingOriginIndex::new(procedure);
        let binding = bindings.unique_binding_origin(receiver)?;
        if !matches!(
            semantics.value(binding).map(|value| &value.kind),
            Some(SemanticValueKind::Local)
        ) || bindings.address_taken_binding_set().contains(&binding)
        {
            return None;
        }
        let method_source = semantics.source_mapping(method_call.source)?;
        if method_source.kind != SourceMappingKind::Exact {
            return None;
        }
        let method_start = usize::try_from(method_source.locator.anchor().span().start_byte())
            .expect("source byte offsets fit usize");
        if python_local_binding_deleted_before_call(workspace, procedure, receiver, method_start) {
            return None;
        }
        let result = python_unique_reaching_binding_assignment(procedure, binding, method_call)?;
        let origin =
            python_exact_result_origin_for_value_in_query(workspace, procedure, result, query)?;
        if !constructor_result_has_stable_local_receiver_in_query(
            workspace,
            procedure,
            receiver,
            method_call,
            &origin,
            query,
        ) {
            return None;
        }
        Some(origin)
    } else {
        let origin =
            python_exact_result_origin_for_value_in_query(workspace, procedure, receiver, query)?;
        // A directly consumed exact result has no intervening binding lifetime.
        // Admit the same producer kinds as a stable local receiver.
        if !matches!(
            origin.source.kind,
            SourceSiteKind::ExactCallResult
                | SourceSiteKind::ConstructorCall
                | SourceSiteKind::ExactAccessResult
        ) {
            return None;
        }
        Some(origin)
    }
}

fn python_exact_external_receiver_identities_in_query<'a>(
    workspace: &'a WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    method_call: &SemanticCallSite,
    query: &mut PythonExactResultQuery<'a>,
) -> Option<Vec<brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity>>{
    let origin = python_exact_receiver_origin_in_query(workspace, procedure, method_call, query)?;
    let semantics = procedure.semantics();
    let callee = semantics.value(method_call.callee)?;
    let callee_mapping = semantics.source_mapping(callee.source)?;
    if callee_mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let method_file = file_for_locator(workspace, &callee_mapping.locator)?;
    let prepared = prepared_for_procedure(workspace, procedure, &method_file).ok()?;
    let callee_node = node_at_span(&prepared, callee_mapping.locator.anchor().span())?;
    if callee_node.kind() != "attribute" {
        return None;
    }
    let member = callee_node
        .child_by_field_name("attribute")?
        .utf8_text(prepared.source().as_bytes())
        .ok()?;
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()?;
    let mut identities = Vec::with_capacity(origin.classes.len());
    for class in origin.classes.iter() {
        let ClassIdentity::External { symbol_id, .. } = class else {
            return None;
        };
        let declaration = python_external_member_declaration(&overlay, symbol_id, member)?;
        if declaration.kind != SemanticModelSymbolKind::Method
            || !declaration.has_receiver()
            || !declaration.has_complete_callable_shape_evidence()
            || declaration.structured_signature().is_none()
            || !external_class_member_mutation_free(
                workspace,
                class,
                &ExternalMemberDeclaration::new([Box::from(declaration.id.as_str())]),
                member,
            )
        {
            return None;
        }
        let owner_id = declaration.owner_id.as_deref()?;
        let owners = overlay.symbols_with_id_for(owner_id, "python");
        let [owner] = owners.records.as_slice() else {
            return None;
        };
        if owner.kind != SemanticModelSymbolKind::Class
            || owner.language != Language::Python.config_label()
            || owner.provenance.ambiguous
            || owner.provenance.pack_id != declaration.provenance.pack_id
        {
            return None;
        }
        identities.push(
            brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
                Language::Python,
                owner.qualified_name.clone(),
                member.to_owned(),
            ),
        );
    }
    identities.sort_unstable();
    identities.dedup();
    (!identities.is_empty()).then_some(identities)
}

/// A workspace class can close an exact instance method only when its own
/// declaration rules out inherited dispatch, custom construction, method
/// decorators, and access hooks. The caller also proves a stable local
/// receiver with no instance stores or escape, so an empty __slots__ is not
/// required to rule out per-instance method replacement.
fn workspace_instance_method_surface_is_closed(
    workspace: &WorkspaceAnalyzer,
    class: &ClassIdentity,
    member: &str,
    declaration: &CodeUnit,
) -> bool {
    let ClassIdentity::Workspace(owner) = class else {
        return false;
    };
    let python = python_analyzer(workspace);
    let Some(prepared) = current_indexed_prepared(python, owner.source()) else {
        return false;
    };
    let Some(class_node) = class_node_for_unit(python, &prepared, owner) else {
        return false;
    };
    if class_node.child_by_field_name("superclasses").is_some()
        || class_decoration(class_node).is_some()
        || !workspace_class_uses_ordinary_metaclass(
            workspace,
            python,
            owner,
            workspace
                .analyzer()
                .semantic_model_overlay_read()
                .published()
                .as_deref(),
        )
    {
        return false;
    }
    let Some(body) = class_node.child_by_field_name("body") else {
        return false;
    };
    let source = prepared.source();
    let mut empty_slots = 0usize;
    let mut method_declarations = 0usize;
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        match python_class_member_assignment(child, source, "__slots__") {
            ClassMemberAssignment::NotMember => {}
            ClassMemberAssignment::Value(value)
                if value.kind() == "tuple" && named_children(value).is_empty() =>
            {
                empty_slots += 1;
                if empty_slots > 1 {
                    return false;
                }
            }
            ClassMemberAssignment::AnnotationOnly
            | ClassMemberAssignment::Value(_)
            | ClassMemberAssignment::Unknown => return false,
        }
        if matches!(
            definition_name(child, source),
            Some("__new__" | "__init__" | "__getattribute__" | "__setattr__")
        ) || assignment_name(child, source) == Some(member)
        {
            return false;
        }
        if definition_name(child, source) == Some(member) {
            if child.kind() != "function_definition" {
                return false;
            }
            method_declarations += 1;
        }
    }
    empty_slots <= 1
        && method_declarations == 1
        && python
            .direct_children(owner)
            .iter()
            .any(|child| child == declaration && child.terminal_name() == member)
}

fn python_any_class(class: &ClassIdentity) -> bool {
    matches!(class, ClassIdentity::External { .. })
        && matches!(
            class.qualified_name(),
            "typing.Any" | "typing_extensions.Any"
        )
}

fn python_seed_contains_any(seed: &ClassSeed) -> bool {
    match seed {
        ClassSeed::Class(class) | ClassSeed::ClassWithOpenBound(class) => python_any_class(class),
        ClassSeed::Classes(classes) | ClassSeed::ClassesWithOpenBound(classes) => {
            classes.iter().any(python_any_class)
        }
        ClassSeed::Unknown(_) | ClassSeed::NotApplicable => false,
    }
}

fn python_dynamic_any_seed(seed: ClassSeed) -> ClassSeed {
    if python_seed_contains_any(&seed) {
        ClassSeed::Unknown(UnknownReason::UncertainFlow)
    } else {
        seed
    }
}

fn python_typing_union_or_optional(class: &ClassIdentity) -> bool {
    matches!(
        class.qualified_name(),
        "typing.Optional"
            | "typing.Union"
            | "typing_extensions.Optional"
            | "typing_extensions.Union"
    )
}

fn python_type_ref_contains_any(overlay: &SemanticModelOverlay, root: &TypeRef) -> bool {
    let mut pending = vec![root];
    let mut cache = ExternalClassCache::default();
    while let Some(reference) = pending.pop() {
        let (class, arguments) = match reference {
            TypeRef::Named {
                name, arguments, ..
            } => (
                external_class_identity(Some(overlay), Language::Python, name, None, &mut cache),
                arguments,
            ),
            TypeRef::Declared { id, arguments, .. } => (
                external_class_identity(Some(overlay), Language::Python, "", Some(id), &mut cache),
                arguments,
            ),
            _ => continue,
        };
        let Some(class) = class else {
            continue;
        };
        if python_any_class(&class) {
            return true;
        }
        if python_typing_union_or_optional(&class) {
            pending.extend(arguments);
        }
    }
    false
}

fn python_annotation_union_or_optional_base(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    base: Node<'_>,
) -> bool {
    // An open head might be `Optional` or `Union`, so its arguments are scanned.
    match native_imported_symbol(python_analyzer(workspace), file, prepared, base) {
        NativeImportedSymbol::External { module, member, .. } => matches!(
            (module.as_str(), member.as_str()),
            ("typing" | "typing_extensions", "Optional" | "Union")
        ),
        NativeImportedSymbol::Open(_) => true,
        NativeImportedSymbol::Workspace(_) | NativeImportedSymbol::NotBound => false,
    }
}

fn python_annotation_contains_any(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    annotation: Node<'_>,
) -> bool {
    let mut pending = vec![annotation];
    while let Some(annotation) = pending.pop() {
        let Some(annotation) = python_annotation_expression(annotation) else {
            continue;
        };
        match annotation.kind() {
            "identifier" | "attribute" | "member_type" => {
                let seed = resolve_class_at_span(
                    workspace,
                    file.clone(),
                    span_for_node(annotation),
                    prepared,
                );
                if python_seed_contains_any(&seed) {
                    return true;
                }
            }
            "union_type" => {
                let mut cursor = annotation.walk();
                pending.extend(annotation.named_children(&mut cursor));
            }
            "binary_operator" => {
                let is_union = annotation
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "|");
                if is_union {
                    pending.extend(
                        [
                            annotation.child_by_field_name("left"),
                            annotation.child_by_field_name("right"),
                        ]
                        .into_iter()
                        .flatten(),
                    );
                }
            }
            "subscript" | "generic_type" => {
                let Some((base, arguments)) = python_generic_type_arguments(annotation) else {
                    continue;
                };
                if python_annotation_union_or_optional_base(workspace, file, prepared, base) {
                    pending.extend(arguments);
                }
            }
            "parenthesized_expression" => {
                pending.extend(annotation.named_child(0));
            }
            _ => {}
        }
    }
    false
}

fn python_annotation_expression(mut node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "type" {
        node = node.named_child(0)?;
    }
    Some(node)
}

fn python_simple_type_identifier<'tree>(mut node: Node<'tree>, source: &str) -> Option<String> {
    while node.kind() == "type" {
        node = node.named_child(0)?;
    }
    (node.kind() == "identifier")
        .then(|| node.utf8_text(source.as_bytes()).ok().map(str::to_owned))
        .flatten()
}

fn python_type_parameter_declaration<'tree>(
    mut parameter: Node<'tree>,
    source: &str,
) -> Option<(String, Option<Node<'tree>>)> {
    while parameter.kind() == "type" {
        parameter = parameter.named_child(0)?;
    }
    if parameter.kind() == "constrained_type" {
        let mut cursor = parameter.walk();
        let mut children = parameter.named_children(&mut cursor);
        let name = python_simple_type_identifier(children.next()?, source)?;
        return Some((name, children.next()));
    }
    Some((python_simple_type_identifier(parameter, source)?, None))
}

/// `Some(None)` marks an unbounded PEP 695 parameter and shadows outer bounds.
fn python_type_parameter_bound<'tree>(
    context: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Option<Node<'tree>>> {
    let mut scope = Some(context);
    while let Some(node) = scope {
        if matches!(node.kind(), "class_definition" | "function_definition")
            && let Some(parameters) = node.child_by_field_name("type_parameters")
        {
            let mut cursor = parameters.walk();
            for parameter in parameters.named_children(&mut cursor) {
                if let Some((candidate, bound)) =
                    python_type_parameter_declaration(parameter, source)
                    && candidate == name
                {
                    return Some(bound);
                }
            }
        }
        scope = node.parent();
    }
    None
}

fn python_type_variable_bound_seed(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    context: Node<'_>,
    variable: Node<'_>,
) -> Option<ClassSeed> {
    let name = python_simple_type_identifier(variable, prepared.source())?;
    let bound = python_type_parameter_bound(context, &name, prepared.source())?;
    Some(match bound {
        Some(bound) => {
            let seed =
                resolve_class_at_span(workspace, file.clone(), span_for_node(bound), prepared);
            let seed = if matches!(
                &seed,
                ClassSeed::Class(_)
                    | ClassSeed::Classes(_)
                    | ClassSeed::ClassWithOpenBound(_)
                    | ClassSeed::ClassesWithOpenBound(_)
                    | ClassSeed::Unknown(UnknownReason::SemanticBudget)
            ) {
                seed
            } else if python_simple_type_identifier(bound, prepared.source()).is_some() {
                python_workspace_class_candidate(workspace, file, prepared, bound)
                    .map(ClassSeed::Class)
                    .unwrap_or_else(|| identifier_lookup_open(file, bound, seed))
            } else {
                seed
            };
            python_open_type_variable_seed(seed)
        }
        None => ClassSeed::NotApplicable,
    })
}

fn python_first_generic_type_argument(annotation: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let (base, mut arguments) = python_generic_type_arguments(annotation)?;
    Some((base, arguments.drain(..).next()?))
}

fn python_generic_type_arguments(annotation: Node<'_>) -> Option<(Node<'_>, Vec<Node<'_>>)> {
    let annotation = python_annotation_expression(annotation)?;
    match annotation.kind() {
        "generic_type" => {
            let mut cursor = annotation.walk();
            let mut children = annotation.named_children(&mut cursor);
            let base = children.next()?;
            let type_arguments = children.next()?;
            let mut cursor = type_arguments.walk();
            let arguments = type_arguments.named_children(&mut cursor).collect();
            Some((base, arguments))
        }
        "subscript" => {
            let base = annotation.child_by_field_name("value")?;
            let arguments = annotation.child_by_field_name("subscript")?;
            let arguments = if arguments.kind() == "tuple" {
                let mut cursor = arguments.walk();
                arguments.named_children(&mut cursor).collect()
            } else {
                vec![arguments]
            };
            Some((base, arguments))
        }
        _ => None,
    }
}

fn python_type_object_argument_bound_seed(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    context: Node<'_>,
    annotation: Node<'_>,
) -> Option<ClassSeed> {
    let (base, argument) = python_first_generic_type_argument(annotation)?;
    let base = match resolve_class_at_span(workspace, file.clone(), span_for_node(base), prepared) {
        ClassSeed::Class(class) | ClassSeed::ClassWithOpenBound(class) => class,
        seed @ ClassSeed::Unknown(UnknownReason::SemanticBudget) => return Some(seed),
        _ => return None,
    };
    if base.qualified_name() != "builtins.type" {
        return None;
    }
    Some(
        python_type_variable_bound_seed(workspace, file, prepared, context, argument)
            .unwrap_or_else(|| {
                python_open_type_variable_seed(resolve_class_at_span(
                    workspace,
                    file.clone(),
                    span_for_node(argument),
                    prepared,
                ))
            }),
    )
}

fn python_open_type_variable_seed(seed: ClassSeed) -> ClassSeed {
    match python_dynamic_any_seed(seed) {
        ClassSeed::Class(class) | ClassSeed::ClassWithOpenBound(class) => {
            ClassSeed::ClassWithOpenBound(class)
        }
        ClassSeed::Classes(classes) | ClassSeed::ClassesWithOpenBound(classes) => {
            ClassSeed::classes_with_open_bound(classes.into_vec())
        }
        seed => seed,
    }
}

fn python_parameter_type_node<'tree>(
    callable: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let layout = formal_parameter_slots_for_owner(Language::Python, callable, source)?;
    let slot = layout
        .slots
        .iter()
        .find(|slot| slot.unique_name() == Some(name))?;
    let declaration = callable
        .named_descendant_for_byte_range(
            slot.declaration_range.start_byte,
            slot.declaration_range.end_byte,
        )
        .unwrap_or(callable);
    matches!(
        declaration.kind(),
        "typed_parameter" | "typed_default_parameter"
    )
    .then(|| declaration.child_by_field_name("type"))
    .flatten()
}

fn python_callable_binding_is_stable(callable: Node<'_>, name: &str, source: &str) -> bool {
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
    let Some(inventory) =
        python_lexical_scope_inventory_bounded(callable, source, || session.scope_step())
    else {
        return false;
    };
    if inventory
        .local_bindings()
        .any(|(binding, _)| binding == name)
    {
        return false;
    }
    let mut pending = vec![callable];
    while let Some(node) = pending.pop() {
        if !session.scope_step() {
            return false;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if node.kind() == "nonlocal_statement"
                && child.kind() == "identifier"
                && child.utf8_text(source.as_bytes()).ok() == Some(name)
            {
                return false;
            }
            if !session.scope_step() {
                return false;
            }
            pending.push(child);
        }
    }
    true
}

#[derive(Clone, Copy)]
enum PythonDynamicWriteReceiver<'tree> {
    Expression(Node<'tree>),
    ZeroArgSuper(Node<'tree>),
}

fn python_dynamic_write_receiver<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<PythonDynamicWriteReceiver<'tree>> {
    if node.kind() == "call" {
        let function = node.child_by_field_name("function")?;
        if function.kind() == "identifier"
            && function.utf8_text(source.as_bytes()).ok() == Some("delattr")
        {
            let arguments = node.child_by_field_name("arguments")?;
            let mut cursor = arguments.walk();
            return arguments
                .named_children(&mut cursor)
                .find(|argument| !argument.is_extra())
                .map(PythonDynamicWriteReceiver::Expression);
        }
        if setattr_write(node, source).is_some() {
            let arguments = node.child_by_field_name("arguments")?;
            let mut cursor = arguments.walk();
            return arguments
                .named_children(&mut cursor)
                .find(|argument| !argument.is_extra())
                .map(PythonDynamicWriteReceiver::Expression);
        }
        if function.kind() != "attribute" {
            return None;
        }
        let attribute = function.child_by_field_name("attribute")?;
        let member = attribute.utf8_text(source.as_bytes()).ok()?;
        let object = function.child_by_field_name("object")?;
        if member == "__setattr__" && python_zero_arg_super_shape(object, source) {
            return Some(PythonDynamicWriteReceiver::ZeroArgSuper(object));
        }
        if object.kind() == "attribute"
            && object
                .child_by_field_name("attribute")
                .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
                == Some("__dict__")
        {
            return object
                .child_by_field_name("object")
                .map(PythonDynamicWriteReceiver::Expression);
        }
        if member == "__setattr__" {
            return Some(PythonDynamicWriteReceiver::Expression(object));
        }
    }
    if matches!(node.kind(), "assignment" | "augmented_assignment")
        && dictionary_write(node, source).is_some()
    {
        let receiver = node
            .child_by_field_name("left")
            .and_then(|left| left.child_by_field_name("value"))
            .and_then(|dictionary| dictionary.child_by_field_name("object"))?;
        return Some(PythonDynamicWriteReceiver::Expression(receiver));
    }
    None
}

fn python_zero_arg_super_shape(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "call"
        || node.child_by_field_name("function").is_none_or(|function| {
            function.kind() != "identifier"
                || function.utf8_text(source.as_bytes()).ok() != Some("super")
        })
    {
        return false;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .all(|argument| argument.is_extra())
}

fn python_zero_arg_super(
    workspace: &WorkspaceAnalyzer,
    call: Node<'_>,
    prepared: &PreparedSyntaxTree,
) -> bool {
    python_zero_arg_super_shape(call, prepared.source())
        && call
            .child_by_field_name("function")
            .is_some_and(|function| {
                indexed_builtin_is_unshadowed(python_analyzer(workspace), function, prepared)
                    == Some(true)
            })
}

fn python_dynamic_write_method_receiver_bound(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
    receiver: PythonDynamicWriteReceiver<'_>,
    method_has_receiver: bool,
    first_parameter: Option<&str>,
) -> Option<ClassIdentity> {
    match receiver {
        PythonDynamicWriteReceiver::ZeroArgSuper(call) => (method_has_receiver
            && python_zero_arg_super(workspace, call, prepared)
            && adapter.receiver_binding_is_stable(workspace, procedure))
        .then(|| adapter.enclosing_class(workspace, procedure))
        .flatten(),
        PythonDynamicWriteReceiver::Expression(expression)
            if expression.kind() == "identifier"
                && first_parameter == expression.utf8_text(prepared.source().as_bytes()).ok() =>
        {
            (adapter.receiver_binding_is_stable(workspace, procedure))
                .then(|| adapter.enclosing_class(workspace, procedure))
                .flatten()
        }
        PythonDynamicWriteReceiver::Expression(_) => None,
    }
}

fn python_dynamic_write_parameter_bound(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    callable: Node<'_>,
    receiver: PythonDynamicWriteReceiver<'_>,
) -> Option<ClassIdentity> {
    let PythonDynamicWriteReceiver::Expression(receiver) = receiver else {
        return None;
    };
    if receiver.kind() != "identifier" {
        return None;
    }
    let name = receiver.utf8_text(prepared.source().as_bytes()).ok()?;
    if !python_callable_binding_is_stable(callable, name, prepared.source()) {
        return None;
    }
    let annotation = python_parameter_type_node(callable, name, prepared.source())?;
    match adapter.annotation_class_seed(workspace, file, prepared, callable, annotation) {
        ClassSeed::Class(class) | ClassSeed::ClassWithOpenBound(class) => Some(class),
        _ => None,
    }
}

fn python_dynamic_write_receiver_field(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    callable: Node<'_>,
    prepared: &PreparedSyntaxTree,
    receiver: PythonDynamicWriteReceiver<'_>,
) -> Option<(ClassIdentity, Box<str>)> {
    let PythonDynamicWriteReceiver::Expression(receiver) = receiver else {
        return None;
    };
    if receiver.kind() != "attribute" {
        return None;
    }
    let semantics = procedure.semantics();
    let layout = formal_parameter_slots_for_owner(Language::Python, callable, prepared.source())?;
    let method_has_receiver =
        matches!(
            semantics.kind(),
            ProcedureKind::Method | ProcedureKind::Constructor
        ) && !matches!(layout.python_binding, Some(PythonMethodBinding::Static));
    let first_parameter =
        method_has_receiver.then(|| python_first_parameter_name(callable, prepared.source()))??;
    let object = receiver.child_by_field_name("object")?;
    if object.kind() != "identifier"
        || object.utf8_text(prepared.source().as_bytes()).ok() != Some(first_parameter.as_str())
        || !adapter.receiver_binding_is_stable(workspace, procedure)
    {
        return None;
    }
    let member = receiver
        .child_by_field_name("attribute")?
        .utf8_text(prepared.source().as_bytes())
        .ok()?;
    Some((
        adapter.enclosing_class(workspace, procedure)?,
        member.into(),
    ))
}

fn python_class_seed_bounds(seed: ClassSeed) -> Result<Vec<ClassIdentity>, UnknownReason> {
    match seed {
        ClassSeed::Class(class) | ClassSeed::ClassWithOpenBound(class) => Ok(vec![class]),
        ClassSeed::Classes(classes) | ClassSeed::ClassesWithOpenBound(classes) => {
            Ok(classes.into_vec())
        }
        ClassSeed::Unknown(reason) => Err(reason),
        ClassSeed::NotApplicable => Err(UnknownReason::UncertainFlow),
    }
}

fn python_field_store_value_bounds(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    span: SourceSpan,
    member: &str,
) -> Result<Option<Vec<ClassIdentity>>, UnknownReason> {
    let Some(value) = node_at_span(prepared, span) else {
        return Err(UnknownReason::UncertainFlow);
    };
    let mut ancestor = Some(value);
    let mut assignment = None;
    while let Some(node) = ancestor {
        if node.kind() == "assignment"
            && let Some(right) = node.child_by_field_name("right")
            && right.start_byte() <= value.start_byte()
            && value.end_byte() <= right.end_byte()
        {
            assignment = Some((node, right));
            break;
        }
        if matches!(node.kind(), "function_definition" | "class_definition") {
            break;
        }
        ancestor = node.parent();
    }
    let Some((assignment, right)) = assignment else {
        return Ok(None);
    };
    let Some(left) = assignment.child_by_field_name("left") else {
        return Err(UnknownReason::UncertainFlow);
    };
    let Some(left_member) = left
        .child_by_field_name("attribute")
        .and_then(|node| node.utf8_text(prepared.source().as_bytes()).ok())
    else {
        return Ok(None);
    };
    if left_member != member {
        return Ok(None);
    }
    let Some(callable) = enclosing_function_definition(assignment) else {
        return Err(UnknownReason::UncertainFlow);
    };
    let receiver = left.child_by_field_name("object");
    let first_parameter = python_first_parameter_name(callable, prepared.source());
    if receiver.is_none_or(|receiver| {
        receiver.kind() != "identifier"
            || first_parameter.as_deref() != receiver.utf8_text(prepared.source().as_bytes()).ok()
    }) {
        return Err(UnknownReason::UncertainFlow);
    }
    if runtime_created_type_expression(workspace, file, prepared, callable, right) {
        return Ok(Some(Vec::new()));
    }
    if let Some(name) = python_simple_type_identifier(right, prepared.source())
        && let Some(annotation) = python_parameter_type_node(callable, &name, prepared.source())
    {
        if !python_callable_binding_is_stable(callable, &name, prepared.source()) {
            return Err(UnknownReason::UncertainFlow);
        }
        let seed = adapter.annotation_class_seed(workspace, file, prepared, callable, annotation);
        return python_class_seed_bounds(seed).map(Some);
    }
    let seed = python_workspace_class_candidate(workspace, file, prepared, right)
        .map(ClassSeed::Class)
        .unwrap_or_else(|| {
            resolve_class_at_span(workspace, file.clone(), span_for_node(right), prepared)
        });
    let seed = if matches!(seed, ClassSeed::NotApplicable | ClassSeed::Unknown(_))
        && python_simple_type_identifier(right, prepared.source()).is_some()
    {
        identifier_lookup_open(file, right, seed)
    } else {
        seed
    };
    python_class_seed_bounds(seed).map(Some)
}

fn python_dynamic_write_parameter_is_explicitly_unbounded(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    callable: Node<'_>,
    receiver: PythonDynamicWriteReceiver<'_>,
) -> bool {
    let PythonDynamicWriteReceiver::Expression(receiver) = receiver else {
        return false;
    };
    if receiver.kind() != "identifier" {
        return false;
    }
    let Some(name) = receiver.utf8_text(prepared.source().as_bytes()).ok() else {
        return false;
    };
    if !python_callable_binding_is_stable(callable, name, prepared.source()) {
        return false;
    }
    let Some(annotation) = python_parameter_type_node(callable, name, prepared.source()) else {
        return false;
    };
    let Some(annotation) = python_annotation_expression(annotation) else {
        return false;
    };
    if let Some(variable) = python_simple_type_identifier(annotation, prepared.source())
        && python_type_parameter_bound(callable, &variable, prepared.source()) == Some(None)
    {
        return true;
    }
    match resolve_class_at_span(workspace, file.clone(), span_for_node(annotation), prepared) {
        ClassSeed::Class(class) | ClassSeed::ClassWithOpenBound(class) => python_any_class(&class),
        ClassSeed::Classes(classes) | ClassSeed::ClassesWithOpenBound(classes) => {
            classes.iter().any(python_any_class)
        }
        ClassSeed::Unknown(_) | ClassSeed::NotApplicable => false,
    }
}

fn python_dynamic_write_iteration_element_bound(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    callable: Node<'_>,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    receiver: PythonDynamicWriteReceiver<'_>,
) -> Option<ClassIdentity> {
    let PythonDynamicWriteReceiver::Expression(receiver) = receiver else {
        return None;
    };
    let receiver_name = python_simple_type_identifier(receiver, prepared.source())?;
    let mut ancestor = receiver.parent();
    let mut target = None;
    while let Some(node) = ancestor {
        if node.kind() == "for_statement"
            && let Some(candidate) = node.child_by_field_name("left")
            && candidate.kind() == "identifier"
            && candidate.utf8_text(prepared.source().as_bytes()).ok()
                == Some(receiver_name.as_str())
        {
            target = Some(candidate);
            break;
        }
        if matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        ) && node.id() != callable.id()
        {
            break;
        }
        ancestor = node.parent();
    }
    let target = target?;
    if !python_iteration_target_binding_is_stable(
        callable,
        target,
        &receiver_name,
        receiver.start_byte(),
        prepared.source(),
    ) {
        return None;
    }
    let seed = adapter.iteration_element_class_seed(workspace, procedure, file, prepared, target);
    match seed {
        ClassSeed::Class(class) | ClassSeed::ClassWithOpenBound(class) => Some(class),
        _ => None,
    }
}

/// Keep the loop element bound only while its binder still names the current
/// receiver at the dynamic write. Other bindings before the write invalidate
/// the simple structural proof.
fn python_iteration_target_binding_is_stable(
    callable: Node<'_>,
    target: Node<'_>,
    receiver_name: &str,
    receiver_start: usize,
    source: &str,
) -> bool {
    let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
    let mut pending = vec![callable];
    while let Some(node) = pending.pop() {
        let nested_scope = node.id() != callable.id()
            && matches!(
                node.kind(),
                "function_definition" | "class_definition" | "lambda"
            );
        let can_bind = matches!(
            node.kind(),
            "assignment"
                | "augmented_assignment"
                | "type_alias_statement"
                | "named_expression"
                | "for_statement"
                | "delete_statement"
                | "as_pattern"
                | "except_clause"
                | "case_clause"
                | "import_statement"
                | "import_from_statement"
                | "function_definition"
                | "class_definition"
        );
        if can_bind
            && (!nested_scope || matches!(node.kind(), "function_definition" | "class_definition"))
        {
            let Some(bindings) =
                python_direct_scope_bindings_bounded(node, source, || session.scope_step())
            else {
                return false;
            };
            if bindings.iter().any(|binding| {
                binding.declaration.id() != target.id()
                    && binding.declaration.start_byte() < receiver_start
                    && binding.declaration.utf8_text(source.as_bytes()).ok() == Some(receiver_name)
            }) {
                return false;
            }
        }
        if nested_scope {
            continue;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    true
}

fn python_dynamic_write_stored_type_field_bound(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    procedure: &ProcedureHandle,
    callable: Node<'_>,
    receiver: PythonDynamicWriteReceiver<'_>,
) -> Option<ClassIdentity> {
    let PythonDynamicWriteReceiver::Expression(receiver) = receiver else {
        return None;
    };
    let semantics = procedure.semantics();
    let layout = formal_parameter_slots_for_owner(Language::Python, callable, prepared.source())?;
    let method_has_receiver =
        matches!(
            semantics.kind(),
            ProcedureKind::Method | ProcedureKind::Constructor
        ) && !matches!(layout.python_binding, Some(PythonMethodBinding::Static));
    if !method_has_receiver || receiver.kind() != "attribute" {
        return None;
    }
    let object = receiver.child_by_field_name("object")?;
    let first_parameter = python_first_parameter_name(callable, prepared.source())?;
    if object.kind() != "identifier"
        || object.utf8_text(prepared.source().as_bytes()).ok() != Some(first_parameter.as_str())
        || !adapter.receiver_binding_is_stable(workspace, procedure)
    {
        return None;
    }
    let field = receiver
        .child_by_field_name("attribute")?
        .utf8_text(prepared.source().as_bytes())
        .ok()?;
    let ClassIdentity::Workspace(owner) = adapter.enclosing_class(workspace, procedure)? else {
        return None;
    };
    let class = class_node_for_unit(python_analyzer(workspace), prepared, &owner)?;
    let (initializer, parameter) = python_stored_type_field_parameter(class, field, prepared)?;
    if !python_callable_binding_is_stable(initializer, &parameter, prepared.source()) {
        return None;
    }
    let annotation = python_parameter_type_node(initializer, &parameter, prepared.source())?;
    match adapter.annotation_class_seed(workspace, file, prepared, initializer, annotation) {
        ClassSeed::Class(class) | ClassSeed::ClassWithOpenBound(class) => Some(class),
        _ => None,
    }
}

fn python_stored_type_field_parameter<'tree>(
    class: Node<'tree>,
    field: &str,
    prepared: &PreparedSyntaxTree,
) -> Option<(Node<'tree>, String)> {
    let body = class.child_by_field_name("body")?;
    let source = prepared.source();
    let mut members = body.walk();
    let mut initializer = None;
    let mut parameter = None;
    for member in body.named_children(&mut members) {
        if assignment_name(member, source) == Some(field) {
            return None;
        }
        let definition = if member.kind() == "decorated_definition" {
            let mut cursor = member.walk();
            member
                .named_children(&mut cursor)
                .find(|child| child.kind() == "function_definition")?
        } else {
            member
        };
        if definition.kind() != "function_definition" {
            continue;
        }
        let method_name = definition_name(definition, source)?;
        let method_receiver = python_first_parameter_name(definition, source)?;
        let Some(method_body) = definition.child_by_field_name("body") else {
            continue;
        };
        let mut pending = vec![method_body];
        while let Some(node) = pending.pop() {
            if node.id() != method_body.id()
                && matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "lambda"
                )
            {
                continue;
            }
            if node.kind() == "augmented_assignment"
                && node
                    .child_by_field_name("left")
                    .and_then(|left| left.child_by_field_name("attribute"))
                    .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
                    == Some(field)
            {
                return None;
            }
            if node.kind() == "assignment"
                && let Some(left) = node.child_by_field_name("left")
                && left.kind() == "attribute"
                && left
                    .child_by_field_name("attribute")
                    .and_then(|attribute| attribute.utf8_text(source.as_bytes()).ok())
                    == Some(field)
            {
                let object = left.child_by_field_name("object")?;
                let value = node.child_by_field_name("right")?;
                if method_name != "__init__"
                    || object.kind() != "identifier"
                    || object.utf8_text(source.as_bytes()).ok() != Some(method_receiver.as_str())
                    || initializer.is_some()
                    || value.kind() != "identifier"
                {
                    return None;
                }
                initializer = Some(definition);
                parameter = Some(value.utf8_text(source.as_bytes()).ok()?.to_owned());
            }
            if node.kind() == "call"
                && let Some(PythonDynamicWriteReceiver::Expression(receiver)) =
                    python_dynamic_write_receiver(node, source)
                && receiver.kind() == "identifier"
                && receiver.utf8_text(source.as_bytes()).ok() == Some(method_receiver.as_str())
                && let Some(write) = dynamic_call_write(node, source)
                && dynamic_member_name_affects(&write, field)
            {
                return None;
            }
            if node.kind() == "call"
                && matches!(
                    python_dynamic_write_receiver(node, source),
                    Some(PythonDynamicWriteReceiver::ZeroArgSuper(_))
                )
                && let Some(write) = dynamic_call_write(node, source)
                && dynamic_member_name_affects(&write, field)
            {
                return None;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
    }
    Some((initializer?, parameter?))
}

/// Bound on the exact call-result steps a Python value walk may take. The
/// definition path shares it for its receiver-prefix bound.
pub(crate) const MAX_PYTHON_EXACT_ORIGIN_STEPS: usize = 128;

#[derive(Clone)]
struct PythonExactCallResult {
    value: PythonExactResultValue,
    kind: SourceSiteKind,
}

/// The seed for a constructor callee whose native definition is not a single
/// resolved class (D5: an open point answer adds no constraint, so it must seed
/// an explicit Unknown rather than vanish from the class set).
///
/// `NotApplicable` is returned only when a complete native answer proves every
/// candidate is a non-class: a resolved function or variable, an ambiguity
/// among non-classes, or a name proven unbound (`NoDefinition`, `NotFound`) or
/// not a reference, with no candidate. Everything else is `Unknown`: any incompleteness (a status
/// other than a complete answer, or any diagnostic beyond the benign ones),
/// ambiguity that names a class or has incomplete coverage, a lexical binding,
/// an unresolved import boundary. An ambiguity is `AmbiguousCallee` and every
/// other open answer is `UnresolvedCall`, as the JS/TS and Ruby adapters label
/// an unresolved constructor callee.
fn constructor_seed_from_outcome(
    outcome: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome,
    file: &ProjectFile,
) -> ClassSeed {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
    // Diagnostics a complete answer carries without losing completeness.
    let complete = outcome.diagnostics.iter().all(|diagnostic| {
        matches!(
            diagnostic.kind.as_str(),
            "query_obligation" | "no_indexed_definition" | "ambiguous_definition"
        )
    });
    let names_a_class = outcome
        .definitions
        .iter()
        .any(|definition| definition.is_class())
        || outcome
            .modeled_definitions
            .iter()
            .any(|symbol| symbol.kind == SemanticModelSymbolKind::Class);
    let has_candidates = !outcome.definitions.is_empty() || !outcome.modeled_definitions.is_empty();
    match outcome.status {
        DefinitionLookupStatus::Ambiguous if !complete || names_a_class || !has_candidates => {
            ClassSeed::Unknown(UnknownReason::AmbiguousCallee)
        }
        DefinitionLookupStatus::Ambiguous | DefinitionLookupStatus::Resolved
            if complete && has_candidates && !names_a_class =>
        {
            ClassSeed::NotApplicable
        }
        // Not bound anywhere, or not a reference at all, with nothing open.
        DefinitionLookupStatus::NoDefinition
        | DefinitionLookupStatus::NotFound
        | DefinitionLookupStatus::NotAReference
            if complete && !has_candidates && outcome.lexical_definition.is_none() =>
        {
            ClassSeed::NotApplicable
        }
        // The deleted legacy fallback restored the constructor class for an
        // answer selected by the provider or lexical route. Restore that site
        // with a weaker, open-bound claim: only an Incomplete answer that names
        // exactly one same-file workspace class, carries no model or lexical
        // candidate, and has no native failure. Every other open answer stays
        // unknown.
        DefinitionLookupStatus::Incomplete
            if outcome.lexical_definition.is_none()
                && outcome.modeled_definitions.is_empty()
                && outcome.diagnostics.iter().any(|diagnostic| {
                    matches!(
                        diagnostic.kind.as_str(),
                        "python_provider_open" | "python_lexical_selection_open"
                    )
                })
                && !outcome.diagnostics.iter().any(|diagnostic| {
                    brokk_bifrost_analysis::analyzer::usages::common::is_native_operation_failure(
                        &diagnostic.kind,
                    )
                }) =>
        {
            match outcome.definitions.as_slice() {
                [definition] if definition.is_class() && definition.source() == file => {
                    ClassSeed::ClassWithOpenBound(ClassIdentity::Workspace(definition.clone()))
                }
                _ => ClassSeed::Unknown(UnknownReason::UnresolvedCall),
            }
        }
        _ => ClassSeed::Unknown(UnknownReason::UnresolvedCall),
    }
}

/// The root of a callee's name path: the identifier under `Foo`, `mod.Foo` or
/// `self.Inner`, or the computed value an attribute chain starts from.
fn callee_path_root(callee: Node<'_>) -> Node<'_> {
    let mut root = callee;
    while root.kind() == "attribute" {
        root = brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(
            root.child_by_field_name("object")
                .expect("attribute object"),
        );
    }
    root
}

fn python_constructed_class(
    native: &mut PythonDefinitionBatchOperation<'_>,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
) -> ClassSeed {
    let semantics = procedure.semantics();
    let callee = semantics
        .value(call.callee)
        .expect("a call site's callee value is retained");
    let mapping = semantics
        .source_mapping(callee.source)
        .expect("a callee value retains a source mapping");
    if mapping.kind != SourceMappingKind::Exact {
        return ClassSeed::NotApplicable;
    }
    // A callee outside the analyzed workspace cannot be classified.
    let Some(file) = file_for_locator(workspace, &mapping.locator) else {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    };
    let prepared = match prepared_for_procedure(workspace, procedure, &file) {
        Ok(prepared) => prepared,
        Err(reason) => return ClassSeed::Unknown(reason),
    };
    let span = mapping.locator.anchor().span();
    let Some(callee_node) = node_at_span(&prepared, span) else {
        return ClassSeed::Unknown(UnknownReason::UncertainFlow);
    };
    // A constructor call names its class through a name path: an identifier,
    // or attributes over one (`Foo`, `mod.Foo`, `self.Inner`). An attribute
    // of a computed value, such as a call result or a subscript, is not a type
    // reference, so it never seeds a constructed class. Classifying it would
    // need the value's type, which on a call chain is the whole chain prefix.
    let callee_node =
        brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(callee_node);
    if callee_path_root(callee_node).kind() != "identifier" {
        return ClassSeed::NotApplicable;
    }
    let current_receiver_attribute_call = callee_node.kind() == "attribute"
        && python_attribute_callee_uses_self_or_cls_bounded(prepared.source(), callee_node);
    let seed = imported_external_class_callee(workspace, &file, &prepared, callee_node)
        .map(ClassSeed::Class)
        .unwrap_or_else(|| {
            constructor_callee_class_at_span(workspace, &file, span, &prepared, callee_node, native)
        });
    if current_receiver_attribute_call {
        // Only a decided method keeps the seed; descriptors and members a dynamic
        // write may replace are open natively and so are not methods.
        let callee_kind =
            native_attribute_callee_kind(python_analyzer(workspace), &file, &prepared, callee_node);
        if callee_kind != AttributeCalleeKind::Function
            && matches!(
                &seed,
                ClassSeed::Class(_)
                    | ClassSeed::Classes(_)
                    | ClassSeed::ClassWithOpenBound(_)
                    | ClassSeed::ClassesWithOpenBound(_)
            )
        {
            // An unresolved or class-like attribute call has no proof
            // against instance writes or subclass overrides.
            return ClassSeed::Unknown(UnknownReason::UncertainFlow);
        }
    }
    // A native definition can be incomplete or ambiguous for an imported
    // package member even when the exact import binder and active overlay
    // identify this constructor's class. Recover only that import-bound,
    // unique external class; ambiguity in the import binding or model still
    // stays unknown.
    let seed = if matches!(
        &seed,
        ClassSeed::NotApplicable
            | ClassSeed::Unknown(
                UnknownReason::UncertainFlow
                    | UnknownReason::AmbiguousCallee
                    | UnknownReason::UnresolvedCall
            )
    ) && let Some(reference) = node_at_span(&prepared, span)
        && let Some(class) = imported_external_class(workspace, &file, &prepared, reference)
    {
        ClassSeed::Class(class)
    } else {
        seed
    };
    if seed == ClassSeed::Unknown(UnknownReason::SemanticBudget) {
        return seed;
    }
    let seed = if matches!(&seed, ClassSeed::NotApplicable | ClassSeed::Unknown(_))
        && let Some(reference) = node_at_span(&prepared, span)
        && let Some(external_return_seed) =
            imported_external_function_result_seed(workspace, &file, &prepared, reference)
    {
        external_return_seed
    } else {
        seed
    };
    let unsupported_result = match &seed {
        ClassSeed::Class(ClassIdentity::External { qualified_name, .. }) => {
            Some(qualified_name.as_ref())
        }
        ClassSeed::Classes(classes) => classes.iter().find_map(|class| match class {
            ClassIdentity::External { qualified_name, .. }
                if matches!(qualified_name.as_ref(), "builtins.type" | "builtins.super") =>
            {
                Some(qualified_name.as_ref())
            }
            _ => None,
        }),
        _ => None,
    };
    if let Some(qualified_name) = unsupported_result {
        // Neither result has the instance member surface declared by the
        // builtin class itself.
        match qualified_name {
            // `type(value)` returns a class object, which is exactly what
            // `ClassObject` names.
            "builtins.type" => return ClassSeed::Unknown(UnknownReason::ClassObject),
            // `super()` returns a proxy bound to the enclosing class. It is
            // not a class object, so it keeps the unnamed-flow remainder.
            "builtins.super" => return ClassSeed::Unknown(UnknownReason::UncertainFlow),
            _ => {}
        }
    }
    if matches!(seed, ClassSeed::Class(_) | ClassSeed::Classes(_)) {
        match callee_read_proof(workspace, &file, &prepared, span) {
            CalleeRead::Value => return ClassSeed::NotApplicable,
            // The follow-up probe could not decide (a member a dynamic write may
            // replace, or a stopped lookup): the class is not proven.
            CalleeRead::Open => return ClassSeed::Unknown(UnknownReason::UnresolvedCall),
            CalleeRead::NotAValue => {}
        }
    }
    seed
}

// Type-flow and dispatch constructor probes use the same selected request owner.
// Every probe runs under `captured`, which opens the request and admits its reads.
impl<'a> PythonDefinitionBatchOperation<'a> {
    fn open_type_query(
        &mut self,
        workspace: &WorkspaceAnalyzer,
    ) -> &mut super::native_request::definition_lookup::PythonReceiverRequest<'a> {
        let cancellation = python_analyzer(workspace).inner.active_query_cancellation();
        let request = self.request_in_capture(cancellation.as_ref());
        request.begin_receiver_query();
        request
    }

    /// The native definition of the name path at `callee`, interpreted as a
    /// constructor's class (#5658). A type reference is a name path that
    /// resolves to exactly one class declaration; any other complete or open
    /// answer is not a constructed class, and only an engine failure is
    /// uncertain.
    fn constructed_class_definition(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        callee: Node<'_>,
    ) -> ClassSeed {
        self.captured(
            brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner::PythonType,
            workspace.analyzer(),
            |state| state.constructed_class_definition_with_memo(workspace, file, prepared, callee),
        )
    }

    fn constructed_class_definition_with_memo(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        callee: Node<'_>,
    ) -> ClassSeed {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
        let python = python_analyzer(workspace);
        let cancellation = python.inner.active_query_cancellation();
        let request = self.open_type_query(workspace);
        let answer = value_definition_at_range_with_request(
            request,
            workspace.analyzer(),
            file,
            prepared.source(),
            prepared.tree(),
            callee.start_byte()..callee.end_byte(),
            cancellation.as_ref(),
        );
        let seed = match &answer {
            Err(DerivationExecutionCause::Budget) => {
                ClassSeed::Unknown(UnknownReason::SemanticBudget)
            }
            Err(_) => ClassSeed::Unknown(UnknownReason::UncertainFlow),
            Ok(None) => ClassSeed::Unknown(UnknownReason::UncertainFlow),
            Ok(Some((outcome, _))) => {
                match outcome.status {
                    DefinitionLookupStatus::InvalidLocation => {
                        debug_assert!(false, "invalid internal definition site: {outcome:?}");
                        ClassSeed::Unknown(UnknownReason::UncertainFlow)
                    }
                    DefinitionLookupStatus::Unavailable | DefinitionLookupStatus::Cancelled => {
                        ClassSeed::Unknown(UnknownReason::UncertainFlow)
                    }
                    DefinitionLookupStatus::ExceededBudget(_) => {
                        ClassSeed::Unknown(UnknownReason::SemanticBudget)
                    }
                    // Seed only from proofs. An open or ambiguous point answer
                    // contributes nothing, as does a function, a variable
                    // or a model-declared symbol.
                    DefinitionLookupStatus::Resolved if outcome.lexical_definition.is_none() => {
                        match (
                            outcome.definitions.as_slice(),
                            outcome.modeled_definitions.as_slice(),
                        ) {
                            ([definition], []) if definition.is_class() => {
                                self.workspace_construction_seed(workspace, definition)
                            }
                            // A class an active semantic model declares.
                            ([], [symbol])
                                if symbol.kind == SemanticModelSymbolKind::Class
                                    && symbol.owner_id.is_none() =>
                            {
                                external_class_identity(
                                    workspace
                                        .analyzer()
                                        .semantic_model_overlay_read()
                                        .published()
                                        .as_deref(),
                                    Language::Python,
                                    &symbol.qualified_name,
                                    Some(&symbol.id),
                                    &mut ExternalClassCache::default(),
                                )
                                .map_or(
                                    ClassSeed::Unknown(UnknownReason::ExternalNotModeled),
                                    ClassSeed::Class,
                                )
                            }
                            // A function, a variable, a model-declared non-class or
                            // several declarations: proven non-class only when complete.
                            _ => self.constructor_seed_without_class(
                                workspace, file, prepared, outcome, callee,
                            ),
                        }
                    }
                    _ => self
                        .constructor_seed_without_class(workspace, file, prepared, outcome, callee),
                }
            }
        };
        // Same release rule as `resolve`.
        let clean = matches!(&answer, Ok(Some((outcome, _))) if !outcome.diagnostics.iter().any(|diagnostic| brokk_bifrost_analysis::analyzer::usages::common::is_native_operation_failure(&diagnostic.kind)));
        if !clean {
            self.release_request();
        }
        seed
    }

    /// The seed for a constructor callee that names one workspace class. A
    /// class decorator may replace the class, so a decorated class is exact
    /// only when its creation is proven (#10484).
    fn workspace_construction_seed(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        class: &CodeUnit,
    ) -> ClassSeed {
        let identity = ClassIdentity::Workspace(class.clone());
        let python = python_analyzer(workspace);
        let undecorated =
            current_indexed_prepared(python, class.source()).is_some_and(|prepared| {
                class_node_for_unit(python, &prepared, class)
                    .is_some_and(|node| class_decoration(node).is_none())
            });
        if undecorated {
            return ClassSeed::Class(identity);
        }
        let cancellation = python.inner.active_query_cancellation().unwrap_or_default();
        if self
            .request_in_capture(Some(&cancellation))
            .class_creation_proven(workspace.analyzer(), class, &cancellation)
        {
            ClassSeed::Class(identity)
        } else {
            ClassSeed::ClassWithOpenBound(identity)
        }
    }

    /// The seed for a constructor callee whose native definition is not a
    /// single resolved class: the native answer decides (see
    /// `constructor_seed_from_outcome`), and only an open answer consults the
    /// lexical proof, so a resolved or complete answer never pays for it.
    ///
    /// A path rooted at a parameter or a local function declaration reads a
    /// member of that value, which receiver feedback and call dispatch resolve;
    /// the call is not a constructor this adapter can name. A parameter-rooted
    /// path stays `NotApplicable` rather than Unknown because the solver's
    /// receiver-class feedback supplies the class, and an Unknown seed would
    /// discard it: dropping this shortcut regressed
    /// `receiver_class_feedback_enters_the_selected_method_and_propagates_its_return`,
    /// `required_discovery_stop_retains_first_feedback_observations` and the
    /// `python-feedback-dispatch` golden (a lost absent-member finding).
    fn constructor_seed_without_class(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        outcome: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome,
        callee: Node<'_>,
    ) -> ClassSeed {
        let seed = constructor_seed_from_outcome(outcome, file);
        if matches!(
            seed,
            ClassSeed::Unknown(_) | ClassSeed::ClassWithOpenBound(_)
        ) && self.callee_root_is_non_class_declaration(workspace, file, prepared, callee)
        {
            return ClassSeed::NotApplicable;
        }
        seed
    }

    /// Whether the native lookup of the root identifier of `callee`'s name path
    /// completes on one lexical declaration of a parameter or a local function.
    /// Native scope rules decide `global`, `nonlocal`, class bodies,
    /// comprehensions and competing bindings; an incomplete, ambiguous or
    /// stopped answer, or any other declaration kind, proves nothing.
    fn callee_root_is_non_class_declaration(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        callee: Node<'_>,
    ) -> bool {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
        use brokk_bifrost_core::analyzer::model::DeclarationKind;
        let root = callee_path_root(callee);
        if root.kind() != "identifier" {
            return false;
        }
        let cancellation = python_analyzer(workspace).inner.active_query_cancellation();
        let request = self.open_type_query(workspace);
        let Ok(Some((outcome, _))) = definition_at_range_with_request(
            request,
            workspace.analyzer(),
            file,
            prepared.source(),
            prepared.tree(),
            root.start_byte()..root.end_byte(),
            cancellation.as_ref(),
        ) else {
            return false;
        };
        outcome.status == DefinitionLookupStatus::Resolved
            && outcome.definitions.is_empty()
            && outcome.modeled_definitions.is_empty()
            && outcome.diagnostics.iter().all(|diagnostic| {
                matches!(
                    diagnostic.kind.as_str(),
                    "query_obligation" | "no_indexed_definition" | "ambiguous_definition"
                )
            })
            && outcome
                .lexical_definition
                .as_ref()
                .is_some_and(|definition| {
                    matches!(
                        definition.kind,
                        DeclarationKind::Parameter
                            | DeclarationKind::LambdaParameter
                            | DeclarationKind::BlockLocalItem
                    )
                })
    }

    fn resolve(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
        site: &ResolvedReferenceSite,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome {
        self.captured(
            brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner::PythonType,
            workspace.analyzer(),
            |state| state.resolve_with_memo(workspace, file, source, tree, site),
        )
    }

    fn resolve_with_memo(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
        site: &ResolvedReferenceSite,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome {
        let python = python_analyzer(workspace);
        let cancellation = python.inner.active_query_cancellation();
        let request = self.open_type_query(workspace);
        let answer = request.resolve_type_bounded(
            brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer: workspace.analyzer(),
                file,
                source,
                tree: Some(tree),
                site,
                budget: INTERACTIVE_TYPE_LOOKUP_BUDGET,
                cancellation: cancellation.as_ref(),
            },
        );
        // Go's rule: only a stopped answer or a failed operation releases the
        // request; an incomplete or unprojectable answer keeps it.
        let clean = matches!(&answer, BoundedResolution::Complete { value, .. } if !value.diagnostics.iter().any(|diagnostic| brokk_bifrost_analysis::analyzer::usages::common::is_native_operation_failure(&diagnostic.kind)));
        if !clean {
            self.release_request();
        }
        brokk_bifrost_analysis::analyzer::usages::get_type::finish_bounded_resolution(
            Some(answer),
            Language::Python,
            site.clone(),
        )
    }
}

// One query over one procedure. Missing call results become worklist entries,
// so origin revalidation and mixed call/access chains never recurse in Rust.
// Both successful and unknown results are dropped when this query returns.
struct PythonExactResultQuery<'a> {
    native: PythonDefinitionBatchOperation<'a>,
    calls: HashMap<CallSiteId, Option<PythonExactCallResult>>,
    pending: Option<CallSiteId>,
    refusal: Option<UnknownReason>,
}

impl<'a> PythonExactResultQuery<'a> {
    fn new(workspace: &'a WorkspaceAnalyzer) -> Self {
        Self {
            native: PythonDefinitionBatchOperation::new(python_analyzer(workspace)),
            calls: HashMap::default(),
            pending: None,
            refusal: None,
        }
    }

    // A refused dependency invalidates the whole proof, even if another
    // origin or an already memoized call could otherwise supply a class.
    fn admitted_seed(&mut self, seed: ClassSeed) -> Option<ClassSeed> {
        if let ClassSeed::Unknown(UnknownReason::SemanticBudget) = seed {
            self.refusal = Some(UnknownReason::SemanticBudget);
            return None;
        }
        Some(seed)
    }

    fn constructed_seed(
        &mut self,
        workspace: &'a WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        call: &SemanticCallSite,
    ) -> Option<ClassSeed> {
        let seed = python_constructed_class(&mut self.native, workspace, procedure, call);
        self.admitted_seed(seed)
    }

    fn call_result(&mut self, call: &SemanticCallSite) -> Option<PythonExactCallResult> {
        if let Some(result) = self.calls.get(&call.id) {
            return result.clone();
        }
        self.pending.get_or_insert(call.id);
        None
    }

    fn exact_call_classes(&mut self, call: &SemanticCallSite) -> Option<Box<[ClassIdentity]>> {
        let result = self.call_result(call)?;
        if result.kind != SourceSiteKind::ExactCallResult {
            return None;
        }
        match result.value {
            PythonExactResultValue::Classes(classes) => Some(classes),
            PythonExactResultValue::Unknown | PythonExactResultValue::Tuple(_) => None,
        }
    }

    fn resolve<T>(
        &mut self,
        workspace: &'a WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        mut root: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Result<T, UnknownReason>> {
        let mut pending = Vec::new();
        loop {
            if let Some(&call_id) = pending.last() {
                let call = procedure
                    .semantics()
                    .call_sites()
                    .iter()
                    .find(|call| call.id == call_id)?;
                let result = python_exact_call_result_value(workspace, procedure, call, self);
                if let Some(reason) = self.refusal.take() {
                    return Some(Err(reason));
                }
                if self.pending.is_none() {
                    self.calls.insert(call_id, result);
                    pending.pop();
                }
            } else {
                let result = root(self);
                if let Some(reason) = self.refusal.take() {
                    return Some(Err(reason));
                }
                if self.pending.is_none() {
                    return result.map(Ok);
                }
            }
            if let Some(dependency) = self.pending.take() {
                if pending.contains(&dependency)
                    || self.calls.len() + pending.len() >= MAX_PYTHON_EXACT_ORIGIN_STEPS
                {
                    return None;
                }
                pending.push(dependency);
            }
        }
    }
}

fn python_imported_call_seed(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
) -> Option<ClassSeed> {
    let semantics = procedure.semantics();
    let callee = semantics.value(call.callee)?;
    let mapping = semantics.source_mapping(callee.source)?;
    if mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let file = file_for_locator(workspace, &mapping.locator)?;
    let prepared = prepared_for_procedure(workspace, procedure, &file).ok()?;
    let reference = node_at_span(&prepared, mapping.locator.anchor().span())?;
    imported_external_function_result_seed(workspace, &file, &prepared, reference)
}

/// Whether a load reads a module-global slot. The Python lowering emits a
/// static load only for a callable's read of a module namespace import
/// binding, and that value is still resolved from the reading name, so exact
/// value walks look through the load as if the name had no producer.
fn is_module_global_load(
    semantics: &brokk_bifrost_analysis::analyzer::semantic::ProcedureSemantics,
    location: brokk_bifrost_analysis::analyzer::semantic::MemoryLocationId,
) -> bool {
    semantics
        .memory_location(location)
        .is_some_and(|location| matches!(location.kind, MemoryLocationKind::Static { .. }))
}

fn python_memory_load_result_class_in_query<'a>(
    workspace: &'a WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    location: &MemoryLocation,
    result: ValueId,
    query: &mut PythonExactResultQuery<'a>,
) -> ClassSeed {
    let loads = procedure
        .semantics()
        .points()
        .iter()
        .flat_map(|point| {
            point
                .events
                .iter()
                .enumerate()
                .filter_map(move |(event_index, event)| {
                    matches!(
                        event.effect,
                        SemanticEffect::MemoryLoad {
                            location: found,
                            result: found_result,
                            ..
                        } if found == location.id && found_result == result
                    )
                    .then_some((point.id, event_index))
                })
        })
        .collect::<Vec<_>>();
    let [(point, event_index)] = loads.as_slice() else {
        return ClassSeed::NotApplicable;
    };
    python_exact_value_class_at_in_query(workspace, procedure, result, *point, *event_index, query)
        .map_or(ClassSeed::NotApplicable, ClassSeed::Classes)
}

pub(crate) fn python_exact_external_receiver_identities(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    method_call: &SemanticCallSite,
) -> Option<Vec<brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity>>{
    PythonExactResultQuery::new(workspace)
        .resolve(workspace, procedure, |query| {
            python_exact_external_receiver_identities_in_query(
                workspace,
                procedure,
                method_call,
                query,
            )
        })
        .and_then(Result::ok)
}

#[derive(Debug)]
enum PythonExactAccess {
    Attribute(Box<str>),
    Subscript { constant_index: Option<u128> },
}

#[derive(Clone)]
enum PythonExactResultValue {
    Unknown,
    Classes(Box<[ClassIdentity]>),
    Tuple(Vec<PythonExactResultValue>),
}

struct PythonExactAccessStep {
    access: PythonExactAccess,
}

fn python_exact_value_class_at_in_query<'a>(
    workspace: &'a WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    mut value: ValueId,
    mut use_point: ProgramPointId,
    mut use_event_index: usize,
    query: &mut PythonExactResultQuery<'a>,
) -> Option<Box<[ClassIdentity]>> {
    let semantics = procedure.semantics();
    let bindings = BindingOriginIndex::new(procedure);
    let mut visited = HashSet::default();
    let mut accesses = Vec::new();
    let mut origin_value = None;
    for _ in 0..MAX_PYTHON_EXACT_ORIGIN_STEPS {
        if !visited.insert(value) {
            return None;
        }
        if matches!(
            semantics.value(value).map(|value| &value.kind),
            Some(SemanticValueKind::Receiver { dispatch: true, .. })
        ) {
            let ClassIdentity::Workspace(class) =
                PythonTypeFlowAdapter.enclosing_class(workspace, procedure)?
            else {
                return None;
            };
            let method_file = file_for_locator(workspace, semantics.locator())?;
            let method_prepared =
                prepared_for_procedure(workspace, procedure, &method_file).ok()?;
            let method = node_at_span(&method_prepared, semantics.locator().anchor().span())?;
            let parameter_layout = formal_parameter_slots_for_owner(
                Language::Python,
                method,
                method_prepared.source(),
            )?;
            if parameter_layout.python_binding != Some(PythonMethodBinding::Instance) {
                return None;
            }
            origin_value = Some(PythonExactResultValue::Classes(
                vec![ClassIdentity::Workspace(class)].into_boxed_slice(),
            ));
            break;
        }
        let calls = semantics
            .call_sites()
            .iter()
            .filter(|call| call.normal_result_values().any(|result| result == value))
            .collect::<Vec<_>>();
        if let [call] = calls.as_slice() {
            origin_value = query.call_result(call).map(|result| result.value);
            break;
        }
        if !calls.is_empty() {
            return None;
        }

        let loads = semantics
            .points()
            .iter()
            .flat_map(|point| {
                point
                    .events
                    .iter()
                    .enumerate()
                    .filter_map(move |(event_index, event)| {
                        let SemanticEffect::MemoryLoad {
                            location, result, ..
                        } = event.effect
                        else {
                            return None;
                        };
                        (result == value && !is_module_global_load(semantics, location))
                            .then_some((point.id, event_index, location, event.source))
                    })
            })
            .collect::<Vec<_>>();
        if let [(point, event_index, location, source)] = loads.as_slice() {
            let mapping = semantics.source_mapping(*source)?;
            if mapping.kind != SourceMappingKind::Exact {
                return None;
            }
            let file = file_for_locator(workspace, &mapping.locator)?;
            let prepared = prepared_for_procedure(workspace, procedure, &file).ok()?;
            let node = node_at_span(&prepared, mapping.locator.anchor().span())?;
            let location_row = semantics.memory_location(*location)?;
            // A module attribute such as `os.environ` is itself the declared
            // module value. Reading it as an access on the bare module object
            // would descend to a base that has no class.
            if node.kind() == "attribute"
                && matches!(
                    location_row.kind,
                    MemoryLocationKind::Field { .. } | MemoryLocationKind::Property { .. }
                )
                && let Some(value) =
                    unreplaced_external_module_value(workspace, &file, &prepared, node)
            {
                origin_value = Some(value);
                break;
            }
            let (base, access, base_node) = match &location_row.kind {
                MemoryLocationKind::Field { base, .. }
                | MemoryLocationKind::Property { base, .. }
                    if node.kind() == "attribute" =>
                {
                    let attribute = node.child_by_field_name("attribute")?;
                    let object = node.child_by_field_name("object")?;
                    (
                        *base,
                        PythonExactAccess::Attribute(Box::from(
                            attribute.utf8_text(prepared.source().as_bytes()).ok()?,
                        )),
                        object,
                    )
                }
                MemoryLocationKind::Index {
                    base,
                    constant_index,
                    ..
                } if node.kind() == "subscript" => {
                    let value_node = node.child_by_field_name("value")?;
                    node.child_by_field_name("subscript")?;
                    (
                        *base,
                        PythonExactAccess::Subscript {
                            constant_index: *constant_index,
                        },
                        value_node,
                    )
                }
                MemoryLocationKind::Property { base, .. } if node.kind() == "subscript" => {
                    let value_node = node.child_by_field_name("value")?;
                    node.child_by_field_name("subscript")?;
                    (
                        *base,
                        PythonExactAccess::Subscript {
                            constant_index: None,
                        },
                        value_node,
                    )
                }
                _ => return None,
            };
            let base_value = semantics.value(base)?;
            let base_mapping = semantics.source_mapping(base_value.source)?;
            if base_mapping.kind != SourceMappingKind::Exact
                || file_for_locator(workspace, &base_mapping.locator).as_ref() != Some(&file)
                || base_mapping.locator.anchor().span() != span_for_node(base_node)
            {
                return None;
            }
            accesses.push(PythonExactAccessStep { access });
            value = base;
            use_point = *point;
            use_event_index = *event_index;
            continue;
        }
        if !loads.is_empty() {
            return None;
        }

        if !matches!(
            semantics.value(value).map(|value| &value.kind),
            Some(SemanticValueKind::Local | SemanticValueKind::Temporary)
        ) {
            return None;
        }
        let value_semantic = semantics.value(value)?;
        let value_mapping = semantics.source_mapping(value_semantic.source)?;
        if value_mapping.kind != SourceMappingKind::Exact {
            return None;
        }
        let value_file = file_for_locator(workspace, &value_mapping.locator)?;
        let value_prepared = prepared_for_procedure(workspace, procedure, &value_file).ok()?;
        let value_node = node_at_span(&value_prepared, value_mapping.locator.anchor().span())?;
        if let Some((_, _, seed)) =
            imported_external_module_value(workspace, &value_file, &value_prepared, value_node)
        {
            origin_value = exact_external_module_value(seed);
            break;
        }
        let binding = bindings.unique_binding_origin(value)?;
        if !matches!(
            semantics.value(binding).map(|value| &value.kind),
            Some(SemanticValueKind::Local)
        ) {
            return None;
        }
        value = python_unique_reaching_binding_assignment_at(
            procedure,
            binding,
            use_point,
            use_event_index,
        )?;
    }
    let mut result = origin_value?;
    for step in accesses.iter().rev() {
        result = match (result, &step.access) {
            (PythonExactResultValue::Unknown, _) => PythonExactResultValue::Unknown,
            (
                PythonExactResultValue::Tuple(elements),
                PythonExactAccess::Subscript {
                    constant_index: Some(index),
                },
            ) => usize::try_from(*index)
                .ok()
                .and_then(|index| elements.get(index).cloned())
                .unwrap_or(PythonExactResultValue::Unknown),
            (PythonExactResultValue::Tuple(_), _) => PythonExactResultValue::Unknown,
            (PythonExactResultValue::Classes(classes), access) => {
                let returned = classes
                    .iter()
                    .map(|class| python_exact_access_return_classes(workspace, class, access))
                    .collect::<Option<Vec<_>>>()?;
                let returned = returned.into_iter().flatten().collect::<Vec<_>>();
                let ClassSeed::Classes(classes) = ClassSeed::classes(returned) else {
                    unreachable!("an exact access result has at least one runtime class")
                };
                PythonExactResultValue::Classes(classes)
            }
        };
    }
    match result {
        PythonExactResultValue::Classes(classes) => Some(classes),
        PythonExactResultValue::Unknown | PythonExactResultValue::Tuple(_) => None,
    }
}

fn python_exact_call_result_value<'a>(
    workspace: &'a WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
    query: &mut PythonExactResultQuery<'a>,
) -> Option<PythonExactCallResult> {
    if let Some(seed) = python_imported_call_seed(workspace, procedure, call)
        && let ClassSeed::Classes(classes) = query.admitted_seed(seed)?
        && !classes
            .iter()
            .any(|class| matches!(class.qualified_name(), "builtins.type" | "builtins.super"))
    {
        return Some(PythonExactCallResult {
            value: PythonExactResultValue::Classes(classes),
            kind: SourceSiteKind::ExactCallResult,
        });
    }
    if let ClassSeed::Class(class @ ClassIdentity::External { .. }) =
        query.constructed_seed(workspace, procedure, call)?
    {
        return Some(PythonExactCallResult {
            value: PythonExactResultValue::Classes(vec![class].into_boxed_slice()),
            kind: SourceSiteKind::ConstructorCall,
        });
    }

    let identities =
        python_exact_external_receiver_identities_in_query(workspace, procedure, call, query)?;
    let [identity] = identities.as_slice() else {
        return None;
    };
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()?;
    let owner_match = overlay.python_symbols_named(identity.owner_fqn());
    let [owner] = owner_match.records.as_slice() else {
        return None;
    };
    if owner.kind != SemanticModelSymbolKind::Class
        || owner.language != Language::Python.config_label()
        || owner.provenance.ambiguous
    {
        return None;
    }
    let declaration = python_external_member_declaration(&overlay, &owner.id, identity.member())?;
    let value = if declaration.exact_return_classes.is_empty() {
        let returns = declaration.structured_signature()?.returns.as_ref()?;
        if python_type_ref_contains_any(&overlay, returns) {
            return None;
        }
        python_exact_result_value_from_type_ref(&overlay, returns)
    } else {
        PythonExactResultValue::Classes(python_exact_return_classes(&overlay, &declaration)?)
    };
    Some(PythonExactCallResult {
        value,
        kind: SourceSiteKind::ExactCallResult,
    })
}

fn python_exact_result_value_from_type_ref(
    overlay: &SemanticModelOverlay,
    type_ref: &TypeRef,
) -> PythonExactResultValue {
    match type_ref {
        TypeRef::Named {
            name,
            nullable: false,
            ..
        } => {
            let mut cache = ExternalClassCache::default();
            external_class_identity(Some(overlay), Language::Python, name, None, &mut cache)
                .map(|class| PythonExactResultValue::Classes(vec![class].into_boxed_slice()))
                .unwrap_or(PythonExactResultValue::Unknown)
        }
        TypeRef::Declared {
            id,
            nullable: false,
            ..
        } => {
            let mut cache = ExternalClassCache::default();
            external_class_identity(Some(overlay), Language::Python, "", Some(id), &mut cache)
                .map(|class| PythonExactResultValue::Classes(vec![class].into_boxed_slice()))
                .unwrap_or(PythonExactResultValue::Unknown)
        }
        TypeRef::Tuple { elements } => PythonExactResultValue::Tuple(
            elements
                .iter()
                .map(|element| python_exact_result_value_from_type_ref(overlay, element))
                .collect(),
        ),
        _ => PythonExactResultValue::Unknown,
    }
}

fn python_exact_access_return_classes(
    workspace: &WorkspaceAnalyzer,
    receiver_class: &ClassIdentity,
    access: &PythonExactAccess,
) -> Option<Box<[ClassIdentity]>> {
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()?;
    let ClassIdentity::External { symbol_id, .. } = receiver_class else {
        let ClassIdentity::Workspace(owner) = receiver_class else {
            unreachable!("the external receiver case returned above")
        };
        let PythonExactAccess::Attribute(member) = access else {
            return None;
        };
        let python = python_analyzer(workspace);
        let declaration =
            python_external_value_member_on_workspace_class(python, owner, member, &overlay)
                .ok()
                .flatten()?;
        if declaration.kind != SemanticModelSymbolKind::Field {
            return None;
        }
        let declared_type = declaration
            .proxied_type
            .as_ref()
            .or(declaration.value_type.as_ref())?;
        return match python_exact_result_value_from_type_ref(&overlay, declared_type) {
            PythonExactResultValue::Classes(classes) => Some(classes),
            PythonExactResultValue::Unknown | PythonExactResultValue::Tuple(_) => None,
        };
    };
    let (member, declared_name) = match access {
        PythonExactAccess::Subscript { .. } => ("__getitem__", None),
        PythonExactAccess::Attribute(name) => {
            let declared = python_external_member_is_declared_in_mro(&overlay, symbol_id, name)?;
            if declared {
                return python_external_declared_property_return_classes(
                    workspace,
                    receiver_class,
                    &overlay,
                    symbol_id,
                    name,
                );
            }
            ("__getattr__", Some(name.as_ref()))
        }
    };
    let declaration = python_external_member_declaration(&overlay, symbol_id, member);
    let declaration = declaration?;
    let mutation_free = external_class_member_mutation_free(
        workspace,
        receiver_class,
        &ExternalMemberDeclaration::new([Box::from(declaration.id.as_str())]),
        declared_name.unwrap_or(member),
    );
    if declaration.exact_return_classes.is_empty() || !mutation_free {
        return None;
    }
    python_exact_return_classes(&overlay, &declaration)
}

fn python_external_declared_property_return_classes(
    workspace: &WorkspaceAnalyzer,
    receiver_class: &ClassIdentity,
    overlay: &SemanticModelOverlay,
    owner_id: &str,
    member: &str,
) -> Option<Box<[ClassIdentity]>> {
    let mro = python_external_class_mro(overlay, owner_id)?;
    for class_id in mro {
        let class = exact_python_model_class(overlay, &class_id)?;
        if overlay
            .gapped_member_surface(&class.qualified_name, member)
            .is_some()
        {
            return None;
        }
        let mut records = python_external_class_records(overlay, &class_id)
            .into_iter()
            .flat_map(|owner| {
                overlay
                    .members_of_for(&owner.id, "python")
                    .records
                    .into_iter()
                    .filter(|symbol| {
                        symbol.owner_id.as_deref() == Some(owner.id.as_str())
                            && symbol.name == member
                            && symbol.language == Language::Python.config_label()
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        if records.is_empty() {
            continue;
        }
        records.sort_by(|left, right| left.id.cmp(&right.id));
        records.dedup_by(|left, right| left.id == right.id);
        let [symbol] = records.as_slice() else {
            return None;
        };
        if symbol.kind != SemanticModelSymbolKind::Property {
            return None;
        }
        if symbol.exact_return_classes.is_empty()
            || !external_class_member_mutation_free(
                workspace,
                receiver_class,
                &ExternalMemberDeclaration::new([Box::from(symbol.id.as_str())]),
                member,
            )
        {
            return None;
        }
        return python_exact_return_classes(overlay, symbol);
    }
    None
}

fn python_external_member_is_declared_in_mro(
    overlay: &SemanticModelOverlay,
    owner_id: &str,
    member: &str,
) -> Option<bool> {
    let mro = python_external_class_mro(overlay, owner_id)?;
    for class_id in mro {
        let class = exact_python_model_class(overlay, &class_id)?;
        if overlay
            .gapped_member_surface(&class.qualified_name, member)
            .is_some()
        {
            return None;
        }
        if python_external_declares_member(overlay, &class_id, member) {
            return Some(true);
        }
    }
    Some(false)
}

fn python_exact_return_classes(
    overlay: &SemanticModelOverlay,
    symbol: &SemanticModelSymbol,
) -> Option<Box<[ClassIdentity]>> {
    if symbol.exact_return_classes.is_empty() || symbol.provenance.ambiguous {
        return None;
    }
    let mut cache = ExternalClassCache::default();
    let classes = symbol
        .exact_return_classes
        .iter()
        .map(|class| match class {
            TypeRef::Named {
                name,
                nullable: false,
                ..
            } => external_class_identity(Some(overlay), Language::Python, name, None, &mut cache),
            TypeRef::Declared {
                id,
                nullable: false,
                ..
            } => external_class_identity(Some(overlay), Language::Python, "", Some(id), &mut cache),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    // typing.Any is not a runtime class, so a claim that names it is not a
    // closed class set.
    if classes.iter().any(python_any_class) {
        return None;
    }
    let ClassSeed::Classes(classes) = ClassSeed::classes(classes) else {
        unreachable!("an exact return claim names at least one class")
    };
    Some(classes)
}

// Prove the receiver before reading syntax on the positive constraint path.
fn python_refinement_receiver(
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
) -> Option<ValueId> {
    if !matches!(
        call.invocation_mode,
        brokk_bifrost_analysis::analyzer::semantic::CallInvocationMode::Ordinary
    ) {
        return None;
    }
    let receiver = call.receiver?;
    let semantics = procedure.semantics();
    let receiver_value = semantics.value(receiver)?;
    if !matches!(&receiver_value.kind, SemanticValueKind::Temporary) {
        return None;
    }
    let formal_receiver = semantics.values().iter().find_map(|value| {
        matches!(
            value.kind,
            SemanticValueKind::Receiver { dispatch: true, .. }
        )
        .then_some(value.id)
    })?;
    if receiver == formal_receiver {
        return None;
    }
    // The Python lowering represents `self.method(...)` with a temporary
    // receiver value. Its one canonical input is a Receiver flow from the
    // formal `self`; assignments or any other value flow into either the
    // temporary or the formal invalidate the exact receiver proof.
    let mut canonical_receiver_flows = 0usize;
    for event in semantics
        .points()
        .iter()
        .flat_map(|point| point.events.iter())
    {
        match &event.effect {
            SemanticEffect::Assignment { target, .. }
                if *target == receiver || *target == formal_receiver =>
            {
                return None;
            }
            SemanticEffect::ValueFlow { target, .. } if *target == formal_receiver => {
                return None;
            }
            SemanticEffect::ValueFlow {
                kind,
                source,
                target,
            } if *target == receiver => {
                if *source != formal_receiver || *kind != ValueFlowKind::Receiver {
                    return None;
                }
                canonical_receiver_flows += 1;
            }
            _ => {}
        }
    }
    if canonical_receiver_flows != 1 {
        return None;
    }
    Some(receiver)
}

fn python_refinement_candidate_after_receiver(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
    receiver: ValueId,
) -> Option<(CodeUnit, String)> {
    let semantics = procedure.semantics();
    let receiver_value = semantics.value(receiver)?;
    let callee_value = semantics.value(call.callee)?;
    let callee_mapping = semantics.source_mapping(callee_value.source)?;
    if callee_mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let file = file_for_locator(workspace, &callee_mapping.locator)?;
    let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
        return None;
    };
    let callee_node = node_at_span(&prepared, callee_mapping.locator.anchor().span())?;
    if callee_node.kind() != "attribute" {
        return None;
    }
    let receiver_node = callee_node.child_by_field_name("object")?;
    let receiver_mapping = semantics
        .source_mapping(receiver_value.source)
        .filter(|mapping| mapping.kind == SourceMappingKind::Exact)?;
    let receiver_site = node_at_span(&prepared, receiver_mapping.locator.anchor().span())?;
    if receiver_site.start_byte() != receiver_node.start_byte()
        || receiver_site.end_byte() != receiver_node.end_byte()
    {
        return None;
    }
    let member_node = callee_node.child_by_field_name("attribute")?;
    let Ok(member) = member_node.utf8_text(prepared.source().as_bytes()) else {
        return None;
    };
    let arity = u32::try_from(call.arguments.len()).ok()?;
    let snapshot = workspace.analyzer().active_semantic_model_snapshot()?;
    if !python_has_refinement_candidate(snapshot.active_models(), member, arity) {
        return None;
    }
    let Some(ClassIdentity::Workspace(owner)) = adapter.enclosing_class(workspace, procedure)
    else {
        return None;
    };
    Some((owner, member.to_owned()))
}

fn python_refinement_candidate(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
) -> Option<(CodeUnit, String)> {
    if !matches!(
        call.invocation_mode,
        brokk_bifrost_analysis::analyzer::semantic::CallInvocationMode::Ordinary
    ) {
        return None;
    }
    // Reject the common no-receiver and no-model cases before opening syntax.
    let receiver = call.receiver?;
    let semantics = procedure.semantics();
    if !matches!(
        &semantics.value(receiver)?.kind,
        SemanticValueKind::Temporary
    ) {
        return None;
    }
    let arity = u32::try_from(call.arguments.len()).ok()?;
    if arity == 0 {
        return None;
    }
    let snapshot = workspace.analyzer().active_semantic_model_snapshot()?;
    let candidate = adapter.accessed_member(workspace, procedure, MemberAccessQuery::Call(call))?;
    if !python_has_refinement_candidate(snapshot.active_models(), &candidate, arity) {
        return None;
    }
    let receiver = python_refinement_receiver(procedure, call)?;
    python_refinement_candidate_after_receiver(adapter, workspace, procedure, call, receiver)
}

impl TypeFlowAdapter for PythonTypeFlowAdapter {
    fn language(&self) -> Language {
        Language::Python
    }

    fn call_receiver_is_module_qualifier(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        file: &ProjectFile,
        range: brokk_bifrost_core::analyzer::model::Range,
        cancellation: &CancellationToken,
    ) -> bool {
        if cancellation.is_cancelled() {
            return false;
        }
        let Ok(prepared) = prepared_for_procedure(workspace, procedure, file) else {
            return false;
        };
        let Some(call) = prepared
            .tree()
            .root_node()
            .named_descendant_for_byte_range(range.start_byte, range.end_byte)
            .filter(|node| {
                node.kind() == "call"
                    && node.start_byte() == range.start_byte
                    && node.end_byte() == range.end_byte
            })
        else {
            return false;
        };
        let Some(callee) = call
            .child_by_field_name("function")
            .filter(|node| node.kind() == "attribute")
        else {
            return false;
        };
        let python = python_analyzer(workspace);
        let Some(root) = callee
            .child_by_field_name("object")
            .filter(|node| node.kind() == "identifier")
        else {
            return false;
        };
        let Ok(name) = root.utf8_text(prepared.source().as_bytes()) else {
            return false;
        };
        // SemanticBudget accounts for retained artifacts, not syntax visits.
        // Cap this optional probe independently; a stop falls back to the
        // normal solve with its own budget and the same cancellation token.
        if receiver_may_be_imported(python, &prepared, name, cancellation, 200_000) != Some(true) {
            return false;
        }
        // The predicate proves a module qualifier from the receiver root's own provenance:
        // the lookup selects a modeled module declaration for it, or exactly one plain
        // `import name`. Nothing is inferred from the callee, so an exact external call
        // through a value (a ctypes library handle, say) is not a module. Any other
        // answer leaves the receiver to the normal solve, as for a shadowed or ambiguous
        // one, which costs time and not correctness. After the inventory check the work
        // is two native lookups, each bounded by the lookup budget and stopped by the
        // caller's cancellation (a stop is not a qualifier).
        native_reference_selects_module(python, file, &prepared, root, cancellation)
    }

    fn semantics_version(&self) -> AdapterSemanticsVersion {
        // Module variables lower as shared module slots.
        // Keep cached class sets in step with program-point refinement,
        // guard remainders, scoped writes, open builtin call results, the
        // class-object remainder a declared or imported class reference
        // seeds, the classes a guard's true arm now proves about a
        // remainder, the arm-proven classes that now reach the guard's
        // reconvergence instead of ending there, and the class-body binding
        // a member name resolves to, the dependency class a bare
        // import-bound base denotes, the source root a by-name import
        // resolves its module in, and the module an absolute import written
        // against a source root below the project root names -- now only when
        // the workspace's own packaging declaration or package chain
        // establishes that root, so the class sets that used to come from a
        // bare tail match are no longer reported -- and now with a packaging
        // declaration of the project root counting as a declaration like any
        // other, so the shorter spellings it rules out no longer carry class
        // sets either -- and with a spelling below a declared root admitted
        // only when the package it starts from states that the repeated
        // directory is on its `__path__`, so a nested name a marker never
        // extends no longer carries the classes of the file it merely
        // resembles. The statement has to be one the interpreter runs and
        // keeps, so an append behind `if False:` or one a later `__path__`
        // assignment replaces no longer carries them either, and the
        // membership guard it hangs under has to be module-level, so a guard
        // inside an enclosing dead branch no longer carries them. Resolved
        // method returns lose certainty only for actual instance hooks or
        // unresolved modeled ancestry; partial member surfaces alone are safe
        // when no modeled __getattribute__ hook exists.
        // Variadic formals retain their tuple or dict container class instead
        // of taking the class of an element collected from a caller.
        // An annotation or modeled return containing typing.Any remains an
        // unknown value because Any is not a runtime class.
        // Conditional absent-member findings may use a declared parameter
        // only when its exact annotation proves one closed workspace class,
        // without workspace descendants, unresolved bases, dynamic hooks,
        // Protocol ancestry, or abstract members.
        // Valid reference sites may have leading or trailing root trivia (#4811).
        // #5511: Shared class-object binding proofs now respect executing class
        // namespaces, type parameters and writes to an explicit global.
        // #5721: Exact local import proofs and conservative captured-cell refusal
        // also change class-set/field-slot summaries keyed by this token.
        // #5738: Intrinsic roots cannot hide unadmitted runtime-base claims.
        // #5751: Runtime hierarchy follows positively bound module class-object RHS aliases.
        // #3488: A declared attribute-form module field value (`os.environ`)
        // seeds the exact receiver of a member call, and a workspace write to
        // that field withholds the declared class.
        // #3800: A module namespace import read is a static load that type
        // flow looks through, so the module value keeps its name-based seed.
        // Attribute-callee kind, attribute field reads, and class-candidate point lookups now use the native selected definition.
        // #10345: attribute-callee kind and field reads are back on the legacy helpers, because the native
        // definition did not classify descriptor attributes the way the descriptor regressions require.
        // #5658 M8 native type switch: type answers, constructor probes and call-position probes come from
        // the native engine, so seeded class sets change for unchanged bytes.
        // #3283: every unmodeled call that is handed a value constrains it, and a guard remainder
        // outlives a guard whose other arm throws, diverges or loops back.
        // #22758: saved predicate results constrain surviving argument bindings.
        // #23469: guard actuals that copy from several reads constrain every binding a path keeps.
        // #23474: spread arguments hand over a literal display's contents, and any other spread
        // constrains every binding that survives from the call to the decision.
        AdapterSemanticsVersion::hash_bytes(
            "python-type-flow",
            b"python-type-flow-unmodeled-guards-scoped-dynamic-writes-dict-read-methods-bounded-receiver-scopes-subscripted-annotation-outer-class-class-object-reference-imports-unmodeled-predicate-type-is-guard-exact-binding-replacement-stable-receiver-entry-implicit-tuples-closed-native-members-sequence-initializers-module-binding-reuse-comprehension-scope-closed-sequence-loads-implicit-none-returns-returned-sequence-loads-arm-proven-classes-reach-joins-class-body-member-binding-import-bound-bases-importing-source-root-established-source-root-modules-declared-project-root-authority-package-path-extension-executed-typed-numeric-literals-partial-modeled-surface-hook-safety-variadic-container-classes-dynamic-write-name-sets-structured-dynamic-receiver-type-parameter-bounds-dynamic-type-write-bounds-nonescaping-nested-write-bounds-runtime-created-class-exclusion-loop-name-list-bounds-postponed-and-type-checking-annotation-bounds-field-slot-class-value-bounds-quoted-receiver-annotation-name-resolution-field-content-deletion-receivers-declared-parameter-conditional-closed-world-property-descriptor-field-slots-v82-same-name-external-class-records-external-module-value-types-exact-constructor-instance-dispatch-python-c3-class-member-replacement-scan-rql-inherited-external-member-exact-factory-and-access-return-class-sets-stable-local-multi-target-flow-dynamic-any-is-not-a-runtime-class-uncertain-constructor-call-shapes-once-bound-module-global-initializer-class-seeds-exact-partial-field-values-workspace-receiver-and-proxy-access-calls-trivia-covered-reference-sites-exact-method-result-origins-shared-direct-receiver-proof-5511-lexical-class-object-bindings-5721-bounded-local-import-bases-5738-intrinsic-root-evidence-5745-runtime-class-binding-mutation-5751-module-class-object-aliases-3488-module-field-value-receivers-3800-module-global-name-loads-5658-native-point-lookups-5658-legacy-attribute-callee-kinds-5658-classmethod-receiver-gaps-5658-annotation-application-heads-5658-callee-callable-result-only-5658-native-type-switch-18304-module-variable-slots-5658-r1-native-guards-5658-r3-type-flow-probes-5658-c-open-constructor-seeds-5658-r4-type-fallback-removal-20665-preserve-open-constructor-reason-5658-r3b-type-checking-open-21150-reader-typed-hierarchy-21006-open-hierarchy-assertion-uncertainty-10484-decorated-class-constructors-3283-unmodeled-predicate-guard-join-22758-indirect-predicate-guards-22758-saved-predicate-guards-22976-implicit-static-new-23469-joined-guard-actuals-23474-spread-guard-actuals-20815-builtin-refusals",
        )
        .expect("adapter name is non-empty")
    }

    fn computed_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        value: &SemanticValue,
    ) -> ClassSeed {
        let mapping = procedure
            .semantics()
            .source_mapping(value.source)
            .expect("a computed value retains a source mapping");
        if mapping.kind != SourceMappingKind::Exact {
            return ClassSeed::Unknown(UnknownReason::UncertainFlow);
        }
        let Some(file) = file_for_locator(workspace, &mapping.locator) else {
            return ClassSeed::Unknown(UnknownReason::UncertainFlow);
        };
        let prepared = match prepared_for_procedure(workspace, procedure, &file) {
            Ok(prepared) => prepared,
            Err(reason) => return ClassSeed::Unknown(reason),
        };
        let Some(node) = node_at_span(&prepared, mapping.locator.anchor().span()) else {
            return ClassSeed::Unknown(UnknownReason::UncertainFlow);
        };
        let name = match node.kind() {
            "call" => {
                let Some(function) = node.child_by_field_name("function") else {
                    return ClassSeed::Unknown(UnknownReason::UncertainFlow);
                };
                let is_builtin_str = function.kind() == "identifier"
                    && function.utf8_text(prepared.source().as_bytes()).ok() == Some("str")
                    && is_python_builtin_or_constant("str");
                if !is_builtin_str {
                    return ClassSeed::NotApplicable;
                }
                match indexed_builtin_is_unshadowed(python_analyzer(workspace), function, &prepared)
                {
                    Some(true) => "builtins.str",
                    Some(false) => return ClassSeed::NotApplicable,
                    None => return ClassSeed::Unknown(UnknownReason::SemanticBudget),
                }
            }
            "not_operator" => "builtins.bool",
            "string" | "concatenated_string" => python_string_literal_class(node, &prepared),
            "boolean_operator" | "binary_operator" | "unary_operator" => {
                return ClassSeed::Unknown(UnknownReason::UncertainFlow);
            }
            _ => return ClassSeed::NotApplicable,
        };
        let mut cache = ExternalClassCache::default();
        external_seed(
            workspace
                .analyzer()
                .semantic_model_overlay_read()
                .published()
                .as_deref(),
            name,
            &mut cache,
        )
    }

    fn retained_value_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        value: &SemanticValue,
    ) -> ClassSeed {
        // Implicit scalars carry their value in IR. Their source anchors need
        // not name a literal: fallthrough None names the completed body.
        let implicit_class = match value.kind {
            SemanticValueKind::Null => Some("types.NoneType"),
            SemanticValueKind::UnsignedInteger(_) | SemanticValueKind::SignedInteger(_) => {
                Some("builtins.int")
            }
            SemanticValueKind::FloatingPoint { .. } => Some("builtins.float"),
            _ => None,
        };
        if let Some(name) = implicit_class {
            let mut cache = ExternalClassCache::default();
            return external_seed(
                workspace
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published()
                    .as_deref(),
                name,
                &mut cache,
            );
        }
        let mapping = procedure
            .semantics()
            .source_mapping(value.source)
            .expect("a retained value retains a source mapping");
        if mapping.kind != SourceMappingKind::Exact {
            return ClassSeed::NotApplicable;
        }
        let Some(file) = file_for_locator(workspace, &mapping.locator) else {
            return ClassSeed::NotApplicable;
        };
        let prepared = match prepared_for_procedure(workspace, procedure, &file) {
            Ok(prepared) => prepared,
            Err(reason) => return ClassSeed::Unknown(reason),
        };
        let Some(node) = node_at_span(&prepared, mapping.locator.anchor().span()) else {
            return ClassSeed::NotApplicable;
        };
        if let Some((_, _, seed)) =
            imported_external_module_value(workspace, &file, &prepared, node)
        {
            return seed;
        }
        if matches!(
            &value.kind,
            SemanticValueKind::LanguageDefined(kind)
                if kind.as_ref() == "python.unknown_iteration_element"
        ) {
            return self.iteration_element_class_seed(workspace, procedure, &file, &prepared, node);
        }
        if matches!(value.kind, SemanticValueKind::DefaultArgument { .. }) {
            // A saved default is not evaluated in the callee. In particular,
            // identifiers must not be interpreted as reads of its parameters
            // or locals, and container defaults are not fresh allocations.
            let literal = self.constant_class(workspace, procedure, value);
            if !matches!(literal, ClassSeed::NotApplicable) {
                return literal;
            }
            let container = match node.kind() {
                "list" => Some("builtins.list"),
                "dictionary" => Some("builtins.dict"),
                "tuple" => Some("builtins.tuple"),
                "set" => Some("builtins.set"),
                _ => None,
            };
            if let Some(name) = container {
                let mut cache = ExternalClassCache::default();
                return external_seed(
                    workspace
                        .analyzer()
                        .semantic_model_overlay_read()
                        .published()
                        .as_deref(),
                    name,
                    &mut cache,
                );
            }
            if node.kind() == "call"
                && let Some(function) = node.child_by_field_name("function")
            {
                // A constructor's name must denote the same class at
                // definition time. Do not resolve a factory, a rebound name,
                // or a name captured from an enclosing callable as a class.
                let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
                if function.kind() != "identifier" {
                    return ClassSeed::Unknown(UnknownReason::UncertainFlow);
                }
                let Ok(name) = function.utf8_text(prepared.source().as_bytes()) else {
                    return ClassSeed::Unknown(UnknownReason::UncertainFlow);
                };
                match module_binding(workspace, &prepared, name, &session) {
                    Some(Some(PythonDirectScopeBindingKind::ClassDeclaration)) => {}
                    Some(_) => return ClassSeed::Unknown(UnknownReason::UncertainFlow),
                    None => return ClassSeed::Unknown(UnknownReason::SemanticBudget),
                }
                let mut ancestor = node.parent();
                let mut defining_callable_seen = false;
                while let Some(scope) = ancestor {
                    if !session.scope_step() {
                        return ClassSeed::Unknown(UnknownReason::SemanticBudget);
                    }
                    match scope.kind() {
                        "function_definition" | "lambda" if !defining_callable_seen => {
                            defining_callable_seen = true;
                        }
                        "function_definition" | "lambda" => {
                            let Some(inventory) = python_lexical_scope_inventory_bounded(
                                scope,
                                prepared.source(),
                                || session.scope_step(),
                            ) else {
                                return ClassSeed::Unknown(UnknownReason::SemanticBudget);
                            };
                            if !matches!(
                                inventory.name_resolution_at(name, node),
                                PythonLexicalNameResolution::Unbound
                            ) {
                                return ClassSeed::Unknown(UnknownReason::UncertainFlow);
                            }
                        }
                        "class_definition" => {
                            match python_module_or_class_scope_binds_name_bounded(
                                scope,
                                name,
                                prepared.source(),
                                || session.scope_step(),
                            ) {
                                Some(false) => {}
                                Some(true) => {
                                    return ClassSeed::Unknown(UnknownReason::UncertainFlow);
                                }
                                None => return ClassSeed::Unknown(UnknownReason::SemanticBudget),
                            }
                        }
                        _ => {}
                    }
                    ancestor = scope.parent();
                }
                let seed = callee_class_at_node(workspace, &file, &prepared, function);
                if seed == ClassSeed::Unknown(UnknownReason::SemanticBudget) {
                    return seed;
                }
                if let ClassSeed::Class(class @ ClassIdentity::Workspace(owner)) = &seed {
                    let hierarchy = self.class_hierarchy(workspace, class);
                    let overlay = workspace
                        .analyzer()
                        .semantic_model_overlay_read()
                        .published();
                    if !hierarchy.unresolved_base
                        && python_class_hierarchy_member_unshadowed_bounded(
                            python_analyzer(workspace),
                            owner,
                            "__class__",
                        ) == Some(true)
                        && self.guard_classes_have_supported_instance_checks(
                            workspace,
                            std::slice::from_ref(class),
                            overlay.as_deref(),
                        )
                        && matches!(
                            self.member_lookup(workspace, MemberAccessKind::Call, class, "__new__"),
                            MemberLookup::Absent | MemberLookup::DeclarationAbsent
                        )
                    {
                        return seed;
                    }
                }
            }
            return ClassSeed::Unknown(UnknownReason::UncertainFlow);
        }
        match node.kind() {
            "string" | "concatenated_string" => {
                let mut cache = ExternalClassCache::default();
                external_seed(
                    workspace
                        .analyzer()
                        .semantic_model_overlay_read()
                        .published()
                        .as_deref(),
                    "builtins.str",
                    &mut cache,
                )
            }
            "identifier" => declaration_reference_seed(workspace, &file, &prepared, node),
            _ => ClassSeed::NotApplicable,
        }
    }

    fn constructed_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        call: &SemanticCallSite,
    ) -> ClassSeed {
        python_constructed_class(
            &mut PythonDefinitionBatchOperation::new(python_analyzer(workspace)),
            workspace,
            procedure,
            call,
        )
    }

    fn exact_call_result_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        call: &SemanticCallSite,
    ) -> Result<Option<Box<[ClassIdentity]>>, UnknownReason> {
        PythonExactResultQuery::new(workspace)
            .resolve(workspace, procedure, |query| query.exact_call_classes(call))
            .transpose()
    }

    fn exact_result_receiver_is_stable(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        receiver: ValueId,
        call: &SemanticCallSite,
        origin: &ConstructorResultOrigin,
    ) -> bool {
        call.receiver == Some(receiver)
            && PythonExactResultQuery::new(workspace)
                .resolve(workspace, procedure, |query| {
                    python_exact_receiver_origin_in_query(workspace, procedure, call, query)
                })
                .and_then(Result::ok)
                .as_ref()
                == Some(origin)
    }

    fn memory_load_result_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        location: &MemoryLocation,
        result: ValueId,
    ) -> ClassSeed {
        PythonExactResultQuery::new(workspace)
            .resolve(workspace, procedure, |query| {
                Some(python_memory_load_result_class_in_query(
                    workspace, procedure, location, result, query,
                ))
            })
            .map_or(ClassSeed::NotApplicable, |seed| {
                seed.unwrap_or_else(ClassSeed::Unknown)
            })
    }

    fn constant_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        value: &SemanticValue,
    ) -> ClassSeed {
        let semantics = procedure.semantics();
        let mapping = semantics
            .source_mapping(value.source)
            .expect("a constant value retains a source mapping");
        if mapping.kind != SourceMappingKind::Exact {
            return ClassSeed::NotApplicable;
        }
        let Some(file) = file_for_locator(workspace, &mapping.locator) else {
            return ClassSeed::NotApplicable;
        };
        let prepared = match prepared_for_procedure(workspace, procedure, &file) {
            Ok(prepared) => prepared,
            Err(reason) => return ClassSeed::Unknown(reason),
        };
        let Some(node) = node_at_span(&prepared, mapping.locator.anchor().span()) else {
            return ClassSeed::NotApplicable;
        };
        let name = match node.kind() {
            "integer" => "builtins.int",
            "float" => "builtins.float",
            "string" | "concatenated_string" => python_string_literal_class(node, &prepared),
            "true" | "false" => "builtins.bool",
            "none" => "types.NoneType",
            _ => return ClassSeed::NotApplicable,
        };
        let mut cache = ExternalClassCache::default();
        external_seed(
            workspace
                .analyzer()
                .semantic_model_overlay_read()
                .published()
                .as_deref(),
            name,
            &mut cache,
        )
    }

    fn allocation_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        allocation: &AllocationSite,
    ) -> ClassSeed {
        let semantics = procedure.semantics();
        // An allocation that shares its result with a call site is the
        // same-file `A()` shape; `constructed_class` answers for the call.
        let shared_with_call = semantics.call_sites().iter().any(|call| {
            call.result == Some(allocation.result)
                || call.normal_results.contains(&allocation.result)
        });
        if shared_with_call {
            return ClassSeed::NotApplicable;
        }
        // The entry point can belong to a surrounding expression (for example
        // parentheses). The allocated result retains the literal's own span.
        let result = semantics
            .value(allocation.result)
            .expect("an allocation has a live result");
        let mapping = semantics
            .source_mapping(result.source)
            .expect("an allocation result retains a source mapping");
        let Some(file) = file_for_locator(workspace, &mapping.locator) else {
            return ClassSeed::NotApplicable;
        };
        let prepared = match prepared_for_procedure(workspace, procedure, &file) {
            Ok(prepared) => prepared,
            Err(reason) => return ClassSeed::Unknown(reason),
        };
        let Some(node) = node_at_span(&prepared, mapping.locator.anchor().span()) else {
            return ClassSeed::NotApplicable;
        };
        let name = match node.kind() {
            "list" | "list_comprehension" => "builtins.list",
            "dictionary" | "dictionary_comprehension" => "builtins.dict",
            "set" | "set_comprehension" => "builtins.set",
            "tuple" | "expression_list" => "builtins.tuple",
            "generator_expression" => "typing.Generator",
            _ => return ClassSeed::NotApplicable,
        };
        let mut cache = ExternalClassCache::default();
        external_seed(
            workspace
                .analyzer()
                .semantic_model_overlay_read()
                .published()
                .as_deref(),
            name,
            &mut cache,
        )
    }

    fn member_surface_is_closed(
        &self,
        _workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
    ) -> bool {
        matches!(class, ClassIdentity::External { .. }) && is_builtin_value_class(class)
    }

    fn receiver_binding_is_stable(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
    ) -> bool {
        if !procedure
            .semantics()
            .values()
            .iter()
            .any(|value| matches!(value.kind, SemanticValueKind::Receiver { .. }))
        {
            return false;
        }
        let Some(file) = file_for_locator(workspace, procedure.semantics().locator()) else {
            return false;
        };
        let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
            return false;
        };
        let Some(callable) =
            node_at_span(&prepared, procedure.semantics().locator().anchor().span())
        else {
            return false;
        };
        if callable.has_error() {
            return false;
        }
        let Some(name) = python_first_parameter_name(callable, prepared.source()) else {
            return false;
        };
        let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
        let Some(inventory) =
            python_lexical_scope_inventory_bounded(callable, prepared.source(), || {
                session.scope_step()
            })
        else {
            return false;
        };
        // This inventory includes assignments in unsupported comprehensions,
        // including walrus targets that bind in the enclosing callable.
        if inventory
            .local_bindings()
            .any(|(binding, _)| binding == name)
        {
            return false;
        }
        // A nested callable can change the binding through nonlocal even
        // though the outer procedure has no assignment event of its own.
        let mut pending = vec![callable];
        while let Some(node) = pending.pop() {
            if !session.scope_step() {
                return false;
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if node.kind() == "nonlocal_statement"
                    && child.kind() == "identifier"
                    && child.utf8_text(prepared.source().as_bytes()).ok() == Some(name.as_str())
                {
                    return false;
                }
                if !session.scope_step() {
                    return false;
                }
                pending.push(child);
            }
        }
        true
    }

    fn declared_parameter_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        ordinal: u32,
    ) -> ClassSeed {
        let semantics = procedure.semantics();
        let Some(file) = file_for_locator(workspace, semantics.locator()) else {
            return ClassSeed::NotApplicable;
        };
        let prepared = match prepared_for_procedure(workspace, procedure, &file) {
            Ok(prepared) => prepared,
            Err(reason) => return ClassSeed::Unknown(reason),
        };
        let Some(callable) = node_at_span(&prepared, semantics.locator().anchor().span()) else {
            return ClassSeed::NotApplicable;
        };
        let Some(layout) =
            formal_parameter_slots_for_owner(Language::Python, callable, prepared.source())
        else {
            return ClassSeed::NotApplicable;
        };
        // The lowering mints the receiver as a `Receiver` value and numbers
        // only the remaining slots, so a method's or constructor's parameter
        // ordinal N names slot N + 1.
        let first_slot_is_receiver =
            matches!(
                semantics.kind(),
                ProcedureKind::Method | ProcedureKind::Constructor
            ) && !matches!(layout.python_binding, Some(PythonMethodBinding::Static));
        let index = ordinal as usize + usize::from(first_slot_is_receiver);
        let Some(slot) = layout.slots.get(index) else {
            return ClassSeed::NotApplicable;
        };
        if let Some(variadic) = slot.variadic {
            let name = match variadic {
                FormalVariadicKind::Positional => "builtins.tuple",
                FormalVariadicKind::Keyword => "builtins.dict",
                FormalVariadicKind::Both => {
                    return ClassSeed::Unknown(UnknownReason::VariadicParameter);
                }
            };
            let mut cache = ExternalClassCache::default();
            return external_seed(
                workspace
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published()
                    .as_deref(),
                name,
                &mut cache,
            );
        }
        let declaration = callable
            .named_descendant_for_byte_range(
                slot.declaration_range.start_byte,
                slot.declaration_range.end_byte,
            )
            .unwrap_or(callable);
        let type_node = match declaration.kind() {
            "typed_parameter" | "typed_default_parameter" => {
                declaration.child_by_field_name("type")
            }
            _ => None,
        };
        let Some(type_node) = type_node else {
            return ClassSeed::NotApplicable;
        };
        self.annotation_class_seed(workspace, &file, &prepared, callable, type_node)
    }

    fn declared_parameter_conditional_origin_is_closed(
        &self,
        workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
        origin: &SourceSite,
    ) -> bool {
        let ClassIdentity::Workspace(unit) = class else {
            return false;
        };
        if !self.declared_class_is_closed(workspace, class) {
            return false;
        }
        let python = python_analyzer(workspace);
        let mut hierarchy = vec![unit.clone()];
        let WalkRead::Ready { answer, .. } = python.validated_ancestors(unit) else {
            return false;
        };
        hierarchy.extend(answer.edges);
        let class_hierarchy = self.class_hierarchy(workspace, class);
        if class_hierarchy.unresolved_base {
            return false;
        }
        if hierarchy
            .iter()
            .any(|owner| python_class_has_protocol_base(python, owner))
            || python_class_hierarchy_has_abstract_members(python, unit)
            || external_hierarchy_has_protocol_or_abstract_members(
                workspace,
                &class_hierarchy.ancestors,
            )
        {
            return false;
        }
        let Some(prepared) = current_indexed_prepared(python, &origin.file) else {
            return false;
        };
        let Some((context, annotation)) =
            declared_parameter_annotation_at_span(&prepared, origin.span)
        else {
            return false;
        };
        self.annotation_class_seed(workspace, &origin.file, &prepared, context, annotation)
            == ClassSeed::Class(class.clone())
    }

    fn closed_memory_loads(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        Vec<(ProgramPointId, ValueId)>,
        brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetExceeded,
    > {
        if !procedure
            .semantics()
            .memory_locations()
            .iter()
            .any(|location| matches!(location.kind, MemoryLocationKind::Index { .. }))
        {
            return Ok(Vec::new());
        }
        let Some(file) = file_for_locator(workspace, procedure.semantics().locator()) else {
            return Ok(Vec::new());
        };
        let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
            return Ok(Vec::new());
        };
        let Some(callable) =
            node_at_span(&prepared, procedure.semantics().locator().anchor().span())
        else {
            return Ok(Vec::new());
        };
        if callable.has_error() {
            return Ok(Vec::new());
        }
        let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
        let spans = crate::analyzer::python::semantic::closed_sequence_load_spans(
            callable,
            prepared.source(),
            || {
                if request.cancellation.is_cancelled() || !session.scope_step() {
                    return false;
                }
                request.budget.charge_work(
                    brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
                        nested_entries: 1,
                        ..brokk_bifrost_analysis::analyzer::semantic::SemanticWork::default()
                    },
                );
                true
            },
        );

        let Some(spans) = spans else {
            return Ok(Vec::new());
        };
        Ok(procedure
            .semantics()
            .points()
            .iter()
            .flat_map(|point| point.events.iter().map(move |event| (point.id, event)))
            .filter_map(|(point, event)| {
                let SemanticEffect::MemoryLoad {
                    result, location, ..
                } = event.effect
                else {
                    return None;
                };
                let location = procedure
                    .semantics()
                    .memory_location(location)
                    .expect("a load location is live");
                if !matches!(location.kind, MemoryLocationKind::Index { .. }) {
                    return None;
                }
                let mapping = procedure
                    .semantics()
                    .source_mapping(event.source)
                    .expect("a load source is live");
                (mapping.kind == SourceMappingKind::Exact
                    && spans.contains(&mapping.locator.anchor().span()))
                .then_some((point, result))
            })
            .collect())
    }

    fn memory_load_is_closed_for_classes(
        &self,
        _workspace: &WorkspaceAnalyzer,
        _procedure: &ProcedureHandle,
        location: &MemoryLocation,
        classes: &[ClassIdentity],
    ) -> bool {
        self.memory_load_supports_class_closure(location)
            && !classes.is_empty()
            && classes
                .iter()
                .all(|class| matches!(class.qualified_name(), "builtins.list" | "builtins.tuple"))
    }

    fn memory_load_presents_name_read(&self, location: &MemoryLocation) -> bool {
        // The lowering emits a static load only for a module namespace import
        // binding's read; the module value stays classified from the name.
        matches!(location.kind, MemoryLocationKind::Static { .. })
    }

    fn memory_load_supports_class_closure(&self, location: &MemoryLocation) -> bool {
        matches!(
            location.kind,
            MemoryLocationKind::Index {
                constant_index: Some(_),
                identity: IndexedLocationIdentity::Element,
                ..
            }
        )
    }

    fn accessed_member(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        site: MemberAccessQuery<'_>,
    ) -> Option<Box<str>> {
        let semantics = procedure.semantics();
        match site {
            MemberAccessQuery::Call(call) => {
                let callee = semantics
                    .value(call.callee)
                    .expect("a call site's callee value is retained");
                let mapping = semantics
                    .source_mapping(callee.source)
                    .expect("a callee value retains a source mapping");
                let file = file_for_locator(workspace, &mapping.locator)?;
                let prepared = prepared_for_procedure(workspace, procedure, &file).ok()?;
                let node = node_at_span(&prepared, mapping.locator.anchor().span())?;
                if node.kind() != "attribute" {
                    return None;
                }
                let attribute = node.child_by_field_name("attribute")?;
                attribute
                    .utf8_text(prepared.source().as_bytes())
                    .ok()
                    .map(Box::from)
            }
            MemberAccessQuery::Load(location) => {
                let MemoryLocationKind::Field { member, .. } = &location.kind else {
                    return None;
                };
                let file = file_for_locator(workspace, member)?;
                let prepared = prepared_for_procedure(workspace, procedure, &file).ok()?;
                node_text_at(&prepared, member.anchor().span())
            }
        }
    }

    fn member_lookup(
        &self,
        workspace: &WorkspaceAnalyzer,
        _kind: MemberAccessKind,
        class: &ClassIdentity,
        member: &str,
    ) -> MemberLookup {
        let python = python_analyzer(workspace);
        match class {
            ClassIdentity::Workspace(unit) => {
                self.workspace_member_lookup(workspace, python, unit, member)
            }
            ClassIdentity::External { symbol_id, .. } => {
                let Some(overlay) = workspace
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published()
                else {
                    return MemberLookup::Unknown(UnknownReason::ExternalNotModeled);
                };
                external_member_lookup(&overlay, symbol_id, member)
            }
            ClassIdentity::Intrinsic { .. } => {
                MemberLookup::Unknown(UnknownReason::ExternalNotModeled)
            }
        }
    }

    fn member_lookup_for_receiver(
        &self,
        workspace: &WorkspaceAnalyzer,
        query: MemberReceiverQuery<'_>,
    ) -> MemberLookup {
        let MemberReceiverQuery {
            procedure,
            receiver,
            call,
            constructor,
            class,
            member,
        } = query;
        let exact_receiver_instance = if let ConstructorResultEvidence::Unique(origin) = constructor
        {
            origin.classes.contains(class)
                && self
                    .exact_result_receiver_is_stable(workspace, procedure, receiver, call, origin)
        } else {
            false
        };
        let local_identifier_receiver =
            constructor_receiver_is_local_identifier(workspace, procedure, receiver);
        let mut lookup = self.member_lookup(workspace, MemberAccessKind::Call, class, member);
        if exact_receiver_instance
            && let ClassIdentity::External { symbol_id, .. } = class
            && let Some(overlay) = workspace
                .analyzer()
                .semantic_model_overlay_read()
                .published()
        {
            lookup = external_direct_member_lookup(&overlay, symbol_id, member);
        }
        let MemberLookup::Present(hit) = &mut lookup else {
            return lookup;
        };
        let exact_instance = if let ConstructorResultEvidence::Unique(_) = constructor {
            let closed = match &hit.declaration {
                // `exact_instance` already proves a unique direct instance
                // of this exact external class, consumed directly or through
                // a stable local with no store to the accessed member. The
                // non-empty declaration came from the active semantic-model
                // overlay, so this closes only this call's receiver surface;
                // it does not make the pack's general override claim.
                MemberDeclaration::External(declaration) => {
                    let mutation_free =
                        external_class_member_mutation_free(workspace, class, declaration, member);
                    !declaration.symbol_ids().is_empty() && mutation_free
                }
                MemberDeclaration::Workspace(declaration) => {
                    workspace_instance_method_surface_is_closed(
                        workspace,
                        class,
                        member,
                        declaration,
                    )
                }
            };
            exact_receiver_instance && closed
        } else {
            false
        };
        if exact_instance {
            // The constructor-origin and binding checks above establish an
            // exact receiver for this call, including the no-instance-write
            // condition. They close only this receiver's dispatch surface.
            hit.dispatch_coverage = CandidateCoverage::Exhaustive;
        } else if hit.dispatch_coverage == CandidateCoverage::Exhaustive
            && match class {
                ClassIdentity::External { .. } => !is_builtin_value_class(class),
                ClassIdentity::Intrinsic { .. } => !is_builtin_value_class(class),
                // For workspace classes, alter the old class-only answer only
                // when an identifier receiver carries constructor evidence.
                // Inline calls such as Good().__init__() have no local binding
                // whose alias/rebind proof could improve dispatch.
                ClassIdentity::Workspace(_) => {
                    local_identifier_receiver
                        && !matches!(constructor, ConstructorResultEvidence::None)
                }
            }
        {
            // Non-builtin external-pack surfaces require the exact receiver
            // proof above. A workspace local that fails it remains open for
            // aliasing, rebinding, subclassing, or method replacement; other
            // workspace and builtin-value lookups keep their existing result.
            hit.dispatch_coverage = CandidateCoverage::Open;
        }
        lookup
    }

    fn enclosing_class(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
    ) -> Option<ClassIdentity> {
        enclosing_workspace_class(workspace, procedure).map(ClassIdentity::Workspace)
    }

    fn class_hierarchy(
        &self,
        workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
    ) -> ClassHierarchy {
        self.class_hierarchy_with_cancelled(workspace, class).0
    }

    fn class_body_member_binding(
        &self,
        workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
        member: &str,
    ) -> ClassBodyMemberBinding {
        let ClassIdentity::Workspace(unit) = class else {
            return ClassBodyMemberBinding::Unclassified;
        };
        let python = python_analyzer(workspace);
        let file = unit.source();
        let Some(prepared) = current_indexed_prepared(python, file) else {
            return ClassBodyMemberBinding::Unclassified;
        };
        let Some(class) = class_node_for_unit(python, &prepared, unit) else {
            return ClassBodyMemberBinding::Unclassified;
        };
        // A class decorator can return a different class, so this body does
        // not state what any member of the runtime class binds.
        if class_decoration(class).is_some() {
            return ClassBodyMemberBinding::Unclassified;
        }
        let Some(body) = class.child_by_field_name("body") else {
            return ClassBodyMemberBinding::Unclassified;
        };
        let mut binding = ClassBodyMemberBinding::Unbound;
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            if assignment_name(child, prepared.source()) == Some(member) {
                return ClassBodyMemberBinding::Unclassified;
            }
            if definition_name(child, prepared.source()) == Some(member) {
                match child.kind() {
                    // A plain `def` binds the function the member lookup
                    // already names. Reading it through an instance yields
                    // that method, not a stored attribute value.
                    "function_definition" => binding = ClassBodyMemberBinding::Procedure,
                    // A decorator returns an arbitrary object, and a
                    // descriptor such as `property` runs user code on read.
                    "decorated_definition" => return ClassBodyMemberBinding::Unclassified,
                    _ => {}
                }
            }
        }
        binding
    }

    fn field_access_may_use_descriptor(
        &self,
        workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
        member: &str,
    ) -> bool {
        let mro = python_descriptor_mro(workspace, class);
        mro.iter().any(|owner| match owner {
            ClassIdentity::Workspace(unit) => {
                python_workspace_member_may_be_descriptor(self, workspace, unit, member)
                    != DescriptorAnswer::No
            }
            ClassIdentity::External { .. } => {
                external_member_may_be_descriptor(self, workspace, owner, member)
                    != DescriptorAnswer::No
            }
            ClassIdentity::Intrinsic { .. } => true,
        })
    }

    fn truthiness_is_pure(&self, workspace: &WorkspaceAnalyzer, class: &ClassIdentity) -> bool {
        if is_builtin_value_class(class) {
            return true;
        }
        let hierarchy = self.class_hierarchy(workspace, class);
        !hierarchy.unresolved_base
            && !hierarchy.dynamic_attributes
            && ["__bool__", "__len__"].iter().all(|member| {
                matches!(
                    self.member_lookup(workspace, MemberAccessKind::Load, class, member),
                    MemberLookup::Absent | MemberLookup::DeclarationAbsent
                )
            })
    }

    fn member_access_is_pure(
        &self,
        workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
        member: &str,
    ) -> bool {
        is_builtin_value_class(class) || self.field_access_is_plain(workspace, class, member)
    }

    fn field_access_is_plain(
        &self,
        workspace: &WorkspaceAnalyzer,
        class: &ClassIdentity,
        member: &str,
    ) -> bool {
        let hierarchy = self.class_hierarchy(workspace, class);
        if hierarchy.unresolved_base || hierarchy.dynamic_attributes {
            return false;
        }
        let descendants = &hierarchy.descendants.edges;
        if !hierarchy.descendants.is_complete() {
            return false;
        }
        std::iter::once(class)
            .chain(&hierarchy.ancestors)
            .chain(descendants)
            .all(|owner| {
                if owner.qualified_name() == "builtins.object" {
                    return true;
                }
                let owner_hierarchy = self.class_hierarchy(workspace, owner);
                !owner_hierarchy.unresolved_base
                    && !owner_hierarchy.dynamic_attributes
                    // Any class-level binding, including a plain method,
                    // makes the read go through the class rather than plain
                    // instance storage.
                    && matches!(
                        self.class_body_member_binding(workspace, owner, member),
                        ClassBodyMemberBinding::Unbound
                    )
            })
    }

    fn dynamic_write_receiver_bound(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        write_span: SourceSpan,
    ) -> Option<ClassIdentity> {
        let semantics = procedure.semantics();
        let file = file_for_locator(workspace, semantics.locator())?;
        let prepared = prepared_for_procedure(workspace, procedure, &file).ok()?;
        let callable = node_at_span(&prepared, semantics.locator().anchor().span())?;
        let write = node_at_span(&prepared, write_span)?;
        let receiver = python_dynamic_write_receiver(write, prepared.source())?;
        let layout =
            formal_parameter_slots_for_owner(Language::Python, callable, prepared.source())?;
        let method_has_receiver =
            matches!(
                semantics.kind(),
                ProcedureKind::Method | ProcedureKind::Constructor
            ) && !matches!(layout.python_binding, Some(PythonMethodBinding::Static));
        let first_parameter = method_has_receiver
            .then(|| python_first_parameter_name(callable, prepared.source()))
            .flatten();

        let method_bound = python_dynamic_write_method_receiver_bound(
            self,
            workspace,
            procedure,
            &prepared,
            receiver,
            method_has_receiver,
            first_parameter.as_deref(),
        );
        let parameter_bound = python_dynamic_write_parameter_bound(
            self, workspace, &file, &prepared, callable, receiver,
        );
        let stored_bound = python_dynamic_write_stored_type_field_bound(
            self, workspace, &file, &prepared, procedure, callable, receiver,
        );
        let iteration_bound = python_dynamic_write_iteration_element_bound(
            self, workspace, procedure, callable, &file, &prepared, receiver,
        );
        method_bound
            .or(parameter_bound)
            .or(stored_bound)
            .or(iteration_bound)
    }

    fn dynamic_write_receiver_field(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        write_span: SourceSpan,
    ) -> Option<(ClassIdentity, Box<str>)> {
        let semantics = procedure.semantics();
        let file = file_for_locator(workspace, semantics.locator())?;
        let prepared = prepared_for_procedure(workspace, procedure, &file).ok()?;
        let callable = node_at_span(&prepared, semantics.locator().anchor().span())?;
        let write = node_at_span(&prepared, write_span)?;
        let receiver = python_dynamic_write_receiver(write, prepared.source())?;
        python_dynamic_write_receiver_field(
            self, workspace, procedure, callable, &prepared, receiver,
        )
    }

    fn field_store_value_bounds(
        &self,
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        span: SourceSpan,
        member: &str,
    ) -> Result<Option<Vec<ClassIdentity>>, UnknownReason> {
        let python = python_analyzer(workspace);
        let prepared =
            current_indexed_prepared(python, file).ok_or(UnknownReason::UncertainFlow)?;
        python_field_store_value_bounds(self, workspace, file, &prepared, span, member)
    }

    fn dynamic_write_receiver_is_explicitly_unbounded(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        write_span: SourceSpan,
    ) -> bool {
        let semantics = procedure.semantics();
        let Some(file) = file_for_locator(workspace, semantics.locator()) else {
            return false;
        };
        let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
            return false;
        };
        let Some(callable) = node_at_span(&prepared, semantics.locator().anchor().span()) else {
            return false;
        };
        let Some(write) = node_at_span(&prepared, write_span) else {
            return false;
        };
        let Some(receiver) = python_dynamic_write_receiver(write, prepared.source()) else {
            return false;
        };
        python_dynamic_write_parameter_is_explicitly_unbounded(
            workspace, &file, &prepared, callable, receiver,
        )
    }

    fn dynamic_field_writes(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
    ) -> Vec<DynamicFieldWrite> {
        let semantics = procedure.semantics();
        let Some(file) = file_for_locator(workspace, semantics.locator()) else {
            return vec![DynamicFieldWrite::Scoped {
                names: DynamicFieldNameSet::Any,
                receiver: None,
                span: semantics.locator().anchor().span(),
            }];
        };
        let prepared = match prepared_for_procedure(workspace, procedure, &file) {
            Ok(prepared) => prepared,
            Err(_) => {
                return vec![DynamicFieldWrite::Scoped {
                    names: DynamicFieldNameSet::Any,
                    receiver: None,
                    span: semantics.locator().anchor().span(),
                }];
            }
        };
        let Some(callable) = node_at_span(&prepared, semantics.locator().anchor().span()) else {
            return vec![DynamicFieldWrite::Scoped {
                names: DynamicFieldNameSet::Any,
                receiver: None,
                span: semantics.locator().anchor().span(),
            }];
        };
        let root_id = callable.id();
        let mut writes = Vec::new();
        let mut stack = vec![callable];
        while let Some(node) = stack.pop() {
            if node.id() != root_id
                && matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "lambda"
                )
            {
                continue;
            }
            if let Some(write) = dynamic_call_write_for_field(workspace, &file, node, &prepared) {
                writes.push(scoped_dynamic_write(
                    workspace, procedure, node, write, &prepared,
                ));
            }
            if matches!(node.kind(), "assignment" | "augmented_assignment")
                && let Some(write) = dictionary_write_for_field(workspace, &file, node, &prepared)
            {
                writes.push(DynamicFieldWrite::Member("__dict__".into()));
                writes.push(scoped_dynamic_write(
                    workspace, procedure, node, write, &prepared,
                ));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        writes
    }

    fn dynamic_type_write_receiver_bounds(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        receiver: ValueId,
        write_span: SourceSpan,
    ) -> Result<Option<Vec<ClassIdentity>>, UnknownReason> {
        let semantics = procedure.semantics();
        let Some(file) = file_for_locator(workspace, semantics.locator()) else {
            return Err(UnknownReason::UncertainFlow);
        };
        let prepared = prepared_for_procedure(workspace, procedure, &file)?;
        let Some(receiver_expression) =
            dynamic_write_receiver_expression(procedure, &prepared, receiver, write_span)
        else {
            return Ok(None);
        };
        let Some(scope) = node_at_span(&prepared, semantics.locator().anchor().span()) else {
            return Err(UnknownReason::UncertainFlow);
        };
        Ok(
            runtime_created_type_expression(
                workspace,
                &file,
                &prepared,
                scope,
                receiver_expression,
            )
            .then(Vec::new),
        )
    }

    fn non_escaping_nested_write_receiver_bounds(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        receiver: ValueId,
        write_span: SourceSpan,
    ) -> Result<Option<Vec<ClassIdentity>>, UnknownReason> {
        let semantics = procedure.semantics();
        let Some(file) = file_for_locator(workspace, semantics.locator()) else {
            return Err(UnknownReason::UncertainFlow);
        };
        let prepared = prepared_for_procedure(workspace, procedure, &file)?;
        let Some(receiver_expression) =
            dynamic_write_receiver_expression(procedure, &prepared, receiver, write_span)
        else {
            return Ok(None);
        };
        let Some(helper) = enclosing_function_definition(receiver_expression) else {
            return Ok(None);
        };
        let Some((positional_ordinal, parameter_name, keyword_only)) =
            nested_receiver_parameter(helper, receiver_expression, prepared.source())
        else {
            return Ok(None);
        };
        let Some(parent) = helper.parent() else {
            return Ok(None);
        };
        let Some(outer) = enclosing_function_definition(parent) else {
            return Ok(None);
        };
        let calls = nested_helper_direct_calls(outer, helper, prepared.source())?;
        let mut bounds = Vec::new();
        for call in calls {
            let argument = nested_helper_argument_expression(
                call,
                &parameter_name,
                positional_ordinal,
                keyword_only,
                prepared.source(),
            )?;
            for class in expression_dynamic_receiver_bounds(
                self, workspace, &file, &prepared, outer, argument,
            )? {
                if !bounds.contains(&class) {
                    bounds.push(class);
                }
            }
        }
        Ok(Some(bounds))
    }

    fn narrowing_verdicts(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        guard: &GuardFact,
        atoms: &[&ClassIdentity],
        member_lookup: &dyn Fn(&ClassIdentity, &str) -> MemberLookup,
    ) -> Vec<NarrowingVerdict> {
        let unknown = || vec![NarrowingVerdict::Unknown; atoms.len()];
        let verdict = |holds| match holds {
            Some(true) => NarrowingVerdict::Keep,
            Some(false) => NarrowingVerdict::Drop,
            None => NarrowingVerdict::Unknown,
        };
        match guard.predicate {
            GuardPredicate::InstanceOf { classes, .. } => {
                let classes = match self.guard_classes(workspace, procedure, classes) {
                    Ok(classes) => classes,
                    Err(reason) => return vec![NarrowingVerdict::Incomplete(reason); atoms.len()],
                };
                let overlay = workspace
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published();
                for class in &classes {
                    if !self.guard_classes_have_supported_instance_checks(
                        workspace,
                        std::slice::from_ref(class),
                        overlay.as_deref(),
                    ) {
                        return vec![
                            NarrowingVerdict::Incomplete(UnknownReason::UnmodeledGuard {
                                class: class.qualified_name().into(),
                            });
                            atoms.len()
                        ];
                    }
                }
                atoms
                    .iter()
                    .map(
                        |atom| match self.instance_relation(workspace, atom, &classes) {
                            Some(holds) => verdict(Some(holds)),
                            None => NarrowingVerdict::Incomplete(UnknownReason::UnmodeledGuard {
                                class: classes
                                    .iter()
                                    .map(ClassIdentity::qualified_name)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                                    .into(),
                            }),
                        },
                    )
                    .collect()
            }
            // `None` is falsy, and nothing can make it truthy: `NoneType`
            // declares no `__bool__` and no `__len__`, and neither can be
            // added to it. A value a truth test proved truthy is therefore
            // not `None`. Nothing else follows, and the false arm -- which
            // the engine derives by reversing this one -- proves nothing at
            // all, because `0`, `""` and an empty container are falsy too.
            GuardPredicate::Truthy { .. } => atoms
                .iter()
                .map(|atom| {
                    if atom.qualified_name() == "types.NoneType" {
                        NarrowingVerdict::Drop
                    } else {
                        NarrowingVerdict::Unknown
                    }
                })
                .collect(),
            GuardPredicate::ExactClass {
                classes,
                exact_on_true,
                ..
            } => {
                let classes = match self.guard_classes(workspace, procedure, classes) {
                    Ok(classes) => classes,
                    Err(reason) => return vec![NarrowingVerdict::Incomplete(reason); atoms.len()],
                };
                // `type(value) is C` names the runtime class outright, so a
                // candidate needs no hierarchy: it either is one of the named
                // classes or it is not. The named classes must still be the
                // classes the source spells, which is the same proof
                // `isinstance` needs of them.
                let overlay = workspace
                    .analyzer()
                    .semantic_model_overlay_read()
                    .published();
                for class in &classes {
                    if !self.guard_classes_have_supported_instance_checks(
                        workspace,
                        std::slice::from_ref(class),
                        overlay.as_deref(),
                    ) {
                        return vec![
                            NarrowingVerdict::Incomplete(UnknownReason::UnmodeledGuard {
                                class: class.qualified_name().into(),
                            });
                            atoms.len()
                        ];
                    }
                }
                atoms
                    .iter()
                    .map(|atom| verdict(Some(classes.contains(atom) == exact_on_true)))
                    .collect()
            }
            GuardPredicate::HasMember { member, .. } => {
                let Some(value) = procedure.semantics().value(member) else {
                    return unknown();
                };
                let Some(mapping) = procedure.semantics().source_mapping(value.source) else {
                    return unknown();
                };
                let Some(file) = file_for_locator(workspace, &mapping.locator) else {
                    return unknown();
                };
                let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
                    return unknown();
                };
                let Some(node) = node_at_span(&prepared, mapping.locator.anchor().span()) else {
                    return unknown();
                };
                let Some(member) = python_plain_string_literal(node, prepared.source()) else {
                    return unknown();
                };
                atoms
                    .iter()
                    .map(|atom| {
                        verdict(match member_lookup(atom, member) {
                            MemberLookup::Present(_) => Some(true),
                            MemberLookup::Absent => Some(false),
                            MemberLookup::Unknown(_) | MemberLookup::DeclarationAbsent => None,
                        })
                    })
                    .collect()
            }
            GuardPredicate::NullComparison { null_on_true } => atoms
                .iter()
                .map(|atom| {
                    verdict(Some(
                        (atom.qualified_name() == "types.NoneType") == null_on_true,
                    ))
                })
                .collect(),
            GuardPredicate::ConstantBoolean { .. }
            | GuardPredicate::ConstantEquality { .. }
            | GuardPredicate::OrderedIntegerComparison { .. }
            | GuardPredicate::OrderedFloatComparison { .. }
            | GuardPredicate::NanComparison { .. }
            | GuardPredicate::ValueEquality { .. }
            | GuardPredicate::ValueOrdering { .. }
            | GuardPredicate::Opaque { .. } => unknown(),
        }
    }

    fn guard_proves_classes(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        guard: &GuardFact,
    ) -> ClassSeed {
        // Only a class predicate says what an unnamed value is. `hasattr`
        // proves one attribute, a truth test proves the value is not `None`,
        // and a null comparison proves only `NoneType`, which has no members
        // this domain would gain by naming.
        let (classes, names_the_runtime_class) = match guard.predicate {
            GuardPredicate::InstanceOf { classes, .. } => (classes, false),
            // `type(value) is C` names the runtime class on the true arm;
            // `type(value) is not C` states it on the false arm, so its true
            // arm proves nothing at all.
            GuardPredicate::ExactClass {
                classes,
                exact_on_true: true,
                ..
            } => (classes, true),
            GuardPredicate::ExactClass { .. }
            | GuardPredicate::ConstantBoolean { .. }
            | GuardPredicate::ConstantEquality { .. }
            | GuardPredicate::NullComparison { .. }
            | GuardPredicate::HasMember { .. }
            | GuardPredicate::Truthy { .. }
            | GuardPredicate::OrderedIntegerComparison { .. }
            | GuardPredicate::OrderedFloatComparison { .. }
            | GuardPredicate::NanComparison { .. }
            | GuardPredicate::ValueEquality { .. }
            | GuardPredicate::ValueOrdering { .. }
            | GuardPredicate::Opaque { .. } => return ClassSeed::NotApplicable,
        };
        let Ok(classes) = self.guard_classes(workspace, procedure, classes) else {
            return ClassSeed::NotApplicable;
        };
        if classes.is_empty() {
            return ClassSeed::NotApplicable;
        }
        // The same proof `narrowing_verdicts` needs of a guard's operands:
        // the names must denote the classes the source spells before either
        // arm may act on them.
        let overlay = workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published();
        if !self.guard_classes_have_supported_instance_checks(
            workspace,
            &classes,
            overlay.as_deref(),
        ) {
            return ClassSeed::NotApplicable;
        }
        // An exact-class test needs no hierarchy: the value is one of the
        // named classes or it is not. An `isinstance` a subclass also
        // satisfies leaves the member surface open, which is exactly what an
        // open bound records.
        if names_the_runtime_class
            || classes
                .iter()
                .all(|class| self.declared_class_is_closed(workspace, class))
        {
            ClassSeed::classes(classes)
        } else {
            ClassSeed::classes_with_open_bound(classes)
        }
    }

    /// Python names one actual argument in each of the two constrained call
    /// shapes: an ordinary method call whose return contract constrains an
    /// argument, and an ordinary one-argument predicate call whose result an
    /// opaque guard tests. Only direct arguments can carry these facts.
    fn refinement_subjects(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
    ) -> Vec<ValueId> {
        let semantics = procedure.semantics();
        let snapshot = workspace.analyzer().active_semantic_model_snapshot();
        let opaque_guard_subjects = semantics
            .guard_facts()
            .iter()
            .filter(|guard| matches!(guard.predicate, GuardPredicate::Opaque { .. }))
            .filter_map(|guard| guard.subject)
            .collect::<std::collections::HashSet<_>>();
        let mut subjects = Vec::new();
        for call in semantics.call_sites() {
            if !matches!(
                call.invocation_mode,
                brokk_bifrost_analysis::analyzer::semantic::CallInvocationMode::Ordinary
            ) {
                continue;
            }
            // `call_guard_narrowing` constrains a direct argument of a call an
            // opaque guard tests. `module.predicate(value)` carries a receiver
            // and is recognized too, so this is not restricted by receiver.
            if call
                .result
                .is_some_and(|result| opaque_guard_subjects.contains(&result))
            {
                subjects.extend(
                    call.arguments
                        .iter()
                        .filter(|argument| {
                            matches!(
                                argument.expansion,
                                brokk_bifrost_analysis::analyzer::semantic::CallArgumentExpansion::Direct(_)
                            )
                        })
                        .map(|argument| argument.value),
                );
            }
            // A reviewed method return can constrain only the dispatch
            // receiver's method. Keyword calls in free functions cannot
            // produce such a subject; opaque guards were handled above.
            if call
                .arguments
                .iter()
                .any(|argument| argument.keyword.is_some())
                && !semantics.values().iter().any(|value| {
                    matches!(
                        value.kind,
                        SemanticValueKind::Receiver { dispatch: true, .. }
                    )
                })
            {
                continue;
            }
            if call.receiver.is_some() {
                // Only a member a loaded semantic model refines can produce a
                // return contract, which is the first thing
                // `normal_return_type_constraints` establishes.
                let Some(snapshot) = snapshot.as_ref() else {
                    continue;
                };
                let (Ok(arity), Some(member)) = (
                    u32::try_from(call.arguments.len()),
                    self.accessed_member(workspace, procedure, MemberAccessQuery::Call(call)),
                ) else {
                    continue;
                };
                if python_has_refinement_candidate(snapshot.active_models(), &member, arity) {
                    subjects.extend(call.arguments.iter().filter(|argument| matches!(argument.expansion, brokk_bifrost_analysis::analyzer::semantic::CallArgumentExpansion::Direct(_))).map(|argument| argument.value));
                }
            }
        }
        subjects
    }

    fn guard_condition_call_actuals(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        cancellation: &CancellationToken,
    ) -> Result<
        Vec<brokk_bifrost_analysis::analyzer::semantic::type_flow::GuardCallActuals>,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        use crate::analyzer::python::guard_summary::{condition_actuals, unless_cancelled};
        unless_cancelled(cancellation, || {
            condition_actuals(workspace, procedure, cancellation)
        })
    }

    fn saved_result_sites(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        cancellation: &CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::type_flow::SavedResultSites,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        use crate::analyzer::python::guard_summary::{saved_result_sites, unless_cancelled};
        unless_cancelled(cancellation, || {
            saved_result_sites(workspace, procedure, cancellation)
        })
    }

    fn call_guard_narrowing(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        guard: &GuardFact,
        atoms: &[&ClassIdentity],
        member_lookup: &dyn Fn(&ClassIdentity, &str) -> MemberLookup,
        cancellation: &CancellationToken,
    ) -> Result<CallGuardOutcome, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        use crate::analyzer::python::guard_summary::{call_guard_narrowing, unless_cancelled};
        unless_cancelled(cancellation, || {
            Ok(call_guard_narrowing(
                self,
                workspace,
                procedure,
                guard,
                atoms,
                member_lookup,
                cancellation,
            ))
        })
    }

    fn normal_return_open_subjects(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        call: &SemanticCallSite,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::semantic::type_flow::OpenReturnSubjects {
        use brokk_bifrost_analysis::analyzer::semantic::type_flow::OpenReturnSubjects;
        let python = python_analyzer(workspace);
        let _scope = AnalyzerQueryScope::with_cancellation(python, cancellation);
        let subjects = (|| {
            let (owner, _) = python_refinement_candidate(self, workspace, procedure, call)?;
            let (_, _, open, stop) = python_ancestor_hierarchy(workspace, &owner);
            if stop
                .as_ref()
                .is_some_and(|stop| stop.belongs_to_leader_request())
            {
                return Some(OpenReturnSubjects::Cancelled);
            }
            if !open {
                return None;
            }
            let direct = call
                .arguments
                .iter()
                .filter(|argument| {
                    matches!(
                        argument.expansion,
                        brokk_bifrost_analysis::analyzer::semantic::CallArgumentExpansion::Direct(
                            _
                        )
                    )
                })
                .map(|argument| argument.value)
                .collect();
            Some(match stop {
                Some(reason) => OpenReturnSubjects::Stopped(direct, reason),
                None => OpenReturnSubjects::Ready(direct),
            })
        })();
        if cancellation.is_cancelled() {
            OpenReturnSubjects::Cancelled
        } else {
            subjects.unwrap_or_else(|| OpenReturnSubjects::Ready(Vec::new()))
        }
    }

    fn normal_return_type_constraints(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        call: &SemanticCallSite,
    ) -> Vec<NormalReturnTypeConstraint> {
        let Some(receiver) = python_refinement_receiver(procedure, call) else {
            return Vec::new();
        };
        if call.arguments.is_empty() {
            return Vec::new();
        }
        let Some((owner, member)) =
            python_refinement_candidate_after_receiver(self, workspace, procedure, call, receiver)
        else {
            return Vec::new();
        };
        let member = member.as_str();
        let Ok(arity) = u32::try_from(call.arguments.len()) else {
            return Vec::new();
        };
        let Some(snapshot) = workspace.analyzer().active_semantic_model_snapshot() else {
            return Vec::new();
        };
        let active = snapshot.active_models();
        let hierarchy = self.class_hierarchy(workspace, &ClassIdentity::Workspace(owner.clone()));
        if hierarchy.unresolved_base
            || hierarchy.dynamic_attributes
            || (!hierarchy.descendants.is_complete() || !hierarchy.descendants.edges.is_empty())
        {
            return Vec::new();
        }
        let python = python_analyzer(workspace);
        if python_class_hierarchy_member_unshadowed_bounded(python, &owner, member) != Some(true) {
            return Vec::new();
        }
        let workspace_owner = ClassIdentity::Workspace(owner.clone());
        let MemberLookup::Present(hit) =
            self.member_lookup(workspace, MemberAccessKind::Call, &workspace_owner, member)
        else {
            return Vec::new();
        };
        if hit.dispatch_coverage != CandidateCoverage::Exhaustive {
            return Vec::new();
        }
        let MemberDeclaration::External(declaration) = hit.declaration else {
            return Vec::new();
        };
        let [symbol_id] = declaration.symbol_ids() else {
            return Vec::new();
        };
        let Some(overlay) = snapshot.semantic_model_overlay() else {
            return Vec::new();
        };
        let symbol_match = overlay.symbols_with_id_for(symbol_id, "python");
        let [symbol] = symbol_match.records.as_slice() else {
            return Vec::new();
        };
        if symbol.provenance.ambiguous
            || symbol.provenance.completeness != SemanticModelCompleteness::Complete
            || symbol.language != Language::Python.config_label()
            || symbol.kind != SemanticModelSymbolKind::Method
            || !symbol.has_receiver()
        {
            return Vec::new();
        }
        let Some(owner_id) = symbol.owner_id.as_deref() else {
            return Vec::new();
        };
        let owner_match = overlay.symbols_with_id_for(owner_id, "python");
        let [modeled_owner] = owner_match.records.as_slice() else {
            return Vec::new();
        };
        if modeled_owner.provenance.ambiguous
            || modeled_owner.provenance.completeness != SemanticModelCompleteness::Complete
            || modeled_owner.language != Language::Python.config_label()
            || modeled_owner.kind != SemanticModelSymbolKind::Class
            || modeled_owner.owner_id.is_some()
        {
            return Vec::new();
        }
        let matched = active.procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
            Language::Python.config_label(),
            &modeled_owner.qualified_name,
            &symbol.name,
            true,
            arity,
        ));
        if matched.disposition != SemanticModelMatchDisposition::Unique
            || matched.records.len() != 1
        {
            return Vec::new();
        }
        let selected = &matched.records[0];
        let provenance = selected.provenance(active);
        if provenance.ambiguous || provenance.completeness != SemanticModelCompleteness::Complete {
            return Vec::new();
        }
        let target = &selected.record.target;
        let mapping = if target.formals.is_empty() {
            use brokk_bifrost_analysis::analyzer::semantic::{
                ArgumentDomain, CallArgumentExpansion,
            };
            if !target.accepts_parameter_count(arity)
                || call.arguments.iter().any(|arg| {
                    arg.keyword.is_some()
                        || arg.expansion
                            != CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                })
            {
                return Vec::new();
            }
            let last = if target.variadic {
                let Some(last) = target.parameter_count.checked_sub(1) else {
                    return Vec::new();
                };
                Some(last)
            } else {
                None
            };
            (0..arity)
                .map(|index| last.map_or(index, |last| index.min(last)))
                .collect::<Vec<_>>()
                .into_boxed_slice()
        } else {
            let Some(layout) = brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::summary_formal_layout(target) else { return Vec::new(); };
            let Some(mapping) = brokk_bifrost_semantic::analyzer::semantic::call_binding::bind_semantic_call_arguments(&call.arguments, &layout) else { return Vec::new(); };
            if mapping.len() != call.arguments.len() {
                return Vec::new();
            }
            mapping
        };
        let mut constraints = Vec::new();
        for refinement in selected.normal_return_type_refinements() {
            let unique_actual = |formal| {
                let mut matches = mapping
                    .iter()
                    .enumerate()
                    .filter(|(_, mapped)| **mapped == formal);
                match (matches.next(), matches.next()) {
                    (None, _) => Ok(None),
                    (Some((index, _)), None) => Ok(Some(index)),
                    _ => Err(()),
                }
            };
            let (subject, class_parameter) = match (
                unique_actual(refinement.parameter_ordinal),
                unique_actual(refinement.class_parameter_ordinal),
            ) {
                (Err(()), _) | (_, Err(())) => return Vec::new(),
                (Ok(Some(subject)), Ok(Some(class_parameter))) => (subject, class_parameter),
                _ => continue,
            };
            if refinement.required_receiver_members.iter().any(|required| {
                let required = required.as_ref();
                let MemberLookup::Present(required_hit) = self.member_lookup(
                    workspace,
                    MemberAccessKind::Call,
                    &workspace_owner,
                    required,
                ) else {
                    return true;
                };
                let MemberDeclaration::External(required_declaration) = required_hit.declaration
                else {
                    return true;
                };
                let Some(expected) =
                    python_external_member_declaration(overlay, &modeled_owner.id, required)
                else {
                    return true;
                };
                let [actual_id] = required_declaration.symbol_ids() else {
                    return true;
                };
                if required_hit.dispatch_coverage != CandidateCoverage::Exhaustive
                    || actual_id.as_ref() != expected.id.as_str()
                {
                    return true;
                }
                python_class_hierarchy_member_unshadowed_bounded(python, &owner, required)
                    != Some(true)
                    || !external_instance_method_present_on_owner(
                        overlay,
                        modeled_owner.id.as_str(),
                        required,
                    )
            }) {
                return Vec::new();
            }
            if subject == class_parameter
                || subject >= call.arguments.len()
                || class_parameter >= call.arguments.len()
            {
                return Vec::new();
            }
            let Ok(classes) =
                self.guard_classes(workspace, procedure, call.arguments[class_parameter].value)
            else {
                return Vec::new();
            };
            if classes.is_empty() {
                return Vec::new();
            }
            if !self.guard_classes_have_supported_instance_checks(
                workspace,
                &classes,
                Some(overlay),
            ) {
                return Vec::new();
            }
            constraints.push(NormalReturnTypeConstraint {
                subject: call.arguments[subject].value,
                classes: classes.into_boxed_slice(),
                provenance: provenance.clone(),
            });
        }
        constraints
    }

    fn instance_of_verdict(
        &self,
        workspace: &WorkspaceAnalyzer,
        atom: &ClassIdentity,
        classes: &[ClassIdentity],
    ) -> NarrowingVerdict {
        match self.instance_relation(workspace, atom, classes) {
            Some(true) => NarrowingVerdict::Keep,
            Some(false) => NarrowingVerdict::Drop,
            None => NarrowingVerdict::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DescriptorAnswer {
    No,
    Yes,
    Unknown,
}

fn python_descriptor_mro(
    workspace: &WorkspaceAnalyzer,
    class: &ClassIdentity,
) -> Vec<ClassIdentity> {
    let ClassIdentity::Workspace(unit) = class else {
        return vec![class.clone()];
    };
    let python = python_analyzer(workspace);
    let workspace_ancestors = python.get_ancestors(unit).definite().to_vec();
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published();
    let mut external_cache = ExternalClassCache::default();
    let mut mro = vec![class.clone()];
    mro.extend(
        workspace_ancestors
            .iter()
            .cloned()
            .map(ClassIdentity::Workspace),
    );
    for owner in std::iter::once(unit).chain(workspace_ancestors.iter()) {
        let direct = python.get_direct_ancestors(owner).definite().to_vec();
        for raw in python.inner.raw_supertypes_of(owner) {
            if direct
                .iter()
                .any(|ancestor| ancestor.terminal_name() == raw || ancestor.fq_name_str() == raw)
            {
                continue;
            }
            match exact_external_base(python, owner, overlay.as_deref(), &raw, &mut external_cache)
            {
                Some(identity) if !mro.contains(&identity) => mro.push(identity),
                Some(_) => {}
                None if python_typing_marker_base(python, owner, &raw) => {}
                // An unresolved base is not evidence that this member is a
                // descriptor. Keep checking the receiver and every resolved
                // ancestor; other hierarchy uncertainty remains represented
                // by the field-slot survey itself.
                None => {}
            }
        }
    }
    mro
}

#[derive(Clone, Copy)]
enum ClassMemberAssignment<'tree> {
    NotMember,
    AnnotationOnly,
    Value(Node<'tree>),
    Unknown,
}

fn python_class_member_assignment<'tree>(
    node: Node<'tree>,
    source: &str,
    member: &str,
) -> ClassMemberAssignment<'tree> {
    let node = if node.kind() == "expression_statement" {
        let Some(expression) = node.named_child(0) else {
            return ClassMemberAssignment::NotMember;
        };
        expression
    } else {
        node
    };
    if !matches!(
        node.kind(),
        "assignment" | "annotated_assignment" | "augmented_assignment"
    ) {
        return ClassMemberAssignment::NotMember;
    }
    let Some(left) = node.child_by_field_name("left") else {
        return ClassMemberAssignment::Unknown;
    };
    if left.kind() != "identifier" || left.utf8_text(source.as_bytes()).ok() != Some(member) {
        return ClassMemberAssignment::NotMember;
    }
    if node.kind() == "augmented_assignment" {
        return ClassMemberAssignment::Unknown;
    }
    let value = node
        .child_by_field_name("right")
        .or_else(|| node.child_by_field_name("value"));
    match (node.kind(), value) {
        ("annotated_assignment", None) => ClassMemberAssignment::AnnotationOnly,
        (_, Some(value)) => ClassMemberAssignment::Value(value),
        _ => ClassMemberAssignment::Unknown,
    }
}

fn python_workspace_member_may_be_descriptor(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    unit: &CodeUnit,
    member: &str,
) -> DescriptorAnswer {
    let python = python_analyzer(workspace);
    let Some(prepared) = current_indexed_prepared(python, unit.source()) else {
        return DescriptorAnswer::Unknown;
    };
    let Some(class) = class_node_for_unit(python, &prepared, unit) else {
        return DescriptorAnswer::Unknown;
    };
    let Some(body) = class.child_by_field_name("body") else {
        return DescriptorAnswer::Unknown;
    };
    let mut unresolved = false;
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if definition_name(child, prepared.source()) == Some(member) {
            match child.kind() {
                "function_definition" => {}
                "decorated_definition" => {
                    let mut cursor = child.walk();
                    let function = child
                        .named_children(&mut cursor)
                        .find(|node| node.kind() == "function_definition");
                    if function.is_some_and(|function| {
                        python_function_has_property_decorator(function, prepared.source())
                    }) {
                        return DescriptorAnswer::Yes;
                    }
                    unresolved = true;
                }
                _ => unresolved = true,
            }
        }
        match python_class_member_assignment(child, prepared.source(), member) {
            ClassMemberAssignment::NotMember | ClassMemberAssignment::AnnotationOnly => {}
            ClassMemberAssignment::Unknown => unresolved = true,
            ClassMemberAssignment::Value(value) => {
                match python_value_may_be_descriptor(
                    adapter,
                    workspace,
                    unit.source().clone(),
                    &prepared,
                    value,
                ) {
                    DescriptorAnswer::No => {}
                    DescriptorAnswer::Yes => return DescriptorAnswer::Yes,
                    DescriptorAnswer::Unknown => unresolved = true,
                }
            }
        }
    }
    if unresolved {
        DescriptorAnswer::Unknown
    } else {
        DescriptorAnswer::No
    }
}

fn python_value_may_be_descriptor(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    file: ProjectFile,
    prepared: &PreparedSyntaxTree,
    value: Node<'_>,
) -> DescriptorAnswer {
    if value.kind() == "call" {
        let Some(function) = value.child_by_field_name("function") else {
            return DescriptorAnswer::Unknown;
        };
        // A factory function is not a class: ask what the callee defines,
        // not what the call returns.
        return match resolved_class_bounds(callee_class_at_node(
            workspace, &file, prepared, function,
        )) {
            Some(classes) if !classes.is_empty() => {
                let mut unresolved = false;
                for class in classes {
                    match class_may_define_descriptor(adapter, workspace, &class) {
                        DescriptorAnswer::Yes => return DescriptorAnswer::Yes,
                        DescriptorAnswer::Unknown => unresolved = true,
                        DescriptorAnswer::No => {}
                    }
                }
                if unresolved {
                    DescriptorAnswer::Unknown
                } else {
                    DescriptorAnswer::No
                }
            }
            _ => DescriptorAnswer::Unknown,
        };
    }
    if matches!(
        value.kind(),
        "string"
            | "concatenated_string"
            | "integer"
            | "float"
            | "true"
            | "false"
            | "none"
            | "list"
            | "dictionary"
            | "set"
            | "tuple"
    ) {
        DescriptorAnswer::No
    } else {
        DescriptorAnswer::Unknown
    }
}

fn class_may_define_descriptor(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    class: &ClassIdentity,
) -> DescriptorAnswer {
    if let ClassIdentity::Workspace(unit) = class {
        let python = python_analyzer(workspace);
        let Some(prepared) = current_indexed_prepared(python, unit.source()) else {
            return DescriptorAnswer::Unknown;
        };
        let Some(class_node) = class_node_for_unit(python, &prepared, unit) else {
            return DescriptorAnswer::Unknown;
        };
        if class_decoration(class_node).is_some() {
            return DescriptorAnswer::Unknown;
        }
    }
    let mut unresolved = false;
    for hook in ["__get__", "__set__"] {
        match adapter.member_lookup(workspace, MemberAccessKind::Load, class, hook) {
            MemberLookup::Present(_) => return DescriptorAnswer::Yes,
            MemberLookup::Absent | MemberLookup::DeclarationAbsent => {}
            MemberLookup::Unknown(_) => unresolved = true,
        }
    }
    if unresolved {
        DescriptorAnswer::Unknown
    } else {
        DescriptorAnswer::No
    }
}

fn external_member_may_be_descriptor(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    class: &ClassIdentity,
    member: &str,
) -> DescriptorAnswer {
    match adapter.member_lookup(workspace, MemberAccessKind::Load, class, member) {
        MemberLookup::Present(_) | MemberLookup::Unknown(_) => DescriptorAnswer::Unknown,
        MemberLookup::Absent | MemberLookup::DeclarationAbsent => DescriptorAnswer::No,
    }
}

/// A Python-realm question never reaches the JVM-family owner, so it is
/// never open.
fn python_has_refinement_candidate(
    active: &brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels,
    member: &str,
    arity: u32,
) -> bool {
    use brokk_bifrost_analysis::analyzer::store::active_models::FamilyPresence;
    match active.has_normal_return_type_refinement_candidate(
        Language::Python.config_label(),
        member,
        true,
        arity,
    ) {
        FamilyPresence::Present => true,
        FamilyPresence::Absent => false,
        FamilyPresence::Open(open) => {
            unreachable!("a Python realm question has no JVM-family part: {open:?}")
        }
    }
}

#[cfg(test)]
fn test_domain_memo<M: brokk_bifrost_core::domain_memo::DomainMemo>() -> M {
    M::new(&brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1 << 24))
}

#[cfg(test)]
mod tests {

    /// The proof scan's stop checks are free: a caller whose session has
    /// exactly the work it spent before the proof still gets the proof, and
    /// the write a second file makes is still reported.
    #[test]
    fn a_module_global_initializer_proof_asks_the_session_for_no_work() {
        use super::*;
        let source = "class Holder:\n    pass\n\nvalue = Holder()\n";
        let build = |writer: Option<&str>| {
            let mut project =
                InlineTestProject::with_language(Language::Python).file("app.py", source);
            if let Some(writer) = writer {
                project = project.file("writer.py", writer);
            }
            let project = project.build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let python = super::python_analyzer(&workspace);
            let file = project.file("app.py");
            let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
            (workspace, file, prepared)
        };
        for (what, writer, expects_write) in [
            ("a module nothing writes", None, false),
            (
                "a module another file writes",
                Some("import app\n\napp.value = 1\n"),
                true,
            ),
        ] {
            // Measure the work the caller spends before the proof on its own
            // workspace, so the cap is exactly that and nothing is hard-coded.
            let (probe_workspace, probe_file, probe_prepared) = build(writer);
            let probe_python = super::python_analyzer(&probe_workspace);
            let probe = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
            {
                let _request = AnalyzerQueryScope::new(probe_python);
                assert!(
                    probe_python
                        .module_global_source_facts(&probe_file, &probe_prepared, &|| {
                            probe.scope_step()
                        })
                        .is_some(),
                    "{what}: the caller gets its module-global source facts"
                );
            }
            let before_proof = probe.scope_step_calls();

            let (workspace, file, prepared) = build(writer);
            let python = super::python_analyzer(&workspace);
            let session = ResolutionSession::bounded_with_total_work(
                INTERACTIVE_TYPE_LOOKUP_BUDGET,
                before_proof,
                None,
            );
            let seed = {
                let _request = AnalyzerQueryScope::new(python);
                super::module_global_initializer_seed(
                    &workspace, &file, &prepared, "value", &session,
                )
            };
            assert_eq!(
                session.scope_step_calls(),
                before_proof,
                "{what}: the proof's stop checks charge no work"
            );
            assert!(!session.is_stopped(), "{what}: the proof stops no session");
            assert_eq!(
                matches!(seed, ClassSeed::Unknown(UnknownReason::UncertainFlow)),
                expects_write,
                "{what}: {seed:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22157: Python modeled return type constraints bind structured formal ordinals to actuals"
    )]
    fn normal_return_type_refinement_binds_structured_arguments() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogCoordinate, CatalogOptions, CompilerOptions, HostActivationContext,
            SemanticModelActivationEvidence, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome, SemanticPackCatalog,
            SessionPackSource, SessionPackSourceKind, SourceFormat, acquire_active_semantic_models,
            compile_source,
        };
        const PACK: &str = r#"{"schema_version":2,"pack_id":"fixture.type-flow-builtins","version":"2026.9.2","producer":{"name":"bifrost-fixture","version":"1.0.0"},"language":"python","ecosystem":"python","compatibility":{"bifrost":">=0.8.0, <1.0.0","toolchains":[{"name":"cpython","requirement":">=3.10.0, <3.15.0"}]},"provenance":{"source":"checked-in test source","revision":"fixture-v1"},"license":"Apache-2.0","completeness":"complete","safety":{"generated_code_only":false,"review_required":false},"shards":[{"id":"python.builtins","activation":[{"toolchain":{"name":"cpython","version":">=3.10.0, <3.15.0"},"targets":[]}],"payload":{"kind":"declaration_facts","types":[{"id":"type.builtins-object","name":"builtins.object","type_kind":"class","visibility":"public","type_parameters":[],"hierarchy":[],"aliases":[],"extension_surfaces":[],"locator":{"kind":"artifact","path":"builtins.pyi","symbol":"builtins.object"}},{"id":"type.unittest-testcase","name":"unittest.case.TestCase","type_kind":"class","visibility":"public","hierarchy":[{"hierarchy_kind":"extends","target":{"kind":"named","name":"builtins.object"}}],"aliases":["unittest.TestCase"],"locator":{"kind":"artifact","path":"unittest/case.pyi","symbol":"unittest.case.TestCase"}}],"members":[{"id":"member.builtins-object.class","owner":"type.builtins-object","name":"__class__","member_kind":"property","visibility":"public","is_static":false,"locator":{"kind":"artifact","path":"builtins.pyi","symbol":"builtins.object.__class__"}},{"id":"member.builtins-object.eq","owner":"type.builtins-object","name":"__eq__","member_kind":"method","visibility":"public","is_static":false,"locator":{"kind":"artifact","path":"builtins.pyi","symbol":"builtins.object.__eq__"}},{"id":"member.unittest-testcase.assert-is-instance","owner":"type.unittest-testcase","name":"assertIsInstance","member_kind":"method","visibility":"public","is_static":false,"signature":{"parameters":[{"name":"obj","type":{"kind":"named","name":"builtins.object"}},{"name":"cls","type":{"kind":"named","name":"builtins.object"}},{"name":"msg","type":{"kind":"named","name":"builtins.str"},"optional":true}]},"locator":{"kind":"artifact","path":"unittest/case.pyi","symbol":"unittest.case.TestCase.assertIsInstance"}},{"id":"member.unittest-testcase.fail","owner":"type.unittest-testcase","name":"fail","member_kind":"method","visibility":"public","is_static":false,"signature":{"parameters":[{"name":"msg","type":{"kind":"named","name":"builtins.str"},"optional":true}]},"locator":{"kind":"artifact","path":"unittest/case.pyi","symbol":"unittest.case.TestCase.fail"}}],"relations":[]}},{"id":"python.builtins.summaries","activation":[{"toolchain":{"name":"cpython","version":">=3.10.0, <3.15.0"},"targets":[]}],"payload":{"kind":"procedure_summaries","summaries":[{"id":"summary.unittest-assert-instance","transfers":[],"target":{"path":"unittest/case.pyi","symbol":"unittest.case.TestCase.assertIsInstance(obj, cls)","has_receiver":true,"parameter_count":3,"formals":[{"name":"obj"},{"name":"msg","optional":true},{"name":"cls"}]},"completeness":"complete","normal_return_type_refinements":[{"parameter_ordinal":0,"class_parameter_ordinal":2,"required_receiver_members":["fail"]}]}]}}]}"#;
        for (call_text, legacy, expected) in [
            ("self.assertIsInstance(obj, cls=Present)", false, true),
            ("self.assertIsInstance(cls=Present, obj=obj)", false, true),
            ("self.assertIsInstance(cls=Present)", false, false),
            ("self.assertIsInstance(obj=obj, cls=Present)", true, false),
        ] {
            let mut pack: serde_json::Value = serde_json::from_str(PACK).unwrap();
            pack["schema_version"] = 11.into();
            pack["compatibility"]
                .as_object_mut()
                .unwrap()
                .remove("bifrost");
            if !legacy {
                let params = pack["shards"][0]["payload"]["members"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|member| member["name"] == "assertIsInstance")
                    .unwrap()["signature"]["parameters"]
                    .as_array_mut()
                    .unwrap();
                params.swap(1, 2);
                pack["shards"][1]["payload"]["summaries"][0]["normal_return_type_refinements"].as_array_mut().unwrap().push(serde_json::json!({"parameter_ordinal":1,"class_parameter_ordinal":2,"required_receiver_members":["fail"]}));
            }
            if legacy {
                let target = &mut pack["shards"][1]["payload"]["summaries"][0]["target"];
                target["parameter_count"] = 2.into();
                target.as_object_mut().unwrap().remove("formals");
                pack["shards"][1]["payload"]["summaries"][0]["normal_return_type_refinements"][0]
                    ["class_parameter_ordinal"] = 1.into();
            }
            let source = format!(
                "import unittest\nclass Present: pass\nclass Checks(unittest.TestCase):\n    def check(self, obj):\n        {call_text}\n"
            );
            let project = InlineTestProject::with_language(Language::Python)
                .file("app.py", &source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let compiled = compile_source(
                SourceFormat::Json,
                serde_json::to_string(&pack).unwrap().as_bytes(),
                &CompilerOptions::default(),
            )
            .unwrap_or_else(|diagnostics| panic!("pack: {diagnostics:#?}"));
            catalog
                .register_session_pack(
                    &compiled,
                    &SessionPackSource {
                        kind: SessionPackSourceKind::Embedded,
                        source_id: "test:22157".into(),
                    },
                )
                .unwrap();
            let request = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "python".into(),
                    ecosystem: "python".into(),
                    package: None,
                    module: None,
                    toolchain: Some(CatalogCoordinate {
                        name: "cpython".into(),
                        version: Some("3.12.0".parse().unwrap()),
                    }),
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            };
            let cancellation = CancellationToken::default();
            let outcome = acquire_active_semantic_models(
                workspace.analyzer(),
                &catalog,
                None,
                &request,
                &cancellation,
            );
            assert!(
                matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
                "{outcome:?}"
            );
            crate::prepare_python_workspace_for_test(&workspace);
            let file = project.file("app.py");
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .expect("artifact");
            let procedure = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("check")
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .expect("check procedure");
            let call = procedure
                .semantics()
                .call_sites()
                .first()
                .expect("assertion call");
            let constraints =
                PythonTypeFlowAdapter.normal_return_type_constraints(&workspace, &procedure, call);
            assert_eq!(
                !constraints.is_empty(),
                expected,
                "{call_text}: {constraints:?}"
            );
            if expected {
                let subject = call
                    .arguments
                    .iter()
                    .find(|argument| argument.keyword.as_deref() == Some("obj"))
                    .or_else(|| call.arguments.first())
                    .unwrap()
                    .value;
                assert_eq!(constraints[0].subject, subject);
            }
        }
    }

    #[test]
    fn raw_supertype_value_with_failed_read_is_not_a_negative_proof() {
        use super::*;
        use crate::analyzer::python::hierarchy::WALK_TEST_MODE;
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "class Base: pass\nclass Child(Base): pass\nclass Other: pass\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = python_analyzer(&workspace);
        let units = python.top_level_declarations(&project.file("app.py"));
        let unit = |name: &str| units.iter().find(|unit| unit.short_name() == name).unwrap();
        assert!(
            python
                .inner
                .declared_raw_supertypes(unit("Base"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            python.inner.declared_raw_supertypes(unit("Child")).unwrap(),
            vec!["Base"]
        );
        let adapter = PythonTypeFlowAdapter;
        let other = ClassIdentity::Workspace(unit("Other").clone());
        for name in ["Base", "Child"] {
            let class = ClassIdentity::Workspace(unit(name).clone());
            assert_eq!(
                adapter.instance_relation(&workspace, &class, std::slice::from_ref(&other)),
                Some(false)
            );
            WALK_TEST_MODE.with(|mode| mode.set(Some("raw-stop")));
            let receipt = AnalyzerQueryScope::capturing_read_incompleteness(python);
            for _ in 0..2 {
                assert_eq!(
                    adapter.instance_relation(&workspace, &class, std::slice::from_ref(&other)),
                    None
                );
                assert!(adapter.class_hierarchy(&workspace, &class).unresolved_base);
            }
            assert!(
                receipt
                    .captured_read_incompleteness()
                    .contains(&QueryReadIncomplete::BudgetRefusal)
            );
            WALK_TEST_MODE.with(|mode| mode.set(None));
        }
        let class = ClassIdentity::Workspace(unit("Base").clone());
        WALK_TEST_MODE.with(|mode| mode.set(Some("raw-cancel")));
        assert!(adapter.class_hierarchy(&workspace, &class).unresolved_base);
        assert_eq!(
            adapter.instance_relation(&workspace, &class, std::slice::from_ref(&class)),
            None
        );
        WALK_TEST_MODE.with(|mode| mode.set(None));
    }

    #[test]
    fn raw_store_failure_with_values_blocks_all_reconciliation_consumers() {
        use super::*;
        use crate::analyzer::python::hierarchy::WALK_TEST_MODE;
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "class Base: pass\nclass Child(Base): pass\nclass Other: pass\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = python_analyzer(&workspace);
        let units = python.top_level_declarations(&project.file("app.py"));
        let unit = |name: &str| units.iter().find(|unit| unit.short_name() == name).unwrap();
        let adapter = PythonTypeFlowAdapter;
        let other = ClassIdentity::Workspace(unit("Other").clone());
        let overlay =
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::overlay(
                vec![],
                vec![],
            );
        for name in ["Base", "Child"] {
            let owner = unit(name);
            let raw = python.inner.declared_raw_supertypes(owner).unwrap();
            assert_eq!(raw.is_empty(), name == "Base");
            let class = ClassIdentity::Workspace(owner.clone());
            assert_eq!(
                adapter.instance_relation(&workspace, &class, std::slice::from_ref(&other)),
                Some(false)
            );
            for site in 0..3 {
                let receipt = AnalyzerQueryScope::capturing_read_incompleteness(python);
                WALK_TEST_MODE.with(|mode| mode.set(Some("raw-store")));
                match site {
                    0 => assert_eq!(
                        adapter.instance_relation(&workspace, &class, std::slice::from_ref(&other)),
                        None
                    ),
                    1 => assert!(matches!(
                        adapter.workspace_member_lookup(&workspace, python, owner, "missing"),
                        MemberLookup::Unknown(_)
                    )),
                    2 => assert!(matches!(
                        python_external_value_member_on_workspace_class(
                            python, owner, "missing", &overlay
                        ),
                        Err(QueryReadIncomplete::StoreFailure(_))
                    )),
                    _ => unreachable!(),
                }
                WALK_TEST_MODE.with(|mode| mode.set(None));
                assert!(
                    receipt
                        .captured_read_incompleteness()
                        .iter()
                        .any(|reason| matches!(
                            reason.base_cause(),
                            QueryReadIncomplete::StoreFailure(_)
                        )),
                    "site {site}, {name}"
                );
            }
        }
    }

    #[test]
    fn stopped_hierarchy_never_proves_absence_across_python_consumers() {
        use super::*;
        use crate::analyzer::python::hierarchy::{WALK_TEST_HITS, WALK_TEST_MODE};
        use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;
        use brokk_bifrost_core::analyzer::Range;
        use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Base: pass\nclass Child(Base): pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = python_analyzer(&workspace);
        let file = project.file("app.py");
        let child = python
            .top_level_declarations(&file)
            .into_iter()
            .find(|unit| unit.short_name() == "Child")
            .expect("child");
        let class = ClassIdentity::Workspace(child.clone());
        let adapter = PythonTypeFlowAdapter;
        let control = adapter.class_hierarchy(&workspace, &class);
        assert!(!control.unresolved_base, "{control:?}");
        let overlay =
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::overlay(
                vec![],
                vec![],
            );
        let prepared = current_indexed_prepared(python, &file).unwrap();
        let origin = SourceSite {
            file: file.clone(),
            span: span_for_node(prepared.tree().root_node()),
            kind: SourceSiteKind::DeclaredParameter,
        };
        let support = AnalyzerDefinitionLookup::new(workspace.analyzer(), Language::Python);
        let site = ResolvedReferenceSite {
            path: "app.py".into(),
            text: "missing".into(),
            range: Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: 0,
            focus_end_byte: 1,
        };
        WALK_TEST_MODE.with(|mode| mode.set(Some("pre-error")));
        WALK_TEST_HITS.with(|hits| hits.set(0));
        assert_eq!(
            python_class_hierarchy_member_unshadowed_bounded(python, &child, "missing"),
            None
        );
        assert!(python_class_hierarchy_has_abstract_members(python, &child));
        assert!(matches!(
            adapter.workspace_member_lookup(&workspace, python, &child, "missing"),
            MemberLookup::Unknown(_)
        ));
        assert!(
            python_external_value_member_on_workspace_class(python, &child, "missing", &overlay)
                .is_err()
        );
        assert!(
            !adapter.declared_parameter_conditional_origin_is_closed(&workspace, &class, &origin)
        );
        assert!(adapter.class_hierarchy(&workspace, &class).unresolved_base);
        let outcome = crate::analyzer::python::lookup_helpers::python_member_outcome(
            workspace.analyzer(),
            &support,
            child,
            "missing",
            &site,
        );
        assert_ne!(outcome.status, DefinitionLookupStatus::NoDefinition);
        assert!(
            WALK_TEST_HITS.with(|hits| hits.get()) >= 7,
            "each independently reached hierarchy selection"
        );
        WALK_TEST_MODE.with(|mode| mode.set(None));
    }

    #[test]
    fn conditional_origin_rejects_a_stopped_follow_up_hierarchy() {
        use super::*;
        use crate::analyzer::python::hierarchy::{WALK_TEST_HITS, WALK_TEST_MODE};
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Child: pass\ndef f(value: Child): pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = python_analyzer(&workspace);
        let file = project.file("app.py");
        let child = python
            .top_level_declarations(&file)
            .into_iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        let _ = python.get_direct_descendants(&child);
        let class = ClassIdentity::Workspace(child);
        let prepared = current_indexed_prepared(python, &file).unwrap();
        let function = prepared.tree().root_node().named_child(1).unwrap();
        let parameter = function
            .child_by_field_name("parameters")
            .unwrap()
            .named_child(0)
            .unwrap();
        let origin = SourceSite {
            file,
            span: span_for_node(parameter),
            kind: SourceSiteKind::DeclaredParameter,
        };
        let adapter = PythonTypeFlowAdapter;
        assert!(
            adapter.declared_parameter_conditional_origin_is_closed(&workspace, &class, &origin),
            "prepared control must prove the origin"
        );
        WALK_TEST_HITS.with(|hits| hits.set(0));
        WALK_TEST_MODE.with(|mode| mode.set(Some("fail-third")));
        assert!(
            !adapter.declared_parameter_conditional_origin_is_closed(&workspace, &class, &origin)
        );
        assert!(
            WALK_TEST_HITS.with(|hits| hits.get()) >= 3,
            "later hierarchy selection must be reached"
        );
        WALK_TEST_MODE.with(|mode| mode.set(None));
    }

    #[test]
    fn hierarchy_read_boundaries_are_open_or_cancelled() {
        use super::*;
        use crate::analyzer::python::hierarchy::{WALK_TEST_HITS, WALK_TEST_MODE};
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "class Base: pass\nclass Child(Base): pass\nclass Other: pass\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = python_analyzer(&workspace);
        let units = python.top_level_declarations(&project.file("app.py"));
        let child = ClassIdentity::Workspace(
            units
                .iter()
                .find(|unit| unit.short_name() == "Child")
                .unwrap()
                .clone(),
        );
        let other = ClassIdentity::Workspace(
            units
                .iter()
                .find(|unit| unit.short_name() == "Other")
                .unwrap()
                .clone(),
        );
        let adapter = PythonTypeFlowAdapter;
        assert!(!adapter.class_hierarchy(&workspace, &child).unresolved_base);
        assert_eq!(
            adapter.instance_relation(&workspace, &child, std::slice::from_ref(&other)),
            Some(false)
        );
        for mode in ["boundary-budget", "boundary-unavailable", "boundary-cancel"] {
            WALK_TEST_HITS.with(|hits| hits.set(0));
            WALK_TEST_MODE.with(|value| value.set(Some(mode)));
            let hierarchy = adapter.class_hierarchy(&workspace, &child);
            assert!(hierarchy.unresolved_base, "{mode}: {hierarchy:?}");
            assert!(hierarchy.ancestors.is_empty(), "{mode}: {hierarchy:?}");
            assert_eq!(
                adapter.instance_relation(&workspace, &child, std::slice::from_ref(&other)),
                None
            );
            if mode == "boundary-cancel" {
                assert_eq!(
                    adapter.instance_relation(&workspace, &child, std::slice::from_ref(&child)),
                    None
                );
            }
            assert!(WALK_TEST_HITS.with(|hits| hits.get()) > 0);
        }
        WALK_TEST_MODE.with(|value| value.set(None));
    }

    #[test]
    fn instance_self_identity_survives_refusal_but_not_cancellation() {
        use super::*;
        use crate::analyzer::python::hierarchy::{WALK_TEST_HITS, WALK_TEST_MODE};
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Child: pass\nclass Other: pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = python_analyzer(&workspace);
        let units = python.top_level_declarations(&project.file("app.py"));
        let child = ClassIdentity::Workspace(
            units
                .iter()
                .find(|unit| unit.short_name() == "Child")
                .unwrap()
                .clone(),
        );
        let other = ClassIdentity::Workspace(
            units
                .iter()
                .find(|unit| unit.short_name() == "Other")
                .unwrap()
                .clone(),
        );
        let adapter = PythonTypeFlowAdapter;
        assert_eq!(
            adapter.instance_relation(&workspace, &child, std::slice::from_ref(&child)),
            Some(true)
        );
        WALK_TEST_HITS.with(|hits| hits.set(0));
        WALK_TEST_MODE.with(|mode| mode.set(Some("pre-error")));
        assert_eq!(
            adapter.instance_relation(&workspace, &child, std::slice::from_ref(&child)),
            Some(true)
        );
        assert_eq!(
            adapter.instance_relation(&workspace, &child, &[other]),
            None
        );
        WALK_TEST_MODE.with(|mode| mode.set(Some("pre-cancel")));
        assert_eq!(
            adapter.instance_relation(&workspace, &child, std::slice::from_ref(&child)),
            None
        );
        assert!(WALK_TEST_HITS.with(|hits| hits.get()) >= 3);
        WALK_TEST_MODE.with(|mode| mode.set(None));
    }

    #[test]
    fn class_hierarchy_reuses_native_bases_for_reconciliation_cold_and_warm() {
        use super::*;
        use crate::analyzer::python::hierarchy::WALK_TEST_DIRECT_READS;
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "class Root: pass\nclass Base(Root): pass\nclass Child(Base): pass\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = python_analyzer(&workspace);
        python.isolate_input_epoch_for_test();
        let child = python
            .top_level_declarations(&project.file("app.py"))
            .into_iter()
            .find(|unit| unit.short_name() == "Child")
            .expect("child");
        let _ = python.get_direct_descendants(&child);
        let identity = ClassIdentity::Workspace(child);
        // The warm pass reuses the whole walk.
        WALK_TEST_DIRECT_READS.with(|count| count.set(0));
        for _ in 0..2 {
            let result = PythonTypeFlowAdapter.class_hierarchy(&workspace, &identity);
            assert!(!result.unresolved_base, "{result:?}");
            assert_eq!(result.ancestors.len(), 2);
            assert_eq!(WALK_TEST_DIRECT_READS.with(|count| count.get()), 3);
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11234: Python type request hits lost opening completion and retained operational fills"
    )]
    fn native_type_request_memo_completion_conformance() {
        use super::*;
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, assert_memo_owner_conformance_for_test,
        };
        let project = InlineTestProject::with_language(Language::Python)
            .file("models.py", "class Widget:\n    pass\n")
            .file("app.py", "import models\nresult = models.Widget()\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("app.py");
        let python = python_analyzer(&workspace);
        let prepared = current_indexed_prepared(python, &file).unwrap();
        let callee = prepared
            .tree()
            .root_node()
            .named_child(1)
            .unwrap()
            .named_child(0)
            .unwrap()
            .child_by_field_name("right")
            .unwrap()
            .child_by_field_name("function")
            .unwrap();
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        assert_memo_owner_conformance_for_test(
            QueryMemoOwner::PythonType,
            workspace.analyzer(),
            || PythonDefinitionBatchOperation::new(python),
            |query| {
                format!(
                    "{:?}",
                    query.constructed_class_definition(&workspace, &file, &prepared, callee)
                )
            },
            |query| query.retains_request_with_receipt(),
        );
    }

    /// The kind of `self.<member>` in `run`, from the native lookup (#10345): an
    /// inherited method classifies as a method, and every member a dynamic write or
    /// a descriptor may replace stays open instead of reading as a method.
    #[test]
    fn native_attribute_callee_kind_classifies_current_receiver_members() {
        use super::AttributeCalleeKind::{Class, Function, Open, Value};
        let cases = [
            (
                "own method",
                "class Maker:\n    def make(self):\n        return 1\n    def run(self):\n        return self.make()\n",
                "self.make",
                Function,
            ),
            (
                "method inherited from a base",
                "class Base:\n    def make(self):\n        return 1\nclass Child(Base):\n    def run(self):\n        return self.make()\n",
                "self.make",
                Function,
            ),
            (
                "method inherited through two bases",
                "class Root:\n    def make(self):\n        return 1\nclass Mid(Root):\n    pass\nclass Leaf(Mid):\n    def run(self):\n        return self.make()\n",
                "self.make",
                Function,
            ),
            (
                "own method a setattr may replace",
                "class Maker:\n    def make(self):\n        return 1\n    def patch(self, name, replacement):\n        setattr(self, name, replacement)\n    def run(self):\n        return self.make()\n",
                "self.make",
                Open,
            ),
            (
                "inherited method a setattr in the base may replace",
                "class Base:\n    def make(self):\n        return 1\n    def patch(self, name, replacement):\n        setattr(self, name, replacement)\nclass Child(Base):\n    def run(self):\n        return self.make()\n",
                "self.make",
                Open,
            ),
            // #21554: a form-7 write may shadow the method with a replacement.
            (
                "method a field assignment replaces",
                "class Maker:\n    def make(self):\n        return 1\n    def swap(self, replacement):\n        self.make = replacement\n    def run(self):\n        return self.make()\n",
                "self.make",
                Open,
            ),
            (
                "set-only descriptor field",
                "class Descriptor:\n    def __set__(self, instance, value):\n        pass\nclass Maker:\n    text = Descriptor()\n    def run(self):\n        return self.text()\n",
                "self.text",
                Open,
            ),
            (
                "data descriptor field",
                "class Descriptor:\n    def __get__(self, instance, owner):\n        return 1\n    def __set__(self, instance, value):\n        pass\nclass Maker:\n    text = Descriptor()\n    def run(self):\n        return self.text()\n",
                "self.text",
                Open,
            ),
            (
                "descriptor field bound in a base",
                "class Descriptor:\n    def __get__(self, instance, owner):\n        return 1\nclass MakerBase:\n    text = Descriptor()\nclass Maker(MakerBase):\n    def run(self):\n        return self.text()\n",
                "self.text",
                Open,
            ),
            (
                "nested class",
                "class Maker:\n    class Inner:\n        pass\n    def run(self):\n        return self.Inner()\n",
                "self.Inner",
                Class,
            ),
            (
                "stored callable field",
                "class Maker:\n    def __init__(self, f):\n        self.f = f\n    def run(self):\n        return self.f()\n",
                "self.f",
                Value,
            ),
        ];
        for (label, source, callee, expected) in cases {
            let project = InlineTestProject::with_language(Language::Python)
                .file("app.py", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let file = project.file("app.py");
            let python = super::python_analyzer(&workspace);
            let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
            let mut pending = vec![prepared.tree().root_node()];
            let mut callee_node = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "attribute"
                    && node.utf8_text(prepared.source().as_bytes()) == Ok(callee)
                    && node.parent().is_some_and(|parent| parent.kind() == "call")
                {
                    callee_node = Some(node);
                    break;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            let callee_node = callee_node.unwrap_or_else(|| panic!("{label}: no call of {callee}"));
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            assert_eq!(
                super::native_attribute_callee_kind(python, &file, &prepared, callee_node),
                expected,
                "{label}"
            );
        }
    }

    /// The four probes where legacy turned "no import binding" into a widening answer
    /// (#5658). An open native lookup is not "none": it must keep the Protocol,
    /// abstract-member, Optional/Union and intrinsic-base answers conservative.
    #[test]
    fn open_native_lookup_keeps_the_hazard_probes_conservative() {
        // `vendored` has no acquired provider, so every name imported from it is open.
        let class_named_c = |source: &str| {
            let project = InlineTestProject::with_language(Language::Python)
                .file("app.py", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let python = super::python_analyzer(&workspace);
            let owner = python
                .top_level_declarations(&project.file("app.py"))
                .into_iter()
                .find(|unit| unit.is_class() && unit.fq_name() == "app.C")
                .expect("C is declared");
            (project, workspace, owner)
        };

        // Protocol base: an open or unknown base might be Protocol and blocks;
        // a decided workspace or unbound base does not.
        for (label, source, expected) in [
            (
                "open base",
                "from vendored import Base\nclass C(Base):\n    pass\n",
                true,
            ),
            ("no base", "class C:\n    pass\n", false),
            (
                "workspace base",
                "class Base:\n    pass\nclass C(Base):\n    pass\n",
                false,
            ),
            (
                "unbound builtin base",
                "class C(object):\n    pass\n",
                false,
            ),
        ] {
            let (_project, workspace, owner) = class_named_c(source);
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            assert_eq!(
                super::python_class_has_protocol_base(super::python_analyzer(&workspace), &owner),
                expected,
                "protocol base: {label}"
            );
        }

        // Abstract members: an open decorator might be an abstract marker and blocks;
        // builtin and undecorated members are decided not abstract.
        for (label, source, expected) in [
            (
                "open decorator",
                "from vendored import deco\nclass C:\n    @deco\n    def m(self):\n        pass\n",
                true,
            ),
            (
                "open abc spelling",
                "import abc\nclass C:\n    @abc.abstractmethod\n    def m(self):\n        pass\n",
                true,
            ),
            // The attribute's declaration is proven, its value is not (#21554).
            (
                "class attribute that holds the abc marker",
                "import abc\nclass K:\n    mark = abc.abstractmethod\nclass C:\n    @K.mark\n    def m(self):\n        pass\n",
                true,
            ),
            (
                "builtin property",
                "class C:\n    @property\n    def m(self):\n        return 1\n",
                false,
            ),
            (
                "builtin staticmethod",
                "class C:\n    @staticmethod\n    def m():\n        return 1\n",
                false,
            ),
            (
                "undecorated",
                "class C:\n    def m(self):\n        pass\n",
                false,
            ),
        ] {
            let (_project, workspace, owner) = class_named_c(source);
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            let members = super::python_class_declares_abstract_members(
                super::python_analyzer(&workspace),
                &owner,
            )
            .expect("C's syntax is current");
            assert_eq!(
                members.get("m"),
                Some(&expected),
                "abstract member: {label}"
            );
        }

        // Intrinsic `object` base: only the lookup's own NotBound plus an unshadowed
        // builtin proves it. An import, a rebinding or a wildcard that might supply
        // `object` is not that proof.
        for (label, source, expected) in [
            ("plain object", "class C(object):\n    pass\n", true),
            (
                "imported object",
                "from vendored import object\nclass C(object):\n    pass\n",
                false,
            ),
            (
                "rebound object",
                "import vendored\nobject = vendored.base()\nclass C(object):\n    pass\n",
                false,
            ),
            (
                "workspace object",
                "class object:\n    pass\nclass C(object):\n    pass\n",
                false,
            ),
            (
                "wildcard import",
                "from vendored import *\nclass C(object):\n    pass\n",
                false,
            ),
        ] {
            let (_project, workspace, owner) = class_named_c(source);
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            assert_eq!(
                super::python_intrinsic_base_is_unshadowed(
                    super::python_analyzer(&workspace),
                    &owner,
                    "object"
                ),
                expected,
                "intrinsic base: {label}"
            );
        }

        // Optional/Union head: an open head might be one, so its arguments are scanned.
        for (label, source, expected) in [
            (
                "open typing head",
                "from typing import Optional\ndef f(x: Optional[int]):\n    pass\n",
                true,
            ),
            (
                "builtin generic head",
                "def f(x: list[int]):\n    pass\n",
                false,
            ),
            (
                "workspace generic head",
                "class Box:\n    pass\ndef f(x: Box[int]):\n    pass\n",
                false,
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Python)
                .file("app.py", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let python = super::python_analyzer(&workspace);
            let file = project.file("app.py");
            let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
            let mut pending = vec![prepared.tree().root_node()];
            let mut head = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "generic_type" || node.kind() == "subscript" {
                    head = super::python_generic_type_arguments(node).map(|(base, _)| base);
                    break;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            let head = head.unwrap_or_else(|| panic!("{label}: no generic annotation"));
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            assert_eq!(
                super::python_annotation_union_or_optional_base(&workspace, &file, &prepared, head),
                expected,
                "union head: {label}"
            );
        }
    }

    /// A probe reads a name or attribute node. A call node is a value expression that
    /// names nothing to look up, so it is open without one.
    /// A computed receiver anywhere under the attribute path is open before any lookup,
    /// however many static attributes follow it (#20514); an identifier root, bare or
    /// parenthesized, reaches the lookup.
    /// The builtin fallback of the imported-callable binding runs only on a decided
    /// NotBound lookup. A lookup stopped by an execution stop is open, so a bare builtin
    /// call gets no binding and no closed seed from partial work; unstopped, the same call
    /// is the unshadowed builtin.
    #[test]
    fn a_stopped_lookup_gives_a_bare_builtin_call_no_fallback() {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ResolutionIncompleteReason, SemanticId,
        };
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "value = len(items)\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
        let callee = prepared
            .tree()
            .root_node()
            .named_child(0)
            .and_then(|statement| statement.named_child(0))
            .and_then(|assignment| assignment.child_by_field_name("right"))
            .and_then(|call| call.child_by_field_name("function"))
            .expect("the builtin callee");
        // A fresh query scope per ask: one ask's request memo must not answer the next.
        let ask = || {
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
                workspace.analyzer(),
                || super::imported_external_callable_binding(python, &file, &prepared, callee),
            )
        };
        let (binding, reads) = ask();
        assert_eq!(binding, Some(Ok(("builtins".to_owned(), "len".to_owned()))));
        assert_eq!(reads.execution_dependences(), 0);
        let stop = ResolutionIncompleteReason::ReceiverBudgetExhausted(SemanticId::for_test(
            "python budget",
        ));
        let (binding, reads) =
            crate::analyzer::python::native_request::definition_lookup::with_selected_binding_stop_for_test(
                stop, ask,
            );
        assert_eq!(
            binding, None,
            "a stopped lookup is open: no builtin fallback"
        );
        assert!(
            reads.execution_dependences() > 0,
            "a stopped read must be execution dependent"
        );
    }

    #[test]
    #[hardwon("#20815: a refused type[T] head cannot become an absent annotation seed")]
    fn refused_type_argument_preserves_budget() {
        use super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT;
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "def f(x: type[int]): return x\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let file = project.file("app.py");
        let prepared =
            super::current_indexed_prepared(super::python_analyzer(&workspace), &file).unwrap();
        let callable = prepared.tree().root_node().named_child(0).unwrap();
        let annotation = callable
            .child_by_field_name("parameters")
            .unwrap()
            .named_child(0)
            .unwrap()
            .child_by_field_name("type")
            .unwrap();
        let _scope = super::AnalyzerQueryScope::new(workspace.analyzer());
        let previous = MUTATION_FACTS_TEST_LIMIT.replace(Some(0));
        let seed = PythonTypeFlowAdapter
            .annotation_class_seed(&workspace, &file, &prepared, callable, annotation);
        MUTATION_FACTS_TEST_LIMIT.set(previous);
        assert_eq!(seed, ClassSeed::Unknown(UnknownReason::SemanticBudget));
    }

    #[test]
    fn builtin_class_refused_mutation_facts_are_typed_incomplete() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "value = list(items)\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let prepared = super::current_indexed_prepared(python, &project.file("app.py")).unwrap();
        let callee = prepared
            .tree()
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap()
            .child_by_field_name("right")
            .unwrap()
            .child_by_field_name("function")
            .unwrap();
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT.with(|v| v.set(Some(0)));
        let result = super::builtin_class_reference(
            python,
            None,
            callee,
            &prepared,
            &mut super::ExternalClassCache::default(),
        );
        super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT.with(|v| v.set(None));
        assert!(matches!(
            result,
            Some(super::ClassSeed::Unknown(
                super::UnknownReason::SemanticBudget
            ))
        ));
    }

    #[test]
    #[hardwon("#20815: a refused vars check hid a possible dictionary write")]
    fn refused_vars_write_is_still_a_hazard() {
        use super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT;
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "vars(obj).update({'field': 42})\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let file = project.file("app.py");
        let prepared =
            super::current_indexed_prepared(super::python_analyzer(&workspace), &file).unwrap();
        let call = prepared
            .tree()
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap();
        let _scope = super::AnalyzerQueryScope::new(workspace.analyzer());
        let previous = MUTATION_FACTS_TEST_LIMIT.replace(Some(0));
        let write = super::dynamic_call_write_for_field(&workspace, &file, call, &prepared);
        MUTATION_FACTS_TEST_LIMIT.set(previous);
        assert!(write.is_some_and(|name| super::dynamic_member_name_affects(&name, "field")));
    }

    fn fixture_function(
        workspace: &super::WorkspaceAnalyzer,
        file: &super::ProjectFile,
    ) -> super::ProcedureHandle {
        let artifact = workspace
            .materialize_program_semantics(
                file,
                &mut SemanticRequest::new(
                    &mut SemanticBudget::default(),
                    &CancellationToken::default(),
                ),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        artifact
            .procedures()
            .iter()
            .find(|p| p.kind() == ProcedureKind::Function)
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap()
    }

    fn list_model_scope(workspace: &super::WorkspaceAnalyzer) -> super::AnalyzerQueryScope<'_> {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            ActiveSemanticModelSnapshot, SemanticModelActivationRead, SemanticModelOverlayStatus,
            overlay::test_support,
        };
        let overlay =
            test_support::overlay(vec![test_support::class("builtins.list", "python")], vec![]);
        let snapshot =
            ActiveSemanticModelSnapshot::for_test_with_overlay(std::sync::Arc::new(overlay));
        super::AnalyzerQueryScope::with_semantic_model_activation_read(
            workspace.analyzer(),
            SemanticModelActivationRead::for_test(
                Some(snapshot),
                SemanticModelOverlayStatus::Ready,
            ),
        )
    }

    #[test]
    #[hardwon("#20815: a stopped str admission contributed no computed class seed")]
    fn refused_str_computation_preserves_budget() {
        use super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT;
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "def f(x): return str(x)\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let file = project.file("app.py");
        let procedure = fixture_function(&workspace, &file);
        let semantics = procedure.semantics();
        let prepared = prepared_for_procedure(&workspace, &procedure, &file).unwrap();
        let value = semantics
            .values()
            .iter()
            .find(|value| {
                let mapping = semantics.source_mapping(value.source).unwrap();
                super::node_at_span(&prepared, mapping.locator.anchor().span())
                    .is_some_and(|node| node.kind() == "call")
            })
            .expect("lowered str result");
        let _scope = super::AnalyzerQueryScope::new(workspace.analyzer());
        let previous = MUTATION_FACTS_TEST_LIMIT.replace(Some(0));
        let computed = PythonTypeFlowAdapter.computed_class(&workspace, &procedure, value);
        MUTATION_FACTS_TEST_LIMIT.set(previous);
        assert_eq!(computed, ClassSeed::Unknown(UnknownReason::SemanticBudget));
    }

    #[test]
    #[hardwon("#20815: builtin guard refusals must preserve the semantic budget")]
    fn builtin_guard_preserves_mutation_facts_budget_stop() {
        use super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT;

        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "isinstance(value, list)\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(super::python_analyzer(&workspace), &file)
            .expect("fixture syntax");
        let class = prepared
            .tree()
            .root_node()
            .named_child(0)
            .and_then(|statement| statement.named_child(0))
            .and_then(|call| call.child_by_field_name("arguments"))
            .and_then(|arguments| arguments.named_child(1))
            .expect("isinstance class argument");
        let ask = || {
            let _scope = list_model_scope(&workspace);
            PythonTypeFlowAdapter.guard_class_expression(&workspace, &file, &prepared, class)
        };
        let previous = MUTATION_FACTS_TEST_LIMIT.replace(Some(0));
        let stopped = ask();
        MUTATION_FACTS_TEST_LIMIT.set(previous);
        assert_eq!(ask().unwrap().qualified_name(), "builtins.list");
        assert_eq!(stopped, Err(UnknownReason::SemanticBudget));
    }

    #[test]
    #[hardwon("#20815: an interrupted callable proof must prevent exact-result fallback")]
    fn refused_callable_exact_result_stops_before_constructor() {
        use super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT;
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "def f(x): return list(x)\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let file = project.file("app.py");
        let procedure = fixture_function(&workspace, &file);
        let call = procedure
            .semantics()
            .call_sites()
            .first()
            .expect("list call");
        let adapter: &dyn TypeFlowAdapter = &PythonTypeFlowAdapter;
        // The shared plan and field-slot consumers may ask for a constructor
        // only on Ok(None). Err must reach that boundary even for a callee
        // whose constructor would otherwise give an exact class.
        {
            let _scope = list_model_scope(&workspace);
            let previous = MUTATION_FACTS_TEST_LIMIT.replace(Some(0));
            let exact = adapter.exact_call_result_class(&workspace, &procedure, call);
            MUTATION_FACTS_TEST_LIMIT.set(previous);
            assert_eq!(exact, Err(UnknownReason::SemanticBudget));
        }
        let _scope = list_model_scope(&workspace);
        assert_eq!(
            adapter.exact_call_result_class(&workspace, &procedure, call),
            Ok(None)
        );
        assert!(matches!(
            adapter.constructed_class(&workspace, &procedure, call),
            ClassSeed::Class(class) if class.qualified_name() == "builtins.list"
        ));
    }

    #[test]
    #[hardwon("#20815: a refused builtin callable was treated as an absent seed")]
    fn builtin_callable_refused_mutation_facts_preserve_budget() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "value = len(items)\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).unwrap();
        let callee = prepared
            .tree()
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap()
            .child_by_field_name("right")
            .unwrap()
            .child_by_field_name("function")
            .unwrap();
        // Use a separate query so the positive answer cannot be reused after refusal.
        {
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            assert_eq!(
                super::imported_external_callable_binding(python, &file, &prepared, callee),
                Some(Ok(("builtins".to_owned(), "len".to_owned())))
            );
        }
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT.with(|v| v.set(Some(0)));
        let result =
            super::imported_external_function_result_seed(&workspace, &file, &prepared, callee);
        super::super::module_binding_mutation::MUTATION_FACTS_TEST_LIMIT.with(|v| v.set(None));
        assert_eq!(
            result,
            Some(ClassSeed::Unknown(UnknownReason::SemanticBudget))
        );
    }

    #[test]
    fn builtin_member_mutation_current_binding_answer() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "import builtins\ndef f(x): return 1\nbuiltins.len = f\nvalue = len(items)\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).unwrap();
        let callee = prepared
            .tree()
            .root_node()
            .named_child(3)
            .unwrap()
            .named_child(0)
            .unwrap()
            .child_by_field_name("right")
            .unwrap()
            .child_by_field_name("function")
            .unwrap();
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let selected = super::native_imported_symbol(python, &file, &prepared, callee);
        assert!(
            matches!(selected, super::NativeImportedSymbol::Open(_)),
            "{selected:?}"
        );
        assert_eq!(
            super::imported_external_callable_binding(python, &file, &prepared, callee),
            None
        );
    }

    #[test]
    fn a_computed_root_behind_trailing_attributes_is_open_before_lookup() {
        let cases = [
            ("factory().step().config.decorate", true),
            ("(make()).a.b", true),
            ("x[0].a.b", true),
            ("(await fetch()).a.b", true),
            ("(a if b else c).d.e", true),
            ("'text'.join.x", true),
            ("a.b.c", false),
            ("(a).b", false),
            ("((a).b).c", false),
            ("( # note\n a).b", false),
        ];
        let source = cases
            .iter()
            .map(|(text, _)| format!("value = {text}\n"))
            .collect::<String>();
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", format!("from vendored import a\n{source}"))
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        for (index, (text, computed)) in cases.iter().enumerate() {
            let target = prepared
                .tree()
                .root_node()
                .named_child(index + 1)
                .and_then(|statement| statement.named_child(0))
                .and_then(|assignment| assignment.child_by_field_name("right"))
                .expect("the probed expression");
            let symbol = super::native_imported_symbol(python, &file, &prepared, target);
            match (&symbol, computed) {
                (super::NativeImportedSymbol::Open(reason), true) => assert!(
                    reason == "receiver is a computed value"
                        || reason == "not a name or attribute node",
                    "{text}: {symbol:?}"
                ),
                (super::NativeImportedSymbol::Open(reason), false) => assert!(
                    reason.contains("python_provider_open"),
                    "{text} reaches the lookup: {symbol:?}"
                ),
                _ => panic!("{text}: unexpected {symbol:?}"),
            }
        }
    }

    #[test]
    fn native_import_probe_declines_value_expressions() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "from vendored import Client\nvalue = Client().get(1)[0].next(2)\nname = Client\ncomputed = Client().get\nindexed = Client()[0].get\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
        let chain = prepared
            .tree()
            .root_node()
            .named_child(1)
            .and_then(|statement| statement.named_child(0))
            .and_then(|assignment| assignment.child_by_field_name("right"))
            .expect("the call chain");
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        assert!(matches!(
            super::native_imported_symbol(python, &file, &prepared, chain),
            super::NativeImportedSymbol::Open(reason) if reason == "not a name or attribute node"
        ));
        for index in [3, 4] {
            let attribute = prepared
                .tree()
                .root_node()
                .named_child(index)
                .and_then(|statement| statement.named_child(0))
                .and_then(|assignment| assignment.child_by_field_name("right"))
                .expect("an attribute over a computed receiver");
            assert!(matches!(
                super::native_imported_symbol(python, &file, &prepared, attribute),
                super::NativeImportedSymbol::Open(reason) if reason == "receiver is a computed value"
            ));
        }
        let name = prepared
            .tree()
            .root_node()
            .named_child(2)
            .and_then(|statement| statement.named_child(0))
            .and_then(|assignment| assignment.child_by_field_name("right"))
            .expect("the name path");
        let symbol = super::native_imported_symbol(python, &file, &prepared, name);
        assert!(
            matches!(&symbol, super::NativeImportedSymbol::Open(reason) if reason.contains("python_provider_open")),
            "a plain name path reaches the lookup, which is open without a provider: {symbol:?}"
        );
    }

    /// What the module-value guard compares against is the selected binding's own
    /// spelling, in the reference's scope: a function-local `import owned as dep`
    /// shadows a module-level `import other as dep` (#5658).
    #[test]
    fn selected_import_facts_spell_the_reaching_binding() {
        use brokk_bifrost_core::analyzer::resolution_facts::PythonNativeImportForm::{
            From, Module,
        };
        let source = "from io import BytesIO\nimport os\nimport os.path as p\nfrom pkg import sub\n\
                      import other as dep\n\
                      a = BytesIO\nb = os.path.sep\nc = p.sep\nd = sub.x\ne = local\nf = dep.settings\n\
                      def g():\n    import owned as dep\n    return dep.settings\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let root = prepared.tree().root_node();
        let values = |range: std::ops::Range<usize>| {
            range
                .map(|index| {
                    root.named_child(index)
                        .and_then(|statement| statement.named_child(0))
                        .and_then(|assignment| assignment.child_by_field_name("right"))
                        .expect("assigned value")
                })
                .collect::<Vec<_>>()
        };
        let mut references = values(5..11);
        // `return dep.settings` inside `g`.
        let function = root.named_child(11).expect("g");
        let returned = function
            .child_by_field_name("body")
            .and_then(|body| body.named_child(1))
            .and_then(|statement| statement.named_child(0))
            .expect("returned value");
        references.push(returned);
        let facts = references
            .into_iter()
            .map(|reference| {
                let found = super::PythonDefinitionBatchOperation::new(python)
                    .selected_import_facts_at_range(
                        python,
                        &file,
                        prepared.source(),
                        prepared.tree(),
                        reference.start_byte()..reference.end_byte(),
                    )
                    .expect("lookup completes");
                found
                    .into_iter()
                    .map(|fact| (fact.form, fact.unique, fact.spelled.join(".")))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let one = |form, spelled: &str| vec![(form, true, spelled.to_owned())];
        assert_eq!(
            facts,
            vec![
                one(From, "io.BytesIO"),
                one(Module, "os.path.sep"),
                one(Module, "os.path.sep"),
                one(From, "pkg.sub.x"),
                vec![],
                one(Module, "other.settings"),
                one(Module, "owned.settings"),
            ]
        );
    }

    /// A cancelled token stops the probes before any native lookup and they answer
    /// fail closed: the hub reads open, a running lookup reports the stop, and the
    /// module qualifier is not a qualifier.
    #[test]
    fn a_cancelled_token_stops_the_native_import_probes() {
        let source =
            "import os\nclass Local:\n    pass\nname = Local\ndef f():\n    os.chmod('x', 0)\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let local = prepared
            .tree()
            .root_node()
            .named_child(2)
            .and_then(|statement| statement.named_child(0))
            .and_then(|assignment| assignment.child_by_field_name("right"))
            .expect("the class name");
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        // Uncancelled, the name resolves to the workspace class.
        assert!(matches!(
            super::native_imported_symbol_with(python, &file, &prepared, local, None),
            super::NativeImportedSymbol::Workspace(_)
        ));
        // Cancelled, the native lookup stops: the answer is open and the read is
        // execution dependent; uncancelled it is neither.
        let (symbol, reads) = brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
            workspace.analyzer(),
            || super::native_imported_symbol_with(python, &file, &prepared, local, None),
        );
        assert!(matches!(symbol, super::NativeImportedSymbol::Workspace(_)));
        assert_eq!(reads.execution_dependences(), 0);
        let (symbol, reads) = brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
            workspace.analyzer(),
            || {
                super::native_imported_symbol_with(
                    python,
                    &file,
                    &prepared,
                    local,
                    Some(cancelled.clone()),
                )
            },
        );
        assert!(
            matches!(&symbol, super::NativeImportedSymbol::Open(reason) if reason.contains("Cancelled")),
            "{symbol:?}"
        );
        assert!(
            reads.execution_dependences() > 0,
            "a stopped probe must be execution dependent"
        );
        // A lookup already running under the token reports the stop.
        let stopped = super::PythonDefinitionBatchOperation::new(python)
            .with_cancellation(Some(cancelled.clone()))
            .definition_at_range(
                python,
                &file,
                prepared.source(),
                prepared.tree(),
                local.start_byte()..local.end_byte(),
            );
        assert!(
            matches!(
                stopped,
                Err(brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Cancelled)
            ),
            "{stopped:?}"
        );
        // The module qualifier: `os` is a module, unless the token is cancelled.
        let root = {
            let mut pending = vec![prepared.tree().root_node()];
            let mut found = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "identifier"
                    && node.utf8_text(prepared.source().as_bytes()) == Ok("os")
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "attribute")
                {
                    found = Some(node);
                    break;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            found.expect("the os receiver")
        };
        assert!(super::native_reference_selects_module(
            python,
            &file,
            &prepared,
            root,
            &CancellationToken::default()
        ));
        let (selected, reads) = brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
            workspace.analyzer(),
            || super::native_reference_selects_module(python, &file, &prepared, root, &cancelled),
        );
        assert!(!selected);
        assert!(
            reads.execution_dependences() > 0,
            "a stopped qualifier probe must be execution dependent"
        );
    }

    /// A selected-import read under an execution stop fails closed: the read is an error,
    /// the qualifier is not a qualifier, the module value spells nothing, and the stopped
    /// read is execution dependent. Unstopped, the same reads prove their facts with no
    /// dependence.
    #[test]
    fn a_stopped_selected_import_read_fails_closed() {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ResolutionIncompleteReason, SemanticId,
        };
        let source = "import os\nvalue = os.environ\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
        let value = prepared
            .tree()
            .root_node()
            .named_child(1)
            .and_then(|statement| statement.named_child(0))
            .and_then(|assignment| assignment.child_by_field_name("right"))
            .expect("the module value");
        let root = value
            .child_by_field_name("object")
            .expect("the module name");
        let ask = || {
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
                workspace.analyzer(),
                || {
                    (
                        super::PythonDefinitionBatchOperation::new(python)
                            .selected_import_facts_at_range(
                                python,
                                &file,
                                prepared.source(),
                                prepared.tree(),
                                value.start_byte()..value.end_byte(),
                            )
                            .map(|facts| facts.len()),
                        super::native_reference_selects_module(
                            python,
                            &file,
                            &prepared,
                            root,
                            &CancellationToken::default(),
                        ),
                        super::declared_pair_is_spelled(
                            python, &file, &prepared, value, "os", "environ",
                        ),
                    )
                },
            )
        };
        let ((facts, qualifier, spelled), reads) = ask();
        assert_eq!(facts.expect("lookup completes"), 1);
        assert!(qualifier && spelled);
        assert_eq!(reads.execution_dependences(), 0);
        let stop = ResolutionIncompleteReason::ReceiverBudgetExhausted(SemanticId::for_test(
            "python budget",
        ));
        let ((facts, qualifier, spelled), reads) =
            crate::analyzer::python::native_request::definition_lookup::with_selected_binding_stop_for_test(
                stop, ask,
            );
        assert!(facts.is_err(), "{facts:?}");
        assert!(!qualifier, "a stopped read is not a qualifier");
        assert!(
            !spelled,
            "a stopped read spells nothing, so the module value has no seed"
        );
        assert!(
            reads.execution_dependences() > 0,
            "a stopped read must be execution dependent"
        );
    }

    /// An identity read under an execution stop is partial work: the helper answers open
    /// and execution dependent, and the probes that read identities (the decorator
    /// hazard, the exact factory result) keep their conservative answer. Unstopped, the
    /// same callable-family boundary is the modeled external symbol.
    #[test]
    fn a_stopped_callable_family_read_is_open_and_execution_dependent() {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ResolutionIncompleteReason, SemanticId,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            ActivationSelector, ArtifactProducerLimits, ArtifactProductionRequest,
            CatalogCoordinate, CatalogOptions, Compatibility, CompilerOptions,
            ExternalArtifactKind, NameSelector, Provenance, Safety,
            SemanticModelActivationEvidence, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome, SemanticPackCatalog,
            SessionPackSource, SessionPackSourceKind, VersionConstraint,
            acquire_active_semantic_models, compile_pack, read_exact_source_set,
        };
        const BUILTINS: &str = r#"{
          "schema_version": 2, "pack_id": "fixture.stopped-builtins", "version": "2026.9.2",
          "producer": { "name": "bifrost-fixture", "version": "1.0.0" },
          "language": "python", "ecosystem": "python",
          "compatibility": { "bifrost": ">=0.8.0, <1.0.0",
            "toolchains": [{ "name": "cpython", "requirement": ">=3.10.0, <3.15.0" }] },
          "provenance": { "source": "checked-in test source", "revision": "fixture-v1" },
          "license": "Apache-2.0", "completeness": "complete",
          "safety": { "generated_code_only": false, "review_required": false },
          "shards": [{ "id": "python.builtins",
            "activation": [{ "toolchain": { "name": "cpython", "version": ">=3.10.0, <3.15.0" }, "targets": [] }],
            "payload": { "kind": "declaration_facts",
              "types": [{ "id": "type.builtins-object", "name": "builtins.object",
                "type_kind": "class", "visibility": "public", "type_parameters": [],
                "hierarchy": [], "aliases": [], "extension_surfaces": [],
                "locator": { "kind": "artifact", "path": "builtins.pyi", "symbol": "builtins.object" } }],
              "members": [], "relations": [] } }]
        }"#;
        let stubs = [(
            "dataclasses.pyi",
            "def dataclass(cls: object = ..., *, frozen: bool = ...) -> object: ...\n",
        )];
        let mut stub_root = InlineTestProject::with_language(Language::Python);
        for (path, text) in stubs {
            stub_root = stub_root.file(path, text);
        }
        let stub_root = stub_root.build();
        let paths = stubs
            .iter()
            .map(|(path, _)| std::path::PathBuf::from(path))
            .collect::<Vec<_>>();
        let artifact = read_exact_source_set(
            stub_root.root(),
            &paths,
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .expect("read the stub source set");
        let toolchain = NameSelector {
            name: "cpython".to_owned(),
            version: Some(">=3.10.0, <3.15.0".to_owned()),
        };
        let production = crate::PythonArtifactPackProducer.produce_loaded_source_set(
            &ArtifactProductionRequest {
                path: stub_root.root().to_owned(),
                artifact_kind: ExternalArtifactKind::PythonStub,
                pack_id: "fixture.stopped-callable-family".to_owned(),
                pack_version: "1.0.0".to_owned(),
                ecosystem: "python".to_owned(),
                compatibility: Compatibility {
                    bifrost: None,
                    toolchains: vec![VersionConstraint {
                        name: "cpython".to_owned(),
                        requirement: ">=3.10.0, <3.15.0".to_owned(),
                    }],
                },
                activation: vec![ActivationSelector {
                    production_input_digest: None,
                    package: None,
                    module: None,
                    toolchain: Some(toolchain),
                    targets: Vec::new(),
                    configurations: Vec::new(),
                    artifact_sha256: None,
                }],
                provenance: Provenance {
                    rust_artifact_approximation: None,
                    source: "checked-in test source".to_owned(),
                    revision: Some("stopped-callable-family".to_owned()),
                },
                license: "Apache-2.0".to_owned(),
                safety: Safety {
                    generated_code_only: false,
                    review_required: false,
                },
            },
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
        );
        assert!(
            production.diagnostics.is_empty(),
            "{:?}",
            production.diagnostics
        );
        let compiled = compile_pack(
            &production.pack.expect("the producer returns a pack"),
            &CompilerOptions::default(),
        )
        .unwrap_or_else(|diagnostics| panic!("the stub pack compiles: {diagnostics:#?}"));
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
            .expect("ephemeral catalog");
        let builtins = brokk_bifrost_analysis::analyzer::semantic_model::compile_source(
            brokk_bifrost_analysis::analyzer::semantic_model::SourceFormat::Json,
            BUILTINS.as_bytes(),
            &CompilerOptions::default(),
        )
        .unwrap_or_else(|diagnostics| panic!("builtins pack compiles: {diagnostics:#?}"));
        catalog
            .register_session_pack(
                &builtins,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:stopped-builtins".to_owned(),
                },
            )
            .expect("register the builtins pack");
        catalog
            .register_session_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:stopped-callable-family".to_owned(),
                },
            )
            .expect("register the stub pack");

        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "from dataclasses import dataclass\n@dataclass\nclass Box:\n    pass\n",
            )
            .build();
        let workspace =
            project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
        crate::prepare_python_workspace_for_test(&workspace);
        {
            let token = CancellationToken::default();
            let languages = workspace
                .analyzer()
                .languages()
                .into_iter()
                .collect::<Vec<_>>();
            workspace
                .ensure_semantic_ir_for_languages(&languages, &token, &token)
                .expect("semantic IR");
        }
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation:
                brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION"))
                .expect("package version parses"),
            evidence: vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "python".to_owned(),
                ecosystem: "python".to_owned(),
                package: None,
                module: None,
                toolchain: Some(CatalogCoordinate {
                    name: "cpython".to_owned(),
                    version: Some(semver::Version::parse("3.12.0").expect("version parses")),
                }),
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let outcome = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &CancellationToken::default(),
        );
        assert!(
            matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
            "the stub pack activates: {outcome:#?}"
        );
        crate::prepare_python_workspace_for_test(&workspace);
        let python = super::python_analyzer(&workspace);
        let file = project.file("app.py");
        let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
        let mut pending = vec![prepared.tree().root_node()];
        let mut decorator = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "decorator" {
                decorator = node.named_child(0);
                break;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }

        let decorator = decorator.expect("the dataclass decorator");
        // A fresh query scope per ask: one ask's request memo must not answer the next.
        let ask = || {
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_semantic_model_input(
                    python,
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(
                        workspace.analyzer(),
                    ),
                );
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
                workspace.analyzer(),
                || super::native_external_symbol(python, &file, &prepared, decorator),
            )
        };
        let (symbol, reads) = ask();
        assert_eq!(
            symbol,
            Some(("dataclasses".to_owned(), "dataclass".to_owned()))
        );
        assert_eq!(reads.execution_dependences(), 0);
        let stop = ResolutionIncompleteReason::ReceiverBudgetExhausted(SemanticId::for_test(
            "python budget",
        ));
        let (symbol, reads) =
            crate::analyzer::python::native_request::definition_lookup::with_selected_binding_stop_for_test(
                stop, ask,
            );
        assert_eq!(symbol, None, "an identity read under a stop is open");
        assert!(
            reads.execution_dependences() > 0,
            "a stopped read must be execution dependent"
        );
    }

    use crate::analyzer::python::type_flow::PythonAnalyzer;

    use crate::analyzer::python::type_flow::PythonTypeFlowAdapter;

    use crate::analyzer::python::type_flow::prepared_for_procedure;

    use crate::analyzer::python::type_flow::workspace_class_uses_ordinary_metaclass;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassIdentity;

    use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassSeed;

    use brokk_bifrost_semantic::analyzer::semantic::type_flow::DynamicFieldNameSet;

    use brokk_bifrost_semantic::analyzer::semantic::type_flow::DynamicFieldWrite;

    use brokk_bifrost_semantic::analyzer::semantic::ir::ProcedureKind;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticBudget;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticRequest;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::TypeFlowAdapter;

    use brokk_bifrost_semantic::analyzer::semantic::type_flow::UnknownReason;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_core::analyzer::model::Language;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17685: receiver probes repeatedly walked a whole function for non-imports"
    )]
    fn receiver_import_inventory_is_shared_for_many_names() {
        let source = format!(
            "import os\ndef f(obj):\n    import urllib.request as req\n{}",
            "    obj.method()\n".repeat(128)
        );
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let prepared = super::current_indexed_prepared(
            super::python_analyzer(&workspace),
            &project.file("app.py"),
        )
        .unwrap();
        let memo = super::test_domain_memo::<super::PythonReceiverImportNamesMemo>();
        let active = CancellationToken::default();
        assert_eq!(memo.contains(&prepared, "os", &active, 1), Some(false));
        assert_eq!(memo.contains(&prepared, "os", &active, 1), Some(false));
        assert_eq!(
            memo.collections.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        let cancelled = CancellationToken::cancel_after_checks_for_test(4);
        assert_eq!(memo.contains(&prepared, "os", &cancelled, 200_000), None);
        assert!(cancelled.cancel_after_checks_tripped_for_test());
        for _ in 0..128 {
            assert_eq!(
                memo.contains(&prepared, "obj", &active, 200_000),
                Some(false)
            );
            assert_eq!(memo.contains(&prepared, "os", &active, 200_000), Some(true));
            assert_eq!(
                memo.contains(&prepared, "req", &active, 200_000),
                Some(true)
            );
        }
        assert_eq!(
            memo.collections.load(std::sync::atomic::Ordering::Relaxed),
            3
        );
        let large_import = format!(
            "import {}\n",
            (0..600)
                .map(|i| format!("m{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let large = InlineTestProject::with_language(Language::Python)
            .file("app.py", large_import)
            .build();
        let large_workspace = large.workspace_analyzer(AnalyzerConfig::default());
        let large_prepared = super::current_indexed_prepared(
            super::python_analyzer(&large_workspace),
            &large.file("app.py"),
        )
        .unwrap();
        assert_eq!(
            memo.contains(&large_prepared, "m0", &active, 200_000),
            Some(false)
        );
        assert_eq!(
            memo.contains(&large_prepared, "m0", &active, 200_000),
            Some(false)
        );
        assert_eq!(
            memo.collections.load(std::sync::atomic::Ordering::Relaxed),
            4
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17685: module qualifiers triggered whole-procedure receiver solves"
    )]
    fn module_qualifier_requires_an_unshadowed_import() {
        for (source, expected) in [
            ("import os\ndef f():\n    os.chmod('x', 0)\n", true),
            ("import os as o\ndef f():\n    o.chmod('x', 0)\n", true),
            (
                "import os\ndef f():\n    os.chmod = replacement\n    os.chmod('x', 0)\n",
                true,
            ),
            (
                "import os\nos.chmod = replacement\ndef f():\n    os.chmod('x', 0)\n",
                true,
            ),
            (
                "import os\ndef f():\n    setattr(os, 'chmod', replacement)\n    os.chmod('x', 0)\n",
                true,
            ),
            (
                "def f():\n    import os\n    os.chmod = replacement\n    os.chmod('x', 0)\n",
                true,
            ),
            (
                "import urllib.request as req\ndef f():\n    req.chmod('x', 0)\n",
                true,
            ),
            ("def f():\n    import os\n    os.chmod('x', 0)\n", true),
            ("import os\ndef f(os):\n    os.chmod('x', 0)\n", false),
            (
                "import os\ndef f():\n    os = make()\n    os.chmod('x', 0)\n",
                false,
            ),
            (
                "import os\ndef f():\n    os.chmod('x', 0)\n    os = make()\n",
                false,
            ),
            (
                "import os\ndef f():\n    global os\n    os = make()\n    os.chmod('x', 0)\n",
                false,
            ),
            (
                "import os\nos = make()\ndef f():\n    os.chmod('x', 0)\n",
                false,
            ),
            (
                "def outer():\n    os = make()\n    def f():\n        nonlocal os\n        os.chmod('x', 0)\n",
                false,
            ),
            (
                "def f():\n    if flag:\n        import os\n    os.chmod('x', 0)\n",
                false,
            ),
            (
                "if flag:\n    import os\nelse:\n    os = make()\ndef f():\n    os.chmod('x', 0)\n",
                false,
            ),
            (
                "from pkg import obj\ndef f():\n    obj.chmod('x', 0)\n",
                false,
            ),
            // The binding the lookup selects for this reference decides, not any import of
            // the name elsewhere in the file.
            (
                "def other():\n    import os\ndef f():\n    from vendor import os\n    os.chmod('x', 0)\n",
                false,
            ),
            (
                "def other():\n    import os\nfrom vendor import os\ndef f():\n    os.chmod('x', 0)\n",
                false,
            ),
            (
                "import os\ndef other():\n    import os\ndef f():\n    os.chmod('x', 0)\n",
                true,
            ),
            ("import os\ndef f():\n    os.obj.chmod('x', 0)\n", false),
            (
                "import os.path\ndef f():\n    os.path.chmod('x', 0)\n",
                false,
            ),
            ("import helper\ndef f():\n    helper.chmod('x', 0)\n", false),
            // An exact external call through a value is not a module, even when another
            // function imports a module of the same name.
            (
                "from ctypes import CDLL\nlib = CDLL('libc.so.6')\ndef f():\n    lib.chmod('x', 0)\ndef other():\n    import lib\n",
                false,
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Python)
                .file("app.py", source)
                .file("helper.py", "def chmod(*args): pass\n")
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let file = project.file("app.py");
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("materialization")
                .available_value()
                .cloned()
                .expect("artifact");
            let procedure = artifact
                .procedures()
                .iter()
                .find_map(|procedure| artifact.procedure_handle(procedure.id()))
                .expect("procedure");
            let prepared = prepared_for_procedure(&workspace, &procedure, &file).unwrap();
            let mut stack = vec![prepared.tree().root_node()];
            let call = loop {
                let node = stack.pop().expect("fixture contains chmod call");
                if node.kind() == "call"
                    && node
                        .child_by_field_name("function")
                        .and_then(|callee| callee.child_by_field_name("attribute"))
                        .is_some_and(|attribute| &source[attribute.byte_range()] == "chmod")
                {
                    break node;
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            };
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: call.start_byte(),
                end_byte: call.end_byte(),
                start_line: call.start_position().row,
                end_line: call.end_position().row,
            };
            assert_eq!(
                PythonTypeFlowAdapter.call_receiver_is_module_qualifier(
                    &workspace,
                    &procedure,
                    &file,
                    range,
                    &cancellation
                ),
                expected,
                "{source}"
            );
            if source == "import os\ndef f():\n    os.chmod('x', 0)\n" {
                // The legacy predicate refused a qualifier when its bounded mutation facts
                // ran out (`MUTATION_FACTS_TEST_LIMIT`). The native lookup's equivalent is a
                // stop (a budget or cancellation): the selected-import read fails closed, so
                // the stopped receiver is not a qualifier, and the read is execution
                // dependent.
                use brokk_bifrost_analysis::analyzer::resolution::{
                    ResolutionIncompleteReason, SemanticId,
                };
                let ask = || {
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
                        workspace.analyzer(),
                        || {
                            PythonTypeFlowAdapter.call_receiver_is_module_qualifier(
                                &workspace,
                                &procedure,
                                &file,
                                range,
                                &cancellation,
                            )
                        },
                    )
                };
                let (answer, reads) = ask();
                assert!(answer);
                assert_eq!(reads.execution_dependences(), 0);
                let stop = ResolutionIncompleteReason::ReceiverBudgetExhausted(
                    SemanticId::for_test("python budget"),
                );
                let (answer, reads) =
                    crate::analyzer::python::native_request::definition_lookup::with_selected_binding_stop_for_test(
                        stop, ask,
                    );
                assert!(
                    !answer,
                    "a stopped native read proves nothing, so it is not a qualifier"
                );
                assert!(
                    reads.execution_dependences() > 0,
                    "a stopped native lookup must leave the qualifier execution dependent"
                );
            }
        }
    }

    #[test]
    fn descriptor_setter_dynamic_write_retains_its_receiver() {
        let source = "from __future__ import annotations\nclass Observable:\n    def __set__(self, instance: HasEmitters, value):\n        setattr(instance, self.private_name, value)\nclass HasEmitters:\n    pass\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let file = project.file("app.py");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Python semantic materialization succeeds")
            .available_value()
            .cloned()
            .expect("Python semantic artifact is available");
        let procedure = artifact
            .procedures()
            .iter()
            .filter_map(|procedure| artifact.procedure_handle(procedure.id()))
            .find(|procedure| {
                procedure
                    .semantics()
                    .locator()
                    .anchor()
                    .span()
                    .start()
                    .line()
                    == 2
            })
            .expect("fixture has the descriptor setter procedure");
        let writes = PythonTypeFlowAdapter.dynamic_field_writes(&workspace, &procedure);
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert!(
            matches!(
                writes.as_slice(),
                [DynamicFieldWrite::Scoped {
                    names: DynamicFieldNameSet::Any,
                    receiver: Some(_),
                    ..
                }]
            ),
            "the dynamic write keeps its unknown name and explicit instance receiver: {writes:?}"
        );
        let DynamicFieldWrite::Scoped { span, .. } = &writes[0] else {
            unreachable!();
        };
        let bound =
            PythonTypeFlowAdapter.dynamic_write_receiver_bound(&workspace, &procedure, *span);
        assert_eq!(
            bound.as_ref().map(ClassIdentity::qualified_name),
            Some("app.HasEmitters"),
            "the postponed annotation resolves to its forward-declared workspace class"
        );
    }

    #[test]
    #[hardwon(
        "#12618: a grouped or unpacked rebinding of self.NAME left setattr(other, self.NAME) with a stale exact name"
    )]
    fn rebound_receiver_field_has_no_exact_dynamic_name() {
        for (rebinding, exact) in [
            ("pass", true),
            ("(self).other = name", true),
            ("self.field = name", false),
            ("(self).field = name", false),
            ("for (self).field in name:\n            pass", false),
            ("with name as (self.field):\n            pass", false),
            ("(self.field) = name", false),
            ("self.field, other = name, name", false),
            ("del self.field", false),
            ("del (self.field)", false),
            ("del other, (self.field)", false),
        ] {
            let project = InlineTestProject::with_language(Language::Python)
                .file(
                    "app.py",
                    format!(
                        "class C:\n    def go(self, name, other):\n        self.field = \"a\"\n        {rebinding}\n        setattr(other, self.field, 1)\n"
                    ),
                )
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let file = project.file("app.py");
            let python = super::python_analyzer(&workspace);
            let prepared = super::current_indexed_prepared(python, &file).unwrap();
            let start = prepared.source().rfind("self.field").unwrap();
            let field = prepared
                .tree()
                .root_node()
                .named_descendant_for_byte_range(start, start + "self.field".len())
                .unwrap();
            let names = super::dynamic_field_name_set(&workspace, &file, field, &prepared);
            let expected = if exact {
                DynamicFieldNameSet::Exact(vec!["a".into()])
            } else {
                DynamicFieldNameSet::Any
            };
            assert_eq!(names, expected, "{rebinding}");
        }
    }

    #[test]
    fn type_only_generic_bound_reaches_consumer_as_incomplete() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("agent.py", "class Agent:\n    pass\n")
            .file(
                "box.py",
                "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from agent import Agent\nclass Box[A: Agent]:\n    def put(self, value: A):\n        pass\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("box.py");
        let python = super::python_analyzer(&workspace);
        let prepared = super::current_indexed_prepared(python, &file).unwrap();
        let root = prepared.tree().root_node();
        let mut cursor = root.walk();
        let class = root
            .named_children(&mut cursor)
            .find(|node| node.kind() == "class_definition")
            .unwrap();
        let body = class.child_by_field_name("body").unwrap();
        let mut cursor = body.walk();
        let method = body
            .named_children(&mut cursor)
            .find(|node| node.kind() == "function_definition")
            .unwrap();
        let annotation =
            super::python_parameter_type_node(method, "value", prepared.source()).unwrap();
        let seed = PythonTypeFlowAdapter
            .annotation_class_seed(&workspace, &file, &prepared, method, annotation);
        assert!(matches!(
            seed,
            ClassSeed::Unknown(UnknownReason::UncertainFlow)
        ));
        assert!(matches!(
            super::python_class_seed_bounds(seed),
            Err(UnknownReason::UncertainFlow)
        ));
    }

    #[test]
    fn generic_iteration_receiver_resolves_type_checking_import_bound() {
        let agent = "class Agent:\n    pass\n";
        let agentset = "from __future__ import annotations\nfrom collections.abc import Iterator\nfrom typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n    from mesa.agent import Agent\n\nclass AgentSet[A: Agent]:\n    def __iter__(self) -> Iterator[A]:\n        return iter(())\n\n    def set(self, name, value):\n        for agent in self:\n            setattr(agent, name, value)\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("mesa/__init__.py", "")
            .file("mesa/agent.py", agent)
            .file("mesa/agentset.py", agentset)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("mesa/agentset.py");
        let python = crate::analyzer::python::type_flow::python_analyzer(&workspace);
        let prepared =
            crate::analyzer::python::type_flow::current_indexed_prepared(python, &file).unwrap();
        let root = prepared.tree().root_node();
        let mut root_cursor = root.walk();
        let class = root
            .named_children(&mut root_cursor)
            .find(|node| {
                node.kind() == "class_definition"
                    && node
                        .child_by_field_name("name")
                        .and_then(|name| name.utf8_text(prepared.source().as_bytes()).ok())
                        == Some("AgentSet")
            })
            .unwrap();
        let type_parameter = class
            .child_by_field_name("type_parameters")
            .and_then(|parameters| parameters.named_child(0))
            .unwrap();
        let (_, bound) = crate::analyzer::python::type_flow::python_type_parameter_declaration(
            type_parameter,
            prepared.source(),
        )
        .unwrap();
        let bound = bound.unwrap();
        let candidate = crate::analyzer::python::type_flow::python_workspace_class_candidate(
            &workspace, &file, &prepared, bound,
        );
        // #20907 tracks restoring the original Some("mesa.agent.Agent")
        // assertion when native TYPE_CHECKING visibility is available.
        assert!(candidate.is_none());
        let iterator = class
            .child_by_field_name("body")
            .and_then(|body| {
                let mut cursor = body.walk();
                body.named_children(&mut cursor).find(|node| {
                    node.kind() == "function_definition"
                        && node
                            .child_by_field_name("name")
                            .and_then(|name| name.utf8_text(prepared.source().as_bytes()).ok())
                            == Some("__iter__")
                })
            })
            .unwrap();
        let return_type = iterator.child_by_field_name("return_type").unwrap();
        let (_, element_type) =
            crate::analyzer::python::type_flow::python_first_generic_type_argument(return_type)
                .unwrap();
        let seed = super::python_type_variable_bound_seed(
            &workspace,
            &file,
            &prepared,
            class,
            element_type,
        )
        .expect("generic type parameter has a bound");
        assert!(matches!(
            seed,
            ClassSeed::Unknown(UnknownReason::UncertainFlow)
        ));
        assert!(matches!(
            super::python_class_seed_bounds(seed),
            Err(UnknownReason::UncertainFlow)
        ));
    }

    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "#3531: Memoized builtin-shadow answers must follow exact prepared-source identity, module versus function scope, and local shadowing"
    )]
    fn builtin_shadow_memo_keeps_source_and_reference_identity() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("open.py", "pass         \nclass C(list):\n    pass\n")
            .file("shadowed.py", "list = object\nclass C(list):\n    pass\n")
            .file("scopes.py", "class Open(list):\n    pass\ndef f(list):\n    class Closed(list):\n        pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let python = crate::analyzer::python::type_flow::python_analyzer(&workspace);
        let memo = super::test_domain_memo::<
            crate::analyzer::python::type_flow::PythonBuiltinShadowRequestMemo,
        >();
        for _ in 0..3 {
            for (file, expected) in [("open.py", true), ("shadowed.py", false)] {
                let prepared = crate::analyzer::python::type_flow::current_indexed_prepared(
                    python,
                    &project.file(file),
                )
                .unwrap();
                let class = prepared.tree().root_node().named_child(1).unwrap();
                let base = class
                    .child_by_field_name("superclasses")
                    .unwrap()
                    .named_child(0)
                    .unwrap();
                let session =
                    brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
                assert_eq!(memo.unshadowed(base, &prepared, &session), Some(expected));
                assert_eq!(
                    crate::analyzer::python::type_flow::builtin_base_is_unshadowed(
                        base,
                        prepared.source()
                    ),
                    Some(expected)
                );
            }
            let prepared = crate::analyzer::python::type_flow::current_indexed_prepared(
                python,
                &project.file("scopes.py"),
            )
            .unwrap();
            let module = prepared.tree().root_node();
            let open = module.named_child(0).unwrap();
            let closed = module
                .named_child(1)
                .unwrap()
                .child_by_field_name("body")
                .unwrap()
                .named_child(0)
                .unwrap();
            for (class, expected) in [(open, true), (closed, false)] {
                let base = class
                    .child_by_field_name("superclasses")
                    .unwrap()
                    .named_child(0)
                    .unwrap();
                let session =
                    brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
                assert_eq!(memo.unshadowed(base, &prepared, &session), Some(expected));
                assert_eq!(
                    crate::analyzer::python::type_flow::builtin_base_is_unshadowed(
                        base,
                        prepared.source()
                    ),
                    Some(expected)
                );
            }
        }
        assert_eq!(memo.walks.load(std::sync::atomic::Ordering::Relaxed), 4);
    }

    #[test]
    #[hardwon(
        "#3531: An exhausted or cancelled syntax walk must not poison the later funded memo answer"
    )]
    fn builtin_shadow_memo_retries_exhaustion_and_respects_cancellation() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class C(list):\n    pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let prepared = crate::analyzer::python::type_flow::current_indexed_prepared(
            crate::analyzer::python::type_flow::python_analyzer(&workspace),
            &project.file("app.py"),
        )
        .unwrap();
        let base = prepared
            .tree()
            .root_node()
            .named_child(0)
            .unwrap()
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        let memo = super::test_domain_memo::<
            crate::analyzer::python::type_flow::PythonBuiltinShadowRequestMemo,
        >();
        // Scope work never refuses (#13216); a total-work allowance is the stop.
        let tiny =
            brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;
        assert_eq!(
            memo.unshadowed(
                base,
                &prepared,
                &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded_with_total_work(tiny, 1, None)
            ),
            None
        );
        let funded = || {
            brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET, None)
        };
        assert_eq!(memo.unshadowed(base, &prepared, &funded()), Some(true));
        assert_eq!(memo.unshadowed(base, &prepared, &funded()), Some(true));
        assert_eq!(memo.walks.load(std::sync::atomic::Ordering::Relaxed), 2);
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let stopped = brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(
            brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
            Some(&cancellation),
        );
        assert_eq!(memo.unshadowed(base, &prepared, &stopped), None);
        let fresh = super::test_domain_memo::<
            crate::analyzer::python::type_flow::PythonBuiltinShadowRequestMemo,
        >();
        assert_eq!(
            fresh.unshadowed(
                base,
                &prepared,
                &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded_with_total_work(tiny, 1, None)
            ),
            None
        );
    }

    #[test]
    #[hardwon(
        "#3531: A memo is reused within one analyzer query, discarded on cancellation, and recreated for the next query scope"
    )]
    fn builtin_shadow_answers_are_reused_only_inside_the_active_query() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class C(list):\n    pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let python = crate::analyzer::python::type_flow::python_analyzer(&workspace);
        let prepared = crate::analyzer::python::type_flow::current_indexed_prepared(
            python,
            &project.file("app.py"),
        )
        .unwrap();
        let base = prepared
            .tree()
            .root_node()
            .named_child(0)
            .unwrap()
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        let cancellation = CancellationToken::default();
        let scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::with_cancellation(
                workspace.analyzer(),
                &cancellation,
            );
        let memo = python
            .active_query_request_memo::<crate::analyzer::python::type_flow::PythonBuiltinShadowRequestMemo>()
            .unwrap();
        for _ in 0..8 {
            assert_eq!(
                crate::analyzer::python::type_flow::indexed_builtin_is_unshadowed(
                    python, base, &prepared
                ),
                Some(true)
            );
        }
        assert_eq!(memo.walks.load(std::sync::atomic::Ordering::Relaxed), 1);
        cancellation.cancel();
        assert_eq!(
            crate::analyzer::python::type_flow::indexed_builtin_is_unshadowed(
                python, base, &prepared
            ),
            None
        );
        drop(scope);
        let fresh_cancellation = CancellationToken::default();
        let _fresh_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::with_cancellation(
                workspace.analyzer(),
                &fresh_cancellation,
            );
        let fresh = python
            .active_query_request_memo::<crate::analyzer::python::type_flow::PythonBuiltinShadowRequestMemo>()
            .unwrap();
        assert!(!std::sync::Arc::ptr_eq(&memo, &fresh));
        assert_eq!(
            crate::analyzer::python::type_flow::indexed_builtin_is_unshadowed(
                python, base, &prepared
            ),
            Some(true)
        );
        assert_eq!(fresh.walks.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn class_lookup_reuses_answer_and_dependency_reads_within_request() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("models.py", "class Widget:\n    pass\n")
            .file("app.py", "import models\nresult = models.Widget()\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let file = project.file("app.py");
        let python = crate::analyzer::python::type_flow::python_analyzer(&workspace);
        let prepared =
            crate::analyzer::python::type_flow::current_indexed_prepared(python, &file).unwrap();
        let assignment = prepared
            .tree()
            .root_node()
            .named_child(1)
            .unwrap()
            .named_child(0)
            .unwrap();
        let callee = assignment
            .child_by_field_name("right")
            .unwrap()
            .child_by_field_name("function")
            .unwrap();
        let span = crate::analyzer::python::type_flow::span_for_node(callee);
        let cancellation = CancellationToken::default();
        let _scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::with_cancellation(
                workspace.analyzer(),
                &cancellation,
            );
        let memo = python
            .active_query_request_memo::<crate::analyzer::python::type_flow::PythonClassLookupRequestMemo>()
            .unwrap();
        let resolve = || {
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
                workspace.analyzer(),
                || {
                    crate::analyzer::python::type_flow::resolve_class_at_span(
                        &workspace,
                        file.clone(),
                        span,
                        &prepared,
                    )
                },
            )
        };
        let (cold, cold_reads) = resolve();
        assert!(
            matches!(&cold, ClassSeed::Class(class) if class.qualified_name() == "models.Widget")
        );
        assert!(
            !cold_reads.is_empty(),
            "resolved declaration must retain dependencies"
        );
        for _ in 0..8 {
            let (warm, warm_reads) = resolve();
            assert_eq!(warm, cold);
            assert_eq!(warm_reads.keys(), cold_reads.keys());
            assert_eq!(
                warm_reads.unattributed_reads(),
                cold_reads.unattributed_reads()
            );
        }
        assert_eq!(memo.lookups.load(std::sync::atomic::Ordering::Relaxed), 1);
        cancellation.cancel();
        assert_eq!(
            crate::analyzer::python::type_flow::resolve_class_at_span(
                &workspace,
                file.clone(),
                span,
                &prepared
            ),
            ClassSeed::Unknown(UnknownReason::SemanticBudget)
        );
        drop(_scope);
        let fresh = crate::analyzer::python::type_flow::resolve_class_at_span(
            &workspace, file, span, &prepared,
        );
        assert_eq!(fresh, cold, "a fresh uncached query is the answer oracle");
    }

    #[test]
    fn module_binding_reuse_preserves_budget_failure_and_exact_source_identity() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Target:\n    pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("app.py");
        let prepared = crate::analyzer::python::type_flow::current_indexed_prepared(
            crate::analyzer::python::type_flow::python_analyzer(&workspace),
            &file,
        )
        .expect("indexed class snapshot");
        let memo = super::test_domain_memo::<
            crate::analyzer::python::type_flow::PythonModuleBindingRequestMemo,
        >();
        let session = |steps| {
            brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded_with_total_work(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                steps,
                None,
            )
        };
        assert_eq!(memo.binding(&prepared, "Target", &session(1)), None);
        let class = Some(Some(
            brokk_bifrost_python::bindings::PythonDirectScopeBindingKind::ClassDeclaration,
        ));
        assert_eq!(memo.binding(&prepared, "Target", &session(200_000)), class);
        assert_eq!(
            memo.binding(&prepared, "Target", &session(1)),
            class,
            "a successful prior lookup must avoid repeating its syntax walk"
        );
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let cancelled = brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::bounded(
            brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
            Some(&cancellation),
        );
        assert_eq!(memo.binding(&prepared, "Target", &cancelled), None);
        assert_eq!(
            memo.binding(&prepared, "absent", &session(200_000)),
            Some(None)
        );
        assert_eq!(memo.binding(&prepared, "absent", &session(1)), Some(None));

        std::fs::write(file.abs_path(), "def Target():\n    pass\n").expect("replace fixture");
        let changed_workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let changed = crate::analyzer::python::type_flow::current_indexed_prepared(
            crate::analyzer::python::type_flow::python_analyzer(&changed_workspace),
            &file,
        )
        .expect("indexed changed snapshot");
        assert_eq!(memo.binding(&changed, "Target", &session(1)), None);
        assert_eq!(
            memo.binding(&changed, "Target", &session(200_000)),
            Some(Some(
                brokk_bifrost_python::bindings::PythonDirectScopeBindingKind::FunctionDeclaration
            ))
        );
        assert_eq!(memo.binding(&prepared, "Target", &session(1)), class);
    }

    #[test]
    fn prepared_syntax_validator_accepts_exact_content_and_rejects_changed_content() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "def target():\n    return 1\n")
            .build();
        let file = project.file("app.py");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Python semantic materialization succeeds")
            .available_value()
            .cloned()
            .expect("Python semantic artifact is available");
        let procedure = artifact
            .procedures()
            .first()
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture has one procedure");

        let prepared = prepared_for_procedure(&workspace, &procedure, &file)
            .expect("unchanged syntax validates");
        let expected = brokk_bifrost_analysis::analyzer::semantic::ContentIdentity::hash_bytes(
            prepared.source().as_bytes(),
        );
        for _ in 0..100 {
            assert_eq!(&prepared.source_sha256(), expected.as_bytes());
            assert!(prepared_for_procedure(&workspace, &procedure, &file).is_ok());
        }

        std::fs::write(file.abs_path(), "def target():\n    return 2\n")
            .expect("change fixture content");
        let changed_workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let changed = crate::analyzer::python::type_flow::current_indexed_prepared(
            crate::analyzer::python::type_flow::python_analyzer(&changed_workspace),
            &file,
        )
        .expect("changed snapshot is indexed");
        assert_ne!(prepared.source_sha256(), changed.source_sha256());
        assert_eq!(
            &changed.source_sha256(),
            brokk_bifrost_analysis::analyzer::semantic::ContentIdentity::hash_bytes(
                changed.source().as_bytes()
            )
            .as_bytes(),
        );
        assert_eq!(
            prepared_for_procedure(&changed_workspace, &procedure, &file)
                .expect_err("changed content cannot validate an old artifact"),
            UnknownReason::UncertainFlow
        );
    }

    #[test]
    fn receiver_stability_accounts_for_comprehension_binding_scope() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Holder:\n    def stable(this):\n        data = [this for this in ()]\n        return this\n    def rebound(this):\n        data = [(this := x) for x in (1,)]\n        return this\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.py"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("method semantics materialize")
            .available_value()
            .cloned()
            .expect("method semantics are available");
        for (name, expected) in [("stable", true), ("rebound", false)] {
            let procedure = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .expect("fixture declares the method");
            assert_eq!(
                PythonTypeFlowAdapter.receiver_binding_is_stable(&workspace, &procedure),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn native_member_closure_does_not_close_a_workspace_subclass() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Text(str):\n    pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
            .expect("workspace has the Python analyzer");
        let text = python
            .top_level_declarations(&project.file("app.py"))
            .into_iter()
            .find(|unit| unit.is_class())
            .expect("Text is declared");
        assert!(
            !PythonTypeFlowAdapter
                .member_surface_is_closed(&workspace, &ClassIdentity::Workspace(text))
        );
        assert!(PythonTypeFlowAdapter.member_surface_is_closed(
            &workspace,
            &ClassIdentity::External {
                qualified_name: "builtins.str".into(),
                symbol_id: "type.builtins-str".into(),
            }
        ));
    }

    #[test]
    fn shared_instance_guard_requires_identity_for_workspace_decorators() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "class Plain:\n    pass\n\nclass Actual:\n    pass\n\ndef replace(cls):\n    return Actual\n\n@replace\nclass Replaced:\n    def foo(self):\n        pass\n",
            )
            .build();
        let file = project.file("app.py");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
            .expect("workspace has the Python analyzer");
        let class_named = |name: &str| {
            python
                .top_level_declarations(&file)
                .into_iter()
                .find(|unit| unit.is_class() && unit.short_name() == name)
                .unwrap_or_else(|| panic!("missing class declaration {name}"))
        };
        let adapter = PythonTypeFlowAdapter;

        let plain = ClassIdentity::Workspace(class_named("Plain"));
        assert!(
            adapter.guard_classes_have_supported_instance_checks(
                &workspace,
                std::slice::from_ref(&plain),
                None,
            ),
            "an undecorated ordinary workspace class remains a supported guard class",
        );

        let replaced = ClassIdentity::Workspace(class_named("Replaced"));
        assert!(
            !adapter.guard_classes_have_supported_instance_checks(
                &workspace,
                std::slice::from_ref(&replaced),
                None,
            ),
            "an unreviewed workspace decorator cannot establish class identity",
        );
        assert!(
            !workspace_class_uses_ordinary_metaclass(
                &workspace,
                python,
                match &replaced {
                    ClassIdentity::Workspace(owner) => owner,
                    ClassIdentity::External { .. } => unreachable!(),
                    ClassIdentity::Intrinsic { .. } => unreachable!(),
                },
                None,
            ),
            "the shared guard and its class proof reject the replacing decorator",
        );
    }

    #[test]
    fn quoted_descriptor_setter_resolves_its_forward_receiver_class() {
        let source = "class Observable:\n    def __set__(self, instance: \"HasEmitters\", value):\n        setattr(instance, self.private_name, value)\nclass HasEmitters:\n    pass\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let file = project.file("app.py");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Python semantic materialization succeeds")
            .available_value()
            .cloned()
            .expect("Python semantic artifact is available");
        let procedure = artifact
            .procedures()
            .iter()
            .filter_map(|procedure| artifact.procedure_handle(procedure.id()))
            .find(|procedure| {
                procedure
                    .semantics()
                    .locator()
                    .anchor()
                    .span()
                    .start()
                    .line()
                    == 1
            })
            .expect("fixture has the descriptor setter procedure");
        let writes = PythonTypeFlowAdapter.dynamic_field_writes(&workspace, &procedure);
        let [DynamicFieldWrite::Scoped { span, .. }] = writes.as_slice() else {
            panic!("the quoted descriptor keeps its explicit receiver: {writes:?}");
        };
        let bound =
            PythonTypeFlowAdapter.dynamic_write_receiver_bound(&workspace, &procedure, *span);
        assert_eq!(
            bound.as_ref().map(ClassIdentity::qualified_name),
            Some("app.HasEmitters"),
            "the quoted annotation resolves to its forward-declared workspace class"
        );
    }

    #[test]
    fn constructed_class_uses_whole_dotted_callee_and_rejects_namespace_rebinding() {
        for (consumer, expected) in [
            (
                "import models\ndef make():\n    return models.Widget()\n",
                Some("models.Widget"),
            ),
            (
                "import models\nclass Holder:\n    models = 0\n    def make(self):\n        return models.Widget()\n",
                Some("models.Widget"),
            ),
            (
                concat!(
                    "import models\n",
                    "models = object()\n",
                    "def make():\n",
                    "    return models.Widget()\n",
                ),
                None,
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Python)
                .file("models.py", "class Widget:\n    pass\n")
                .file("consumer.py", consumer)
                .build();
            let file = project.file("consumer.py");
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("Python semantic materialization succeeds")
                .available_value()
                .cloned()
                .expect("Python semantic artifact is available");
            let procedure = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    matches!(
                        procedure.kind(),
                        ProcedureKind::Function | ProcedureKind::Method
                    ) && !procedure.call_sites().is_empty()
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .expect("fixture has one callable with a constructor call");
            let call = procedure
                .semantics()
                .call_sites()
                .first()
                .expect("fixture retains its call");
            let seed = PythonTypeFlowAdapter.constructed_class(&workspace, &procedure, call);
            match expected {
                Some(expected) => {
                    let ClassSeed::Class(class) = seed else {
                        panic!("dotted constructor did not produce an exact class: {seed:?}");
                    };
                    assert_eq!(class.qualified_name(), expected);
                }
                None => assert!(matches!(
                    seed,
                    ClassSeed::NotApplicable | ClassSeed::Unknown(_)
                )),
            }
        }
    }
    /// The follow-up read of a callee that seeds a class (`callee_read_proof`) is a
    /// native lookup under the active query's token. When that lookup is stopped
    /// the class is not proven: the probe reports `Open`, which the seed labels
    /// `UnresolvedCall`. Unstopped, the same callee decides nothing and the seed
    /// stands.
    #[test]
    fn a_stopped_follow_up_probe_is_open_and_labelled_unresolved_call() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("models.py", "class Widget:\n    pass\n")
            .file(
                "consumer.py",
                "import models\ndef make():\n    return models.Widget()\n",
            )
            .build();
        let file = project.file("consumer.py");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Python semantic materialization succeeds")
            .available_value()
            .cloned()
            .expect("Python semantic artifact is available");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                matches!(
                    procedure.kind(),
                    ProcedureKind::Function | ProcedureKind::Method
                ) && !procedure.call_sites().is_empty()
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture has a make callable");
        let semantics = procedure.semantics();
        let call = semantics.call_sites().first().expect("make has a call");
        let span = semantics
            .source_mapping(semantics.value(call.callee).expect("callee").source)
            .expect("callee mapping")
            .locator
            .anchor()
            .span();
        let prepared =
            prepared_for_procedure(&workspace, &procedure, &file).expect("fixture syntax");
        // Unstopped: the exact class seeds, and the follow-up read does not reject it.
        assert!(matches!(
            PythonTypeFlowAdapter.constructed_class(&workspace, &procedure, call),
            ClassSeed::Class(_)
        ));
        assert!(matches!(
            super::callee_read_proof(&workspace, &file, &prepared, span),
            super::CalleeRead::NotAValue
        ));
        // Stopped: the same read cannot decide.
        let stopped = CancellationToken::default();
        stopped.cancel();
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_cancellation(
            workspace.analyzer(),
            &stopped,
        );
        assert!(matches!(
            super::callee_read_proof(&workspace, &file, &prepared, span),
            super::CalleeRead::Open
        ));
    }

    /// Only a name-path callee is a type reference. Nested classes
    /// reached through self or cls stay uncertain, and anything else is not a
    /// constructor.
    #[test]
    #[hardwon(
        "#10621: transparent module-root parentheses lost native constructor class proofs; #12618: a parenthesized self or cls proved the nested class an override can replace"
    )]
    fn constructed_class_probes_only_name_path_callees() {
        enum Expected {
            Class(&'static str),
            NotApplicable,
            UncertainFlow,
            UnresolvedCall,
        }
        const MODELS: &str = "class Widget:\n    def get(self):\n        pass\n\ndef helper():\n    return Widget()\n";
        for (consumer, expected) in [
            (
                "from models import Widget\ndef make():\n    return (Widget)()\n",
                Expected::Class("models.Widget"),
            ),
            (
                "from models import Widget\ndef make():\n    return (# c\n        Widget)()\n",
                Expected::Class("models.Widget"),
            ),
            (
                "import models\ndef make():\n    return (models).Widget()\n",
                Expected::Class("models.Widget"),
            ),
            (
                "import models\ndef make():\n    return (((models))).Widget()\n",
                Expected::Class("models.Widget"),
            ),
            (
                "import models as alias\ndef make():\n    return ((alias)).Widget()\n",
                Expected::Class("models.Widget"),
            ),
            (
                "import models\nalias = models\ndef make():\n    return ((alias)).Widget()\n",
                Expected::Class("models.Widget"),
            ),
            (
                // Slice C of #5658: the module binding is rebound, so the native
                // answer is incomplete, which is open (D5), not a decided non-class.
                "import models\nmodels = object()\ndef make():\n    return (models).Widget()\n",
                Expected::UnresolvedCall,
            ),
            (
                "import models\ndef make(models):\n    return ((models)).Widget()\n",
                Expected::NotApplicable,
            ),
            (
                // Slice C of #5658: `models` is rebound later in `make`, so the
                // native answer for the callee is open. Under D5 an open answer
                // seeds Unknown rather than a decided non-class.
                "import models\ndef make():\n    result = (models).Widget()\n    models = None\n    return result\n",
                Expected::UnresolvedCall,
            ),
            (
                "import models\ndef make():\n    return (models.helper()).Widget()\n",
                Expected::NotApplicable,
            ),
            (
                "import models\ndef make():\n    return (models[0]).Widget()\n",
                Expected::NotApplicable,
            ),
            (
                "class Foo:\n    pass\n\ndef make():\n    return Foo()\n",
                Expected::Class("consumer.Foo"),
            ),
            (
                "import models\ndef make():\n    return models.Widget()\n",
                Expected::Class("models.Widget"),
            ),
            (
                "class Outer:\n    class Inner:\n        pass\n\n    def make(self):\n        return (self).Inner()\n",
                Expected::UncertainFlow,
            ),
            (
                "class Outer:\n    class Inner:\n        pass\n\n    def make(self):\n        return ((self)).Inner()\n",
                Expected::UncertainFlow,
            ),
            (
                "class Outer:\n    class Inner:\n        pass\n\n    def make(self):\n        return ( # c\n            self).Inner()\n",
                Expected::UncertainFlow,
            ),
            (
                "class Outer:\n    class Inner:\n        pass\n\n    @classmethod\n    def make(cls):\n        return (cls).Inner()\n",
                Expected::UncertainFlow,
            ),
            (
                "class Outer:\n    class Inner:\n        pass\n\n    def make(self):\n        self.Inner = object\n        return self.Inner()\n",
                Expected::UncertainFlow,
            ),
            (
                "class Outer:\n    class Inner:\n        pass\n\n    @classmethod\n    def make(cls):\n        return cls.Inner()\n",
                Expected::UncertainFlow,
            ),
            (
                "import models\ndef make():\n    return models.helper()\n",
                Expected::NotApplicable,
            ),
            (
                "import models\ndef make():\n    return (models).helper()\n",
                Expected::NotApplicable,
            ),
            (
                "import models\ndef make():\n    response = models.Widget()\n    return response.get()\n",
                Expected::NotApplicable,
            ),
            (
                "def factory():\n    pass\n\ndef make():\n    return factory()().Inner()\n",
                Expected::NotApplicable,
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Python)
                .file("models.py", MODELS)
                .file("consumer.py", consumer)
                .build();
            let file = project.file("consumer.py");
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("Python semantic materialization succeeds")
                .available_value()
                .cloned()
                .expect("Python semantic artifact is available");
            // Only `make` contains calls in each fixture.
            let procedure = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    matches!(
                        procedure.kind(),
                        ProcedureKind::Function | ProcedureKind::Method
                    ) && !procedure.call_sites().is_empty()
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .expect("fixture has a make callable");
            let semantics = procedure.semantics();
            // The outermost call's callee ends last; nested calls in a chain
            // all start at the same byte.
            let call = semantics
                .call_sites()
                .iter()
                .max_by_key(|call| {
                    let callee = semantics.value(call.callee).expect("retained callee");
                    semantics
                        .source_mapping(callee.source)
                        .expect("callee source mapping")
                        .locator
                        .anchor()
                        .span()
                        .end_byte()
                })
                .expect("make has a call");
            let seed = PythonTypeFlowAdapter.constructed_class(&workspace, &procedure, call);
            if matches!(expected, Expected::UncertainFlow) {
                let prepared =
                    prepared_for_procedure(&workspace, &procedure, &file).expect("fixture syntax");
                let span = semantics
                    .source_mapping(semantics.value(call.callee).expect("callee").source)
                    .expect("callee mapping")
                    .locator
                    .anchor()
                    .span();
                let callee = super::node_at_span(&prepared, span).expect("callee node");
                assert!(matches!(
                    super::callee_class_at_node(&workspace, &file, &prepared, callee),
                    ClassSeed::Unknown(UnknownReason::UncertainFlow)
                ));
            }
            match expected {
                Expected::Class(expected) => {
                    let prepared = prepared_for_procedure(&workspace, &procedure, &file)
                        .expect("fixture syntax");
                    let span = semantics
                        .source_mapping(semantics.value(call.callee).expect("callee").source)
                        .expect("callee mapping")
                        .locator
                        .anchor()
                        .span();
                    let callee =
                        brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(
                            super::node_at_span(&prepared, span).expect("callee node"),
                        );
                    let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(
                        workspace.analyzer(),
                    );
                    let python = super::python_analyzer(&workspace);
                    let mut operation = super::PythonDefinitionBatchOperation::new(python);
                    let (definition, _) = super::definition_at_range_with_request(
                        operation.open_type_query(&workspace),
                        workspace.analyzer(),
                        &file,
                        prepared.source(),
                        prepared.tree(),
                        callee.start_byte()..callee.end_byte(),
                        None,
                    )
                    .expect("native definition query")
                    .expect("native definition available");
                    assert_eq!(
                        definition.status,
                        super::DefinitionLookupStatus::Resolved,
                        "{consumer}: {definition:?}"
                    );
                    assert!(definition.lexical_definition.is_none(), "{definition:?}");
                    assert_eq!(definition.definitions.len(), 1, "{definition:?}");
                    assert_eq!(definition.definitions[0].fq_name_str(), expected);
                    assert!(definition.definitions[0].is_class());
                    let ClassSeed::Class(class) = &seed else {
                        panic!("{consumer}: expected a constructed class, got {seed:?}");
                    };
                    assert_eq!(class.qualified_name(), expected, "{consumer}");
                }
                Expected::NotApplicable => {
                    assert!(
                        matches!(seed, ClassSeed::NotApplicable),
                        "{consumer}: {seed:?}"
                    );
                }
                Expected::UncertainFlow => assert!(
                    matches!(seed, ClassSeed::Unknown(UnknownReason::UncertainFlow)),
                    "{consumer}: {seed:?}"
                ),
                Expected::UnresolvedCall => assert!(
                    matches!(seed, ClassSeed::Unknown(UnknownReason::UnresolvedCall)),
                    "{consumer}: {seed:?}"
                ),
            }
        }
    }

    /// The parameter-root shortcut is the native lookup of the callee's root
    /// identifier: it proves a non-class only for one complete lexical parameter
    /// or local function declaration, so native scope rules decide a class body
    /// that rebinds the name, `global` and competing writes. Class bodies keep
    /// no call sites in the semantic artifact, so this reads the node directly.
    #[test]
    fn root_lookup_proves_only_a_unique_parameter_or_local_function() {
        for (label, source, needle, proven) in [
            (
                "parameter",
                "def make(mod):\n    return mod.Widget()\n",
                "mod.Widget",
                true,
            ),
            (
                "local function",
                "def make():\n    def helper():\n        pass\n    return helper()\n",
                "helper()",
                true,
            ),
            ("lambda parameter", "make = lambda f: f()\n", "f()", true),
            (
                "class body import over an outer parameter",
                "def outer(mod):\n    class K:\n        import missing_pkg as mod\n        r = mod.Widget()\n    return K\n",
                "mod.Widget",
                false,
            ),
            (
                "global directive over an outer parameter",
                "import missing_mod as mod\ndef outer(mod):\n    def make():\n        global mod\n        return mod.Widget()\n    return make\n",
                "mod.Widget",
                false,
            ),
            (
                "parameter rebound by a write",
                "def make(mod):\n    mod = 1\n    return mod.Widget()\n",
                "mod.Widget",
                false,
            ),
            (
                "parameter and a conditional import",
                "def make(mod, c):\n    if c:\n        import x as mod\n    return mod.Widget()\n",
                "mod.Widget",
                false,
            ),
            (
                "local class",
                "def make():\n    class K:\n        pass\n    return K()\n",
                "K()",
                false,
            ),
            (
                "module function",
                "def helper():\n    pass\ndef make():\n    return helper()\n",
                "helper()",
                false,
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Python)
                .file("consumer.py", source)
                .build();
            let file = project.file("consumer.py");
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let python = super::python_analyzer(&workspace);
            let prepared = super::current_indexed_prepared(python, &file).expect("fixture syntax");
            let start = source.rfind(needle).expect("callee in fixture");
            let callee_end = start + needle.trim_end_matches("()").len();
            let callee = prepared
                .tree()
                .root_node()
                .named_descendant_for_byte_range(start, callee_end)
                .expect("callee node");
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            let mut operation = super::PythonDefinitionBatchOperation::new(python);
            assert_eq!(
                operation
                    .callee_root_is_non_class_declaration(&workspace, &file, &prepared, callee),
                proven,
                "{label}"
            );
        }
    }

    /// The seed of the last call in the only calling function of `consumer`,
    /// beside a `models.py` that declares `Widget`.
    fn last_constructor_seed(consumer: &str) -> ClassSeed {
        let project = InlineTestProject::with_language(Language::Python)
            .file("models.py", "class Widget:\n    pass\n")
            .file("consumer.py", consumer)
            .build();
        let file = project.file("consumer.py");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Python semantic materialization succeeds")
            .available_value()
            .cloned()
            .expect("Python semantic artifact is available");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                matches!(
                    procedure.kind(),
                    ProcedureKind::Function | ProcedureKind::Method | ProcedureKind::LocalFunction
                ) && !procedure.call_sites().is_empty()
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture has a make callable");
        // The outermost, last call: the callee that ends last.
        let semantics = procedure.semantics();
        let call = semantics
            .call_sites()
            .iter()
            .max_by_key(|call| {
                let callee = semantics.value(call.callee).expect("retained callee");
                semantics
                    .source_mapping(callee.source)
                    .expect("callee source mapping")
                    .locator
                    .anchor()
                    .span()
                    .end_byte()
            })
            .expect("make has a call");
        PythonTypeFlowAdapter.constructed_class(&workspace, &procedure, call)
    }

    /// An open constructor definition seeds an explicit Unknown, never
    /// `NotApplicable`, so a class cannot drop out of a class set silently; a
    /// callee decided not to be a class stays `NotApplicable` (slice C of
    /// #5658).
    #[test]
    fn open_constructor_definitions_seed_unknown_and_decided_non_classes_do_not() {
        enum Expected {
            Unknown(UnknownReason),
            NotApplicable,
            Class(&'static str),
        }
        let cases: &[(&str, &str, Expected)] = &[
            // UnresolvableImportBoundary: the module is outside the index.
            (
                "unindexed import",
                "from missing_pkg import Widget\ndef make():\n    return Widget()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "external provider",
                "import numpy as np\ndef make():\n    return np.ndarray()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            // Incomplete through the two fallback reasons: legacy has no class.
            (
                "star import",
                "from models import *\ndef make():\n    return Widget()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "conditional import",
                "try:\n    from missing import Widget\nexcept ImportError:\n    from models import Widget\ndef make():\n    return Widget()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "dynamic module read",
                "import importlib\nmod = importlib.import_module('models')\ndef make():\n    return mod.Widget()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            // Incomplete without a fallback reason.
            (
                "incomplete binding",
                "import models\nmodels = object()\ndef make():\n    return models.Widget()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            // A path rooted at a parameter reads a value: not a constructor.
            (
                "parameter receiver",
                "def make(models):\n    return models.Widget()\n",
                Expected::NotApplicable,
            ),
            // Ambiguous with a class among the candidates.
            (
                "class or function",
                "if cond():\n    class W:\n        pass\nelse:\n    def W():\n        pass\ndef make():\n    return W()\n",
                Expected::Unknown(UnknownReason::AmbiguousCallee),
            ),
            // A name the function binds by an import is not a value read: an
            // open import boundary seeds Unknown, a known class is a class.
            (
                "local missing import",
                "def make():\n    from missing_pkg import Widget\n    return Widget()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "local missing module import",
                "def make():\n    import missing_mod\n    return missing_mod.Widget()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "local known import",
                "def make():\n    from models import Widget\n    return Widget()\n",
                Expected::Class("models.Widget"),
            ),
            // A class attribute has a proven declaration and an unknown value (#21554).
            (
                "class attribute that holds a class",
                "class W:\n    pass\nclass K:\n    factory = W\ndef make():\n    return K.factory()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "instance read of a class attribute",
                "class W:\n    pass\nclass K:\n    factory = W\nk = K()\ndef make():\n    return k.factory()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "class attribute that holds a typing form",
                "import typing\nclass K:\n    O = typing.Optional\ndef make():\n    return K.O(int)\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            // Decided: not a class.
            (
                "conditional local class or function",
                "def make(c):\n    if c:\n        class C:\n            pass\n    else:\n        def C():\n            pass\n    return C()\n",
                Expected::Unknown(UnknownReason::AmbiguousCallee),
            ),
            (
                "ambiguous functions with an unresolved route",
                "def f():\n    pass\nif cond():\n    def f():\n        pass\nelse:\n    from missing_pkg import f\ndef make():\n    return f()\n",
                Expected::Unknown(UnknownReason::AmbiguousCallee),
            ),
            (
                "complete ambiguity among functions",
                "if cond():\n    def f():\n        pass\nelse:\n    def f():\n        pass\ndef make():\n    return f()\n",
                Expected::NotApplicable,
            ),
            (
                "single local write as attribute root",
                "import importlib\ndef make():\n    mod = importlib.import_module('models')\n    return mod.Widget()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "local function",
                "def make():\n    def helper():\n        pass\n    return helper()\n",
                Expected::NotApplicable,
            ),
            (
                "parameter call",
                "def make(w):\n    return w()\n",
                Expected::NotApplicable,
            ),
            // A `global` or `nonlocal` directive in the reading function sends
            // the name past the outer parameter, so the parameter proves nothing.
            (
                "inner global directive over an outer parameter",
                "import missing_mod as mod\ndef outer(mod):\n    def make():\n        global mod\n        return mod.Widget()\n    return make\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            // A bare `nonlocal` reads the outer parameter itself, which the
            // native lookup resolves to that parameter: a value, not a class.
            (
                "inner nonlocal read of an outer parameter",
                "def outer(mod):\n    def make():\n        nonlocal mod\n        return mod.Widget()\n    return make\n",
                Expected::NotApplicable,
            ),
            (
                "inner nonlocal rebinding of an outer parameter",
                "def outer(mod):\n    def make():\n        nonlocal mod\n        mod = 1\n        return mod.Widget()\n    return make\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            // The native answer is open and the legacy fallback infers Handler,
            // but the call runs the written value's `__call__`.
            (
                "conditional write of an instance called later",
                "class Handler:\n    pass\ndef make(flag):\n    if flag:\n        fn = Handler()\n    return fn()\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "outer parameter read through a middle scope",
                "import missing_mod as mod\ndef outer(mod):\n    def middle():\n        global mod\n        def make():\n            return mod.Widget()\n        return make\n    return middle\n",
                Expected::Unknown(UnknownReason::UnresolvedCall),
            ),
            (
                "unbound name",
                "def make():\n    return Undefined()\n",
                Expected::NotApplicable,
            ),
            (
                "function",
                "def helper():\n    pass\ndef make():\n    return helper()\n",
                Expected::NotApplicable,
            ),
            (
                "class rebound by function",
                "class W:\n    pass\ndef W():\n    pass\ndef make():\n    return W()\n",
                Expected::NotApplicable,
            ),
        ];
        for (label, consumer, expected) in cases {
            let seed = last_constructor_seed(consumer);
            match expected {
                Expected::Unknown(reason) => {
                    assert_eq!(seed, ClassSeed::Unknown(reason.clone()), "{label}")
                }
                Expected::NotApplicable => assert_eq!(seed, ClassSeed::NotApplicable, "{label}"),
                Expected::Class(name) => {
                    let ClassSeed::Class(class) = &seed else {
                        panic!("{label}: expected a constructed class, got {seed:?}");
                    };
                    assert_eq!(class.qualified_name(), *name, "{label}");
                }
            }
        }
    }

    #[hardwon(
        "#10484: a call of a class under an unproven decorator was seeded as exactly that class"
    )]
    #[test]
    fn decorated_class_constructors_are_exact_only_when_the_decorator_is_proven() {
        const PRELUDE: &str = "from abc import ABC, ABCMeta\nfrom dataclasses import dataclass\nfrom functools import total_ordering\nfrom missing_pkg import external\nclass Other:\n    pass\ndef replace(cls):\n    return Other\n";
        for (label, class, exact) in [
            ("undecorated", "class Target:", true),
            ("external", "@external\nclass Target:", false),
            (
                "external factory",
                "@external('name')\nclass Target:",
                false,
            ),
            ("replacing", "@replace\nclass Target:", false),
            ("dataclass", "@dataclass\nclass Target:", true),
            (
                "dataclass factory",
                "@dataclass(frozen=True)\nclass Target:",
                true,
            ),
            // A new class, but one built from this declaration.
            (
                "slots dataclass",
                "@dataclass(slots=True)\nclass Target:",
                true,
            ),
            // The class exists whatever its bases are.
            ("proven with base", "@dataclass\nclass Target(ABC):", true),
            (
                "proven with unresolved base",
                "@dataclass\nclass Target(external):",
                true,
            ),
            (
                "proven beside a parent write",
                "class Moved:\n    pass\nMoved.__bases__ = (Other,)\n@dataclass\nclass Target:",
                true,
            ),
            (
                "replacing beside a parent write",
                "class Moved:\n    pass\nMoved.__bases__ = (Other,)\n@replace\nclass Target:",
                false,
            ),
            // A PEP 695 class appends `typing.Generic`, whose operand needs its bases.
            (
                "proven generic with base",
                "@dataclass\nclass Target[T](ABC):",
                true,
            ),
            (
                "proven generic with subscript base",
                "@dataclass\nclass Target[T](list[T]):",
                true,
            ),
            (
                "proven generic with unresolved base",
                "@dataclass\nclass Target[T](external):",
                true,
            ),
            (
                "replacing generic with base",
                "@replace\nclass Target[T](ABC):",
                false,
            ),
            // The store does not decide a header with a metaclass.
            (
                "proven with metaclass",
                "@dataclass\nclass Target(metaclass=ABCMeta):",
                false,
            ),
            (
                "stacked proven",
                "@total_ordering\n@dataclass\nclass Target:",
                true,
            ),
            (
                "unproven above proven",
                "@replace\n@dataclass\nclass Target:",
                false,
            ),
            (
                "unproven below proven",
                "@dataclass\n@replace\nclass Target:",
                false,
            ),
        ] {
            let seed = last_constructor_seed(&format!(
                "{PRELUDE}{class}\n    value: int = 0\ndef make():\n    return Target()\n"
            ));
            let class = match (&seed, exact) {
                (ClassSeed::Class(class), true) | (ClassSeed::ClassWithOpenBound(class), false) => {
                    class
                }
                _ => panic!("{label}: got {seed:?}"),
            };
            assert_eq!(class.qualified_name(), "consumer.Target", "{label}");
        }
    }

    /// The guard-summary hooks answer a request that stops at any of their
    /// cancellation checks with `Cancelled`, never with a partial or empty
    /// answer that would read as complete, and answer a request that never
    /// stops exactly as a live one. The sweep stops the request at a series
    /// of its checks, including the checks the analyzer's own lookups make.
    #[test]
    fn guard_summary_hooks_report_a_stopped_request_as_cancelled() {
        use super::*;
        use brokk_bifrost_core::analyzer::capabilities::Cancelled;
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                "def is_text(item):\n    return isinstance(item, str)\n\ndef check(value, opaque):\n    if opaque(value, *[value], **{\"k\": value}):\n        return value\n    ok = opaque(value)\n    if ok:\n        return value\n    if is_text(value):\n        return value\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let live = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.py"),
                &mut SemanticRequest::new(&mut budget, &live),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("artifact");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("check")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("check procedure");
        let guard = procedure
            .semantics()
            .guard_facts()
            .iter()
            .find(|guard| matches!(guard.predicate, GuardPredicate::Opaque { .. }))
            .expect("the opaque guard");
        let lookup =
            |_: &ClassIdentity, _: &str| MemberLookup::Unknown(UnknownReason::UnmodeledPredicate);

        // The live answers come from the production paths, not early exits.
        let actuals = PythonTypeFlowAdapter
            .guard_condition_call_actuals(&workspace, &procedure, &live)
            .expect("a live request is answered");
        let tested = &actuals
            .iter()
            .find(|handed| !handed.tested.is_empty())
            .expect("the tested call's actuals");
        assert_eq!(tested.tested.len(), 1, "{actuals:?}");
        assert!(
            !tested.tested_spread.is_empty() && tested.tested_open.is_none(),
            "both displays are listed: {actuals:?}"
        );
        assert!(matches!(
            PythonTypeFlowAdapter.call_guard_narrowing(
                &workspace, &procedure, guard, &[], &lookup, &live
            ),
            Ok(CallGuardOutcome::Unmodeled { ref values }) if values.len() == 1
        ));
        let sites = PythonTypeFlowAdapter
            .saved_result_sites(&workspace, &procedure, &live)
            .expect("a live request is answered");
        assert!(
            !sites.rows.is_empty(),
            "the saved result is a row: {sites:?}"
        );

        let sweep = |what: &str, run: &dyn Fn(&CancellationToken) -> Result<String, Cancelled>| {
            let answer = run(&CancellationToken::default()).expect("a live request is answered");
            let mut checks = 0;
            loop {
                assert!(
                    checks < 100_000,
                    "{what}: the sweep reaches a run that never stops"
                );
                let token = CancellationToken::cancel_after_checks_for_test(checks);
                let result = {
                    let _scope =
                        AnalyzerQueryScope::with_cancellation(python_analyzer(&workspace), &token);
                    run(&token)
                };
                if !token.cancel_after_checks_tripped_for_test() {
                    assert_eq!(result, Ok(answer), "{what}: a run that never stopped");
                    assert!(checks > 0, "{what}: the hook checks the token");
                    return;
                }
                assert_eq!(result, Err(Cancelled), "{what}: stopped at check {checks}");
                // A callee lookup makes thousands of checks: stop at every
                // early one, then at doubling intervals.
                checks = if checks < 64 { checks + 1 } else { checks * 2 };
            }
        };
        sweep("guard_condition_call_actuals", &|token| {
            PythonTypeFlowAdapter
                .guard_condition_call_actuals(&workspace, &procedure, token)
                .map(|answer| format!("{answer:?}"))
        });
        // Every opaque decision, including the call to a workspace helper,
        // whose callee lookup checks the token.
        for guard in procedure
            .semantics()
            .guard_facts()
            .iter()
            .filter(|guard| matches!(guard.predicate, GuardPredicate::Opaque { .. }))
        {
            sweep("call_guard_narrowing", &|token| {
                PythonTypeFlowAdapter
                    .call_guard_narrowing(&workspace, &procedure, guard, &[], &lookup, token)
                    .map(|answer| format!("{answer:?}"))
            });
        }
        sweep("saved_result_sites", &|token| {
            PythonTypeFlowAdapter
                .saved_result_sites(&workspace, &procedure, token)
                .map(|answer| format!("{answer:?}"))
        });
    }
}
