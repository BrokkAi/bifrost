use crate::bindings::python_is_type_parameter_binder;
use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::common::node_source_text as node_text;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashSet;
use tree_sitter::{Node, Tree};

/// A decoded module/member route, with Python identifier-valued segments.
/// This classifies an API string value rather than parsing source syntax.
pub(crate) fn is_python_member_path(value: &str) -> bool {
    static IDENTIFIER: std::sync::LazyLock<::regex::Regex> = std::sync::LazyLock::new(|| {
        ::regex::Regex::new(r"\A[_\p{XID_Start}]\p{XID_Continue}*\z")
            .expect("Python identifier value regex")
    });
    value.contains('.') && value.split('.').all(|part| IDENTIFIER.is_match(part))
}

/// The lexical class that owns a function, including definitions in compound
/// class-body statements. Compound suites do not introduce Python scopes.
pub(crate) fn python_method_owner(definition: Node<'_>) -> Option<Node<'_>> {
    debug_assert_eq!(definition.kind(), "function_definition");
    let mut current = definition;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "class_definition" => {
                return (parent.child_by_field_name("body") == Some(current)).then_some(parent);
            }
            "function_definition" | "lambda" | "module" => return None,
            _ => current = parent,
        }
    }
    None
}

/// The operands of a Python conditional expression (`value if test else
/// alternative`).
///
/// The grammar leaves `conditional_expression` without fields, so its operands
/// can only be selected positionally. Skipping extras is required: a backslash
/// line continuation before `else` otherwise appears as a fourth named child
/// and trips the operand-count check (#4797).
pub fn python_conditional_expression_operands(node: Node<'_>) -> Option<[Node<'_>; 3]> {
    assert_eq!(node.kind(), "conditional_expression");
    let mut cursor = node.walk();
    let operands: Vec<Node<'_>> = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .collect();
    operands.try_into().ok()
}

pub(crate) fn python_parameter_name(node: Node<'_>, source: &str) -> Option<String> {
    python_parameter_name_bounded(node, source, || true)
        .expect("unbounded parameter name lookup completes")
}

pub(crate) fn python_parameter_name_bounded(
    node: Node<'_>,
    source: &str,
    scope_step: impl FnMut() -> bool,
) -> Option<Option<String>> {
    python_parameter_node_bounded(node, scope_step).map(|node| {
        node.and_then(|node| {
            let name = node_text(node, source).trim();
            (!name.is_empty()).then(|| name.to_owned())
        })
    })
}

/// The exact binder token, shared by signature and native lexical production.
pub(crate) fn python_parameter_node(node: Node<'_>) -> Option<Node<'_>> {
    python_parameter_node_bounded(node, || true).expect("unbounded parameter token lookup")
}

fn python_parameter_node_bounded(
    mut node: Node<'_>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Option<Node<'_>>> {
    loop {
        if !scope_step() {
            return None;
        }
        match node.kind() {
            "identifier" => return Some((!node.is_missing()).then_some(node)),
            "typed_parameter"
            | "typed_default_parameter"
            | "default_parameter"
            | "list_splat_pattern"
            | "dictionary_splat_pattern" => {
                if let Some(name) = node.child_by_field_name("name") {
                    node = name;
                    continue;
                }
                let mut selected = None;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if !scope_step() {
                        return None;
                    }
                    if matches!(
                        child.kind(),
                        "identifier" | "list_splat_pattern" | "dictionary_splat_pattern"
                    ) {
                        selected = Some(child);
                        break;
                    }
                }
                let Some(name) = selected else {
                    return Some(None);
                };
                node = name;
            }
            _ => return Some(None),
        }
    }
}

pub fn leftmost_identifier(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        match node.kind() {
            "identifier" => return Some(node),
            "attribute" => node = node.child_by_field_name("object")?,
            _ => return None,
        }
    }
}

pub fn python_reference_is_deferred_function_body(node: Node<'_>) -> bool {
    python_reference_is_deferred_function_body_bounded(node, || true)
        .expect("unbounded deferred-context lookup completes")
}

/// Body containment under the caller's sticky traversal budget.
pub fn python_reference_is_deferred_function_body_bounded(
    node: Node<'_>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    let site_start = node.start_byte();
    let site_end = node.end_byte();
    let mut current = node;
    while let Some(parent) = current.parent() {
        if !scope_step() {
            return None;
        }
        if matches!(parent.kind(), "function_definition" | "lambda")
            && parent
                .child_by_field_name("body")
                .is_some_and(|body| body.start_byte() <= site_start && site_end <= body.end_byte())
        {
            return Some(true);
        }
        current = parent;
    }
    Some(false)
}

/// The identifier nodes in one static Python value path, from root to leaf.
///
/// Parentheses do not change which value a path names, so `(os).path` has the
/// path of `os.path`. Dynamic receivers and subscripts have no static path.
/// Keeping the nodes lets callers combine the parser shape with lexical/import
/// binding facts without reparsing a dotted source spelling.
pub fn python_static_attribute_path<'tree>(node: Node<'tree>) -> Option<Vec<Node<'tree>>> {
    python_static_value_path_bounded(node, || true).expect("unbounded static path lookup completes")
}

/// The attribute access whose object is `node`, parenthesized or not.
pub fn python_enclosing_attribute(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        let parent = node.parent()?;
        if parent.kind() != "parenthesized_expression" {
            return (parent.kind() == "attribute"
                && parent.child_by_field_name("object") == Some(node))
            .then_some(parent);
        }
        node = parent;
    }
}

/// The statement or clause that writes or deletes `node`, looking through
/// parentheses, target lists and unpacking.
pub fn python_binding_operation(node: Node<'_>) -> Option<Node<'_>> {
    crate::bindings::python_binding_operation_bounded(node, || true)
        .expect("unbounded binding walk completes")
}

/// The strict two-identifier case of a static attribute path, without a buffer.
pub fn python_static_attribute_pair(node: Node<'_>) -> Option<[Node<'_>; 2]> {
    if node.kind() != "attribute" {
        return None;
    }
    let (object, attribute) = static_attribute_segment(node)?;
    (object.kind() == "identifier").then_some([object, attribute])
}

/// Visit the identifiers of a strict static path from leaf to root.
/// Returns false for a dynamic path or when the visitor rejects a segment.
pub fn python_static_attribute_path_all(
    mut node: Node<'_>,
    mut accept: impl FnMut(Node<'_>) -> bool,
) -> bool {
    loop {
        match node.kind() {
            "identifier" => return accept(node),
            "attribute" => {
                let Some((object, attribute)) = static_attribute_segment(node) else {
                    return false;
                };
                if !accept(attribute) {
                    return false;
                }
                node = object;
            }
            _ => return false,
        }
    }
}

/// [`python_static_attribute_path`], charging traversal and reversal. The outer
/// `None` means exhaustion; `Some(None)` means the receiver is not static.
pub fn python_static_value_path_bounded<'tree>(
    mut node: Node<'tree>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Option<Vec<Node<'tree>>>> {
    let mut path = Vec::new();
    loop {
        if !scope_step() {
            return None;
        }
        match node.kind() {
            "identifier" => {
                path.push(node);
                break;
            }
            "attribute" => {
                let Some(object) = push_static_attribute_segment(node, &mut path) else {
                    return Some(None);
                };
                node = object;
            }
            "parenthesized_expression" => {
                // The shared grammar helper skips comments. Charge all of its
                // immediate inputs before it inspects them.
                for _ in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node) {
                    if !scope_step() {
                        return None;
                    }
                }
                let Some(child) = crate::structural::python_parenthesized_expression_child(node)
                else {
                    return Some(None);
                };
                node = child;
            }
            _ => return Some(None),
        }
    }
    for _ in 0..path.len() {
        if !scope_step() {
            return None;
        }
    }
    path.reverse();
    Some(Some(path))
}

/// The identifier nodes in one static Python annotation name, root to leaf.
/// Wrappers and generic arguments are ignored while the named generic origin
/// remains part of the path.
pub fn python_static_type_path<'tree>(mut node: Node<'tree>) -> Option<Vec<Node<'tree>>> {
    let mut path = Vec::new();
    loop {
        match node.kind() {
            "identifier" => {
                path.push(node);
                break;
            }
            "type" | "generic_type" | "subscript" => node = node.named_child(0)?,
            "attribute" => {
                node = push_static_attribute_segment(node, &mut path)?;
            }
            "member_type" => {
                let mut cursor = node.walk();
                let mut children = node.named_children(&mut cursor);
                let qualifier = children.next()?;
                let member = children.next()?;
                if member.kind() != "identifier" || children.next().is_some() {
                    return None;
                }
                path.push(member);
                node = qualifier;
            }
            _ => return None,
        }
    }
    path.reverse();
    Some(path)
}

fn push_static_attribute_segment<'tree>(
    node: Node<'tree>,
    path: &mut Vec<Node<'tree>>,
) -> Option<Node<'tree>> {
    let (object, attribute) = static_attribute_segment(node)?;
    path.push(attribute);
    Some(object)
}

fn static_attribute_segment(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let attribute = node.child_by_field_name("attribute")?;
    if attribute.kind() != "identifier" {
        return None;
    }
    Some((node.child_by_field_name("object")?, attribute))
}

/// The text one plain string literal denotes.
///
/// Prefixed strings, interpolations, escapes, implicit concatenations, and
/// malformed shapes return `None`. The returned slice is always the exact
/// `string_content` AST span, never text recovered by delimiter parsing.
pub fn python_plain_string_literal<'source>(
    node: Node<'_>,
    source: &'source str,
) -> Option<&'source str> {
    if node.kind() != "string"
        || node
            .parent()
            .is_some_and(|parent| parent.kind() == "concatenated_string")
    {
        return None;
    }
    let mut content = None;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "string_start" | "string_end" => {
                let delimiter = child.utf8_text(source.as_bytes()).ok()?;
                if delimiter
                    .chars()
                    .any(|character| character != '"' && character != '\'')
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

#[derive(Debug, Default)]
pub struct PythonOverloadDecoratorBindings {
    direct: HashSet<String>,
    namespaces: HashSet<String>,
}

#[derive(Debug)]
pub(crate) enum PythonOverloadDecoratorName {
    Direct(String),
    Namespace(String),
}

impl PythonOverloadDecoratorBindings {
    /// Capture typing bindings from the import interpretation already owned by
    /// the primary producer. Only module-level leaves reach this collector.
    pub(crate) fn collect_import(
        &mut self,
        import: &brokk_bifrost_core::analyzer::model::ImportInfo,
    ) {
        use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;
        let Some(path) = &import.path else { return };
        match (path.kind, path.segments.as_slice()) {
            (Some(StructuredImportPathKind::Namespace), [module]) if is_typing_module(module) => {
                self.namespaces
                    .insert(import.alias.as_ref().unwrap_or(module).clone());
            }
            (Some(StructuredImportPathKind::ImportFrom), [module, name])
                if is_typing_module(module) && name == "overload" =>
            {
                self.direct
                    .insert(import.alias.as_ref().unwrap_or(name).clone());
            }
            _ => {}
        }
    }

    /// Return the exact decorator binding shapes used by one function. The
    /// names are captured during the primary walk; the import binding set is
    /// resolved after the walk so a later typing import is handled exactly as
    /// the historical whole-file predicate did.
    pub(crate) fn overload_decorator_names(
        function: Node<'_>,
        source: &str,
    ) -> Vec<PythonOverloadDecoratorName> {
        let Some(parent) = function
            .parent()
            .filter(|node| node.kind() == "decorated_definition")
        else {
            return Vec::new();
        };
        let mut cursor = parent.walk();
        parent
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "decorator")
            .filter_map(decorator_callee)
            .filter_map(|callee| match callee.kind() {
                "identifier" => Some(PythonOverloadDecoratorName::Direct(
                    node_text(callee, source).trim().to_string(),
                )),
                "attribute" => {
                    let attribute = callee.child_by_field_name("attribute")?;
                    if node_text(attribute, source).trim() != "overload" {
                        return None;
                    }
                    let object = callee.child_by_field_name("object")?;
                    (object.kind() == "identifier").then(|| {
                        PythonOverloadDecoratorName::Namespace(
                            node_text(object, source).trim().to_string(),
                        )
                    })
                }
                _ => None,
            })
            .collect()
    }

    pub(crate) fn matches_overload_binding(&self, name: &PythonOverloadDecoratorName) -> bool {
        match name {
            PythonOverloadDecoratorName::Direct(name) => self.direct.contains(name),
            PythonOverloadDecoratorName::Namespace(name) => self.namespaces.contains(name),
        }
    }
}

fn is_typing_module(module: &str) -> bool {
    matches!(module, "typing" | "typing_extensions")
}

/// Return the name-bearing node of a Python expression using tree-sitter fields.
pub fn expression_name_node<'tree>(expression: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = expression;
    loop {
        match current.kind() {
            _ if python_is_identifier(current) => return Some(current),
            "attribute" => current = current.child_by_field_name("attribute")?,
            "call" => current = current.child_by_field_name("function")?,
            _ => return None,
        }
    }
}

/// Whether `node` is the label of a keyword argument: the `x` in `f(x=1)`.
///
/// The label names a parameter or member at the CALLEE, selected by the call's
/// target, not by anything bound where the label is written. That is why the
/// occurrence-role adapter in `structural.rs` classifies it `LabelOrKey`, whose
/// occurrence class is `NonReference`, and it is the rule the reference census
/// reads to decide that the label is not a forward-reference probe (#2054).
pub fn python_keyword_argument_label(node: Node<'_>) -> bool {
    node.kind() == "identifier"
        && node.parent().is_some_and(|parent| {
            parent.kind() == "keyword_argument" && parent.child_by_field_name("name") == Some(node)
        })
}

/// Return a decorator's callable expression, peeling an optional invocation.
pub fn decorator_callee<'tree>(decorator: Node<'tree>) -> Option<Node<'tree>> {
    if decorator.kind() != "decorator" {
        return None;
    }
    // The grammar can interleave a `line_continuation` extra before the
    // decorated expression; skip extras so `@\`-continued names resolve.
    let mut cursor = decorator.walk();
    let mut expression = decorator
        .named_children(&mut cursor)
        .find(|child| !child.is_extra())?;
    while expression.kind() == "call" {
        expression = expression.child_by_field_name("function")?;
    }
    Some(expression)
}

/// Whether a node is an ordinary or soft-keyword identifier.
pub(crate) fn python_is_identifier(node: Node<'_>) -> bool {
    matches!(node.kind(), "identifier" | "keyword_identifier")
}

/// Whether a named node can carry a Python source reference at the selected range.
/// Deferred annotation strings can name a reference without an identifier node.
pub fn python_node_can_be_reference(node: Node<'_>) -> bool {
    python_is_identifier(node)
        || (node.kind() == "string_content" && python_node_is_in_annotation_outside_call(node))
}

fn python_annotation_field(parent: Node<'_>) -> Option<Node<'_>> {
    match parent.kind() {
        "function_definition" => parent.child_by_field_name("return_type"),
        "typed_parameter" | "typed_default_parameter" | "assignment" => {
            parent.child_by_field_name("type")
        }
        _ => None,
    }
}

/// The node owning the annotation field that contains `node`, and whether a
/// call inside that annotation contains `node` (or `node` is that call).
fn python_annotation_owner(node: Node<'_>) -> Option<(Node<'_>, bool)> {
    let mut in_call = node.kind() == "call";
    let mut current = node;
    while let Some(parent) = current.parent() {
        if python_annotation_field(parent) == Some(current) {
            return Some((parent, in_call));
        }
        in_call |= parent.kind() == "call";
        current = parent;
    }
    None
}

/// Whether `node` is contained by a parser field that Python evaluates as an
/// annotation rather than as an ordinary expression.
pub fn python_node_is_in_annotation(node: Node<'_>) -> bool {
    python_annotation_owner(node).is_some()
}

/// Whether `node` is a call, or lies inside a call, within an annotation. A
/// call argument is never a type expression, so a string there is a runtime
/// value whether or not the annotation is evaluated.
pub fn python_node_is_in_annotation_call(node: Node<'_>) -> bool {
    matches!(python_annotation_owner(node), Some((_, true)))
}

/// Whether `node` lies in an annotation outside every call there. Only such a
/// string can be a deferred annotation.
pub(crate) fn python_node_is_in_annotation_outside_call(node: Node<'_>) -> bool {
    matches!(python_annotation_owner(node), Some((_, false)))
}

/// Whether CPython evaluates the annotation owned by `owner` when it executes,
/// given that postponed evaluation is off.
fn python_annotation_owner_is_evaluated(owner: Node<'_>) -> bool {
    owner.kind() != "assignment" || python_assignment_annotation_is_evaluated(owner)
}

/// Whether `node` lies in an annotation that CPython evaluates when its owner
/// executes (see [`python_node_is_in_evaluated_annotation_call`]). Its
/// expressions run as in a statement.
pub fn python_node_is_in_evaluated_annotation(node: Node<'_>, future_annotations: bool) -> bool {
    !future_annotations
        && python_annotation_owner(node)
            .is_some_and(|(owner, _)| python_annotation_owner_is_evaluated(owner))
}

/// Whether `parent` is the annotation of an assignment whose target is not a
/// simple name, such as `obj.field: T`, `d['k']: T` or `(x): T`. CPython
/// stores only a simple name's annotation in `__annotations__`; any other is
/// evaluated and then dropped, like an expression statement's value.
pub(crate) fn python_annotation_discards_value(parent: Node<'_>) -> bool {
    parent.kind() == "type"
        && parent.parent().is_some_and(|assignment| {
            assignment.kind() == "assignment"
                && assignment.child_by_field_name("type") == Some(parent)
                && assignment
                    .child_by_field_name("left")
                    .is_some_and(|left| left.kind() != "identifier")
        })
}

/// Whether `node` is a call, or lies inside a call, within an annotation that
/// CPython evaluates when its owner executes. Such a call may run (a lambda
/// body only when called), so it is a runtime value expression even though
/// the annotation around it is type syntax.
///
/// Without `from __future__ import annotations`, `def` parameter and return
/// annotations and module or class-body assignment annotations are evaluated.
/// Annotations of local variables in a function body never are, and type
/// alias values and type parameter bounds are lazily evaluated.
pub fn python_node_is_in_evaluated_annotation_call(
    node: Node<'_>,
    future_annotations: bool,
) -> bool {
    if future_annotations {
        return false;
    }
    let Some((owner, true)) = python_annotation_owner(node) else {
        return false;
    };
    python_annotation_owner_is_evaluated(owner)
}

/// Whether CPython evaluates the annotation of `assignment` when it executes:
/// a module or class body evaluates it, a function body never does. Error
/// recovery may leave no `module` root.
pub(crate) fn python_assignment_annotation_is_evaluated(assignment: Node<'_>) -> bool {
    brokk_bifrost_core::analyzer::tree_walk::find_ancestor(assignment, |ancestor| {
        matches!(ancestor.kind(), "function_definition" | "class_definition")
    })
    .is_none_or(|scope| scope.kind() == "class_definition")
}

/// Parse one exactly mapped deferred annotation and return its identifier ranges.
pub fn python_deferred_annotation_identifier_ranges(
    string: Node<'_>,
    source: &str,
    cancellation: Option<&CancellationToken>,
) -> Option<Vec<Range>> {
    let tree = python_deferred_annotation_tree(string, source, cancellation)?;

    let mut ranges = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(current) = stack.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        if current.kind() == "identifier" {
            ranges.push(Range {
                start_byte: current.start_byte(),
                end_byte: current.end_byte(),
                start_line: current.start_position().row + 1,
                end_line: current.end_position().row + 1,
            });
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(current, &mut stack);
    }
    Some(ranges)
}

/// Parse one quoted annotation expression while preserving its original source
/// byte coordinates. Literal string values and arbitrary strings are rejected
/// by the same structured gate used by inverse membership.
pub fn python_deferred_annotation_tree(
    string: Node<'_>,
    source: &str,
    cancellation: Option<&CancellationToken>,
) -> Option<Tree> {
    let content = python_deferred_annotation_content(string, source)?;
    let language = tree_sitter_python::LANGUAGE.into();
    let tree = brokk_bifrost_core::analyzer::common::parse_source_range_with_cancellation(
        &language,
        source,
        content.range(),
        cancellation,
    )?;
    if tree.root_node().has_error() {
        return None;
    }
    Some(tree)
}

fn python_deferred_annotation_content<'tree>(
    string: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if string.kind() != "string" || !python_string_in_type_position(string, source) {
        return None;
    }

    let mut content = None;
    for index in 0..string.named_child_count() {
        let child = string.named_child(index)?;
        match child.kind() {
            "string_start" | "string_end" => {}
            "string_content" if content.is_none() => content = Some(child),
            _ => return None,
        }
    }
    content
}

/// Stream deferred annotation identifiers while the nested parse is admitted.
pub(crate) fn python_deferred_annotation_facts(
    string: Node<'_>,
    source: &str,
    cancellation: Option<&CancellationToken>,
    sink: &mut brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafSink<'_>,
) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
    use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;
    use brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafFact;

    let Some(content) = python_deferred_annotation_content(string, source) else {
        return Ok(());
    };
    let bytes = brokk_bifrost_core::analyzer::prepared_syntax::prepared_syntax_retained_bytes(
        content.end_byte() - content.start_byte(),
    );
    let mut sink = sink.temporary(bytes)?;
    let language = tree_sitter_python::LANGUAGE.into();
    let Some(tree) = brokk_bifrost_core::analyzer::common::parse_source_range_with_cancellation(
        &language,
        source,
        content.range(),
        cancellation,
    ) else {
        return Ok(());
    };
    if tree.root_node().has_error() {
        return Ok(());
    }
    enum Stop {
        Cancelled,
        Memory(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded),
    }
    let result = brokk_bifrost_core::analyzer::tree_walk::try_walk_named_children_preorder(
        tree.root_node(),
        |current| {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(Stop::Cancelled);
            }
            if current.kind() == "identifier" {
                sink.push(EmbeddedLeafFact {
                    kind: NormalizedKind::Identifier,
                    range: Range {
                        start_byte: current.start_byte(),
                        end_byte: current.end_byte(),
                        start_line: current.start_position().row + 1,
                        end_line: current.end_position().row + 1,
                    },
                    parent: None,
                    construct: None,
                    occurrence_role: Some(OccurrenceRole::TypeOperand),
                })
                .map_err(Stop::Memory)?;
            }
            Ok(())
        },
    );
    match result {
        Ok(()) | Err(Stop::Cancelled) => Ok(()),
        Err(Stop::Memory(error)) => Err(error),
    }
}

/// Every application on the path must admit this operand. In particular,
/// a nested generic does not turn Annotated metadata into a type.
fn python_string_in_type_position(string: Node<'_>, source: &str) -> bool {
    let mut child = string;
    let mut applied = false;
    while let Some(parent) = child.parent() {
        if python_annotation_field(parent) == Some(child) {
            return true;
        }
        match parent.kind() {
            "type"
            | "parenthesized_expression"
            | "union_type"
            | "list"
            | "tuple"
            | "splat_type"
            | "list_splat"
            | "constrained_type" => {}
            "binary_operator"
                if parent
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "|") => {}
            // Outer["User"].Inner and Outer["User"][T] retain the argument
            // of Outer. A string used directly as a receiver is a value.
            "member_type" if applied && child.kind() == "type" => {}
            "attribute" if applied && parent.child_by_field_name("object") == Some(child) => {}
            "type_parameter" => {
                let Some(generic) = parent.parent().filter(|node| node.kind() == "generic_type")
                else {
                    return false;
                };
                let Some(head) = generic.named_child(0) else {
                    return false;
                };
                if !python_type_argument(head, parent, string, source) {
                    return false;
                }
                applied = true;
                child = generic;
                continue;
            }
            "subscript" => {
                let Some(head) = parent.child_by_field_name("value") else {
                    return false;
                };
                if head == child {
                    if !applied {
                        return false;
                    }
                } else {
                    if !python_type_argument(head, parent, string, source) {
                        return false;
                    }
                    applied = true;
                }
            }
            _ => return false,
        }
        child = parent;
    }
    false
}

fn python_type_argument(
    head: Node<'_>,
    arguments: Node<'_>,
    string: Node<'_>,
    source: &str,
) -> bool {
    use brokk_bifrost_core::analyzer::tree_walk::named_children_iter;

    // Subscript heads are expressions. Keep parentheses transparent without
    // treating an already applied head such as Annotated[T] as Annotated.
    let path = if arguments.kind() == "subscript" {
        // In tuple[*Annotated[T, meta]] the grammar puts the splat on
        // the subscript value. Keep the original head for operand filtering.
        let value = if head.kind() == "list_splat" {
            let Some(value) = crate::structural::python_first_named_operand(head) else {
                return false;
            };
            value
        } else {
            head
        };
        python_static_attribute_path(value)
    } else {
        python_static_type_path(head)
    };
    let name = match path.as_deref() {
        Some([name]) => name,
        Some([module, name])
            if matches!(node_text(*module, source), "typing" | "typing_extensions") =>
        {
            name
        }
        _ => return true,
    };
    match node_text(*name, source) {
        "Literal" => false,
        "Annotated" => {
            let mut operands =
                named_children_iter(arguments).filter(|node| !node.is_extra() && *node != head);
            let Some(mut first) = operands.next() else {
                return false;
            };
            // Annotated[(T, metadata)] supplies one tuple of arguments.
            // With multiple operands a tuple in first position stays intact.
            if operands.next().is_none() {
                let operand = crate::structural::python_unwrap_parenthesized(
                    crate::structural::python_unwrap_type(first),
                );
                if operand.kind() == "tuple" {
                    let Some(item) = crate::structural::python_first_named_operand(operand) else {
                        return false;
                    };
                    first = item;
                }
            }
            first.start_byte() <= string.start_byte() && string.end_byte() <= first.end_byte()
        }
        _ => true,
    }
}

/// A structurally selected subtree mentioning the module export identifier.
/// Used by both legacy recovery and native export-operation classification.
pub(crate) fn python_contains_all_identifier(node: Node<'_>, source: &str) -> bool {
    python_contains_all_identifier_bounded(node, source, || true).expect("unbounded syntax scan")
}

pub(crate) fn python_contains_all_identifier_bounded(
    node: Node<'_>,
    source: &str,
    mut step: impl FnMut() -> bool,
) -> Option<bool> {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if !step() {
            return None;
        }
        if node.kind() == "identifier" && &source[node.byte_range()] == "__all__" {
            return Some(true);
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !step() {
                return None;
            }
            pending.push(child);
        }
    }
    Some(false)
}

pub fn is_declaration_identifier(node: Node<'_>) -> bool {
    let contains = |container: Node<'_>| {
        container.start_byte() <= node.start_byte() && node.end_byte() <= container.end_byte()
    };
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "class_definition" | "function_definition" => {
                return parent
                    .child_by_field_name("name")
                    .is_some_and(|name| name.id() == node.id())
                    || python_is_type_parameter_binder(node);
            }
            "parameters"
            | "lambda_parameters"
            | "list_splat_pattern"
            | "dictionary_splat_pattern" => return true,
            "default_parameter" | "typed_parameter" | "typed_default_parameter" => {
                return parent.child_by_field_name("name").is_some_and(contains);
            }
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                return parent.child_by_field_name("left").is_some_and(contains);
            }
            "named_expression" => {
                return parent.child_by_field_name("name").is_some_and(contains);
            }
            "aliased_import" | "import_from_statement" | "import_statement" => return true,
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "parenthesized_expression"
            | "type"
            | "type_parameter"
            | "constrained_type" => current = parent,
            _ => return false,
        }
    }
    false
}

/// Whether an attribute call uses the conventional Python receiver name,
/// parenthesized or not.
pub fn python_attribute_callee_uses_self_or_cls_bounded(source: &str, callee: Node<'_>) -> bool {
    let Some(object) = callee.child_by_field_name("object") else {
        return false;
    };
    let object = crate::structural::python_unwrap_parenthesized(object);
    object.kind() == "identifier" && matches!(node_text(object, source), "self" | "cls")
}

/// Whether an attribute callee names a nested class in its enclosing class.
pub fn python_attribute_callee_names_enclosing_nested_class_bounded(
    source: &str,
    callee: Node<'_>,
) -> bool {
    let Some(attribute) = callee.child_by_field_name("attribute") else {
        return false;
    };
    let name = node_text(attribute, source);
    let mut ancestor = callee.parent();
    while let Some(node) = ancestor {
        if node.kind() == "class_definition" {
            let Some(body) = node.child_by_field_name("body") else {
                return false;
            };
            let mut cursor = body.walk();
            return body.named_children(&mut cursor).any(|member| {
                member.kind() == "class_definition"
                    && member
                        .child_by_field_name("name")
                        .is_some_and(|class_name| node_text(class_name, source) == name)
            });
        }
        ancestor = node.parent();
    }
    false
}

/// Whether an attribute expression reaches a nested class of the enclosing
/// class through `self` or `cls`. Instance writes or subclass overrides can
/// shadow such a class, so no single class answers for it.
pub fn python_attribute_names_nested_class_through_current_receiver_bounded(
    source: &str,
    expression: Node<'_>,
) -> bool {
    expression.kind() == "attribute"
        && python_attribute_callee_uses_self_or_cls_bounded(source, expression)
        && python_attribute_callee_names_enclosing_nested_class_bounded(source, expression)
}

pub fn diagnostic_declaration_identifier(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "function_definition" | "class_definition" => parent
            .child_by_field_name("name")
            .is_some_and(|name| name.id() == node.id()),
        "parameters" | "lambda_parameters" | "list_splat_pattern" | "dictionary_splat_pattern" => {
            true
        }
        "default_parameter" | "typed_parameter" | "typed_default_parameter" => {
            parent.child_by_field_name("name").is_some_and(|name| {
                name.start_byte() <= node.start_byte() && node.end_byte() <= name.end_byte()
            })
        }
        "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
            parent.child_by_field_name("left").is_some_and(|left| {
                left.start_byte() <= node.start_byte() && node.end_byte() <= left.end_byte()
            })
        }
        "named_expression" => parent.child_by_field_name("name").is_some_and(|name| {
            name.start_byte() <= node.start_byte() && node.end_byte() <= name.end_byte()
        }),
        _ => false,
    }
}

pub fn is_import_identifier(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "import_statement" | "import_from_statement") {
            return true;
        }
        current = parent;
    }
    false
}

pub fn is_attribute_identifier(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    parent.kind() == "attribute"
        && parent
            .child_by_field_name("attribute")
            .is_some_and(|attribute| attribute.id() == node.id())
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn qs6_python_syntax_field_boundary() {
        use super::*;
        for (source, expected) in [
            ("sys.argv[1]", Some("sys.argv")),
            ("obj.member[key]", Some("obj.member")),
            ("obj.nested.member[key]", None),
            ("values[key]", None),
            ("obj.member", None),
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            assert!(!tree.root_node().has_error());
            let expression = tree
                .root_node()
                .named_child(0)
                .unwrap()
                .named_child(0)
                .unwrap();
            let seed = crate::runtime_values::python_runtime_keyed_access_seed(expression);
            assert_eq!(seed.map(|node| &source[node.byte_range()]), expected);
            if let Some(seed) = seed {
                assert_eq!(seed.kind(), "attribute");
                assert_eq!(
                    expression.child_by_field_name("value").unwrap().id(),
                    seed.id()
                );
                assert_eq!(seed.child_by_field_name("object").unwrap().start_byte(), 0);
                assert_eq!(seed.start_byte(), 0);
                assert_eq!(seed.end_byte(), expected.unwrap().len());
            }
        }
        for (annotation, names) in [
            ("pkg.Type", vec!["pkg", "Type"]),
            ("pkg.Outer.Inner[int]", vec!["pkg", "Outer", "Inner"]),
            ("Outer[T].Inner", vec!["Outer", "Inner"]),
        ] {
            let source = format!("def f() -> {annotation}: pass\n");
            let tree = crate::declarations::parse_python_tree(&source).unwrap();
            assert!(!tree.root_node().has_error());
            let annotation_node = tree
                .root_node()
                .named_child(0)
                .unwrap()
                .child_by_field_name("return_type")
                .unwrap();
            let path = python_static_type_path(annotation_node).unwrap();
            assert_eq!(
                path.iter()
                    .map(|node| &source[node.byte_range()])
                    .collect::<Vec<_>>(),
                names
            );
            for node in path {
                assert_eq!(node.kind(), "identifier");
                assert!(node.start_byte() >= annotation_node.start_byte());
                assert!(node.end_byte() <= annotation_node.end_byte());
            }
        }
        let source = "@factory()()\ndef f(): pass\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let decorator = tree
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap();
        assert_eq!(decorator.kind(), "decorator");
        let call = decorator.named_child(0).unwrap();
        assert_eq!(call.kind(), "call");
        assert_eq!(call.child_by_field_name("function").unwrap().kind(), "call");
        let callee = decorator_callee(decorator).unwrap();
        assert_eq!(callee.kind(), "identifier");
        assert_eq!(callee.byte_range(), 1..8);
        assert_eq!(&source[callee.byte_range()], "factory");
    }

    #[test]
    fn qs6_deferred_annotation_live_token_ranges() {
        use super::*;
        let source = "# \u{e9}\ndef f(x: \"pkg.Type[Other]\") -> \"Result\": pass\nordinary = \"text\"\ny: Literal[\"value\"]\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        assert!(!tree.root_node().has_error());
        let fresh = CancellationToken::new();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mut pending = vec![tree.root_node()];
        let mut strings = Vec::new();
        while let Some(node) = pending.pop() {
            if node.kind() == "string" {
                strings.push(node);
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(
                node,
                &mut pending,
            );
        }
        assert_eq!(strings.len(), 4);
        let mut names = Vec::new();
        for string in strings {
            let no_token = python_deferred_annotation_identifier_ranges(string, source, None);
            assert_eq!(
                python_deferred_annotation_identifier_ranges(string, source, Some(&fresh)),
                no_token
            );
            assert!(
                python_deferred_annotation_identifier_ranges(string, source, Some(&cancelled))
                    .is_none()
            );
            if let Some(ranges) = no_token {
                for range in ranges {
                    assert!(range.start_byte > string.start_byte());
                    assert!(range.end_byte < string.end_byte());
                    assert_eq!(range.start_line, 2);
                    assert_eq!(range.end_line, 2);
                    names.push(&source[range.start_byte..range.end_byte]);
                }
            }
        }
        assert_eq!(names, ["pkg", "Type", "Other", "Result"]);
    }

    #[test]
    fn deferred_annotation_parse_refusal_and_fact_transfer() {
        use super::*;
        use brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission;
        use brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafSink;
        use brokk_bifrost_core::execution_memory_budget::{
            MemoryBudgetExceeded, MemoryBudgetScope,
        };

        struct Budget {
            live: usize,
            limit: usize,
            first: Option<usize>,
        }
        impl StructuralAdmission for Budget {
            fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
                self.first.get_or_insert(bytes);
                if bytes > self.limit.saturating_sub(self.live) {
                    return Err(MemoryBudgetExceeded {
                        scope: MemoryBudgetScope::Request,
                        attempted_bytes: bytes,
                        live_bytes: self.live,
                        capacity_bytes: self.limit,
                    });
                }
                self.live += bytes;
                Ok(())
            }
            fn release(&mut self, bytes: usize) {
                self.live -= bytes;
            }
        }
        let source = "def f() -> 'pkg.Type[Other]': pass\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let mut string = None;
        brokk_bifrost_core::analyzer::tree_walk::walk_tree_preorder(
            tree.root_node(),
            true,
            |node| {
                if node.kind() == "string" {
                    string = Some(node);
                }
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
            },
        );
        let string = string.unwrap();
        let content = python_deferred_annotation_content(string, source).unwrap();
        let native = brokk_bifrost_core::analyzer::prepared_syntax::prepared_syntax_retained_bytes(
            content.end_byte() - content.start_byte(),
        );
        let mut denied = Budget {
            live: 0,
            limit: native - 1,
            first: None,
        };
        let mut sink = EmbeddedLeafSink::new(Some(&mut denied));
        assert!(python_deferred_annotation_facts(string, source, None, &mut sink).is_err());
        assert!(sink.finish().is_empty());
        assert_eq!(denied.first, Some(native));
        assert_eq!(denied.live, 0);

        let mut admitted = Budget {
            live: 0,
            limit: usize::MAX,
            first: None,
        };
        let mut sink = EmbeddedLeafSink::new(Some(&mut admitted));
        python_deferred_annotation_facts(string, source, None, &mut sink).unwrap();
        let facts = sink.finish();
        assert_eq!(
            facts
                .iter()
                .map(|fact| &source[fact.range.start_byte..fact.range.end_byte])
                .collect::<Vec<_>>(),
            ["pkg", "Type", "Other"]
        );
        let retained = brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<
            brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafFact,
        >(facts.capacity())
        .unwrap();
        assert_eq!(admitted.live, retained);
        drop(facts);
        admitted.release(retained);
        assert_eq!(admitted.live, 0);

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut sink = EmbeddedLeafSink::new(Some(&mut admitted));
        python_deferred_annotation_facts(string, source, Some(&cancellation), &mut sink).unwrap();
        assert!(sink.finish().is_empty());
        assert_eq!(admitted.live, 0);
    }

    #[test]
    #[hardwon("#5044: commented parentheses must preserve import identity and budget exhaustion")]
    fn static_paths_keep_parentheses_comments_and_exhaustion_distinct() {
        let source = "(  # receiver\n    module).function\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let expression = tree
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap();
        assert!(super::python_static_value_path_bounded(expression, || false).is_none());
        let path = super::python_static_value_path_bounded(expression, || true)
            .unwrap()
            .unwrap();
        assert_eq!(
            path.iter()
                .map(|node| node.utf8_text(source.as_bytes()).unwrap())
                .collect::<Vec<_>>(),
            ["module", "function"]
        );
        assert_eq!(super::python_static_attribute_path(expression), Some(path));
        let dynamic = crate::declarations::parse_python_tree("factory().function\n").unwrap();
        let expression = dynamic
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap();
        assert!(matches!(
            super::python_static_value_path_bounded(expression, || true),
            Some(None)
        ));
    }
}

/// Per-file proof of PEP 591 dispatch closure.
///
/// A final method cannot be overridden, and a final class cannot be subclassed;
/// like Java final methods, their method names have Closed dispatch (#2495).
/// Open is the default: closure requires a unique visible typing or
/// typing_extensions binding, and exhausted proofs stay Open. Module and class
/// binding scans are shared across decorators in the same file.
///
/// Closed constrains overriding the member name. Decorator replacement of the
/// callable is represented separately by the lowering's call boundary.
pub struct PythonFinalDispatch<'tree, 'source> {
    root: Node<'tree>,
    source: &'source str,
    module_bindings: brokk_bifrost_core::hash::HashMap<String, Option<(bool, bool)>>,
    class_bindings: brokk_bifrost_core::hash::HashMap<(usize, String), bool>,
    final_definitions: brokk_bifrost_core::hash::HashMap<usize, bool>,
    inventory: std::cell::OnceCell<Option<crate::bindings::PythonModuleBindingInventory<'tree>>>,
}

impl<'tree, 'source> PythonFinalDispatch<'tree, 'source> {
    pub fn new(root: Node<'tree>, source: &'source str) -> Self {
        Self {
            root,
            source,
            module_bindings: Default::default(),
            class_bindings: Default::default(),
            final_definitions: Default::default(),
            inventory: Default::default(),
        }
    }

    pub fn dispatch(
        &mut self,
        definition: Node<'_>,
    ) -> brokk_bifrost_core::analyzer::model::DispatchExtensibility {
        use brokk_bifrost_core::analyzer::model::DispatchExtensibility::{Closed, Open};
        if definition.kind() != "function_definition" {
            return Open;
        }
        let Some(class) = python_method_owner(definition) else {
            return Open;
        };
        // A conditional definition may share its CodeUnit with an earlier
        // effective declaration, so its final decorator cannot close dispatch.
        let mut ancestor = definition;
        let mut steps = 0usize;
        loop {
            steps += 1;
            if steps > 1_000_000 {
                return Open;
            }
            let Some(parent) = ancestor.parent() else {
                return Open;
            };
            match parent.kind() {
                "module" => break,
                "decorated_definition" | "class_definition" => {}
                "block"
                    if parent
                        .parent()
                        .is_some_and(|node| node.kind() == "class_definition") => {}
                _ => return Open,
            }
            ancestor = parent;
        }
        if self.has_final(definition) || self.has_final(class) {
            Closed
        } else {
            Open
        }
    }

    fn has_final(&mut self, definition: Node<'_>) -> bool {
        if let Some(result) = self.final_definitions.get(&definition.id()) {
            return *result;
        }
        let result = self.has_final_uncached(definition);
        self.final_definitions.insert(definition.id(), result);
        result
    }

    fn has_final_uncached(&mut self, definition: Node<'_>) -> bool {
        let Some(decorated) = definition.parent().filter(|p| {
            p.kind() == "decorated_definition"
                && p.child_by_field_name("definition") == Some(definition)
        }) else {
            return false;
        };
        let mut cursor = decorated.walk();
        decorated
            .named_children(&mut cursor)
            .filter(|n| n.kind() == "decorator")
            .any(|decorator| {
                let mut cursor = decorator.walk();
                let Some(expr) = decorator
                    .named_children(&mut cursor)
                    .find(|n| !n.is_extra())
                else {
                    return false;
                };
                let (reference, direct) = match expr.kind() {
                    "identifier" => (expr, true),
                    "attribute"
                        if expr
                            .child_by_field_name("attribute")
                            .is_some_and(|n| node_text(n, self.source) == "final") =>
                    {
                        let Some(object) = expr
                            .child_by_field_name("object")
                            .filter(|n| n.kind() == "identifier")
                        else {
                            return false;
                        };
                        (object, false)
                    }
                    _ => return false,
                };
                self.proven_reference(reference, direct)
            })
    }

    fn proven_reference(&mut self, reference: Node<'_>, direct: bool) -> bool {
        use crate::bindings::python_module_or_class_scope_binds_name_bounded;
        let name = node_text(reference, self.source);
        if crate::bindings::python_semantic_name(reference, self.source) != name {
            return false;
        }
        let inventory = self.inventory.get_or_init(|| {
            let mut steps = 0usize;
            crate::bindings::python_module_binding_inventory_bounded(self.root, self.source, || {
                steps += 1;
                steps <= 1_000_000
            })
        });
        let Some(inventory) = inventory.as_ref() else {
            return false;
        };
        if inventory.wildcard || inventory.globals.contains(name) {
            return false;
        }
        let Some(Some(binding)) = inventory.bindings.get(name) else {
            return false;
        };
        let mut import = binding.declaration;
        while !matches!(import.kind(), "import_statement" | "import_from_statement") {
            let Some(parent) = import.parent() else {
                return false;
            };
            import = parent;
        }
        if !import
            .parent()
            .is_some_and(|parent| parent.kind() == "module")
        {
            return false;
        }
        let mut statement = reference;
        let mut ancestor_steps = 0usize;
        loop {
            ancestor_steps += 1;
            if ancestor_steps > 1_000_000 {
                return false;
            }
            let Some(parent) = statement.parent() else {
                return false;
            };
            if matches!(parent.kind(), "function_definition" | "lambda") {
                return false;
            }
            if parent.kind() == "module" {
                break;
            }
            statement = parent;
        }
        if import.end_byte() > statement.start_byte() {
            return false;
        }
        let proof = *self
            .module_bindings
            .entry(name.to_owned())
            .or_insert_with(|| {
                use crate::bindings::PythonDirectScopeBindingKind;
                use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;
                if binding.kind != PythonDirectScopeBindingKind::Import {
                    return None;
                }
                let syntax = crate::imports::python_import_syntaxes_from_node(import, self.source)
                    .into_iter()
                    .find(|syntax| syntax.alias.or(syntax.target) == Some(binding.declaration))?;
                let path = syntax.info.path.as_ref()?;
                match (path.kind, path.segments.as_slice()) {
                    (Some(StructuredImportPathKind::Namespace), [module])
                        if is_typing_module(module) =>
                    {
                        Some((false, true))
                    }
                    (Some(StructuredImportPathKind::ImportFrom), [module, member])
                        if is_typing_module(module) && member == "final" =>
                    {
                        Some((true, false))
                    }
                    _ => None,
                }
            });
        if !proof
            .is_some_and(|(is_direct, is_namespace)| if direct { is_direct } else { is_namespace })
        {
            return false;
        }
        let mut steps = 0usize;
        let mut step = || {
            steps += 1;
            steps <= 1_000_000
        };
        let mut parent = reference.parent();
        while let Some(node) = parent {
            if !step() {
                return false;
            }
            if node.kind() == "class_definition"
                && node.child_by_field_name("body").is_some_and(|body| {
                    body.start_byte() <= reference.start_byte()
                        && reference.end_byte() <= body.end_byte()
                })
            {
                // A private class binding such as `__seal` is compiled as
                // `_A__seal` and can shadow that module spelling.
                let class_name = node
                    .child_by_field_name("name")
                    .map(|class_name| node_text(class_name, self.source).trim_start_matches('_'));
                if class_name.is_some_and(|class_name| {
                    !class_name.is_empty()
                        && name
                            .strip_prefix('_')
                            .and_then(|name| name.strip_prefix(class_name))
                            .is_some_and(|suffix| suffix.starts_with("__"))
                }) {
                    return false;
                }
                let key = (node.id(), name.to_owned());
                let binds = if let Some(binds) = self.class_bindings.get(&key) {
                    Some(*binds)
                } else {
                    let binds = python_module_or_class_scope_binds_name_bounded(
                        node,
                        name,
                        self.source,
                        &mut step,
                    );
                    if let Some(binds) = binds {
                        self.class_bindings.insert(key, binds);
                    }
                    binds
                };
                if binds != Some(false) {
                    return false;
                }
                break;
            }
            parent = node.parent();
        }
        true
    }
}

#[cfg(test)]
mod final_dispatch_tests {
    use super::PythonFinalDispatch;
    use brokk_bifrost_core::analyzer::model::DispatchExtensibility::{Closed, Open};

    #[test]
    fn final_decorator_requires_unique_visible_typing_binding() {
        for (source, expected) in [
            (
                "from typing import final as sealed\nclass A:\n @sealed\n def f(self): pass\n",
                Closed,
            ),
            (
                "from typing_extensions import final\nclass A:\n @final\n def f(self): pass\n",
                Closed,
            ),
            (
                "import typing as t\nclass A:\n @t.final\n def f(self): pass\n",
                Closed,
            ),
            (
                "from typing import final\nclass A:\n final = x\n @final\n def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final\nfinal = x\nclass A:\n @final\n def f(self): pass\n",
                Open,
            ),
            (
                "try:\n from typing import final\nexcept ImportError:\n from typing_extensions import final\nclass A:\n @final\n def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final\nfrom x import *\nclass A:\n @final\n def f(self): pass\n",
                Open,
            ),
            (
                "from decorators import *\nif enabled:\n from typing import final\nclass A:\n @final\n def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final\ndef g():\n global final\n final = x\nclass A:\n @final\n def f(self): pass\n",
                Open,
            ),
            (
                "class A:\n @classmethod\n def f(self): pass\nfrom typing import final as classmethod\n",
                Open,
            ),
            (
                "if c:\n from typing import final\nclass A:\n @final\n def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final\ndef factory():\n @final\n class A:\n  def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final\ndef factory():\n class A:\n  @final\n  def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final\nclass A:\n def f(self): pass\n if c:\n  @final\n  def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final\nif c:\n @final\n class A:\n  def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final as _A__seal\nclass A:\n __seal = custom\n @_A__seal\n def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final as __seal\nclass A:\n @__seal\n def f(self): pass\n",
                Open,
            ),
            (
                "from typing import final\nclass A:\n @final()\n def f(self): pass\n",
                Open,
            ),
            ("from typing import final\n@final\ndef f(): pass\n", Open),
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let mut stack = vec![tree.root_node()];
            let mut function = None;
            while let Some(node) = stack.pop() {
                if node.kind() == "function_definition"
                    && node
                        .child_by_field_name("name")
                        .is_some_and(|name| super::node_text(name, source) == "f")
                {
                    function = Some(node);
                    break;
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            let actual =
                PythonFinalDispatch::new(tree.root_node(), source).dispatch(function.unwrap());
            assert_eq!(actual, expected, "{source}");
        }
    }
}
