use crate::analyzer::js_ts::semantic::*;

use brokk_bifrost_analysis::analyzer::semantic::lowering::field_matches;
pub(super) use brokk_bifrost_core::analyzer::structural::adapter_helpers::first_named_child;
use brokk_bifrost_core::analyzer::tree_walk::parent_if_field;

use crate::analyzer::js_ts::semantic::values::stable_member_key;

pub(in crate::analyzer::js_ts::semantic) fn declaration_container_kind(
    node: Node<'_>,
) -> Option<DeclarationSegmentKind> {
    match node.kind() {
        "internal_module" => Some(DeclarationSegmentKind::Namespace),
        "class"
        | "class_declaration"
        | "abstract_class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "type_alias_declaration" => Some(DeclarationSegmentKind::Type),
        _ => None,
    }
}

pub(in crate::analyzer::js_ts::semantic) fn declaration_container_name(
    source: &str,
    node: Node<'_>,
) -> Option<Box<str>> {
    brokk_bifrost_analysis::analyzer::common::declaration_container_name(source, node)
        .or_else(|| enclosing_binding(source, node).map(|binding| binding.name))
}

struct EnclosingBinding {
    name: Box<str>,
}

pub(in crate::analyzer::js_ts::semantic) fn callable_name(
    source: &str,
    node: Node<'_>,
) -> Option<Box<str>> {
    if node.kind() == "program" {
        return Some(
            brokk_bifrost_analysis::analyzer::semantic::FILE_INITIALIZER_SEGMENT_NAME.into(),
        );
    }

    if matches!(node.kind(), "field_definition" | "public_field_definition") {
        let name = node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("property"))?;
        if name.kind() == "computed_property_name" {
            return None;
        }
        return nonempty_node_text(source, name).map(Box::<str>::from);
    }

    if let Some(name) = node
        .child_by_field_name("name")
        .and_then(|name| nonempty_node_text(source, name))
        .map(Box::<str>::from)
    {
        return Some(name);
    }

    enclosing_binding(source, node).map(|binding| binding.name)
}

fn enclosing_binding(source: &str, node: Node<'_>) -> Option<EnclosingBinding> {
    let mut value = node;
    loop {
        let parent = value.parent()?;
        match parent.kind() {
            "parenthesized_expression" => {
                if first_non_extra_named_child(parent).is_some_and(|child| child.id() == value.id())
                {
                    value = parent;
                    continue;
                }
                return None;
            }
            "as_expression" | "satisfies_expression" | "non_null_expression" | "type_assertion" => {
                if ts_type_wrapper_operand(parent).is_some_and(|child| child.id() == value.id()) {
                    value = parent;
                    continue;
                }
                return None;
            }
            "variable_declarator" => {
                if !field_matches(parent, "value", value) {
                    return None;
                }
                let name = parent.child_by_field_name("name")?;
                return simple_binding_name(source, name).map(|name| EnclosingBinding { name });
            }
            "assignment_expression" => {
                if !field_matches(parent, "right", value) {
                    return None;
                }
                let left = parent.child_by_field_name("left")?;
                return assignment_binding(source, left);
            }
            "pair" => {
                if !field_matches(parent, "value", value) {
                    return None;
                }
                let key = parent.child_by_field_name("key")?;
                return simple_binding_name(source, key).map(|name| EnclosingBinding { name });
            }
            "public_field_definition" | "field_definition" => {
                if !field_matches(parent, "value", value) {
                    return None;
                }
                let name = parent
                    .child_by_field_name("name")
                    .or_else(|| parent.child_by_field_name("property"))?;
                return simple_binding_name(source, name).map(|name| EnclosingBinding { name });
            }
            _ => return None,
        }
    }
}

fn assignment_binding(source: &str, left: Node<'_>) -> Option<EnclosingBinding> {
    if left.kind() == "identifier" {
        return simple_binding_name(source, left).map(|name| EnclosingBinding { name });
    }
    if left.kind() == "member_expression" {
        let property = left.child_by_field_name("property")?;
        return simple_binding_name(source, property).map(|name| EnclosingBinding { name });
    }
    None
}

fn has_children_in_field(parent: Node<'_>, field: &str) -> bool {
    let mut cursor = parent.walk();
    parent
        .children_by_field_name(field, &mut cursor)
        .next()
        .is_some()
}

fn simple_binding_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    matches!(
        node.kind(),
        "identifier" | "property_identifier" | "private_property_identifier" | "type_identifier"
    )
    .then(|| nonempty_node_text(source, node))
    .flatten()
    .map(Box::<str>::from)
}

pub(in crate::analyzer::js_ts::semantic) fn callable_shape<'tree>(
    node: Node<'tree>,
) -> Option<(
    ProcedureKind,
    DeclarationSegmentKind,
    Node<'tree>,
    ProcedureProperties,
)> {
    let (kind, segment_kind, body, generator, is_static, is_synthetic) = match node.kind() {
        // The module body executes file-scope statements, so it is a procedure
        // in its own right: without it a file-scope load could never join an
        // executable `MemoryLoad` (#3374). Its statements are not a block, so
        // the body is the program node itself. A module scope that holds only
        // declarations has no statement to run and stays outside the frame.
        "program" => {
            if !module_body_has_statements(node) {
                return None;
            }
            (
                ProcedureKind::Initializer,
                DeclarationSegmentKind::Initializer,
                node,
                false,
                true,
                true,
            )
        }
        "function_declaration" | "function_expression" => (
            ProcedureKind::Function,
            DeclarationSegmentKind::Function,
            node.child_by_field_name("body")?,
            false,
            false,
            false,
        ),
        "generator_function_declaration" | "generator_function" => (
            ProcedureKind::Function,
            DeclarationSegmentKind::Function,
            node.child_by_field_name("body")?,
            true,
            false,
            false,
        ),
        "arrow_function" => (
            ProcedureKind::Lambda,
            DeclarationSegmentKind::Lambda,
            node.child_by_field_name("body")?,
            false,
            false,
            false,
        ),
        "method_definition" => (
            ProcedureKind::Method,
            DeclarationSegmentKind::Method,
            node.child_by_field_name("body")?,
            has_child_kind(node, "*"),
            has_child_kind(node, "static") || has_child_kind(node, "static get"),
            false,
        ),
        "class_static_block" => (
            ProcedureKind::Initializer,
            DeclarationSegmentKind::Initializer,
            node.child_by_field_name("body")?,
            false,
            true,
            false,
        ),
        "field_definition" | "public_field_definition" => (
            ProcedureKind::Initializer,
            DeclarationSegmentKind::Initializer,
            node.child_by_field_name("value")?,
            false,
            has_child_kind(node, "static"),
            false,
        ),
        _ => return None,
    };
    let mut cursor = node.walk();
    let is_async = node
        .children(&mut cursor)
        .any(|child| child.kind() == "async");
    Some((
        kind,
        segment_kind,
        body,
        ProcedureProperties {
            is_async,
            is_generator: generator,
            is_static,
            is_synthetic,
            invocation: if generator {
                ProcedureInvocationKind::Deferred
            } else {
                ProcedureInvocationKind::Immediate
            },
            ..ProcedureProperties::new(brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation)
        },
    ))
}

/// Whether the class body holding this member declares a `private
/// constructor`.
///
/// TypeScript has no `final` keyword; a private constructor is the language's
/// own statement that the class cannot be extended (`class D extends C`
/// refuses to compile), so no subclass, and therefore no override of the
/// member, exists. That is the same closed-dispatch declaration Java spells
/// `final` and Python spells `@final` (#2717). The caller gates this on the
/// TypeScript dialect: JavaScript has no accessibility modifiers, so no JS
/// class can make the statement.
pub(in crate::analyzer::js_ts::semantic) fn enclosing_class_has_private_constructor(
    source: &str,
    node: Node<'_>,
) -> bool {
    let Some(class_body) = node.parent().filter(|parent| parent.kind() == "class_body") else {
        return false;
    };
    let mut cursor = class_body.walk();
    class_body.named_children(&mut cursor).any(|member| {
        member.kind() == "method_definition"
            && member
                .child_by_field_name("name")
                .and_then(|name| nonempty_node_text(source, name))
                .is_some_and(|name| name == "constructor")
            && {
                let mut modifiers = member.walk();
                member.children(&mut modifiers).any(|child| {
                    child.kind() == "accessibility_modifier"
                        && nonempty_node_text(source, child).is_some_and(|text| text == "private")
                })
            }
    })
}

pub(in crate::analyzer::js_ts::semantic) fn callable_field_belongs_to_procedure(
    callable_kind: &str,
    field: Option<&str>,
) -> bool {
    match callable_kind {
        "field_definition" | "public_field_definition" => field == Some("value"),
        "method_definition" => !matches!(field, Some("name" | "decorator")),
        _ => true,
    }
}

/// A statement that declares a name or a type in the file scope instead of
/// executing in the module body's value flow.
///
/// The file scope owns exactly the declarations that are direct statements of
/// the module body, so only such a child is a file-scope declaration. The
/// module body frame is the frame of the statements around them, and it lists
/// each declaration as a sibling rather than as a child: the declared
/// procedure and declaration container keep the file scope as their lexical
/// parent and declaration path, exactly as Ruby and Scala enumerate the
/// members of a synthetic body. The body then schedules only the statements it
/// actually runs (#3374).
///
/// An `export` wrapper is transparent: `export function f() {}` declares `f`
/// in the file scope exactly as the unwrapped form does, while
/// `export const x = ...` and `export default <expression>` execute in the
/// body and stay with it.
pub(in crate::analyzer::js_ts::semantic) fn is_file_scope_declaration(node: Node<'_>) -> bool {
    if !node
        .parent()
        .is_some_and(|parent| parent.kind() == "program")
    {
        return false;
    }
    let declaration = if node.kind() == "export_statement" {
        match node.child_by_field_name("declaration") {
            Some(declaration) => declaration,
            None => return false,
        }
    } else {
        node
    };
    matches!(
        declaration.kind(),
        "function_declaration"
            | "generator_function_declaration"
            | "function_signature"
            | "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "type_alias_declaration"
            | "internal_module"
            // `declare ...` is ambient: it declares names and types for the
            // type checker and emits no runtime value flow at all (#3374).
            | "ambient_declaration"
    )
}

/// Whether the module body has a statement for its frame to run.
///
/// A comment is not a statement, and a file-scope declaration is enumerated as
/// a sibling of the frame. A module scope without a statement therefore has no
/// value flow to lower and allocates no frame.
pub(in crate::analyzer::js_ts::semantic) fn module_body_has_statements(node: Node<'_>) -> bool {
    assert_eq!(node.kind(), "program");
    named_children(node)
        .into_iter()
        .any(|child| child.kind() != "comment" && !is_file_scope_declaration(child))
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::analyzer::js_ts::semantic) struct ClassDefinitionEvaluation<'tree> {
    pub(in crate::analyzer::js_ts::semantic) expressions: Vec<Node<'tree>>,
    pub(in crate::analyzer::js_ts::semantic) has_decorators: bool,
}

pub(in crate::analyzer::js_ts::semantic) fn class_definition_expressions<'tree>(
    class: Node<'tree>,
    cancellation: &CancellationToken,
) -> Result<ClassDefinitionEvaluation<'tree>, LoweringCancelled> {
    let mut expressions = Vec::new();
    let mut has_decorators = false;
    let mut cursor = class.walk();
    for child in class.named_children(&mut cursor) {
        if cancellation.is_cancelled() {
            return Err(LoweringCancelled);
        }
        match child.kind() {
            "decorator" => has_decorators = true,
            "class_heritage" => {
                let mut heritage_cursor = child.walk();
                for heritage in child.named_children(&mut heritage_cursor) {
                    if cancellation.is_cancelled() {
                        return Err(LoweringCancelled);
                    }
                    match heritage.kind() {
                        "extends_clause" => {
                            let mut extends_cursor = heritage.walk();
                            for (index, value) in heritage.children(&mut extends_cursor).enumerate()
                            {
                                if cancellation.is_cancelled() {
                                    return Err(LoweringCancelled);
                                }
                                if heritage.field_name_for_child(index as u32) == Some("value") {
                                    expressions.push(value);
                                }
                            }
                        }
                        "implements_clause" => {}
                        _ => expressions.push(heritage),
                    }
                }
            }
            "class_body" => {
                let mut body_cursor = child.walk();
                for member in child.named_children(&mut body_cursor) {
                    if cancellation.is_cancelled() {
                        return Err(LoweringCancelled);
                    }
                    if member.kind() == "decorator" {
                        has_decorators = true;
                    } else {
                        has_decorators |= member_has_decorators(member, cancellation)?;
                        if let Some(name) = runtime_computed_member_name(member) {
                            expressions.push(name);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(ClassDefinitionEvaluation {
        expressions,
        has_decorators,
    })
}

fn member_has_decorators(
    member: Node<'_>,
    cancellation: &CancellationToken,
) -> Result<bool, LoweringCancelled> {
    if has_children_in_field(member, "decorator") {
        return Ok(true);
    }
    let Some(parameters) = member.child_by_field_name("parameters") else {
        return Ok(false);
    };
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        if cancellation.is_cancelled() {
            return Err(LoweringCancelled);
        }
        if has_children_in_field(parameter, "decorator") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn runtime_computed_member_name(member: Node<'_>) -> Option<Node<'_>> {
    let executes_at_runtime = match member.kind() {
        "method_definition" | "field_definition" => true,
        "public_field_definition" => {
            !has_child_kind(member, "abstract") && !has_child_kind(member, "declare")
        }
        _ => false,
    };
    executes_at_runtime
        .then(|| {
            member
                .child_by_field_name("name")
                .or_else(|| member.child_by_field_name("property"))
        })
        .flatten()
        .filter(|name| name.kind() == "computed_property_name")
}

pub(super) use brokk_bifrost_core::analyzer::tree_walk::named_children;

pub(in crate::analyzer::js_ts::semantic) fn has_nested_parameter_defaults(node: Node<'_>) -> bool {
    let Some(parameters) = node.child_by_field_name("parameters") else {
        return false;
    };
    for parameter in named_children(parameters) {
        let binding = match parameter.kind() {
            "required_parameter" | "optional_parameter" => parameter.child_by_field_name("pattern"),
            "assignment_pattern" => parameter.child_by_field_name("left"),
            _ => Some(parameter),
        };
        let Some(binding) = binding else {
            continue;
        };
        let mut stack = vec![binding];
        while let Some(current) = stack.pop() {
            if current.kind() == "assignment_pattern" {
                return true;
            }
            stack.extend(named_children(current));
        }
    }
    false
}

pub(in crate::analyzer::js_ts::semantic) fn declaration_initializers(
    node: Node<'_>,
) -> Vec<Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|child| child.kind() == "variable_declarator")
        .filter_map(|declarator| declarator.child_by_field_name("value"))
        .collect()
}

pub(in crate::analyzer::js_ts::semantic) fn if_alternative_body(alternative: Node<'_>) -> Node<'_> {
    if alternative.kind() == "else_clause" {
        first_non_extra_named_child(alternative).unwrap_or(alternative)
    } else {
        alternative
    }
}

pub(in crate::analyzer::js_ts::semantic) fn abrupt_dependencies(node: Node<'_>) -> Vec<Node<'_>> {
    match node.kind() {
        "statement_block" | "program" => named_children(node)
            .into_iter()
            .filter(|child| child.kind() != "comment")
            .collect(),
        "if_statement" => {
            let mut children = Vec::with_capacity(2);
            if let Some(consequence) = node.child_by_field_name("consequence") {
                children.push(consequence);
            }
            if let Some(alternative) = node.child_by_field_name("alternative") {
                children.push(if_alternative_body(alternative));
            }
            children
        }
        "try_statement" => {
            let mut children = Vec::with_capacity(3);
            if let Some(body) = node.child_by_field_name("body") {
                children.push(body);
            }
            if let Some(handler) = node
                .child_by_field_name("handler")
                .and_then(|handler| handler.child_by_field_name("body"))
            {
                children.push(handler);
            }
            if let Some(finalizer) = node
                .child_by_field_name("finalizer")
                .and_then(|finalizer| finalizer.child_by_field_name("body"))
            {
                children.push(finalizer);
            }
            children
        }
        "labeled_statement" => node.child_by_field_name("body").into_iter().collect(),
        "else_clause" => first_non_extra_named_child(node).into_iter().collect(),
        "export_statement" => node
            .child_by_field_name("declaration")
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

pub(in crate::analyzer::js_ts::semantic) fn required_field<'tree>(
    node: Node<'tree>,
    field: &str,
) -> Result<Node<'tree>, TsLoweringError> {
    brokk_bifrost_analysis::analyzer::semantic::lowering::required_field_or_else(
        node,
        field,
        missing_field,
    )
}

pub(in crate::analyzer::js_ts::semantic) fn js_ts_local_scope(
    node: Node<'_>,
) -> Option<(usize, usize)> {
    let is_var = node.parent().is_some_and(|parent| {
        parent.kind() == "variable_declaration"
            || (parent.kind() == "for_in_statement" && has_child_kind(parent, "var"))
    });
    let mut current = node.parent();
    while let Some(parent) = current {
        let is_scope = if is_var {
            brokk_bifrost_js_ts::syntax::js_ts_is_var_scope_kind(parent.kind())
        } else {
            matches!(
                parent.kind(),
                "program"
                    | "statement_block"
                    | "for_statement"
                    | "for_in_statement"
                    | "switch_body"
                    | "catch_clause"
            )
        };
        if is_scope {
            return Some((parent.start_byte(), parent.end_byte()));
        }
        current = parent.parent();
    }
    None
}

pub(in crate::analyzer::js_ts::semantic) fn body_contains_free_this(
    body: Node<'_>,
    callable: Node<'_>,
    cancellation: &CancellationToken,
) -> Result<bool, LoweringCancelled> {
    brokk_bifrost_analysis::analyzer::semantic::lowering::body_contains_matching_node(
        body,
        cancellation,
        |node| is_js_ts_procedure_execution_boundary(node, body, callable),
        |node| node.kind() == "this",
    )
}

/// The value kind one expression node mints. A value is minted once per node,
/// so every lowering path must agree on it: a literal whose value the source
/// fixes publishes that value, including a negated numeric literal.
pub(in crate::analyzer::js_ts::semantic) fn expression_value_kind(
    source: &str,
    node: Node<'_>,
) -> SemanticValueKind {
    match node.kind() {
        "class" => SemanticValueKind::Callable,
        kind if is_callable_kind(kind) => SemanticValueKind::Callable,
        "null" => SemanticValueKind::Null,
        "true" => SemanticValueKind::Boolean(true),
        "false" => SemanticValueKind::Boolean(false),
        // BigInt, legacy octal and infinite tokens keep the payload-free kind.
        "number" => {
            signed_numeric_literal_kind(source, node).unwrap_or(SemanticValueKind::Constant)
        }
        "unary_expression" => {
            signed_numeric_literal_kind(source, node).unwrap_or(SemanticValueKind::Temporary)
        }
        "string" | "template_string" | "undefined" | "regex" | "string_fragment"
        | "escape_sequence" => SemanticValueKind::Constant,
        "meta_property" if has_child_kind(node, "import") => {
            SemanticValueKind::LanguageDefined("js.import_meta".into())
        }
        _ => SemanticValueKind::Temporary,
    }
}

/// The typed constant a numeric literal, optionally under one direct unary
/// minus, denotes. An integer within the exact safe range publishes as an
/// integer; every other finite Number publishes its binary64 bits. `-0` is the
/// integer zero: it differs from `+0` only under division and `Object.is`,
/// which publish no scalar fact.
pub(in crate::analyzer::js_ts::semantic) fn signed_numeric_literal_kind(
    source: &str,
    node: Node<'_>,
) -> Option<SemanticValueKind> {
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
    let value = signed_numeric_literal_value(source, node)?;
    if !value.is_finite() {
        return None;
    }
    Some(if value.fract() == 0.0 && value.abs() <= MAX_SAFE_INTEGER {
        if value >= 0.0 {
            SemanticValueKind::UnsignedInteger(value as u128)
        } else {
            SemanticValueKind::SignedInteger(value as i128)
        }
    } else {
        SemanticValueKind::FloatingPoint {
            bits: value.to_bits(),
        }
    })
}

/// The identifier operand and exact offset of `x + c`, `c + x` or `x - c`,
/// where `c` is an integer literal (optionally directly negated). On a Number
/// operand the result is the operand plus the offset; any other operand
/// converts or concatenates, which a consumer that computes offsets only on
/// known integer facts never mistakes for addition.
pub(in crate::analyzer::js_ts::semantic) fn integer_offset_operand<'tree>(
    source: &str,
    node: Node<'tree>,
) -> Option<(Node<'tree>, SignedIntegerMagnitude)> {
    if node.kind() != "binary_expression" {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    let operator = node.child_by_field_name("operator")?.kind();
    brokk_bifrost_analysis::analyzer::semantic::type_flow::integer_offset_from_binary_operands(
        operator,
        left,
        right,
        |literal| {
            let constant = integer_literal_value(source, literal)?;
            Some(SignedIntegerMagnitude::new(
                constant < 0,
                constant.unsigned_abs(),
            ))
        },
    )
}

/// The exact safe integer a numeric literal (optionally directly negated)
/// denotes.
pub(in crate::analyzer::js_ts::semantic) fn integer_literal_value(
    source: &str,
    node: Node<'_>,
) -> Option<i128> {
    match signed_numeric_literal_kind(source, node)? {
        SemanticValueKind::UnsignedInteger(value) => {
            Some(i128::try_from(value).expect("a safe integer literal fits i128"))
        }
        SemanticValueKind::SignedInteger(value) => Some(value),
        _ => None,
    }
}

/// Whether `node` is a literal of a primitive value. Converting a primitive
/// to a number or primitive runs no user code.
pub(in crate::analyzer::js_ts::semantic) fn is_primitive_literal(
    source: &str,
    node: Node<'_>,
) -> bool {
    matches!(node.kind(), "number" | "string" | "true" | "false" | "null")
        || signed_numeric_literal_value(source, node).is_some()
}

/// The Number value of a numeric literal, or of one directly negated with
/// unary minus (`-5`, not `-(5)`).
pub(in crate::analyzer::js_ts::semantic) fn signed_numeric_literal_value(
    source: &str,
    node: Node<'_>,
) -> Option<f64> {
    match node.kind() {
        "number" => numeric_literal_value(source, node),
        "unary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "-") =>
        {
            numeric_literal_value(source, node.child_by_field_name("argument")?).map(|value| -value)
        }
        _ => None,
    }
}

/// The Number value of one `number` token under ECMAScript numeric-literal
/// semantics: numeric separators, `0x`/`0o`/`0b` integers and decimal
/// literals with fraction and exponent, each rounded to binary64 the way the
/// language does (Rust's float parsing and integer conversion both round to
/// nearest, ties to even). A BigInt (`10n`) is not a Number, and a
/// leading-zero decimal (`017`, `08`) is a sloppy-mode legacy form, so both
/// return `None`; so does a non-decimal integer wider than 128 bits.
pub(in crate::analyzer::js_ts::semantic) fn numeric_literal_value(
    source: &str,
    node: Node<'_>,
) -> Option<f64> {
    if node.kind() != "number" {
        return None;
    }
    let text = node_text(source, node)?;
    if text.ends_with('n') {
        return None;
    }
    let without_separators = |digits: &str| digits.replace('_', "");
    let radix = match text.as_bytes() {
        [b'0', b'x' | b'X', ..] => Some(16),
        [b'0', b'o' | b'O', ..] => Some(8),
        [b'0', b'b' | b'B', ..] => Some(2),
        [b'0', next, ..] if next.is_ascii_digit() || *next == b'_' => return None,
        _ => None,
    };
    match radix {
        Some(radix) => u128::from_str_radix(&without_separators(&text[2..]), radix)
            .ok()
            .map(|value| value as f64),
        None => without_separators(text).parse::<f64>().ok(),
    }
}

pub(in crate::analyzer::js_ts::semantic) fn is_callable_kind(kind: &str) -> bool {
    brokk_bifrost_js_ts::syntax::is_function_like(kind)
}

// A concise body or field value can itself be a different procedure's
// callable. Its creation executes here, but its parameters and body do not.
pub(in crate::analyzer::js_ts::semantic) fn is_js_ts_procedure_execution_boundary(
    node: Node<'_>,
    root: Node<'_>,
    callable: Node<'_>,
) -> bool {
    (node.id() == root.id() && node.id() != callable.id() && is_callable_kind(node.kind()))
        || is_js_ts_nested_execution_boundary(node, root)
}

pub(in crate::analyzer::js_ts::semantic) fn is_js_ts_nested_execution_boundary(
    node: Node<'_>,
    traversal_root: Node<'_>,
) -> bool {
    is_js_ts_nested_execution_boundary_with_parent(node, traversal_root, || node.parent())
}

pub(in crate::analyzer::js_ts::semantic) fn is_js_ts_nested_execution_boundary_with_parent<
    'tree,
>(
    node: Node<'tree>,
    traversal_root: Node<'tree>,
    parent: impl FnOnce() -> Option<Node<'tree>>,
) -> bool {
    // Callers choose how to treat the root. Some scans inspect the root
    // expression itself even when it creates a nested callable.
    if node.id() == traversal_root.id() {
        return false;
    }
    if is_callable_kind(node.kind()) && node.kind() != "method_definition" {
        return true;
    }
    if node.kind() == "class_static_block" {
        return true;
    }
    parent().is_some_and(|parent| match parent.kind() {
        "field_definition" | "public_field_definition" => field_matches(parent, "value", node),
        "method_definition" => !field_matches(parent, "name", node),
        _ => false,
    })
}

pub(in crate::analyzer::js_ts::semantic) fn is_runtime_leaf(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "shorthand_property_identifier"
            | "property_identifier"
            | "private_property_identifier"
            | "statement_identifier"
            | "type_identifier"
            | "jsx_identifier"
            | "jsx_namespace_name"
            | "jsx_text"
            | "html_character_reference"
            | "string"
            | "string_fragment"
            | "escape_sequence"
            | "number"
            | "regex"
            | "true"
            | "false"
            | "null"
            | "undefined"
            | "this"
            | "super"
            | "meta_property"
            | "optional_chain"
            | "comment"
    )
}

pub(super) use brokk_bifrost_core::analyzer::tree_walk::has_child_of_kind as has_child_kind;

/// TypeScript's `undefined` literal type does not read a value binding.
pub(in crate::analyzer::js_ts::semantic) fn is_type_only_undefined(node: Node<'_>) -> bool {
    node.kind() == "undefined"
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "literal_type")
}

/// A binding pattern whose first two elements are binders. Elisions before or
/// between them are rejected; trailing elisions only skip ignored slots.
pub(in crate::analyzer::js_ts::semantic) fn two_entry_binders(
    pattern: Node<'_>,
) -> Option<[Node<'_>; 2]> {
    if pattern.kind() != "array_pattern" {
        return None;
    }
    let mut cursor = pattern.walk();
    let children: Vec<_> = pattern
        .children(&mut cursor)
        .filter(|node| node.kind() != "comment")
        .collect();
    let [open, first, comma, second, rest @ ..] = children.as_slice() else {
        return None;
    };
    if open.kind() != "["
        || comma.kind() != ","
        || !is_js_ts_binding_name_kind(first.kind())
        || !is_js_ts_binding_name_kind(second.kind())
        || !matches!(rest, [ignored @ .., close]
            if close.kind() == "]" && ignored.iter().all(|node| node.kind() == ","))
    {
        return None;
    }
    Some([*first, *second])
}

pub(in crate::analyzer::js_ts::semantic) fn simple_for_of_binding(
    statement: Node<'_>,
) -> Option<Node<'_>> {
    if statement.kind() != "for_in_statement"
        || statement
            .child_by_field_name("operator")
            .is_none_or(|operator| operator.kind() != "of")
        || !["const", "let", "var"]
            .into_iter()
            .any(|kind| has_child_kind(statement, kind))
    {
        return None;
    }
    let pattern = statement.child_by_field_name("left")?;
    two_entry_binders(pattern).map(|_| pattern)
}

/// One source-ordered step in lowering a destructuring binding pattern.
#[derive(Clone, Copy, Debug)]
pub(in crate::analyzer::js_ts::semantic) enum PatternWriteStep<'tree> {
    /// A computed property key, evaluated unconditionally before its value.
    ComputedKey(Node<'tree>),
    /// A default value, evaluated only when the destructured element is
    /// `undefined`.
    Default {
        node: Node<'tree>,
        parent: usize,
        output: usize,
    },
    /// An implicit extraction of the destructured value: an object pattern
    /// coerces its operand, a property read runs a getter or proxy trap, an
    /// array pattern gets an iterator, and an iterator step reads the next
    /// element. Every one of them can throw.
    Extract {
        node: Node<'tree>,
        parent: usize,
        output: usize,
    },
    /// A binder that names a local to write.
    Binder(Node<'tree>, usize),
    /// Pattern syntax this walker cannot classify. Lowering fails closed at
    /// this node instead of silently skipping a binder.
    Unsupported(Node<'tree>),
}

/// The first named child of `node` that is not an extra node.
///
/// Tree-sitter parses comments as named extra nodes, so `named_child(0)` can
/// return a comment that sits before the syntax a walker wants.
fn first_non_extra_named_child(node: Node<'_>) -> Option<Node<'_>> {
    named_children(node)
        .into_iter()
        .find(|child| !child.is_extra())
}

/// The named children of a pattern node in source order, without extras.
///
/// Comments are named extra nodes, and an extra is never an element of the
/// pattern.
fn pattern_children<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    named_children(node)
        .into_iter()
        .filter(|child| !child.is_extra())
        .collect()
}

/// Decompose a binding pattern into the evaluation, extraction, and write
/// steps of a destructuring declarator, in specification order.
///
/// The walk is iterative so a deeply nested pattern cannot overflow the stack.
/// Holes in an array pattern emit nothing: the commas that spell them are not
/// named children. A binder's write follows its key and default, and a default
/// follows the binder it may read.
///
/// Destructuring is not a pure match: entering an object pattern coerces its
/// operand, every property read can run a getter or proxy trap, entering an
/// array pattern gets an iterator, each array element and rest element
/// advances or drains one, and leaving an array pattern without a trailing
/// rest steps past trailing holes and closes the iterator (`IteratorClose` can
/// call a user `return()`). Each of those operations emits an [`Extract`] step
/// at the point the specification performs it, so lowering can route its
/// implicit exception to the enclosing handler or cleanup. A nested pattern's
/// entry extraction follows the enclosing element's extraction and default.
///
/// [`Extract`]: PatternWriteStep::Extract
pub(in crate::analyzer::js_ts::semantic) fn pattern_write_steps<'tree>(
    pattern: Node<'tree>,
) -> Vec<PatternWriteStep<'tree>> {
    enum Pending<'tree> {
        Visit(Node<'tree>, usize),
        Extract(Node<'tree>, usize),
        Close(Node<'tree>, usize),
    }
    let mut steps = Vec::new();
    let mut pending = vec![Pending::Visit(pattern, 0)];
    let mut next_slot = 1;
    while let Some(work) = pending.pop() {
        let (node, slot) = match work {
            Pending::Extract(node, parent) => {
                let output = next_slot;
                next_slot += 1;
                steps.push(PatternWriteStep::Extract {
                    node,
                    parent,
                    output,
                });
                pending.push(Pending::Visit(node, output));
                continue;
            }
            Pending::Close(node, parent) => {
                let output = next_slot;
                next_slot += 1;
                steps.push(PatternWriteStep::Extract {
                    node,
                    parent,
                    output,
                });
                continue;
            }
            Pending::Visit(node, slot) => (node, slot),
        };
        match node.kind() {
            kind if is_js_ts_binding_name_kind(kind)
                || kind == "type_identifier"
                || kind == "shorthand_property_identifier_pattern" =>
            {
                steps.push(PatternWriteStep::Binder(node, slot));
            }
            "array_pattern" | "object_pattern" => {
                // Pattern entry can throw, but does not change its operand.
                let output = next_slot;
                next_slot += 1;
                steps.push(PatternWriteStep::Extract {
                    node,
                    parent: slot,
                    output,
                });
                let children = pattern_children(node);
                if node.kind() == "array_pattern"
                    && !children
                        .last()
                        .is_some_and(|child| child.kind() == "rest_pattern")
                {
                    pending.push(Pending::Close(node, output));
                }
                for child in children.into_iter().rev() {
                    if node.kind() == "array_pattern" {
                        pending.push(if child.kind() == "rest_pattern" {
                            Pending::Visit(child, output)
                        } else {
                            Pending::Extract(child, output)
                        });
                    } else if matches!(
                        child.kind(),
                        "shorthand_property_identifier_pattern" | "object_assignment_pattern"
                    ) {
                        pending.push(Pending::Extract(child, slot));
                    } else {
                        pending.push(Pending::Visit(child, slot));
                    }
                }
            }
            "pair_pattern" => {
                let Some(value) = node.child_by_field_name("value") else {
                    steps.push(PatternWriteStep::Unsupported(node));
                    continue;
                };
                let key = node.child_by_field_name("key");
                if let Some(key) = key {
                    if key.kind() == "computed_property_name" {
                        match first_non_extra_named_child(key) {
                            Some(expression) => {
                                steps.push(PatternWriteStep::ComputedKey(expression))
                            }
                            None => steps.push(PatternWriteStep::Unsupported(key)),
                        }
                    }
                } else {
                    steps.push(PatternWriteStep::Unsupported(node));
                }
                let output = next_slot;
                next_slot += 1;
                steps.push(PatternWriteStep::Extract {
                    node,
                    parent: slot,
                    output,
                });
                pending.push(Pending::Visit(value, output));
            }
            "object_assignment_pattern" | "assignment_pattern" => {
                let Some(left) = node.child_by_field_name("left") else {
                    steps.push(PatternWriteStep::Unsupported(node));
                    continue;
                };
                let output = next_slot;
                next_slot += 1;
                match node.child_by_field_name("right") {
                    Some(default) => steps.push(PatternWriteStep::Default {
                        node: default,
                        parent: slot,
                        output,
                    }),
                    None => steps.push(PatternWriteStep::Unsupported(node)),
                }
                pending.push(Pending::Visit(left, output));
            }
            "rest_pattern" => {
                let output = next_slot;
                next_slot += 1;
                steps.push(PatternWriteStep::Extract {
                    node,
                    parent: slot,
                    output,
                });
                match first_non_extra_named_child(node) {
                    Some(inner) => pending.push(Pending::Visit(inner, output)),
                    None => steps.push(PatternWriteStep::Unsupported(node)),
                }
            }
            _ => steps.push(PatternWriteStep::Unsupported(node)),
        }
    }
    steps
}

pub(in crate::analyzer::js_ts::semantic) fn short_circuit_operator(
    node: Node<'_>,
) -> Option<&'static str> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find_map(|child| match child.kind() {
            "&&" => Some("&&"),
            "||" => Some("||"),
            "??" => Some("??"),
            _ => None,
        })
}

/// Whether a node directly carries either grammar's optional-chain token.
pub(in crate::analyzer::js_ts) fn has_optional_chain_token(node: Node<'_>) -> bool {
    has_child_kind(node, "?.")
        || node.child_by_field_name("optional_chain").is_some()
        || has_child_kind(node, "optional_chain")
}

/// Follow the continuous chain spine; parentheses end the chain.
pub(in crate::analyzer::js_ts) fn optional_chain_step(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "call_expression" | "instantiation_expression" => node.child_by_field_name("function"),
        "member_expression" | "subscript_expression" => node.child_by_field_name("object"),
        "non_null_expression" | "as_expression" | "satisfies_expression" | "type_assertion" => {
            ts_type_wrapper_operand(node)
        }
        _ => None,
    }
}

/// Follow only callee/object and transparent TypeScript wrappers; parentheses
/// terminate the continuous optional chain.
pub(in crate::analyzer::js_ts::semantic) fn continuous_optional_chain(mut node: Node<'_>) -> bool {
    loop {
        if has_optional_chain_token(node) {
            return true;
        }
        let Some(next) = optional_chain_step(node) else {
            return false;
        };
        node = next;
    }
}

/// Whether an expression is the direct callee of a call or constructor.
/// Call-callee position determines the value's semantic kind, so capture
/// diagnostics can use the same value row that call lowering requests without
/// preloading it as a local. Transparent wrappers have their own expression
/// value and are therefore deliberately not climbed here.
pub(in crate::analyzer::js_ts::semantic) fn is_call_callee(node: Node<'_>) -> bool {
    parent_if_field(node, "call_expression", "function").is_some()
        || parent_if_field(node, "new_expression", "constructor").is_some()
}

pub(in crate::analyzer::js_ts::semantic) fn logical_assignment_operator(
    node: Node<'_>,
) -> Option<&'static str> {
    let operator = node.child_by_field_name("operator")?;
    match operator.kind() {
        "&&=" => Some("&&="),
        "||=" => Some("||="),
        "??=" => Some("??="),
        _ => None,
    }
}

/// Whether `node` is an object literal whose members are all data properties
/// or ordinary methods with distinct stable keys. Each key then names exactly
/// one member, so a literal store or read of that key needs no overwrite
/// reasoning. Duplicate, escaped, quoted and computed keys are rare; such a
/// literal is not plain and its field reads stay unresolved.
pub(in crate::analyzer::js_ts::semantic) fn is_plain_object_literal(
    source: &str,
    node: Node<'_>,
) -> bool {
    if node.kind() != "object" {
        return false;
    }
    let mut keys = HashSet::default();
    named_children(node).into_iter().all(|member| {
        let key = match member.kind() {
            "comment" => return true,
            "shorthand_property_identifier" => Some(member),
            "pair" => member.child_by_field_name("key"),
            "method_definition" => {
                let mut cursor = member.walk();
                if member
                    .children(&mut cursor)
                    .any(|child| matches!(child.kind(), "get" | "set"))
                {
                    return false;
                }
                member.child_by_field_name("name")
            }
            _ => return false,
        };
        key.is_some_and(|key| {
            is_plain_member_key(source, key)
                && stable_member_key(source, key).is_some_and(|field| keys.insert(field))
        })
    })
}

fn is_plain_member_key(source: &str, key: Node<'_>) -> bool {
    match key.kind() {
        // An escape such as `\u0078` spells the same property as `x` under a
        // different text.
        "property_identifier" | "shorthand_property_identifier" => {
            node_text(source, key).is_some_and(|text| text != "__proto__" && !text.contains('\\'))
        }
        "number" => true,
        // String and computed keys can spell `__proto__` or another key
        // indirectly; a template key can also throw during evaluation of the
        // literal itself.
        _ => false,
    }
}

pub(in crate::analyzer::js_ts::semantic) fn operation_can_throw_implicitly(node: Node<'_>) -> bool {
    match node.kind() {
        "unary_expression"
        | "update_expression"
        | "augmented_assignment_expression"
        | "template_string" => true,
        // Intrinsic strict comparison neither coerces operands nor dispatches
        // user code. Operand evaluation still has its own exception gaps.
        "binary_expression" => node
            .child_by_field_name("operator")
            .is_none_or(|operator| !matches!(operator.kind(), "===" | "!==")),
        "assignment_expression" => node.child_by_field_name("left").is_some_and(|left| {
            matches!(left.kind(), "member_expression" | "subscript_expression")
        }),
        _ => false,
    }
}

/// Procedure syntax roles for the shared JavaScript/TypeScript lowering.
/// Procedures are exactly the nodes [`callable_shape`] lowers, so the
/// assessment and the producer agree on ownership.
pub(crate) const PROCEDURE_SYNTAX_ROLES:
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles =
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles {
        statement_kind: js_ts_statement_kind,
        loop_site: js_ts_loop_site,
        loop_site_with_source: None,
        procedure_matches: |_, node| callable_shape(node).is_some(),
        nested_procedure: |node| node.kind() == "class_body" || callable_shape(node).is_some(),
    };

/// A `for` header without a condition spells it as `;` or an empty statement.
fn js_ts_loop_site(
    node: Node<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::loop_facts::LoopSyntax<'_>> {
    use brokk_bifrost_analysis::analyzer::loop_facts::LoopKind;

    use brokk_bifrost_analysis::analyzer::loop_facts::LoopSyntax;
    let kind = match node.kind() {
        "while_statement" => LoopKind::While,
        "for_statement" => LoopKind::For,
        "do_statement" => LoopKind::Do,
        _ => return None,
    };
    Some(LoopSyntax {
        kind,
        body: node.child_by_field_name("body"),
        condition: node
            .child_by_field_name("condition")
            .filter(|condition| !matches!(condition.kind(), ";" | "empty_statement")),
    })
}

/// Classify an executable JavaScript or TypeScript statement. Hoisted
/// function declarations, type-only declarations and class declarations are
/// excluded. A `var` without an initializer is excluded because only its
/// hoisted binding exists; nothing runs at its position. A `for` header's
/// initializer and condition are not statements, although the grammar spells
/// them with statement nodes.
fn js_ts_statement_kind(node: Node<'_>) -> Option<&'static str> {
    if let Some(parent) = node.parent()
        && parent.kind() == "for_statement"
        && parent
            .child_by_field_name("body")
            .is_none_or(|body| body.id() != node.id())
    {
        return None;
    }
    Some(match node.kind() {
        "statement_block" => "block",
        "expression_statement" => "expression",
        "variable_declaration" => {
            let mut cursor = node.walk();
            let initialized = node
                .named_children(&mut cursor)
                .any(|declarator| declarator.child_by_field_name("value").is_some());
            if !initialized {
                return None;
            }
            "local_declaration"
        }
        "lexical_declaration" => "local_declaration",
        "return_statement" => "return",
        "throw_statement" => "throw",
        "break_statement" => "break",
        "continue_statement" => "continue",
        "if_statement" => "if",
        "while_statement" => "while",
        "do_statement" => "do",
        "for_statement" => "for",
        "for_in_statement" => "for_in",
        "switch_statement" => "switch",
        "try_statement" => "try",
        "with_statement" => "with",
        "labeled_statement" => "labeled",
        "debugger_statement" => "debugger",
        "empty_statement" => "empty",
        _ => return None,
    })
}

/// A decoded `undefined` read is the global constant only when no lexical
/// binding, including an undecodable one, can shadow it.
pub(in crate::analyzer::js_ts::semantic) fn is_unbound_global_undefined(
    source: &str,
    node: Node<'_>,
    lexical: &JsTsLexicalBindingIndex,
) -> bool {
    is_js_ts_binding_name_kind(node.kind())
        && node_text(source, node)
            .and_then(decoded_identifier)
            .is_some_and(|name| name == "undefined")
        && !lexical.is_bound_at("undefined", node.start_byte())
}
