//! Shared JavaScript/TypeScript structural specs for `query_code`.

use brokk_bifrost_core::analyzer::tree_walk::has_recovery_ancestor;

use brokk_bifrost_core::analyzer::common::try_node_source_text as node_text;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    CalleeSpineStep, attach_operator_role, attach_positional_argument_roles,
    attach_role_with_derived_name, attach_terminal_callee, field_name_in_parent,
    first_non_extra_named_child, nearest_ancestor, node_range, nth_non_extra_named_child,
    terminal_callee_leaf, unquoted_string_content_span,
};
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    linear_chain_tokens, qualified_chain_root, spelled_generic_arity,
};
use brokk_bifrost_core::analyzer::structural::callable::{
    CallKind, CallSiteContext, CallSiteFacts,
};
use brokk_bifrost_core::analyzer::structural::edges::{
    DEEP_REFERENCE_EDGE_SUPPORT, ReferenceEdgeSupport,
};
use brokk_bifrost_core::analyzer::structural::facts::{
    IntegerLiteralValue, Span, decode_integer_literal_digits,
};
use brokk_bifrost_core::analyzer::structural::kinds::{
    KindRoleSupport, NormalizedKind, Role, RoleCoverage, RoleCoverageGap, RoleCoverageGaps,
};
use brokk_bifrost_core::analyzer::structural::materialization::{
    DeclarationMaterializationSupport, JS_TS_MATERIALIZATION_SUPPORT,
};
use brokk_bifrost_core::analyzer::structural::occurrences::{
    Namespace, OccurrenceRole, OccurrenceRoleSupport, module_path_occurrence_namespace,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    BindingActivation, BindingKind, BindingScopeCandidate, BindingScopeSelection,
    DEEP_LEXICAL_ENVIRONMENT_SUPPORT, HoistingClass, LexicalEnvironmentSupport,
};
use brokk_bifrost_core::analyzer::structural::result_use::{
    CallResultUse, CallResultUseIndex, CallResultUseOpenReason, CallResultUseSite,
    IntentionalDiscardKind,
};
use brokk_bifrost_core::analyzer::structural::routes::{
    CuratedExportSurface, DEEP_IDENTITY_AXES, IdentityRouteSupport, RouteHopKind,
};
use brokk_bifrost_core::analyzer::structural::spec::{
    BindingScopeSelector, CollectionCoverage, CollectionElement, KindRoleCapabilityTable,
    LoopChildFrequency, RoleSink, StructuralSpec,
};
use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;
use brokk_bifrost_core::analyzer::{Language, Range};
use tree_sitter::Node;

/// The left-nested qualified chains of both grammars: expression namespace
/// qualifiers (`nested_identifier`, naming its segment through `property`)
/// and TypeScript qualified type names (`nested_type_identifier`, through
/// `name`).
const JS_TS_PATH_CHAIN: &[(&str, Option<&str>)] = &[
    ("nested_identifier", Some("property")),
    ("nested_type_identifier", Some("name")),
];

#[derive(Debug)]
pub struct JsTsStructuralSpec {
    language: Language,
}

pub static JAVASCRIPT_STRUCTURAL_SPEC: JsTsStructuralSpec = JsTsStructuralSpec {
    language: Language::JavaScript,
};

pub static TYPESCRIPT_STRUCTURAL_SPEC: JsTsStructuralSpec = JsTsStructuralSpec {
    language: Language::TypeScript,
};

/// Classify one exact JavaScript or TypeScript call expression without
/// resolving its callee. The result-use rule is shared by both grammars:
/// expression statements drop a result, while every other ordinary expression
/// context consumes it. `void` is the one explicit discard spelling accepted
/// by the JS/TS adapter.
pub fn js_ts_call_result_use(call: Node<'_>, source: &str) -> CallResultUseSite {
    let default =
        if call.kind() != "call_expression" || call.has_error() || has_recovery_ancestor(call) {
            CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax)
        } else {
            let mut expression = call;
            loop {
                let Some(parent) = expression.parent() else {
                    break CallResultUse::Open(CallResultUseOpenReason::UnclassifiedSyntax);
                };
                if parent.is_error() || parent.is_missing() {
                    break CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax);
                }
                match parent.kind() {
                    "parenthesized_expression"
                        if parent.named_child_count() == 1
                            && parent
                                .named_child(0)
                                .is_some_and(|child| child.id() == expression.id()) =>
                    {
                        expression = parent;
                    }
                    "unary_expression"
                        if parent
                            .child_by_field_name("argument")
                            .is_some_and(|argument| argument.id() == expression.id())
                            && parent
                                .children(&mut parent.walk())
                                .any(|child| child.kind() == "void") =>
                    {
                        break CallResultUse::IntentionalDiscard(
                            IntentionalDiscardKind::JavaScriptVoid,
                        );
                    }
                    "expression_statement"
                        if parent.named_child_count() == 1
                            && parent
                                .named_child(0)
                                .is_some_and(|child| child.id() == expression.id()) =>
                    {
                        break CallResultUse::Discarded;
                    }
                    _ => break CallResultUse::Consumed,
                }
            }
        };
    let discarded = default == CallResultUse::Discarded;
    let mut site = CallResultUseSite::new(call.start_byte(), call.end_byte(), default);
    // Only discarded calls read the certificate. `Discarded` already implies a
    // `call_expression` without errors or recovery ancestors. Nested optional
    // receivers (a?.b.foo()) and parenthesized objects ((s).foo()) are sound:
    // the member call itself is plain.
    if discarded
        && !call.is_missing()
        && call.child_by_field_name("type_arguments").is_none()
        && call
            .child_by_field_name("arguments")
            .is_some_and(|n| n.kind() == "arguments" && !n.is_missing())
        && !call
            .children(&mut call.walk())
            .any(|n| matches!(n.kind(), "optional_chain" | "?."))
        && let Some(member) = call.child_by_field_name("function")
        && member.kind() == "member_expression"
        && !member.has_error()
        && !member.is_missing()
        && !member
            .children(&mut member.walk())
            .any(|n| matches!(n.kind(), "optional_chain" | "?."))
        && member
            .child_by_field_name("object")
            .is_some_and(|n| n.kind() != "super" && !n.is_missing() && !n.has_error())
        && let Some(property) = member.child_by_field_name("property")
        && property.kind() == "property_identifier"
        && !property.is_missing()
        && !property.has_error()
        && let Some(name) = source.get(property.start_byte()..property.end_byte())
        && !name.contains('\\')
    {
        site.static_member_callee =
            Some((property.start_byte(), property.end_byte(), name.to_owned()));
    }
    site
}

/// One source-snapshot index of exact JavaScript/TypeScript call spans.
#[derive(Debug, Clone)]
pub struct JsTsCallResultUseIndex {
    inner: CallResultUseIndex,
}

impl JsTsCallResultUseIndex {
    pub fn new(root: Node<'_>, source: &str) -> Self {
        Self {
            inner: CallResultUseIndex::from_tree(root, |node| {
                (node.kind() == "call_expression").then(|| js_ts_call_result_use(node, source))
            }),
        }
    }

    pub fn at_span(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<&CallResultUseSite, CallResultUseOpenReason> {
        self.inner.at_span(start_byte, end_byte)
    }

    pub fn sites(&self) -> &[CallResultUseSite] {
        self.inner.sites()
    }
}

macro_rules! js_ts_kind_table {
    ($($ts_only:expr,)*) => {
        &[
            ("call_expression", NormalizedKind::Call),
            ("new_expression", NormalizedKind::Call),
            ("member_expression", NormalizedKind::FieldAccess),
            ("function_declaration", NormalizedKind::Function),
            ("function_expression", NormalizedKind::Function),
            ("generator_function_declaration", NormalizedKind::Function),
            ("generator_function", NormalizedKind::Function),
            ("method_definition", NormalizedKind::Method),
            ("arrow_function", NormalizedKind::Lambda),
            ("class", NormalizedKind::Class),
            ("class_declaration", NormalizedKind::Class),
            ("assignment_expression", NormalizedKind::Assignment),
            ("augmented_assignment_expression", NormalizedKind::Assignment),
            ("variable_declarator", NormalizedKind::Assignment),
            ("import_statement", NormalizedKind::Import),
            ("identifier", NormalizedKind::Identifier),
            ("property_identifier", NormalizedKind::Identifier),
            ("private_property_identifier", NormalizedKind::Identifier),
            ("shorthand_property_identifier", NormalizedKind::Identifier),
            (
                "shorthand_property_identifier_pattern",
                NormalizedKind::Identifier,
            ),
            ("array", NormalizedKind::CollectionLiteral),
            ("object", NormalizedKind::CollectionLiteral),
            ("jsx_element", NormalizedKind::JsxElement),
            ("jsx_self_closing_element", NormalizedKind::JsxElement),
            ("jsx_attribute", NormalizedKind::JsxAttribute),
            // JSX spread attributes are represented by a jsx_expression whose
            // only named child is a spread_element. `should_extract` below
            // admits this grammar node only in that opening-element context.
            ("jsx_expression", NormalizedKind::JsxSpreadAttribute),
            ("pair", NormalizedKind::ObjectProperty),
            ("computed_property_name", NormalizedKind::ComputedProperty),
            // `spread_element` is shared by object/array literals and call
            // arguments. Keep that shared syntax kind context-free; the
            // enclosing role and parent fact retain whether it is an object,
            // array, or argument spread.
            ("spread_element", NormalizedKind::SpreadElement),
            ("string", NormalizedKind::StringLiteral),
            ("template_string", NormalizedKind::StringLiteral),
            ("unary_expression", NormalizedKind::NumericLiteral),
            ("number", NormalizedKind::NumericLiteral),
            ("true", NormalizedKind::BooleanLiteral),
            ("false", NormalizedKind::BooleanLiteral),
            ("null", NormalizedKind::NullLiteral),
            ("return_statement", NormalizedKind::Return),
            ("throw_statement", NormalizedKind::Throw),
            ("catch_clause", NormalizedKind::Catch),
            ("if_statement", NormalizedKind::If),
            ("for_statement", NormalizedKind::Loop),
            ("for_in_statement", NormalizedKind::ForLoop),
            ("while_statement", NormalizedKind::WhileLoop),
            ("do_statement", NormalizedKind::WhileLoop),
            // `statement_block` is every braced body in both grammars;
            // `switch_body` is the statement list of a switch.
            ("statement_block", NormalizedKind::Block),
            ("switch_body", NormalizedKind::Block),
            ("decorator", NormalizedKind::Decorator),
            ("comment", NormalizedKind::Comment),
            $($ts_only,)*
        ]
    };
}

/// JavaScript's table is the union its two grammars need. `.jsx` is parsed
/// with the TSX grammar (#3322), which spells a class name `type_identifier`
/// and wraps every parameter in `required_parameter`/`optional_parameter`;
/// without those entries a `.jsx` class name would stop being an Identifier
/// fact the moment the dialect changed. `CompiledKinds` drops the entries a
/// concrete grammar does not have, so tree-sitter-javascript gets the entries
/// it has, which include the plain-JavaScript parameter patterns (#3841).
pub const JS_KIND_TABLE: &[(&str, NormalizedKind)] = js_ts_kind_table!(
    ("type_identifier", NormalizedKind::Identifier),
    ("required_parameter", NormalizedKind::Parameter),
    ("optional_parameter", NormalizedKind::Parameter),
    // Plain JavaScript has no parameter wrapper: a parameter is a bare
    // identifier, a default value, or a destructuring pattern that is a direct
    // child of `formal_parameters` (#3841). `refine_kind` lifts identifiers in
    // that position to Parameter, and `should_extract_with_parent` admits these
    // pattern nodes only in that position.
    ("assignment_pattern", NormalizedKind::Parameter),
    ("object_pattern", NormalizedKind::Parameter),
    ("array_pattern", NormalizedKind::Parameter),
);

/// The entries [`JS_KIND_TABLE`] carries only for the `.jsx` dialect's TSX
/// grammar. tree-sitter-javascript has no node with any of these names.
pub const JS_TSX_ONLY_KINDS: &[&str] = &[
    "type_identifier",
    "required_parameter",
    "optional_parameter",
];

pub const TS_KIND_TABLE: &[(&str, NormalizedKind)] = js_ts_kind_table!(
    ("as_expression", NormalizedKind::Cast),
    ("abstract_class_declaration", NormalizedKind::Class),
    ("interface_declaration", NormalizedKind::Class),
    ("enum_declaration", NormalizedKind::Class),
    // A `type` alias declares a type, so its fact is a type-namespace
    // declaration and its name inherits `Namespace::Type` through
    // `default_occurrence_namespace`. Recorded as a bare `Declaration`, the
    // alias name landed in the value namespace beside a same-named `const`
    // (#2911).
    ("type_alias_declaration", NormalizedKind::Class),
    ("type_identifier", NormalizedKind::Identifier),
    ("nested_identifier", NormalizedKind::Identifier),
    // Bodiless callable declarations: overload signatures, ambient
    // declarations, interface members, and abstract methods (#1658). They
    // are declarations, so their nodes are facts a query can address.
    ("function_signature", NormalizedKind::Function),
    ("method_signature", NormalizedKind::Method),
    ("abstract_method_signature", NormalizedKind::Method),
    // TypeScript formal parameters are declarations in their own right. The
    // grammar also uses `rest_pattern` for array/object destructuring, so it
    // is intentionally not normalized here: the context-free kind table
    // cannot soundly distinguish a rest parameter from a destructuring rest.
    // Rest-parameter matching remains an explicit unsupported case until the
    // adapter can refine that context without overclassifying ordinary code.
    ("required_parameter", NormalizedKind::Parameter),
    ("optional_parameter", NormalizedKind::Parameter),
);

fn unquoted_string_span(node: Node<'_>) -> Option<Span> {
    if node.kind() != "string" {
        return None;
    }
    unquoted_string_content_span(node)
}

fn js_ts_string_literal_value(node: Node<'_>, source: &str) -> Option<String> {
    let value = crate::syntax::js_ts_string_literal_code_units(node, source)?;
    String::from_utf16(&value).ok()
}

fn js_ts_integer_literal_value(node: Node<'_>, source: &str) -> Option<IntegerLiteralValue> {
    let (literal, negative) = if node.kind() == "unary_expression" {
        let operator = node.child_by_field_name("operator")?;
        let negative = match operator.kind() {
            "+" => false,
            "-" => true,
            _ => return None,
        };
        (
            js_ts_unwrap_parenthesized(node.child_by_field_name("argument")?)?,
            negative,
        )
    } else {
        (node, false)
    };
    if literal.kind() != "number" {
        return None;
    }
    let text = node_text(literal, source)?;
    let text = text.strip_suffix('n').unwrap_or(text);
    if text.is_empty() {
        return None;
    }
    let mut compact = String::with_capacity(text.len());
    compact.extend(text.chars().filter(|&character| character != '_'));
    let (radix, digits) = if let Some(digits) = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
    {
        (16, digits)
    } else if let Some(digits) = compact
        .strip_prefix("0b")
        .or_else(|| compact.strip_prefix("0B"))
    {
        (2, digits)
    } else if let Some(digits) = compact
        .strip_prefix("0o")
        .or_else(|| compact.strip_prefix("0O"))
    {
        (8, digits)
    } else {
        if compact.len() > 1
            && compact.starts_with('0')
            && compact.as_bytes().iter().skip(1).any(|byte| *byte != b'0')
        {
            return None;
        }
        (10, compact.as_str())
    };
    let value = decode_integer_literal_digits(radix, digits.as_bytes())?;
    Some(if negative { value.negated() } else { value })
}

fn js_ts_unwrap_parenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = first_non_extra_named_child(node)?;
    }
    Some(node)
}

fn js_ts_signed_numeric_unary(node: Node<'_>) -> bool {
    node.kind() == "unary_expression"
        && node
            .child_by_field_name("operator")
            .is_some_and(|operator| matches!(operator.kind(), "+" | "-"))
        && node
            .child_by_field_name("argument")
            .and_then(js_ts_unwrap_parenthesized)
            .is_some_and(|argument| argument.kind() == "number")
}

fn js_ts_is_inside_signed_numeric_wrapper<'tree>(
    node: Node<'tree>,
    parent_of: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> bool {
    let mut parent = parent_of(node);
    while parent.is_some_and(|parent| parent.kind() == "parenthesized_expression") {
        parent = parent.and_then(&parent_of);
    }
    parent.is_some_and(|parent| {
        js_ts_signed_numeric_unary(parent)
            && parent
                .child_by_field_name("argument")
                .and_then(js_ts_unwrap_parenthesized)
                .is_some_and(|argument| argument.id() == node.id())
    })
}

/// Grammar steps for the shared call-callee spine. A value expression has no step.
pub fn callee_spine_step(kind: &str) -> Option<CalleeSpineStep> {
    use CalleeSpineStep::{Field, Name, Operand};
    match kind {
        "identifier"
        | "property_identifier"
        | "private_property_identifier"
        | "type_identifier" => Some(Name),
        "member_expression" | "nested_identifier" => Some(Field("property")),
        "nested_type_identifier" | "qualified_identifier" | "generic_type" => Some(Field("name")),
        "parenthesized_expression"
        | "as_expression"
        | "satisfies_expression"
        | "type_assertion"
        | "non_null_expression"
        | "instantiation_expression" => Some(Operand(spine_wrapper_operand)),
        _ => None,
    }
}

fn spine_wrapper_operand(node: Node<'_>) -> Option<Node<'_>> {
    if node.has_error() {
        return None;
    }
    crate::ts_owners::ts_wrapper_operand(node)
}

fn is_object_method(node: Node<'_>, kind: NormalizedKind) -> bool {
    matches!(kind, NormalizedKind::Method | NormalizedKind::Constructor)
        && node.kind() == "method_definition"
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "object")
}

fn expression_name_node<'tree>(expression: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = expression;
    loop {
        match current.kind() {
            "identifier"
            | "property_identifier"
            | "private_property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
            | "type_identifier" => return Some(current),
            "nested_identifier" | "member_expression" => {
                current = current.child_by_field_name("property")?;
            }
            "call_expression" => current = current.child_by_field_name("function")?,
            "new_expression" => current = current.child_by_field_name("constructor")?,
            "decorator" => current = first_non_extra_named_child(current)?,
            "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "type_assertion"
            | "non_null_expression"
            | "instantiation_expression" => {
                current = spine_wrapper_operand(current)?;
            }
            _ => return None,
        }
    }
}

/// A JSX tag has intrinsic/component identity only after resolution. The
/// structural fact keeps a name span for simple identifiers, while qualified
/// and namespaced tags remain unnamed so a later projection cannot mistake a
/// terminal member segment for the tag's identity.
fn jsx_simple_tag_name<'tree>(tag: Node<'tree>) -> Option<Node<'tree>> {
    matches!(tag.kind(), "identifier" | "property_identifier").then_some(tag)
}

fn jsx_opening_element<'tree>(element: Node<'tree>) -> Option<Node<'tree>> {
    match element.kind() {
        "jsx_element" => element.child_by_field_name("open_tag"),
        "jsx_self_closing_element" => Some(element),
        _ => None,
    }
}

fn jsx_expression_operand<'tree>(value: Node<'tree>) -> Option<Node<'tree>> {
    if value.kind() == "jsx_expression" {
        first_non_extra_named_child(value)
    } else {
        Some(value)
    }
}

fn jsx_spread_operand<'tree>(attribute: Node<'tree>) -> Option<Node<'tree>> {
    jsx_spread_expression(first_non_extra_named_child(attribute)?)
}

fn jsx_spread_expression<'tree>(spread: Node<'tree>) -> Option<Node<'tree>> {
    (spread.kind() == "spread_element")
        .then(|| first_non_extra_named_child(spread))
        .flatten()
}

fn jsx_attribute_value<'tree>(attribute: Node<'tree>) -> Option<Node<'tree>> {
    nth_non_extra_named_child(attribute, 1)
        .and_then(jsx_expression_operand)
        .and_then(|value| {
            if value.kind() == "spread_element" {
                jsx_spread_expression(value)
            } else {
                Some(value)
            }
        })
}

fn attach_jsx_element_roles(sink: &mut RoleSink<'_>, element: Node<'_>) {
    let Some(opening) = jsx_opening_element(element) else {
        return;
    };
    if let Some(tag) = opening.child_by_field_name("name") {
        let name = jsx_simple_tag_name(tag);
        sink.role_maybe_named(Role::Tag, tag, name);
        if let Some(name) = name {
            sink.set_name(name);
        }
    }
    for index in 0..opening.named_child_count() {
        let Some(child) = opening.named_child(index) else {
            continue;
        };
        if matches!(child.kind(), "jsx_attribute" | "jsx_expression") {
            sink.role(Role::Attributes, child);
        }
    }
    if element.kind() == "jsx_element" {
        for index in 0..element.named_child_count() {
            let Some(child) = element.named_child(index) else {
                continue;
            };
            if !matches!(child.kind(), "jsx_opening_element" | "jsx_closing_element") {
                sink.role(Role::Children, child);
            }
        }
    }
}

/// Whether a numeric key's raw text is its own ECMAScript property name: plain
/// decimal digits without a leading zero and exactly representable as a Number.
fn js_ts_numeric_key_is_canonical(text: &str) -> bool {
    const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
        && text
            .parse::<u64>()
            .is_ok_and(|value| value <= MAX_SAFE_INTEGER)
}

fn attach_object_property_roles(sink: &mut RoleSink<'_>, property: Node<'_>) {
    let Some(key) = property.child_by_field_name("key").or_else(|| {
        (property.kind() == "method_definition")
            .then(|| property.child_by_field_name("name"))
            .flatten()
    }) else {
        return;
    };
    if key.kind() != "computed_property_name" {
        if let Some(name) = unquoted_string_span(key) {
            sink.role_named_span(Role::Key, key, name);
        } else {
            sink.set_name(key);
            sink.role_named(Role::Key, key, key);
        }
    }
    if let Some(value) = property.child_by_field_name("value") {
        sink.role(Role::Value, value);
    }
}

fn attach_argument_roles(sink: &mut RoleSink<'_>, arguments: Node<'_>) {
    if arguments.kind() == "template_string" {
        sink.role(Role::Arg, arguments);
        return;
    }
    attach_positional_argument_roles(sink, arguments, expression_name_node);
}

fn decorator_name(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = first_non_extra_named_child(node)?;
    loop {
        if current.kind() != "call_expression" && current.has_error() {
            return None;
        }
        current = crate::ts_owners::ts_unwrap_expression(current)?;
        if current.kind() == "call_expression" {
            current = current.child_by_field_name("function")?;
        } else {
            return expression_name_node(current);
        }
    }
}

fn attach_decorators(sink: &mut RoleSink<'_>, declaration: Node<'_>) {
    for index in 0..declaration.named_child_count() {
        let Some(child) = declaration.named_child(index) else {
            continue;
        };
        if child.kind() == "decorator" {
            attach_role_with_derived_name(sink, Role::Decorator, child, decorator_name);
        }
    }
    attach_preceding_class_body_decorators(sink, declaration);
    if matches!(
        declaration.kind(),
        "class_declaration" | "abstract_class_declaration" | "class"
    ) && let Some(parent) = declaration
        .parent()
        .filter(|p| p.kind() == "export_statement")
        && ["declaration", "value"].into_iter().any(|field| {
            parent
                .child_by_field_name(field)
                .is_some_and(|child| child.id() == declaration.id())
        })
    {
        let mut cursor = parent.walk();
        for child in parent
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "decorator")
        {
            attach_role_with_derived_name(sink, Role::Decorator, child, decorator_name);
        }
    }
}

fn add_js_ts_binding_names(sink: &mut RoleSink<'_>, name: Node<'_>) {
    for binder in crate::syntax::pattern_binder_identifiers(name) {
        sink.add_name(binder);
    }
}

fn parameter_name_node<'tree>(parameter: Node<'tree>) -> Option<Node<'tree>> {
    match parameter.kind() {
        "required_parameter" | "optional_parameter" | "rest_pattern" => parameter
            .child_by_field_name("pattern")
            .or_else(|| parameter.child_by_field_name("name")),
        // A plain JavaScript default value is an assignment_pattern whose
        // `left` is the bound pattern, which is TSX's `pattern` field.
        "assignment_pattern" => parameter.child_by_field_name("left"),
        // A destructuring parameter names its pattern, as TSX does.
        "object_pattern" | "array_pattern" => Some(parameter),
        _ => expression_name_node(parameter),
    }
}

/// Whether a node sits directly in a formal parameter list. Plain JavaScript
/// has no parameter wrapper node, so this position is what makes a bare
/// identifier or pattern a parameter (#3841).
fn is_formal_parameter_position(parent: Option<Node<'_>>) -> bool {
    parent.is_some_and(|parent| parent.kind() == "formal_parameters")
}

/// Whether an identifier is one of JavaScript's ordinary formal parameters.
///
/// The JavaScript grammar keeps simple parameters as bare `identifier` nodes,
/// unlike the TypeScript grammar's `required_parameter` wrapper.  The
/// normalized vocabulary must not make callers know that grammar distinction,
/// so refine bare identifiers by their immediate structured parent. TypeScript
/// parameter wrappers already produce the parameter fact, so their identifier
/// children must not be promoted as a second fact.
fn js_ts_parameter_identifier<'tree>(node: Node<'tree>, parents: &ParentIndex<'tree>) -> bool {
    if node.kind() != "identifier" {
        return false;
    }

    let Some(parent) = parents.parent(node) else {
        return false;
    };
    match parent.kind() {
        "formal_parameters" => true,
        "arrow_function" => parent
            .child_by_field_name("parameter")
            .is_some_and(|parameter| parameter.id() == node.id()),
        _ => false,
    }
}

fn attach_preceding_class_body_decorators(sink: &mut RoleSink<'_>, declaration: Node<'_>) {
    let Some(parent) = declaration.parent() else {
        return;
    };
    if parent.kind() != "class_body" {
        return;
    }
    let mut pending = Vec::new();
    for index in 0..parent.named_child_count() {
        let Some(child) = parent.named_child(index) else {
            continue;
        };
        if child.id() == declaration.id() {
            for decorator in pending {
                attach_role_with_derived_name(sink, Role::Decorator, decorator, decorator_name);
            }
            return;
        }
        if child.is_extra() {
            continue;
        }
        if child.kind() == "decorator" {
            pending.push(child);
        } else {
            pending.clear();
        }
    }
}

static JS_TS_OCCURRENCE_ROLE_SUPPORT: OccurrenceRoleSupport = OccurrenceRoleSupport::NONE
    .supported(OccurrenceRole::DeclarationName)
    .supported(OccurrenceRole::Binder)
    .supported(OccurrenceRole::LabelOrKey)
    .supported(OccurrenceRole::TypeOperand)
    .supported(OccurrenceRole::PathSegment)
    .supported(OccurrenceRole::ImportAlias)
    .supported(OccurrenceRole::ImportTarget)
    .supported(OccurrenceRole::ReceiverPosition)
    .supported(OccurrenceRole::MemberPosition)
    .supported(OccurrenceRole::ValueReference);

const JS_TS_DECLARATION_HEADS: &[&str] = &[
    "function_declaration",
    "function_signature",
    "generator_function_declaration",
    "function_expression",
    "generator_function",
    "class_declaration",
    "abstract_class_declaration",
    "class",
    "method_definition",
    "abstract_method_signature",
    "interface_declaration",
    "enum_declaration",
    "type_alias_declaration",
    "module",
    "internal_module",
    "public_field_definition",
    "property_signature",
    "method_signature",
    "enum_assignment",
    "type_parameter",
];

/// Whether a binding pattern position encloses this node, which is what
/// separates `const { a } = x` (a binder) from `f({ a })` (a read of `a`).
///
/// The two shapes use different grammar nodes —
/// `shorthand_property_identifier_pattern` inside `object_pattern` versus
/// `shorthand_property_identifier` inside `object` — so this never has to guess
/// from source text.
fn js_ts_is_binding_pattern<'tree>(
    node: Node<'tree>,
    parent_of: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> bool {
    let mut current = node;
    // At least one destructuring node must sit between the token and the
    // binding form; otherwise `const x = source` would bind its right-hand
    // side as eagerly as its left.
    let mut through_pattern = false;
    while let Some(parent) = parent_of(current) {
        match parent.kind() {
            "assignment_pattern" | "object_assignment_pattern" => {
                // Match pattern_binder_identifiers: defaults bind only the left.
                if parent.child_by_field_name("left") != Some(current) {
                    return false;
                }
                through_pattern = true;
                current = parent;
            }
            "required_parameter" | "optional_parameter" => {
                let pattern = parent
                    .child_by_field_name("pattern")
                    .or_else(|| parent.child_by_field_name("name"));
                if pattern != Some(current) {
                    return false;
                }
                through_pattern = true;
                current = parent;
            }
            "object_pattern" | "array_pattern" | "rest_pattern" | "pair_pattern"
            | "formal_parameters" => {
                through_pattern = true;
                current = parent;
            }
            "for_in_statement" => {
                return through_pattern
                    && crate::syntax::for_in_declaration_kind(parent, current).is_some();
            }
            "variable_declarator" | "catch_clause" => return through_pattern,
            kind if crate::syntax::is_function_like(kind)
                || matches!(
                    kind,
                    "function_signature" | "abstract_method_signature" | "method_signature"
                ) =>
            {
                return through_pattern;
            }
            _ => return false,
        }
    }
    false
}

/// Classify one JavaScript/TypeScript identifier token by its AST position.
fn js_ts_occurrence_role<'tree>(
    node: Node<'tree>,
    parent_of: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<OccurrenceRole> {
    let node_kind = node.kind();
    if !matches!(
        node_kind,
        "identifier"
            | "property_identifier"
            | "private_property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
            | "type_identifier"
    ) {
        return None;
    }
    if node_kind == "shorthand_property_identifier_pattern" {
        return Some(if js_ts_is_binding_pattern(node, parent_of) {
            OccurrenceRole::Binder
        } else {
            OccurrenceRole::ValueReference
        });
    }
    if node_kind == "shorthand_property_identifier" {
        return Some(OccurrenceRole::ValueReference);
    }

    let mut anchor = node;
    let mut parent = parent_of(anchor)?;
    while parent.kind() == "nested_identifier" {
        if field_name_in_parent(parent, anchor) != Some("property") {
            return Some(OccurrenceRole::PathSegment);
        }
        anchor = parent;
        parent = parent_of(anchor)?;
    }

    let field = field_name_in_parent(parent, anchor);
    let parent_kind = parent.kind();
    let role = match parent_kind {
        "import_specifier" | "export_specifier" => match field {
            Some("alias") => OccurrenceRole::ImportAlias,
            _ => OccurrenceRole::ImportTarget,
        },
        "namespace_import" | "import_clause" => OccurrenceRole::ImportAlias,
        "member_expression" => match field {
            Some("property") => OccurrenceRole::MemberPosition,
            Some("object") => OccurrenceRole::ReceiverPosition,
            _ => OccurrenceRole::ValueReference,
        },
        "pair" if field == Some("key") => OccurrenceRole::LabelOrKey,
        "pair_pattern" if field == Some("key") => OccurrenceRole::LabelOrKey,
        _ if field == Some("name") && JS_TS_DECLARATION_HEADS.contains(&parent_kind) => {
            OccurrenceRole::DeclarationName
        }
        "catch_clause" if field == Some("parameter") => OccurrenceRole::Binder,
        "arrow_function" if field == Some("parameter") => OccurrenceRole::Binder,
        "for_in_statement" if field == Some("left") => {
            if crate::syntax::for_in_declaration_kind(parent, anchor).is_some() {
                OccurrenceRole::Binder
            } else {
                OccurrenceRole::ValueReference
            }
        }
        "variable_declarator" if field == Some("name") => OccurrenceRole::Binder,
        "required_parameter" | "optional_parameter" if field == Some("pattern") => {
            OccurrenceRole::Binder
        }
        "formal_parameters" | "rest_pattern" => OccurrenceRole::Binder,
        _ if node_kind == "property_identifier" || node_kind == "private_property_identifier" => {
            OccurrenceRole::MemberPosition
        }
        _ if node_kind == "type_identifier" => OccurrenceRole::TypeOperand,
        _ if js_ts_is_binding_pattern(anchor, parent_of) => OccurrenceRole::Binder,
        _ => OccurrenceRole::ValueReference,
    };
    Some(role)
}

// Declaration classification is shared by owner selection and activation.
fn js_ts_binding_form(binder: Node<'_>) -> Option<Node<'_>> {
    nearest_ancestor(binder, |kind| {
        JS_TS_DECLARATION_HEADS.contains(&kind)
            || matches!(
                kind,
                "variable_declarator"
                    | "catch_clause"
                    | "for_in_statement"
                    | "required_parameter"
                    | "optional_parameter"
                    | "formal_parameters"
                    | "arrow_function"
            )
    })
}

fn js_ts_form_is_var(form: Node<'_>) -> bool {
    match form.kind() {
        "variable_declarator" => form
            .parent()
            .is_some_and(|declaration| declaration.kind() == "variable_declaration"),
        "for_in_statement" => form
            .child_by_field_name("left")
            .is_some_and(|left| crate::syntax::for_in_declaration_kind(form, left) == Some("var")),
        _ => false,
    }
}

/// JavaScript and TypeScript owner selection needs no file-wide facts.
struct JsTsBindingScopeSelector;

impl BindingScopeSelector for JsTsBindingScopeSelector {
    fn select(
        &mut self,
        binder: Node<'_>,
        candidate: BindingScopeCandidate<'_>,
    ) -> BindingScopeSelection {
        js_ts_binding_scope_selection(binder, candidate)
    }
}

fn js_ts_binding_scope_selection(
    binder: Node<'_>,
    candidate: BindingScopeCandidate<'_>,
) -> BindingScopeSelection {
    let Some(form) = js_ts_binding_form(binder) else {
        return BindingScopeSelection::Use;
    };
    if !js_ts_form_is_var(form) {
        return BindingScopeSelection::Use;
    }
    if form.has_error() || form.is_missing() {
        return BindingScopeSelection::Unknown;
    }
    let scope = match candidate {
        BindingScopeCandidate::File { root } => {
            return if root.has_error() {
                BindingScopeSelection::Unknown
            } else {
                BindingScopeSelection::Use
            };
        }
        BindingScopeCandidate::Syntax(scope) => scope,
    };
    if scope.has_error() || scope.is_missing() {
        return BindingScopeSelection::Unknown;
    }
    if scope.kind() == "statement_block" {
        if scope
            .parent()
            .is_some_and(|owner| matches!(owner.kind(), "internal_module" | "module"))
        {
            return BindingScopeSelection::Unknown;
        }
        if let Some(owner) = scope.parent()
            && crate::syntax::js_ts_is_var_scope_kind(owner.kind())
            && owner.child_by_field_name("body") == Some(scope)
        {
            return BindingScopeSelection::Use;
        }
    } else if crate::syntax::js_ts_is_var_scope_kind(scope.kind())
        || crate::syntax::js_ts_is_class_scope_kind(scope.kind())
    {
        // A function without a represented body, or recovered class syntax,
        // must not export a body var into an outer scope or a parameter list.
        return BindingScopeSelection::Unknown;
    }
    BindingScopeSelection::Continue
}

/// Activation uses the very same owner row selected above (#5574).
fn js_ts_binding_activation(binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
    let form = js_ts_binding_form(binder)?;
    match form.kind() {
        "required_parameter" | "optional_parameter" | "formal_parameters" | "arrow_function" => {
            Some(BindingActivation {
                kind: BindingKind::Parameter,
                hoisting: HoistingClass::ScopeWide,
                activation: scope,
            })
        }
        "catch_clause" => {
            let body = form.child_by_field_name("body")?;
            Some(BindingActivation {
                kind: BindingKind::CatchOrResource,
                hoisting: HoistingClass::DeclaredHead,
                activation: node_range(body),
            })
        }
        "for_in_statement" if js_ts_form_is_var(form) => Some(BindingActivation {
            kind: BindingKind::Local,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
        "for_in_statement" => Some(BindingActivation {
            kind: BindingKind::LoopVariable,
            hoisting: HoistingClass::DeclaredHead,
            activation: node_range(form),
        }),
        "function_declaration" | "generator_function_declaration" => Some(BindingActivation {
            kind: BindingKind::Local,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
        _ => Some(BindingActivation {
            kind: BindingKind::Local,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
    }
}

impl JsTsStructuralSpec {
    pub(crate) fn should_extract_with_parent<'tree>(
        &self,
        node: Node<'tree>,
        kind: NormalizedKind,
        parent_of: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    ) -> bool {
        if kind == NormalizedKind::Parameter
            && matches!(
                node.kind(),
                "assignment_pattern" | "object_pattern" | "array_pattern"
            )
            && !is_formal_parameter_position(parent_of(node))
        {
            return false;
        }
        if kind == NormalizedKind::NumericLiteral && node.kind() == "unary_expression" {
            return js_ts_signed_numeric_unary(node);
        }
        if kind == NormalizedKind::NumericLiteral
            && node.kind() == "number"
            && js_ts_is_inside_signed_numeric_wrapper(node, &parent_of)
        {
            return false;
        }
        if kind == NormalizedKind::JsxSpreadAttribute
            && !(node.kind() == "jsx_expression"
                && parent_of(node).is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "jsx_opening_element" | "jsx_self_closing_element"
                    )
                })
                && first_non_extra_named_child(node)
                    .is_some_and(|child| child.kind() == "spread_element"))
        {
            return false;
        }
        true
    }

    pub(crate) fn extract_with_parent<'tree>(
        &self,
        node: Node<'tree>,
        kind: NormalizedKind,
        sink: &mut RoleSink<'_>,
        parent_of: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    ) {
        if let Some(role) = js_ts_occurrence_role(node, &parent_of) {
            sink.occurrence_role(node, role);
        }
        match kind {
            NormalizedKind::Cast => {
                let mut cursor = node.walk();
                let mut children = node
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra());
                if let Some(value) = children.next() {
                    sink.role(Role::Value, value);
                }
                if let Some(ty) = children.next() {
                    sink.role(Role::Type, ty);
                }
            }

            NormalizedKind::Call => {
                let callee_field = if node.kind() == "new_expression" {
                    "constructor"
                } else {
                    "function"
                };
                if let Some(function) = node.child_by_field_name(callee_field) {
                    attach_terminal_callee(
                        sink,
                        function,
                        terminal_callee_leaf(function, callee_spine_step),
                    );
                    // Only a wrapper recovered from a parse error is refused; a
                    // bare member callee keeps its receiver as before.
                    let direct_receiver = matches!(
                        function.kind(),
                        "member_expression" | "subscript_expression"
                    );
                    if (direct_receiver || !function.has_error())
                        && let Some(unwrapped) = crate::ts_owners::ts_unwrap_expression(function)
                        && matches!(
                            unwrapped.kind(),
                            "member_expression" | "subscript_expression"
                        )
                        && let Some(object) = unwrapped.child_by_field_name("object")
                    {
                        attach_role_with_derived_name(
                            sink,
                            Role::Receiver,
                            object,
                            expression_name_node,
                        );
                    }
                }
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    attach_argument_roles(sink, arguments);
                }
            }
            NormalizedKind::FieldAccess => {
                if let Some(property) = node.child_by_field_name("property") {
                    sink.set_name(property);
                    sink.role_named(Role::Field, property, property);
                }
                if let Some(object) = node.child_by_field_name("object") {
                    attach_role_with_derived_name(sink, Role::Object, object, expression_name_node);
                }
            }
            NormalizedKind::Function
            | NormalizedKind::Method
            | NormalizedKind::Constructor
            | NormalizedKind::Class
            | NormalizedKind::Declaration => {
                if let Some(name) = node.child_by_field_name("name") {
                    if node.kind() == "variable_declarator" {
                        add_js_ts_binding_names(sink, name);
                    } else {
                        sink.set_name(name);
                    }
                }
                attach_decorators(sink, node);
                if is_object_method(node, kind) {
                    attach_object_property_roles(sink, node);
                }
            }
            NormalizedKind::Parameter => {
                if let Some(name) = parameter_name_node(node) {
                    sink.set_name(name);
                }
                attach_decorators(sink, node);
            }
            NormalizedKind::Assignment => match node.kind() {
                "variable_declarator" => {
                    attach_operator_role(sink, node, &["="], expression_name_node);
                    if let Some(name) = node.child_by_field_name("name") {
                        attach_role_with_derived_name(sink, Role::Left, name, expression_name_node);
                        add_js_ts_binding_names(sink, name);
                    }
                    if let Some(value) = node.child_by_field_name("value") {
                        attach_role_with_derived_name(
                            sink,
                            Role::Right,
                            value,
                            expression_name_node,
                        );
                    }
                }
                "assignment_expression" | "augmented_assignment_expression" => {
                    attach_operator_role(
                        sink,
                        node,
                        &[
                            "=", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", ">>=", ">>>=",
                            "<<=", "**=", "&&=", "||=", "??=",
                        ],
                        expression_name_node,
                    );
                    if let Some(left) = node.child_by_field_name("left") {
                        attach_role_with_derived_name(sink, Role::Left, left, expression_name_node);
                    }
                    if let Some(right) = node.child_by_field_name("right") {
                        attach_role_with_derived_name(
                            sink,
                            Role::Right,
                            right,
                            expression_name_node,
                        );
                    }
                }
                _ => {}
            },
            NormalizedKind::Import => {
                let source = node.child_by_field_name("source").or_else(|| {
                    let mut cursor = node.walk();
                    node.named_children(&mut cursor)
                        .find(|child| child.kind() == "import_require_clause")
                        .and_then(|child| child.child_by_field_name("source"))
                });
                if let Some(source) = source {
                    if let Some(name) = unquoted_string_span(source) {
                        sink.role_named_span(Role::Module, source, name);
                    } else {
                        attach_role_with_derived_name(
                            sink,
                            Role::Module,
                            source,
                            expression_name_node,
                        );
                    }
                }
            }
            NormalizedKind::Identifier => match expression_name_node(node) {
                Some(name) => sink.set_name(name),
                None => sink.set_name(node),
            },
            NormalizedKind::Decorator => {
                if let Some(name) = decorator_name(node) {
                    sink.set_name(name);
                }
                if let Some(call) = first_non_extra_named_child(node)
                    .and_then(crate::ts_owners::ts_unwrap_expression)
                    .filter(|child| child.kind() == "call_expression")
                    && let Some(arguments) = call.child_by_field_name("arguments")
                {
                    attach_argument_roles(sink, arguments);
                }
            }
            NormalizedKind::ForLoop => {
                if let Some(right) = node.child_by_field_name("right") {
                    attach_role_with_derived_name(
                        sink,
                        Role::Iterable,
                        right,
                        expression_name_node,
                    );
                }
            }
            NormalizedKind::CollectionLiteral => {
                attach_collection_elements(sink, node);
            }
            NormalizedKind::JsxElement => {
                attach_jsx_element_roles(sink, node);
            }
            NormalizedKind::JsxAttribute => {
                if let Some(name) = node
                    .named_child(0)
                    .filter(|name| name.kind() == "property_identifier")
                {
                    sink.set_name(name);
                }
                if let Some(value) = jsx_attribute_value(node) {
                    sink.role(Role::Value, value);
                }
            }
            NormalizedKind::JsxSpreadAttribute => {
                if let Some(value) = jsx_spread_operand(node) {
                    sink.role(Role::Value, value);
                }
            }
            NormalizedKind::ObjectProperty => {
                attach_object_property_roles(sink, node);
            }
            NormalizedKind::ComputedProperty => {
                if let Some(value) = first_non_extra_named_child(node) {
                    sink.role(Role::Value, value);
                }
            }
            NormalizedKind::SpreadElement => {
                if let Some(value) = first_non_extra_named_child(node) {
                    sink.role(Role::Value, value);
                }
            }
            _ => {}
        }
    }
}

const JS_KIND_ROLE_CAPABILITIES: KindRoleCapabilityTable = KindRoleCapabilityTable::new(&[
    (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Receiver, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Arg, KindRoleSupport::Total),
    (NormalizedKind::Decorator, Role::Arg, KindRoleSupport::Total),
    (
        NormalizedKind::Declaration,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Function,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Method,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Constructor,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Parameter,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Lambda,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Class,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Import,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::FieldAccess,
        Role::Object,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::FieldAccess,
        Role::Field,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Left,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Right,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Operator,
        KindRoleSupport::Total,
    ),
    (NormalizedKind::Import, Role::Module, KindRoleSupport::Total),
    (
        NormalizedKind::ForLoop,
        Role::Iterable,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::CollectionLiteral,
        Role::Element,
        KindRoleSupport::CheckedPerFact,
    ),
    (
        NormalizedKind::JsxElement,
        Role::Tag,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::JsxElement,
        Role::Attributes,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::JsxElement,
        Role::Children,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::JsxAttribute,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::JsxSpreadAttribute,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ObjectProperty,
        Role::Key,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ObjectProperty,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ComputedProperty,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::SpreadElement,
        Role::Value,
        KindRoleSupport::Total,
    ),
]);

const TS_KIND_ROLE_CAPABILITIES: KindRoleCapabilityTable = KindRoleCapabilityTable::new(&[
    (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Receiver, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Arg, KindRoleSupport::Total),
    (NormalizedKind::Decorator, Role::Arg, KindRoleSupport::Total),
    (
        NormalizedKind::Declaration,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Function,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Method,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Constructor,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Parameter,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Lambda,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Class,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Import,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::FieldAccess,
        Role::Object,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::FieldAccess,
        Role::Field,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Left,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Right,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Operator,
        KindRoleSupport::Total,
    ),
    (NormalizedKind::Import, Role::Module, KindRoleSupport::Total),
    (
        NormalizedKind::ForLoop,
        Role::Iterable,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::CollectionLiteral,
        Role::Element,
        KindRoleSupport::CheckedPerFact,
    ),
    (
        NormalizedKind::JsxElement,
        Role::Tag,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::JsxElement,
        Role::Attributes,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::JsxElement,
        Role::Children,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::JsxAttribute,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::JsxSpreadAttribute,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ObjectProperty,
        Role::Key,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ObjectProperty,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ComputedProperty,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::SpreadElement,
        Role::Value,
        KindRoleSupport::Total,
    ),
    (NormalizedKind::Cast, Role::Value, KindRoleSupport::Total),
    (NormalizedKind::Cast, Role::Type, KindRoleSupport::Total),
]);

impl StructuralSpec for JsTsStructuralSpec {
    fn kind_role_capabilities(&self) -> Option<&'static KindRoleCapabilityTable> {
        match self.language {
            Language::JavaScript => Some(&JS_KIND_ROLE_CAPABILITIES),
            Language::TypeScript => Some(&TS_KIND_ROLE_CAPABILITIES),
            _ => unreachable!(),
        }
    }

    fn certified_role_kinds(&self, role: Role) -> &'static [NormalizedKind] {
        if role == Role::Element {
            &[NormalizedKind::CollectionLiteral]
        } else {
            &[]
        }
    }

    fn boolean_literal_is_reserved(&self) -> bool {
        true
    }

    fn null_literal_is_reserved(&self) -> bool {
        true
    }

    fn loop_child_frequency(&self, loop_node: Node<'_>, child: Node<'_>) -> LoopChildFrequency {
        use LoopChildFrequency::{OncePerEntry, PerIteration, Unknown};
        let is_field = |field| loop_node.child_by_field_name(field) == Some(child);
        match loop_node.kind() {
            "for_statement" if is_field("initializer") => OncePerEntry,
            "for_statement"
                if is_field("condition") || is_field("increment") || is_field("body") =>
            {
                PerIteration
            }
            "for_in_statement" if is_field("right") || is_field("value") => OncePerEntry,
            "for_in_statement" if is_field("left") || is_field("body") => PerIteration,
            "while_statement" | "do_statement" if is_field("condition") || is_field("body") => {
                PerIteration
            }
            _ => Unknown,
        }
    }

    fn language(&self) -> Language {
        self.language
    }

    fn supports_boolean_literal_value(&self) -> bool {
        true
    }

    fn supports_string_literal_value(&self) -> bool {
        true
    }

    fn string_literal_value_may_be_absent(&self, node: Node<'_>, source: &str) -> bool {
        matches!(node.kind(), "string" | "template_string")
            && js_ts_string_literal_value(node, source).is_none()
    }

    fn string_literal_value(&self, node: Node<'_>, source: &str) -> Option<String> {
        js_ts_string_literal_value(node, source)
    }

    fn try_string_literal_value(
        &self,
        node: Node<'_>,
        source: &str,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<Option<String>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        use brokk_bifrost_core::analyzer::structural::admission::{AdmissionFrame, vec_bytes};
        let Some(admission) = admission else {
            return Ok(js_ts_string_literal_value(node, source));
        };
        let bytes = node.end_byte() - node.start_byte();
        let unit_charge = vec_bytes::<u16>(bytes)?;
        let mut frame = AdmissionFrame::new(admission);
        frame.reserve(unit_charge)?;
        let Some(units) = crate::syntax::js_ts_string_literal_code_units(node, source) else {
            return Ok(None);
        };
        frame.reserve(vec_bytes::<u8>(bytes)?)?;
        let mut value = String::with_capacity(bytes);
        for character in char::decode_utf16(units.iter().copied()) {
            let Ok(character) = character else {
                return Ok(None);
            };
            value.push(character);
        }
        drop(units);
        frame.release(unit_charge);
        frame.transfer(vec_bytes::<u8>(value.capacity())?);
        Ok(Some(value))
    }

    fn try_string_literal_value_may_be_absent(
        &self,
        node: Node<'_>,
        source: &str,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<bool, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        if !matches!(node.kind(), "string" | "template_string") {
            return Ok(false);
        }
        match admission {
            Some(admission) => {
                let mut frame =
                    brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame::new(
                        admission,
                    );
                Ok(self
                    .try_string_literal_value(node, source, Some(&mut frame))?
                    .is_none())
            }
            None => Ok(js_ts_string_literal_value(node, source).is_none()),
        }
    }

    fn supports_integer_literal_value(&self) -> bool {
        true
    }

    fn integer_literal_value(&self, node: Node<'_>, source: &str) -> Option<IntegerLiteralValue> {
        js_ts_integer_literal_value(node, source)
    }

    fn declaration_attributes(
        &self,
        node: Node<'_>,
        source: &str,
        mut admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<
        Option<brokk_bifrost_core::analyzer::structural::facts::DeclarationAttributes>,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        if !matches!(
            node.kind(),
            "method_definition"
                | "method_signature"
                | "abstract_method_signature"
                | "field_definition"
                | "public_field_definition"
        ) {
            return Ok(None);
        }
        Ok(Some(brokk_bifrost_core::analyzer::structural::facts::DeclarationAttributes {
            modifiers: brokk_bifrost_core::analyzer::structural::adapter_helpers::try_declaration_modifier_words(node, source, &mut admission)?,
            type_kind: None,
        }))
    }

    fn extra_emitted_kinds(&self) -> &'static [NormalizedKind] {
        // Refinement and embedded-leaf outputs beyond the grammar kind table.
        &[
            NormalizedKind::Constructor,
            NormalizedKind::Declaration,
            NormalizedKind::ObjectProperty,
            NormalizedKind::Parameter,
        ]
    }

    fn authoritative_modifier_kinds(&self) -> &'static [NormalizedKind] {
        // Calls, identifiers, literals, comments, and recovery nodes cannot own declaration attributes.
        // Declaration kinds below are audited against all grammar producers of their exact kind.
        &[
            NormalizedKind::Method,
            NormalizedKind::Constructor,
            NormalizedKind::Call,
            NormalizedKind::Identifier,
            NormalizedKind::StringLiteral,
            NormalizedKind::NumericLiteral,
            NormalizedKind::BooleanLiteral,
            NormalizedKind::NullLiteral,
            NormalizedKind::Comment,
            NormalizedKind::SyntaxError,
        ]
    }

    fn authoritative_type_kind_kinds(&self) -> &'static [NormalizedKind] {
        // Calls, identifiers, literals, comments, and recovery nodes cannot own declaration attributes.
        // Declaration kinds below are audited against all grammar producers of their exact kind.
        &[
            NormalizedKind::Call,
            NormalizedKind::Identifier,
            NormalizedKind::StringLiteral,
            NormalizedKind::NumericLiteral,
            NormalizedKind::BooleanLiteral,
            NormalizedKind::NullLiteral,
            NormalizedKind::Comment,
            NormalizedKind::SyntaxError,
        ]
    }

    fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
        match self.language {
            Language::JavaScript => JS_KIND_TABLE,
            Language::TypeScript => TS_KIND_TABLE,
            _ => unreachable!("JS/TS structural spec only supports JavaScript and TypeScript"),
        }
    }

    fn refine_kind_with_parents<'tree>(
        &self,
        node: Node<'tree>,
        kind: NormalizedKind,
        _enclosing: Option<NormalizedKind>,
        source: &str,
        _context: &CallSiteContext,
        parents: &ParentIndex<'tree>,
    ) -> NormalizedKind {
        if kind == NormalizedKind::Identifier && js_ts_parameter_identifier(node, parents) {
            NormalizedKind::Parameter
        } else if kind == NormalizedKind::Method
            && node.kind() == "method_definition"
            && node
                .child_by_field_name("name")
                .and_then(|name| node_text(name, source))
                == Some("constructor")
        {
            NormalizedKind::Constructor
        } else if kind == NormalizedKind::Assignment
            && node.kind() == "variable_declarator"
            && node.child_by_field_name("value").is_none()
        {
            NormalizedKind::Declaration
        } else {
            kind
        }
    }

    fn secondary_kind(
        &self,
        node: Node<'_>,
        primary_kind: NormalizedKind,
    ) -> Option<NormalizedKind> {
        // An initialized JS/TS `variable_declarator` keeps primary kind
        // `Assignment` for `:left`/`:right` queries and also satisfies
        // `Declaration` (#15165). Uninitialized declarators refine to
        // `Declaration` alone, and pure assignment expressions stay
        // `Assignment` alone.
        if is_object_method(node, primary_kind) {
            Some(NormalizedKind::ObjectProperty)
        } else {
            (primary_kind == NormalizedKind::Assignment && node.kind() == "variable_declarator")
                .then_some(NormalizedKind::Declaration)
        }
    }

    fn should_extract(&self, node: Node<'_>, kind: NormalizedKind) -> bool {
        self.should_extract_with_parent(node, kind, |node| node.parent())
    }

    fn call_site_facts(
        &self,
        node: Node<'_>,
        _source: &str,
        _context: &CallSiteContext,
    ) -> Option<CallSiteFacts> {
        // Both grammars distinguish construction from an ordinary call.
        (node.kind() == "new_expression").then(|| CallSiteFacts::of_kind(CallKind::Constructor))
    }

    fn supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        &[(NormalizedKind::Assignment, Role::Operator)]
    }

    fn supports_role(&self, role: Role) -> bool {
        role != Role::Block
            && brokk_bifrost_core::analyzer::structural::spec::supports_role_without_kwarg(role)
    }

    fn supports_kind(&self, kind: NormalizedKind) -> bool {
        matches!(
            kind,
            NormalizedKind::Constructor | NormalizedKind::Parameter | NormalizedKind::SyntaxError
        ) || self
            .kind_table()
            .iter()
            .any(|(_, fact_kind)| fact_kind.satisfies(kind))
    }

    fn occurrence_role_support(&self) -> &OccurrenceRoleSupport {
        &JS_TS_OCCURRENCE_ROLE_SUPPORT
    }

    fn lexical_environment_support(&self) -> &LexicalEnvironmentSupport {
        &DEEP_LEXICAL_ENVIRONMENT_SUPPORT
    }

    fn materialization_support(&self) -> &DeclarationMaterializationSupport {
        &JS_TS_MATERIALIZATION_SUPPORT
    }

    fn reference_edge_support(&self) -> &ReferenceEdgeSupport {
        &DEEP_REFERENCE_EDGE_SUPPORT
    }

    fn identity_route_support(&self) -> &IdentityRouteSupport {
        // `export { x }` resolves through the local binding (including an
        // imported one) to the origin declaration, so the export relation has
        // a producer. `export * from` names no token and contributes no row.
        static SUPPORT: IdentityRouteSupport = DEEP_IDENTITY_AXES
            .supported_relation(RouteHopKind::Export)
            .supported_relation(RouteHopKind::Import)
            .supported_relation(RouteHopKind::Alias)
            .supported_relation(RouteHopKind::ReExport)
            .supported_relation(RouteHopKind::NestedOwner);
        &SUPPORT
    }

    fn binding_scope_selector<'a>(
        &'a self,
        _source: &'a str,
    ) -> Box<dyn BindingScopeSelector + 'a> {
        Box::new(JsTsBindingScopeSelector)
    }

    fn binding_activation(&self, binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
        js_ts_binding_activation(binder, scope)
    }

    fn declaration_binding_activation(
        &self,
        declaration_name: Node<'_>,
        scope: Range,
    ) -> Option<BindingActivation> {
        let parent = declaration_name.parent()?;
        matches!(
            parent.kind(),
            "function_declaration" | "generator_function_declaration"
        )
        .then(|| js_ts_binding_activation(declaration_name, scope))
        .flatten()
    }

    fn qualified_path_root<'tree>(&self, token: Node<'tree>) -> Option<Node<'tree>> {
        if !matches!(
            token.kind(),
            "identifier" | "property_identifier" | "type_identifier"
        ) {
            return None;
        }
        qualified_chain_root(token, JS_TS_PATH_CHAIN)
    }

    fn path_segment_tokens<'tree>(&self, root: Node<'tree>) -> Vec<Node<'tree>> {
        linear_chain_tokens(root, JS_TS_PATH_CHAIN, &[])
    }

    fn segment_generic_arity(&self, token: Node<'_>) -> Option<u32> {
        spelled_generic_arity(token, JS_TS_PATH_CHAIN, &["generic_type"])
    }

    fn generator_construct(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        _source: &str,
    ) -> Option<&'static str> {
        if kind != NormalizedKind::CollectionLiteral {
            return None;
        }
        match node.kind() {
            "array" => Some("array"),
            "object" => Some("object"),
            _ => None,
        }
    }

    fn indirection_relation(
        &self,
        token: Node<'_>,
        _source: &str,
        _surface: &CuratedExportSurface,
    ) -> Option<RouteHopKind> {
        if let Some(export) = nearest_ancestor(token, |kind| kind == "export_statement") {
            return Some(if export.child_by_field_name("source").is_some() {
                RouteHopKind::ReExport
            } else {
                RouteHopKind::Export
            });
        }
        nearest_ancestor(token, |kind| kind == "import_statement").map(|_| RouteHopKind::Import)
    }

    /// The only scope segments this adapter classifies come from
    /// `nested_identifier`, which is a namespace qualifier in both grammars.
    fn occurrence_namespace(
        &self,
        role: OccurrenceRole,
        declares: Option<NormalizedKind>,
    ) -> Option<Namespace> {
        module_path_occurrence_namespace(role, declares)
    }

    fn extract(&self, node: Node<'_>, kind: NormalizedKind, sink: &mut RoleSink<'_>) {
        self.extract_with_parent(node, kind, sink, |node| node.parent());
    }
}

/// One `elements` role edge per element of an `array` or `object` literal.
/// Every named child except comments is an element: array entries, object
/// pairs, spreads, shorthand properties, and object methods all count toward
/// the literal's element count.
fn attach_collection_elements(sink: &mut RoleSink<'_>, literal: Node<'_>) {
    let object = literal.kind() == "object";
    let policy = if object {
        CollectionCoverage::After(RoleCoverage::Complete)
    } else {
        CollectionCoverage::Before(RoleCoverage::Incomplete(RoleCoverageGaps::new(
            RoleCoverageGap::UnsupportedOrigin,
        )))
    };
    // Certifying shorthand, methods, accessors, decoded keys and list matching is deferred.
    sink.collection_elements(
        literal,
        policy,
        |child| child.kind() == "comment",
        |child, source| {
            let plain = !object
                || (child.kind() == "pair"
                    && child.child_by_field_name("key").is_some_and(|key| {
                        let spelling = match key.kind() {
                            "property_identifier" => node_text(key, source),
                            "string" => unquoted_string_span(key)
                                .and_then(|span| source.get(span.start_byte..span.end_byte)),
                            // A canonical integer's raw span is its property name.
                            "number" => {
                                return node_text(key, source)
                                    .is_some_and(js_ts_numeric_key_is_canonical);
                            }
                            _ => None,
                        };
                        spelling.is_some_and(|s| !s.contains('\\') && s != "__proto__")
                    }));
            if plain {
                CollectionElement::Include(child)
            } else {
                CollectionElement::IncludeWithGap(child, RoleCoverageGap::UnrepresentedChild)
            }
        },
        expression_name_node,
    );
}

#[cfg(test)]
mod result_use_tests {
    use super::{JsTsCallResultUseIndex, js_ts_call_result_use};
    use brokk_bifrost_core::analyzer::structural::result_use::{
        CallResultUse, IntentionalDiscardKind,
    };
    use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
    use tree_sitter::Parser;

    fn tree(source: &str, typescript: bool) -> tree_sitter::Tree {
        let mut parser = Parser::new();
        let language = if typescript {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        } else {
            tree_sitter_javascript::LANGUAGE.into()
        };
        parser.set_language(&language).expect("JS/TS grammar");
        parser.parse(source, None).expect("JS/TS tree")
    }

    fn call_nodes(tree: &tree_sitter::Tree) -> Vec<tree_sitter::Node<'_>> {
        let mut calls = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" {
                calls.push(node);
            }
            push_named_children_reversed(node, &mut stack);
        }
        calls.sort_by_key(|node| node.start_byte());
        calls
    }

    #[test]
    fn statements_void_and_consumed_contexts_are_distinct_in_both_grammars() {
        for typescript in [false, true] {
            let source = if typescript {
                concat!(
                    "declare const s: string;\n",
                    "declare function sink(value: string): void;\n",
                    "s.trim();\n",
                    "void s.trim();\n",
                    "const value = s.trim();\n",
                    "sink(s.trim());\n",
                )
            } else {
                concat!(
                    "const s = 'value';\n",
                    "function sink(value) {}\n",
                    "s.trim();\n",
                    "void s.trim();\n",
                    "const value = s.trim();\n",
                    "sink(s.trim());\n",
                )
            };
            let tree = tree(source, typescript);
            assert!(
                !tree.root_node().has_error(),
                "{}",
                tree.root_node().to_sexp()
            );
            let calls = call_nodes(&tree);
            assert_eq!(calls.len(), 5, "{}", tree.root_node().to_sexp());
            assert_eq!(
                js_ts_call_result_use(calls[0], source).default_use(),
                CallResultUse::Discarded
            );
            assert_eq!(
                js_ts_call_result_use(calls[1], source).default_use(),
                CallResultUse::IntentionalDiscard(IntentionalDiscardKind::JavaScriptVoid)
            );
            assert_eq!(
                js_ts_call_result_use(calls[2], source).default_use(),
                CallResultUse::Consumed
            );
            assert_eq!(
                js_ts_call_result_use(calls[3], source).default_use(),
                CallResultUse::Discarded
            );
            assert_eq!(
                js_ts_call_result_use(calls[4], source).default_use(),
                CallResultUse::Consumed
            );
        }
    }

    #[test]
    fn exact_index_uses_the_call_span_and_recovery_stays_open() {
        let source = "declare const s: string; s.trim();";
        let parsed = tree(source, false);
        let calls = call_nodes(&parsed);
        let index = JsTsCallResultUseIndex::new(parsed.root_node(), source);
        assert_eq!(
            index
                .at_span(calls[0].start_byte(), calls[0].end_byte())
                .expect("indexed call")
                .default_use(),
            CallResultUse::Discarded
        );
        assert!(index.at_span(source.len(), source.len()).is_err());

        let recovered_source = "const s = 'value'; s.trim(1 2);";
        let recovered_tree = tree(recovered_source, false);
        let recovered_calls = call_nodes(&recovered_tree);
        assert!(recovered_tree.root_node().has_error());
        assert!(
            matches!(
                js_ts_call_result_use(recovered_calls[0], recovered_source).default_use(),
                CallResultUse::Open(_)
            ),
            "{}",
            recovered_tree.root_node().to_sexp()
        );
    }
}

#[cfg(test)]
mod qualified_path_tests {
    use super::TYPESCRIPT_STRUCTURAL_SPEC;
    use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
    use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
    use tree_sitter::Parser;

    #[test]
    fn qualified_type_segments_keep_nested_generic_arity() {
        let cases = [
            (
                "type Result = Namespace.Outer<Inner<Leaf>>;",
                ["Namespace", "Outer"].as_slice(),
                [None, Some(1)].as_slice(),
            ),
            (
                "type Result = Library.Collection<Key, Value>;",
                ["Library", "Collection"].as_slice(),
                [None, Some(2)].as_slice(),
            ),
        ];
        for (source, expected_segments, expected_arities) in cases {
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut paths = Vec::new();
            let mut stack = vec![tree.root_node()];
            while let Some(node) = stack.pop() {
                if node.kind() == "nested_type_identifier" {
                    paths.push(node);
                }
                push_named_children_reversed(node, &mut stack);
            }
            let path = paths
                .into_iter()
                .max_by_key(|node| node.named_child_count())
                .unwrap_or_else(|| panic!("qualified type path: {}", tree.root_node().to_sexp()));
            let tokens = TYPESCRIPT_STRUCTURAL_SPEC.path_segment_tokens(path);
            let spellings: Vec<_> = tokens
                .iter()
                .map(|node| &source[node.start_byte()..node.end_byte()])
                .collect();
            assert_eq!(spellings, expected_segments);
            let arities: Vec<_> = tokens
                .iter()
                .map(|token| TYPESCRIPT_STRUCTURAL_SPEC.segment_generic_arity(*token))
                .collect();
            assert_eq!(arities, expected_arities);
        }
    }
}

#[cfg(test)]
mod assignment_grammar_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: augmented assignment structural facts were missing"
    )]
    fn assignment_grammar_fields_and_normalized_kinds_agree() {
        for language in [Language::JavaScript, Language::TypeScript] {
            let spec = if language == Language::JavaScript {
                &JAVASCRIPT_STRUCTURAL_SPEC
            } else {
                &TYPESCRIPT_STRUCTURAL_SPEC
            };
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&crate::parse::tree_sitter_language_for(language).unwrap())
                .unwrap();
            for operator in [
                "=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=",
                "&&=", "||=", "??=",
            ] {
                let source = format!("left {operator} right;");
                let tree = parser.parse(&source, None).unwrap();
                assert!(!tree.root_node().has_error());
                let assignment = tree
                    .root_node()
                    .named_child(0)
                    .unwrap()
                    .named_child(0)
                    .unwrap();
                assert_eq!(
                    assignment.kind(),
                    if operator == "=" {
                        "assignment_expression"
                    } else {
                        "augmented_assignment_expression"
                    }
                );
                assert_eq!(
                    node_text(assignment.child_by_field_name("left").unwrap(), &source),
                    Some("left")
                );
                assert_eq!(
                    node_text(assignment.child_by_field_name("right").unwrap(), &source),
                    Some("right")
                );
                assert_eq!(
                    spec.kind_table()
                        .iter()
                        .find(|(kind, _)| *kind == assignment.kind())
                        .map(|(_, kind)| *kind),
                    Some(NormalizedKind::Assignment),
                    "{operator}"
                );
                let file = brokk_bifrost_core::analyzer::ProjectFile::new(
                    std::env::temp_dir(),
                    if language == Language::JavaScript {
                        "assignments.js"
                    } else {
                        "assignments.ts"
                    },
                );
                let parsed = if language == Language::JavaScript {
                    crate::javascript::parse_javascript_file(&file, &source, &tree)
                } else {
                    crate::typescript::parse_typescript_file(&file, &source, &tree)
                };
                let facts = parsed.source_facts.unwrap();
                let (id, _) = facts
                    .structural
                    .nodes()
                    .iter()
                    .enumerate()
                    .find(|(_, node)| node.kind == NormalizedKind::Assignment)
                    .unwrap();
                let roles: Vec<_> = facts
                    .structural
                    .roles(id as u32)
                    .iter()
                    .map(|role| {
                        let range = facts.occurrences.occurrence(role.occurrence).range;
                        (role.role, &source[range.start_byte..range.end_byte])
                    })
                    .collect();
                assert!(roles.contains(&(Role::Left, "left")), "{roles:?}");
                assert!(roles.contains(&(Role::Right, "right")), "{roles:?}");
                assert!(roles.contains(&(Role::Operator, operator)), "{roles:?}");
            }
        }
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: hexadecimal e digits were mistaken for decimal exponents"
    )]
    fn numeric_grammar_preserves_hexadecimal_exponent_letters() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        for (spelling, decimal) in [
            ("0xDEAD", "57005"),
            ("0xFE", "254"),
            ("0Xbe_efn", "48879"),
            ("0b1111", "15"),
            ("0o17", "15"),
        ] {
            let source = format!("{spelling};");
            let tree = parser.parse(&source, None).unwrap();
            let literal = tree
                .root_node()
                .named_child(0)
                .unwrap()
                .named_child(0)
                .unwrap();
            assert_eq!(literal.kind(), "number");
            let file = brokk_bifrost_core::analyzer::ProjectFile::new(
                std::env::temp_dir(),
                "constants.js",
            );
            let parsed = crate::javascript::parse_javascript_file(&file, &source, &tree);
            let facts = parsed.source_facts.unwrap();
            let literal_fact = facts
                .structural
                .nodes()
                .iter()
                .find(|fact| fact.kind == NormalizedKind::NumericLiteral)
                .unwrap();
            assert_eq!(
                literal_fact.integer_literal_value,
                decode_integer_literal_digits(10, decimal.as_bytes()),
                "{spelling}"
            );
        }
    }
}

#[cfg(test)]
mod lexical_grammar_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: bare arrow parameters were published as value references"
    )]
    fn binding_grammar_fields_keep_role_scope_and_activation() {
        let source = "function* generate() {} function outer(){ { var hoisted=1; let local=2; } try {} catch(caught) { caught; } const single = item => item; }";
        for language in [Language::JavaScript, Language::TypeScript] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&crate::parse::tree_sitter_language_for(language).unwrap())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let mut stack = vec![tree.root_node()];
            let mut binders = Vec::new();
            while let Some(node) = stack.pop() {
                if js_ts_occurrence_role(node, |node| node.parent()) == Some(OccurrenceRole::Binder)
                {
                    binders.push(node);
                }
                push_named_children_reversed(node, &mut stack);
            }
            for (name, form_kind, binding_kind) in [
                ("hoisted", "variable_declarator", BindingKind::Local),
                ("local", "variable_declarator", BindingKind::Local),
                ("caught", "catch_clause", BindingKind::CatchOrResource),
                ("item", "arrow_function", BindingKind::Parameter),
            ] {
                let binder = *binders
                    .iter()
                    .find(|node| node_text(**node, source) == Some(name))
                    .unwrap_or_else(|| {
                        panic!("missing binder {name}: {}", tree.root_node().to_sexp())
                    });
                assert_eq!(js_ts_binding_form(binder).unwrap().kind(), form_kind);
                let scope = node_range(tree.root_node());
                assert_eq!(
                    js_ts_binding_activation(binder, scope).unwrap().kind,
                    binding_kind
                );
                if name == "hoisted" || name == "local" {
                    let block = nearest_ancestor(binder, |kind| kind == "statement_block").unwrap();
                    assert_eq!(
                        js_ts_binding_scope_selection(binder, BindingScopeCandidate::Syntax(block)),
                        if name == "hoisted" {
                            BindingScopeSelection::Continue
                        } else {
                            BindingScopeSelection::Use
                        }
                    );
                }
            }
            let generator = tree.root_node().named_child(0).unwrap();
            assert!(
                TYPESCRIPT_STRUCTURAL_SPEC
                    .declaration_binding_activation(
                        generator.child_by_field_name("name").unwrap(),
                        node_range(tree.root_node())
                    )
                    .is_some()
            );
            for (declaration, role) in [
                ("let element", OccurrenceRole::Binder),
                ("element", OccurrenceRole::ValueReference),
            ] {
                let source = format!("for ({declaration} of values) {{}}");
                let tree = parser.parse(&source, None).unwrap();
                let left = tree
                    .root_node()
                    .named_child(0)
                    .unwrap()
                    .child_by_field_name("left")
                    .unwrap();
                assert_eq!(
                    js_ts_occurrence_role(left, |node| node.parent()),
                    Some(role)
                );
            }
        }
    }

    #[test]
    fn adapter_contract_matches_optional_paths_collections_and_routes() {
        let source = "function f(optional?:string) {} namespace Namespace.Member {} [1]; ({key:1}); export {x} from 'package';";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let spec = &TYPESCRIPT_STRUCTURAL_SPEC;
        assert!(spec.supports_kind(NormalizedKind::SyntaxError));
        assert!(
            spec.identity_route_support()
                .supports_relation(RouteHopKind::ReExport)
        );
        let mut stack = vec![tree.root_node()];
        let mut checked = 0;
        while let Some(node) = stack.pop() {
            match node.kind() {
                "optional_parameter" => {
                    assert_eq!(
                        node_text(parameter_name_node(node).unwrap(), source),
                        Some("optional")
                    );
                    checked += 1;
                }
                "property_identifier" if node_text(node, source) == Some("Member") => {
                    assert!(spec.qualified_path_root(node).is_some());
                    checked += 1;
                }
                "array" => {
                    assert_eq!(
                        spec.generator_construct(node, NormalizedKind::CollectionLiteral, source),
                        Some("array")
                    );
                    checked += 1;
                }
                "export_specifier" => {
                    assert_eq!(
                        spec.indirection_relation(
                            node.child_by_field_name("name").unwrap(),
                            source,
                            &CuratedExportSurface::Absent
                        ),
                        Some(RouteHopKind::ReExport)
                    );
                    checked += 1;
                }
                _ => {}
            }
            push_named_children_reversed(node, &mut stack);
        }
        assert_eq!(checked, 4);
    }

    #[test]
    fn recovery_grammar_ancestors_and_missing_descendants_are_retained() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let mut ancestor_seen = false;
        let mut descendant_seen = false;
        // The nested call's immediate parent consumes its result, but its
        // outer ERROR ancestor still makes that classification unreliable.
        for source in [
            "const x = f(1 2);",
            "class X extends factory(inner()) ??? {}",
        ] {
            let tree = parser.parse(source, None).unwrap();
            let mut stack = vec![tree.root_node()];
            while let Some(node) = stack.pop() {
                if node.kind() == "call_expression" {
                    let mut parent = node.parent();
                    let mut recovered_ancestor = false;
                    while let Some(ancestor) = parent {
                        recovered_ancestor |= ancestor.is_error() || ancestor.is_missing();
                        parent = ancestor.parent();
                    }
                    if recovered_ancestor && !node.has_error() {
                        ancestor_seen = true;
                        assert!(
                            matches!(
                                js_ts_call_result_use(node, source).default_use(),
                                CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax)
                            ),
                            "{source}: {}",
                            tree.root_node().to_sexp()
                        );
                    }
                    if node.has_error() {
                        descendant_seen = true;
                        assert!(
                            matches!(
                                js_ts_call_result_use(node, source).default_use(),
                                CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax)
                            ),
                            "{source}: {}",
                            tree.root_node().to_sexp()
                        );
                    }
                }
                push_named_children_reversed(node, &mut stack);
            }
        }
        assert!(ancestor_seen && descendant_seen);
    }
}

#[cfg(test)]
mod attribute_admission_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::structural::admission::{
        AdmissionFrame, StructuralAdmission,
    };
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};

    struct Budget {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Budget {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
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

    #[test]
    fn attributes_are_admitted_before_modifiers_and_refusal_releases_temporary_word() {
        let source = "class C { public static x: number; }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut found = None;
        brokk_bifrost_core::analyzer::tree_walk::walk_tree_preorder(
            tree.root_node(),
            true,
            |node| {
                if node.kind() == "public_field_definition" {
                    found = Some(node);
                }
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
            },
        );
        let node = found.unwrap();
        let mut budget = Budget {
            live: 0,
            limit: brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<u8>(6).unwrap(),
        };
        assert!(
            TYPESCRIPT_STRUCTURAL_SPEC
                .declaration_attributes(node, source, Some(&mut budget))
                .is_err()
        );
        assert_eq!(budget.live, 0);
        budget.limit = usize::MAX;
        {
            let mut frame = AdmissionFrame::new(&mut budget);
            let attributes = TYPESCRIPT_STRUCTURAL_SPEC
                .declaration_attributes(node, source, Some(&mut frame))
                .unwrap()
                .unwrap();
            assert!(attributes.modifiers.iter().any(|word| word == "public"));
            drop(attributes);
        }
        assert_eq!(budget.live, 0);
    }

    #[test]
    fn string_decoder_admits_code_units_and_releases_on_refusal() {
        let source = r#"const a = "a\u1234"; const b = "\uD800";"#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut literals = Vec::new();
        brokk_bifrost_core::analyzer::tree_walk::walk_tree_preorder(
            tree.root_node(),
            true,
            |node| {
                if node.kind() == "string" {
                    literals.push(node);
                }
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
            },
        );
        assert_eq!(literals.len(), 2);
        let mut budget = Budget { live: 0, limit: 0 };
        assert!(
            TYPESCRIPT_STRUCTURAL_SPEC
                .try_string_literal_value(literals[0], source, Some(&mut budget))
                .is_err()
        );
        assert_eq!(budget.live, 0);
        budget.limit = brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<u16>(
            literals[0].end_byte() - literals[0].start_byte(),
        )
        .unwrap();
        assert!(
            TYPESCRIPT_STRUCTURAL_SPEC
                .try_string_literal_value(literals[0], source, Some(&mut budget))
                .is_err()
        );
        assert_eq!(budget.live, 0);
        budget.limit = usize::MAX;
        let value = TYPESCRIPT_STRUCTURAL_SPEC
            .try_string_literal_value(literals[0], source, Some(&mut budget))
            .unwrap()
            .unwrap();
        assert_eq!(value, "a\u{1234}");
        let retained =
            brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<u8>(value.capacity())
                .unwrap();
        assert_eq!(budget.live, retained);
        drop(value);
        budget.release(retained);
        assert!(
            TYPESCRIPT_STRUCTURAL_SPEC
                .try_string_literal_value(literals[1], source, Some(&mut budget))
                .unwrap()
                .is_none()
        );
        assert_eq!(budget.live, 0);
        assert!(
            TYPESCRIPT_STRUCTURAL_SPEC
                .try_string_literal_value_may_be_absent(literals[1], source, Some(&mut budget))
                .unwrap()
        );
        assert_eq!(budget.live, 0);
    }
}

#[cfg(test)]
mod element_coverage_budget_tests {
    use super::attach_collection_elements;
    use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
    use brokk_bifrost_core::analyzer::structural::spec::{RoleSink, RoleSinkStop};
    use brokk_bifrost_core::analyzer::tree_walk::{ParentIndex, children_iter};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19880: object coverage scanned past the structural role limit"
    )]
    fn object_element_coverage_stops_at_role_limit() {
        let source = "const x = { first: 1, second: 2, ...other };";
        for language in [
            tree_sitter_javascript::LANGUAGE.into(),
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&language).unwrap();
            let tree = parser.parse(source, None).unwrap();
            let root = tree.root_node();
            let mut nodes = vec![root];
            let mut i = 0;
            while i < nodes.len() {
                nodes.extend(children_iter(nodes[i]));
                i += 1;
            }
            let object = *nodes.iter().find(|node| node.kind() == "object").unwrap();
            let parents = ParentIndex::new(root);
            let mut facts = PrimarySourceFactCollector::new(source);
            let mut sink = RoleSink::new(source, &mut facts, 1, None, &parents);
            attach_collection_elements(&mut sink, object);
            let (_, _, roles, _, coverage, stop) = sink.into_parts();
            assert_eq!(roles.len(), 1);
            assert_eq!(stop, Some(RoleSinkStop::Exceeded));
            assert!(
                coverage.is_empty(),
                "a stopped walk must not certify a partial list"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19880: a trailing collection comment exhausted the element role budget"
    )]
    fn comments_do_not_consume_collection_role_budget() {
        use brokk_bifrost_core::analyzer::structural::kinds::{
            Role, RoleCoverage, RoleCoverageGap, RoleCoverageGaps,
        };
        for language in [
            tree_sitter_javascript::LANGUAGE.into(),
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        ] {
            for (source, kind, limit, count, expected) in [
                (
                    "const x = [1 /* c */];",
                    "array",
                    1,
                    1,
                    RoleCoverage::Incomplete(RoleCoverageGaps::new(
                        RoleCoverageGap::UnsupportedOrigin,
                    )),
                ),
                (
                    "const x = [1,,2];",
                    "array",
                    2,
                    2,
                    RoleCoverage::Incomplete(RoleCoverageGaps::new(
                        RoleCoverageGap::UnsupportedOrigin,
                    )),
                ),
                (
                    "const x = [,,,,];",
                    "array",
                    0,
                    0,
                    RoleCoverage::Incomplete(RoleCoverageGaps::new(
                        RoleCoverageGap::UnsupportedOrigin,
                    )),
                ),
                (
                    "const x = [/* c */];",
                    "array",
                    0,
                    0,
                    RoleCoverage::Incomplete(RoleCoverageGaps::new(
                        RoleCoverageGap::UnsupportedOrigin,
                    )),
                ),
                (
                    "const x = { a: 1 /* c */ };",
                    "object",
                    1,
                    1,
                    RoleCoverage::Complete,
                ),
                (
                    "const x = { /* c */ };",
                    "object",
                    0,
                    0,
                    RoleCoverage::Complete,
                ),
            ] {
                let mut parser = tree_sitter::Parser::new();
                parser.set_language(&language).unwrap();
                let tree = parser.parse(source, None).unwrap();
                let root = tree.root_node();
                let mut nodes = vec![root];
                let mut i = 0;
                while i < nodes.len() {
                    nodes.extend(children_iter(nodes[i]));
                    i += 1;
                }
                let literal = *nodes.iter().find(|node| node.kind() == kind).unwrap();
                let parents = ParentIndex::new(root);
                let mut facts = PrimarySourceFactCollector::new(source);
                let mut sink = RoleSink::new(source, &mut facts, limit, None, &parents);
                attach_collection_elements(&mut sink, literal);
                let (_, _, roles, _, coverage, stop) = sink.into_parts();
                assert_eq!(stop, None, "{source}");
                assert_eq!(roles.len(), count, "{source}");
                if source == "const x = [1,,2];" {
                    use brokk_bifrost_core::analyzer::structural::spec::PendingRoleTargetKind;
                    let expected: Vec<_> =
                        brokk_bifrost_core::analyzer::tree_walk::named_children_iter(literal)
                            .map(|child| child.id())
                            .collect();
                    let actual: Vec<_> = roles
                        .iter()
                        .map(|role| match role.target {
                            PendingRoleTargetKind::Node(id) => id,
                            _ => panic!("array element must target a node"),
                        })
                        .collect();
                    assert_eq!(actual, expected);
                }
                assert_eq!(coverage.len(), 1, "{source}");
                assert_eq!(coverage[0].0, Role::Element, "{source}");
                assert_eq!(coverage[0].1, expected, "{source}");
            }
        }
    }
}

#[cfg(test)]
mod kind_role_table_invariants {
    use super::*;

    #[test]
    fn declared_pairs_are_reachable_valid_and_well_typed() {
        for spec in [
            &JAVASCRIPT_STRUCTURAL_SPEC as &dyn StructuralSpec,
            &TYPESCRIPT_STRUCTURAL_SPEC as &dyn StructuralSpec,
        ] {
            let table = spec.kind_role_capabilities().expect("adapter opted in");
            for &(kind, role, support) in table.entries() {
                assert!(spec.emits_kind(kind), "{:?} {:?}", kind, role);
                assert!(role.valid_for(kind), "{:?} {:?}", kind, role);
                assert!(support.valid_for_role(role), "{:?} {:?}", kind, role);
            }
        }
    }
}
