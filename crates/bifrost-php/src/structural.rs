//! PHP structural spec for `query_code`.

use brokk_bifrost_core::analyzer::tree_walk::{has_recovery_ancestor, has_recovery_descendant};

use crate::graph_support::php_is_constructor_name;
use brokk_bifrost_core::analyzer::common::try_node_source_text as node_text;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    CalleeSpineStep, attach_operator_role, attach_role_with_derived_name, attach_terminal_callee,
    field_name_in_parent, first_named_child, is_spread_argument_node, nearest_ancestor,
    terminal_callee_leaf,
};
use brokk_bifrost_core::analyzer::structural::callable::CallSiteContext;
use brokk_bifrost_core::analyzer::structural::edges::{
    INVERSE_REFERENCE_EDGE_SUPPORT, ReferenceEdgeSupport,
};
use brokk_bifrost_core::analyzer::structural::facts::{
    IntegerLiteralValue, decode_integer_literal_digits,
};
use brokk_bifrost_core::analyzer::structural::kinds::{
    NormalizedKind, Role, RoleCoverageGap, RoleCoverageGaps,
};
use brokk_bifrost_core::analyzer::structural::materialization::{
    DeclarationMaterializationSupport, NO_MATERIALIZATION_SUPPORT,
};
use brokk_bifrost_core::analyzer::structural::occurrences::{
    Namespace, OccurrenceRole, OccurrenceRoleSupport, module_path_occurrence_namespace,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    BindingActivation, BindingKind, EnvironmentAxis, HoistingClass, ImportActivation,
    LexicalEnvironmentSupport, ScopeFormation,
};
use brokk_bifrost_core::analyzer::structural::result_use::{
    CallResultUse, CallResultUseIndex, CallResultUseOpenReason, CallResultUseSite,
};
use brokk_bifrost_core::analyzer::structural::routes::{
    CuratedExportSurface, IdentityRouteSupport, NO_IDENTITY_ROUTE_SUPPORT, RouteHopKind,
};
use brokk_bifrost_core::analyzer::structural::spec::{
    CoveredChildDisposition, LoopChildFrequency, RoleSink, StructuralSpec,
};
use brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching;
use brokk_bifrost_core::analyzer::tree_walk::first_named_child_of_kind as first_child_named_kind;
use brokk_bifrost_core::analyzer::{Language, Range};
use tree_sitter::Node;

#[derive(Debug, Default)]
pub struct PhpStructuralSpec;

pub static PHP_STRUCTURAL_SPEC: PhpStructuralSpec = PhpStructuralSpec;

/// Classify the syntax around one exact PHP function call.
///
/// PHP's error-suppression operator is transparent to value use: `@f()` still
/// yields the call's return value, so a bare expression statement discards it
/// just like `f()`. Every assignment, return, argument, and other expression
/// context consumes the value. Dynamic calls remain syntactically classified;
/// dispatch resolution, not this AST-local classification, keeps them open.
pub fn php_call_result_use(call: Node<'_>) -> CallResultUseSite {
    let default = if call.kind() != "function_call_expression"
        || call.has_error()
        || has_recovery_ancestor(call)
        || has_recovery_descendant(call)
    {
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
                "parenthesized_expression" | "error_suppression_expression"
                    if parent.named_child_count() == 1
                        && parent
                            .named_child(0)
                            .is_some_and(|child| child.id() == expression.id()) =>
                {
                    expression = parent;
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
    CallResultUseSite::new(call.start_byte(), call.end_byte(), default)
}

/// One source-snapshot index of exact PHP function-call spans.
#[derive(Debug, Clone)]
pub struct PhpCallResultUseIndex {
    inner: CallResultUseIndex,
}

impl PhpCallResultUseIndex {
    pub fn new(root: Node<'_>) -> Self {
        Self {
            inner: CallResultUseIndex::from_tree(root, |node| {
                (node.kind() == "function_call_expression").then(|| php_call_result_use(node))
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
}

pub const PHP_KIND_TABLE: &[(&str, NormalizedKind)] = &[
    ("comment", NormalizedKind::Comment),
    ("function_call_expression", NormalizedKind::Call),
    ("member_call_expression", NormalizedKind::Call),
    ("nullsafe_member_call_expression", NormalizedKind::Call),
    ("scoped_call_expression", NormalizedKind::Call),
    ("object_creation_expression", NormalizedKind::Call),
    ("member_access_expression", NormalizedKind::FieldAccess),
    (
        "nullsafe_member_access_expression",
        NormalizedKind::FieldAccess,
    ),
    (
        "scoped_property_access_expression",
        NormalizedKind::FieldAccess,
    ),
    (
        "class_constant_access_expression",
        NormalizedKind::FieldAccess,
    ),
    ("simple_parameter", NormalizedKind::Parameter),
    ("variadic_parameter", NormalizedKind::Parameter),
    ("property_promotion_parameter", NormalizedKind::Parameter),
    ("function_definition", NormalizedKind::Function),
    ("method_declaration", NormalizedKind::Method),
    ("anonymous_function", NormalizedKind::Lambda),
    ("arrow_function", NormalizedKind::Lambda),
    ("class_declaration", NormalizedKind::Class),
    ("interface_declaration", NormalizedKind::Class),
    ("trait_declaration", NormalizedKind::Class),
    ("enum_declaration", NormalizedKind::Class),
    ("namespace_definition", NormalizedKind::Module),
    ("property_element", NormalizedKind::Assignment),
    ("const_element", NormalizedKind::Assignment),
    ("assignment_expression", NormalizedKind::Assignment),
    (
        "augmented_assignment_expression",
        NormalizedKind::Assignment,
    ),
    (
        "reference_assignment_expression",
        NormalizedKind::Assignment,
    ),
    ("namespace_use_declaration", NormalizedKind::Import),
    ("attribute", NormalizedKind::Decorator),
    ("name", NormalizedKind::Identifier),
    ("namespace_name", NormalizedKind::Identifier),
    ("qualified_name", NormalizedKind::Identifier),
    ("relative_scope", NormalizedKind::Identifier),
    ("variable_name", NormalizedKind::Identifier),
    ("string", NormalizedKind::StringLiteral),
    ("encapsed_string", NormalizedKind::StringLiteral),
    ("heredoc", NormalizedKind::StringLiteral),
    ("nowdoc", NormalizedKind::StringLiteral),
    ("unary_op_expression", NormalizedKind::UnaryExpression),
    ("update_expression", NormalizedKind::UnaryExpression),
    (
        "error_suppression_expression",
        NormalizedKind::UnaryExpression,
    ),
    ("by_ref", NormalizedKind::UnaryExpression),
    ("binary_expression", NormalizedKind::BinaryExpression),
    ("cast_expression", NormalizedKind::Cast),
    ("subscript_expression", NormalizedKind::Subscript),
    (
        "array_creation_expression",
        NormalizedKind::CollectionLiteral,
    ),
    ("array_element_initializer", NormalizedKind::CollectionEntry),
    ("variadic_unpacking", NormalizedKind::SpreadElement),
    ("compound_statement", NormalizedKind::Block),
    ("colon_block", NormalizedKind::Block),
    ("switch_block", NormalizedKind::Block),
    ("match_block", NormalizedKind::Block),
    ("switch_statement", NormalizedKind::Switch),
    ("case_statement", NormalizedKind::Case),
    ("default_statement", NormalizedKind::Case),
    ("match_expression", NormalizedKind::Match),
    ("match_conditional_expression", NormalizedKind::MatchArm),
    ("match_default_expression", NormalizedKind::MatchArm),
    ("include_expression", NormalizedKind::Include),
    ("include_once_expression", NormalizedKind::Include),
    ("require_expression", NormalizedKind::Include),
    ("require_once_expression", NormalizedKind::Include),
    ("echo_statement", NormalizedKind::Output),
    ("print_intrinsic", NormalizedKind::Output),
    ("shell_command_expression", NormalizedKind::ShellCommand),
    ("exit_statement", NormalizedKind::Exit),
    ("break_statement", NormalizedKind::Break),
    ("continue_statement", NormalizedKind::Continue),
    ("conditional_expression", NormalizedKind::If),
    ("else_if_clause", NormalizedKind::If),
    ("integer", NormalizedKind::NumericLiteral),
    ("float", NormalizedKind::NumericLiteral),
    ("boolean", NormalizedKind::BooleanLiteral),
    ("null", NormalizedKind::NullLiteral),
    ("return_statement", NormalizedKind::Return),
    ("throw_expression", NormalizedKind::Throw),
    ("catch_clause", NormalizedKind::Catch),
    ("if_statement", NormalizedKind::If),
    ("for_statement", NormalizedKind::Loop),
    ("foreach_statement", NormalizedKind::ForLoop),
    ("while_statement", NormalizedKind::WhileLoop),
    ("do_statement", NormalizedKind::WhileLoop),
];

use brokk_bifrost_core::analyzer::tree_walk::{
    children_iter, expression_target_node, last_named_child, named_children_iter,
};

/// Grammar steps for the shared call-callee spine. A value expression has no step.
pub fn callee_spine_step(kind: &str) -> Option<CalleeSpineStep> {
    use CalleeSpineStep::{ChildKind, Field, Name};
    match kind {
        "name" | "relative_scope" => Some(Name),
        "member_access_expression"
        | "nullsafe_member_access_expression"
        | "scoped_property_access_expression" => Some(Field("name")),
        "qualified_name" | "relative_name" => Some(ChildKind("name")),
        _ => None,
    }
}

/// Collect every bound target name of a PHP assignment in source order,
/// traversing `list(...)` and `[...]` (`list_literal` /
/// `array_creation_expression`) destructuring, keyed entries (values only,
/// never keys before `=>`), and `by_ref` wrappers.
fn add_php_assignment_names(sink: &mut RoleSink<'_>, target: Node<'_>) {
    let mut stack = vec![target];
    while let Some(current) = stack.pop() {
        let current = expression_target_node(current);
        match current.kind() {
            "list_literal" => {
                // `tree-sitter-php` flattens `key => target` directly inside
                // `list_literal` without a wrapper node, so a named child
                // followed by the `=>` token is a key expression, not a target.
                let mut cursor = current.walk();
                let children: Vec<_> = current
                    .children(&mut cursor)
                    .filter(|child| !child.is_extra())
                    .collect();
                let mut targets = Vec::new();
                for (index, child) in children.iter().enumerate() {
                    if !child.is_named() {
                        continue;
                    }
                    let followed_by_arrow = children
                        .get(index + 1)
                        .is_some_and(|next| !next.is_named() && next.kind() == "=>");
                    if !followed_by_arrow {
                        targets.push(*child);
                    }
                }
                targets.reverse();
                stack.extend(targets);
            }
            "array_creation_expression" | "by_ref" => {
                let mut cursor = current.walk();
                let mut children: Vec<_> = current
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra())
                    .collect();
                children.reverse();
                stack.extend(children);
            }
            "pair" | "array_element_initializer" => {
                let value = current.child_by_field_name("value").or_else(|| {
                    let mut cursor = current.walk();
                    current
                        .named_children(&mut cursor)
                        .filter(|child| !child.is_extra())
                        .last()
                });
                if let Some(value) = value {
                    stack.push(value);
                }
            }
            _ => {
                if let Some(name) = expression_name_node(current) {
                    sink.add_name(name);
                }
            }
        }
    }
}

/// The identifier token inside a PHP variable-name node.
pub fn php_variable_name_node(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "variable_name")
        .then(|| expression_name_node(node))
        .flatten()
        .filter(|name| name.kind() == "name")
}

fn expression_name_node<'tree>(expression: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = expression_target_node(expression);
    loop {
        match current.kind() {
            "name" | "relative_scope" => return Some(current),
            "namespace_name" | "qualified_name" | "relative_name" => {
                current = last_named_child(current)?
            }
            "variable_name" | "named_type" | "attribute" => current = first_named_child(current)?,
            "function_call_expression" => current = current.child_by_field_name("function")?,
            "member_call_expression" | "nullsafe_member_call_expression" => {
                current = current.child_by_field_name("name")?;
            }
            "scoped_call_expression"
            | "member_access_expression"
            | "nullsafe_member_access_expression"
            | "scoped_property_access_expression" => {
                current = current.child_by_field_name("name")?
            }
            "class_constant_access_expression" => current = last_named_child(current)?,
            "object_creation_expression" => current = object_creation_callee(current)?,
            _ => return None,
        }
    }
}

fn is_numeric_literal_node(node: Node<'_>) -> bool {
    matches!(node.kind(), "integer" | "float")
}

fn php_escape_value(escape: &str, heredoc: bool, value: &mut Vec<u8>) -> Option<()> {
    let escaped = escape.strip_prefix('\\')?;
    match escaped {
        "n" => value.push(b'\n'),
        "r" => value.push(b'\r'),
        "t" => value.push(b'\t'),
        "v" => value.push(0x0b),
        "e" => value.push(0x1b),
        "f" => value.push(0x0c),
        "\\" => value.push(b'\\'),
        "$" => value.push(b'$'),
        "\"" if !heredoc => value.push(b'"'),
        "\"" | "`" => value.extend_from_slice(escape.as_bytes()),
        _ if escaped.starts_with(['x', 'X']) => {
            let digits = escaped.strip_prefix(['x', 'X'])?;
            if digits.is_empty()
                || digits.len() > 2
                || !digits.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            value.push(u8::from_str_radix(digits, 16).ok()?);
        }
        _ if escaped.starts_with("u{") && escaped.ends_with('}') => {
            let digits = &escaped[2..escaped.len() - 1];
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let digits = digits.trim_start_matches('0');
            let digits = if digits.is_empty() { "0" } else { digits };
            if digits.len() > 6 {
                return None;
            }
            let c = char::from_u32(u32::from_str_radix(digits, 16).ok()?)?;
            value.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
        _ if !escaped.is_empty()
            && escaped.len() <= 3
            && escaped.bytes().all(|b| (b'0'..=b'7').contains(&b)) =>
        {
            value.push((u32::from_str_radix(escaped, 8).ok()? & 0xff) as u8);
        }
        _ => return None,
    }
    Some(())
}

fn php_content_value(
    content: &[u8],
    next: Option<u8>,
    heredoc: bool,
    value: &mut Vec<u8>,
) -> Option<()> {
    let mut i = 0;
    while i < content.len() {
        if content[i] == b'\\' {
            if heredoc && content.get(i + 1) == Some(&b'\\') {
                value.push(b'\\');
                i += 2;
                continue;
            }
            if content.get(i + 1) == Some(&b'X') {
                let first = content.get(i + 2).copied();
                if first.is_some_and(|b| b.is_ascii_hexdigit()) {
                    let mut end = i + 3;
                    if content.get(end).is_some_and(|b| b.is_ascii_hexdigit()) {
                        end += 1;
                    } else if end == content.len() && next.is_some_and(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    let digits = std::str::from_utf8(&content[i + 2..end]).ok()?;
                    value.push(u8::from_str_radix(digits, 16).ok()?);
                    i = end;
                    continue;
                }
                if i + 2 == content.len() && next.is_some_and(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
            }
            if content.get(i + 1..i + 3) == Some(b"u{")
                || (content.get(i + 1..) == Some(b"u") && next == Some(b'{'))
            {
                return None;
            }
        }
        value.push(content[i]);
        i += 1;
    }
    Some(())
}

fn split_php_lines_inclusive(mut text: &str) -> impl Iterator<Item = (&str, bool)> {
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let Some(index) = text.find(['\r', '\n']) else {
            let rest = text;
            text = "";
            return Some((rest, false));
        };
        let end = index
            + if text.as_bytes()[index] == b'\r' && text.as_bytes().get(index + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
        let (line, rest) = text.split_at(end);
        text = rest;
        Some((line, true))
    })
}

fn push_heredoc_whitespace_gap(
    gap: &str,
    start: usize,
    indent_len: usize,
    line_start: &mut usize,
    value: &mut Vec<u8>,
) -> Option<()> {
    if !gap
        .bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return None;
    }
    let mut position = start;
    for (segment, ends_line) in split_php_lines_inclusive(gap) {
        let end = position + segment.len();
        let skip = (*line_start + indent_len)
            .saturating_sub(position)
            .min(segment.trim_end_matches(['\r', '\n']).len());
        value.extend_from_slice(&segment.as_bytes()[skip..]);
        if ends_line {
            *line_start = end;
        }
        position = end;
    }
    Some(())
}

fn php_string_literal_value(node: Node<'_>, source: &str) -> Option<String> {
    if node.has_error() {
        return None;
    }
    let kind = node.kind();
    if matches!(kind, "string" | "encapsed_string") {
        let spelling = node_text(node, source)?;
        let prefix = usize::from(spelling.starts_with(['b', 'B']));
        let quote = if kind == "string" { b'\'' } else { b'"' };
        let bytes = spelling.as_bytes();
        if bytes.get(prefix) != Some(&quote)
            || bytes.last() != Some(&quote)
            || bytes.len() < prefix + 2
        {
            return None;
        }
        let inner_start = node.start_byte() + prefix + 1;
        let inner_end = node.end_byte() - 1;
        let mut cursor = node.walk();
        let mut pos = inner_start;
        for child in node.named_children(&mut cursor) {
            if !matches!(child.kind(), "string_content" | "escape_sequence")
                || child.start_byte() != pos
            {
                return None;
            }
            pos = child.end_byte();
        }
        if pos != inner_end {
            return None;
        }
        let mut value = Vec::with_capacity(inner_end - inner_start);
        for child in node.named_children(&mut cursor) {
            let text = node_text(child, source)?;
            if kind == "string" {
                match child.kind() {
                    "string_content" => value.extend_from_slice(text.as_bytes()),
                    "escape_sequence" => value.push(match text {
                        "\\\\" => b'\\',
                        "\\'" => b'\'',
                        _ => return None,
                    }),
                    _ => unreachable!(),
                }
            } else {
                match child.kind() {
                    "string_content" => php_content_value(
                        text.as_bytes(),
                        source.as_bytes().get(child.end_byte()).copied(),
                        false,
                        &mut value,
                    )?,
                    "escape_sequence" => php_escape_value(text, false, &mut value)?,
                    _ => unreachable!(),
                }
            }
        }
        return String::from_utf8(value).ok();
    }
    if !matches!(kind, "heredoc" | "nowdoc") {
        return None;
    }
    let identifier = node.child_by_field_name("identifier")?;
    let end = node.child_by_field_name("end_tag")?;
    let before_id = source.get(node.start_byte()..identifier.start_byte())?;
    let opener = before_id.strip_prefix("<<<")?;
    // The external scanner includes skipped whitespace in the identifier node.
    // It is allowed only before an unquoted label, never inside quotes.
    let label = node_text(identifier, source)?;
    let label = if kind == "heredoc" && !opener.ends_with('"') {
        label.trim_start_matches([' ', '\t'])
    } else {
        label
    };
    if label
        .as_bytes()
        .first()
        .is_none_or(|b| !(b.is_ascii_alphabetic() || *b == b'_' || *b >= 0x80))
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80)
    {
        return None;
    }
    let between = source.get(identifier.end_byte()..end.start_byte())?;
    let between = if kind == "nowdoc" {
        let ws = opener.strip_suffix('\'')?;
        if !ws.bytes().all(|b| matches!(b, b' ' | b'\t')) {
            return None;
        }
        between.strip_prefix('\'')?
    } else if let Some(ws) = opener.strip_suffix('"') {
        if !ws.bytes().all(|b| matches!(b, b' ' | b'\t')) {
            return None;
        }
        between.strip_prefix('"')?
    } else {
        if !opener.bytes().all(|b| matches!(b, b' ' | b'\t')) || between.starts_with(['\'', '"']) {
            return None;
        }
        between
    };
    let body_source = between
        .strip_prefix("\r\n")
        .or_else(|| between.strip_prefix('\n'))
        .or_else(|| between.strip_prefix('\r'))?;
    let (raw, indent) = match body_source.rfind(['\n', '\r']) {
        Some(index) => {
            let end = if body_source.as_bytes()[index] == b'\n'
                && index > 0
                && body_source.as_bytes()[index - 1] == b'\r'
            {
                index - 1
            } else {
                index
            };
            (&body_source[..end], &body_source[index + 1..])
        }
        None => ("", body_source),
    };
    let indent_byte = indent.as_bytes().first().copied().unwrap_or(b' ');
    if !matches!(indent_byte, b' ' | b'\t') || !indent.bytes().all(|b| b == indent_byte) {
        return None;
    }
    // Validate indentation in source, before interpreting escapes.
    for (line, _) in split_php_lines_inclusive(raw) {
        let line = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .or_else(|| line.strip_suffix('\r'))
            .unwrap_or(line);
        let prefix = line.as_bytes().get(..indent.len().min(line.len()))?;
        if !prefix.iter().all(|b| *b == indent_byte) {
            return None;
        }
    }
    let body = node.child_by_field_name("value");
    if let Some(body) = body {
        let mut cursor = body.walk();
        if body.named_children(&mut cursor).any(|child| {
            !matches!(
                (kind, child.kind()),
                ("heredoc", "string_content" | "escape_sequence") | ("nowdoc", "nowdoc_string")
            )
        }) {
            return None;
        }
    }
    let mut value = Vec::with_capacity(raw.len());
    if body.is_none() {
        if !raw
            .bytes()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            return None;
        }
        for (line, _) in split_php_lines_inclusive(raw) {
            let skip = indent.len().min(line.trim_end_matches(['\r', '\n']).len());
            value.extend_from_slice(&line.as_bytes()[skip..]);
        }
        return String::from_utf8(value).ok();
    }
    let body = body?;
    let raw_start = end.start_byte() - body_source.len();
    // Check every node and every grammar gap before reading the source segments.
    let raw_end = raw_start + raw.len();
    let mut cursor = body.walk();
    let mut position = raw_start;
    let mut line_start = raw_start;
    for child in body.named_children(&mut cursor) {
        if !matches!(
            (kind, child.kind()),
            ("heredoc", "string_content" | "escape_sequence") | ("nowdoc", "nowdoc_string")
        ) {
            return None;
        }
        let start = child.start_byte().max(raw_start).min(raw_end);
        let end = child.end_byte().max(raw_start).min(raw_end);
        if start < position {
            return None;
        }
        let gap = source.get(position..start)?;
        push_heredoc_whitespace_gap(gap, position, indent.len(), &mut line_start, &mut value)?;
        if child.kind() == "escape_sequence" {
            if start < line_start + indent.len() {
                return None;
            }
            php_escape_value(source.get(start..end)?, true, &mut value)?;
        } else {
            let mut segment_start = start;
            for (segment, ends_line) in split_php_lines_inclusive(source.get(start..end)?) {
                let segment_end = segment_start + segment.len();
                let skip = (line_start + indent.len())
                    .saturating_sub(segment_start)
                    .min(segment.trim_end_matches(['\r', '\n']).len());
                let content = source.get(segment_start + skip..segment_end)?.as_bytes();
                if kind == "heredoc" {
                    php_content_value(
                        content,
                        source.as_bytes().get(segment_end).copied(),
                        true,
                        &mut value,
                    )?;
                } else {
                    value.extend_from_slice(content);
                }
                if ends_line {
                    line_start = segment_end;
                }
                segment_start = segment_end;
            }
        }
        position = end;
    }
    let gap = source.get(position..raw_end)?;
    push_heredoc_whitespace_gap(gap, position, indent.len(), &mut line_start, &mut value)?;
    String::from_utf8(value).ok()
}

fn php_integer_literal_value(node: Node<'_>, source: &str) -> Option<IntegerLiteralValue> {
    let literal = if node.kind() == "unary_op_expression" {
        let operator = node.child_by_field_name("operator")?;
        if !matches!(operator.kind(), "+" | "-") {
            return None;
        }
        let literal = node
            .child_by_field_name("argument")
            .or_else(|| first_named_child(node))?;
        let value = php_integer_literal_value(literal, source)?;
        return if operator.kind() == "-" {
            Some(value.negated())
        } else {
            Some(value)
        };
    } else {
        node
    };
    if literal.kind() != "integer" {
        return None;
    }
    let text = node_text(literal, source)?;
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
    } else if compact.len() > 1 && compact.starts_with('0') {
        (8, compact.as_str())
    } else {
        (10, compact.as_str())
    };
    decode_integer_literal_digits(radix, digits.as_bytes())
}

fn unary_argument(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("argument")
        .map(expression_target_node)
        .or_else(|| first_named_child(node).map(expression_target_node))
}

fn is_signed_numeric_unary(node: Node<'_>) -> bool {
    node.kind() == "unary_op_expression"
        && node
            .child_by_field_name("operator")
            .is_some_and(|operator| matches!(operator.kind(), "+" | "-"))
        && unary_argument(node).is_some_and(is_numeric_literal_node)
}

fn is_inside_signed_numeric_wrapper(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    is_signed_numeric_unary(parent)
}

fn object_creation_callee(node: Node<'_>) -> Option<Node<'_>> {
    for index in 0..node.named_child_count() {
        let child = node.named_child(index)?;
        if child.kind() == "arguments" || child.is_extra() {
            continue;
        }
        return Some(child);
    }
    None
}

fn object_creation_arguments(node: Node<'_>) -> Option<Node<'_>> {
    first_child_named_kind(node, "arguments")
}

/// PHP grammar wraps every call operand in an `argument` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhpCallArgumentShape {
    Positional,
    Named,
    Reference,
    Spread,
    Placeholder,
}

pub fn php_call_argument_shape(argument: Node<'_>) -> PhpCallArgumentShape {
    if argument.kind() == "variadic_placeholder" {
        PhpCallArgumentShape::Placeholder
    } else if is_spread_argument_node(argument) {
        PhpCallArgumentShape::Spread
    } else if argument.child_by_field_name("reference_modifier").is_some()
        || (0..argument.named_child_count())
            .filter_map(|i| argument.named_child(i))
            .any(|child| child.kind() == "reference_modifier")
    {
        PhpCallArgumentShape::Reference
    } else if argument.child_by_field_name("name").is_some() {
        PhpCallArgumentShape::Named
    } else {
        PhpCallArgumentShape::Positional
    }
}

/// Return the runtime expression, peeling only the unpacking wrapper.
pub fn php_call_argument_value(argument: Node<'_>) -> Option<Node<'_>> {
    if argument.kind() == "variadic_placeholder" {
        return None;
    }
    let value = if argument.kind() == "argument" {
        let name = argument.child_by_field_name("name");
        (0..argument.named_child_count())
            .filter_map(|i| argument.named_child(i))
            .find(|child| {
                !child.is_extra()
                    && child.kind() != "reference_modifier"
                    && name.is_none_or(|name| name.id() != child.id())
            })?
    } else {
        argument
    };
    if value.kind() == "variadic_unpacking" {
        (0..value.named_child_count())
            .filter_map(|i| value.named_child(i))
            .find(|child| !child.is_extra())
    } else {
        Some(value)
    }
}

fn attach_argument_roles(sink: &mut RoleSink<'_>, arguments: Node<'_>) {
    for index in 0..arguments.named_child_count() {
        if !sink.should_continue() {
            break;
        }
        let Some(argument) = arguments.named_child(index) else {
            continue;
        };
        if argument.kind() != "argument" {
            continue;
        }
        let shape = php_call_argument_shape(argument);
        if let Some(value) = php_call_argument_value(argument).map(expression_target_node) {
            if shape == PhpCallArgumentShape::Named {
                sink.kwarg(
                    argument
                        .child_by_field_name("name")
                        .expect("named argument has name"),
                    value,
                );
            } else {
                sink.argument_maybe_named(
                    value,
                    expression_name_node(value),
                    shape == PhpCallArgumentShape::Spread,
                );
            }
        }
    }
}

fn attach_decorators(sink: &mut RoleSink<'_>, declaration: Node<'_>) {
    let owner = if matches!(declaration.kind(), "property_element" | "const_element") {
        let Some(parent) = declaration
            .parent()
            .filter(|parent| matches!(parent.kind(), "property_declaration" | "const_declaration"))
        else {
            return;
        };
        parent
    } else {
        declaration
    };
    let Some(attributes) = owner.child_by_field_name("attributes") else {
        return;
    };
    let mut stack = vec![attributes];
    while let Some(node) = stack.pop() {
        if node.kind() == "attribute" {
            attach_role_with_derived_name(sink, Role::Decorator, node, expression_name_node);
            continue;
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
    }
}

fn last_import_clause_name(node: Node<'_>) -> Option<Node<'_>> {
    (0..node.named_child_count())
        .rev()
        .filter_map(|index| node.named_child(index))
        .find(|child| matches!(child.kind(), "name" | "qualified_name"))
}

fn attach_module_binding(sink: &mut RoleSink<'_>, module: Node<'_>) {
    sink.role_named(Role::Module, module, module);
    if let Some(name) = expression_name_node(module)
        && name.id() != module.id()
    {
        sink.role_named(Role::Module, module, name);
    }
}

fn attach_import_modules(sink: &mut RoleSink<'_>, node: Node<'_>) {
    match node.kind() {
        "namespace_use_clause" => {
            if let Some(module) = node
                .child_by_field_name("alias")
                .or_else(|| last_import_clause_name(node))
            {
                attach_module_binding(sink, module);
            }
        }
        "namespace_use_group" => {
            for index in 0..node.named_child_count() {
                let Some(child) = node.named_child(index) else {
                    continue;
                };
                if child.kind() == "namespace_use_clause" {
                    attach_import_modules(sink, child);
                }
            }
        }
        "namespace_use_declaration" => {
            if let Some(group) = node.child_by_field_name("body") {
                attach_import_modules(sink, group);
                return;
            }
            for index in 0..node.named_child_count() {
                let Some(child) = node.named_child(index) else {
                    continue;
                };
                if child.kind() == "namespace_use_clause" {
                    attach_import_modules(sink, child);
                }
            }
        }
        _ => {}
    }
}

fn const_element_value(node: Node<'_>) -> Option<Node<'_>> {
    first_named_child_matching(node, |child| child.kind() != "name").map(expression_target_node)
}

static PHP_OCCURRENCE_ROLE_SUPPORT: OccurrenceRoleSupport = OccurrenceRoleSupport::NONE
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

/// The node whose AST position decides a `name` token's occurrence role.
///
/// PHP spells a variable as `$` plus a `name` (`variable_name`), a qualified
/// class name as a `namespace_name` prefix plus a tail `name`
/// (`qualified_name`), and a by-reference binder as a `by_ref` around either.
/// The `name` is always the token the row is attached to, but the position
/// that gives it a meaning is the wrapper's, so the wrappers pass through
/// here and every classification below reads one grammar field of one host.
fn php_role_subject<'tree>(name: Node<'tree>) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut subject = name;
    let mut host = name.parent()?;
    while matches!(
        host.kind(),
        "qualified_name" | "relative_name" | "variable_name" | "by_ref"
    ) {
        subject = host;
        host = host.parent()?;
    }
    Some((subject, host))
}

/// Whether `subject` is a binder of the `foreach` header it sits in rather
/// than the collection the header iterates.
///
/// `foreach_statement` names no field for its header parts: its named children
/// are the collection expression first, then the value binder, or a `pair` of
/// key and value binders. Position among the children is therefore what the
/// grammar states, and the `body` field is the only part that is named.
fn php_is_foreach_binder(foreach: Node<'_>, subject: Node<'_>) -> bool {
    let body = foreach.child_by_field_name("body");
    let mut header = (0..foreach.named_child_count())
        .filter_map(|index| foreach.named_child(index))
        .filter(|child| !child.is_extra() && body.is_none_or(|body| child.id() != body.id()));
    // The first header child is the iterated collection; every later one is a
    // binder the loop introduces.
    header.next().is_some_and(|collection| {
        collection.id() != subject.id() && header.any(|child| child.id() == subject.id())
    })
}

/// Whether `subject` occupies a destructuring or `foreach` binder position,
/// following the `list_literal`/`pair` nesting up to the construct that binds.
///
/// `[$a, $b] = $pair` and `list($k => $v) = $row` reach an assignment's `left`
/// field; `foreach ($rows as [$a, $b])` reaches the loop header.
fn php_is_binding_target(subject: Node<'_>, host: Node<'_>) -> bool {
    let mut subject = subject;
    let mut host = host;
    loop {
        match host.kind() {
            "assignment_expression" | "reference_assignment_expression" => {
                return field_name_in_parent(host, subject) == Some("left");
            }
            "foreach_statement" => return php_is_foreach_binder(host, subject),
            "list_literal" | "pair" => {
                subject = host;
                let Some(parent) = host.parent() else {
                    return false;
                };
                host = parent;
            }
            _ => return false,
        }
    }
}

/// Whether a `namespace_name` is a path written for its own sake -- the
/// `name` field of a `namespace` declaration -- rather than the prefix of a
/// qualified name or of a group `use`.
/// Whether this namespace-name node is the declared name of a namespace.
pub fn php_namespace_name_declares(namespace_name: Node<'_>) -> bool {
    namespace_name.parent().is_some_and(|parent| {
        parent.kind() == "namespace_definition"
            && field_name_in_parent(parent, namespace_name) == Some("name")
    })
}

/// Classify one PHP `name` token by its AST position.
///
/// Every arm reads a grammar field or a child position of the token's host, so
/// a role is only ever claimed where the parse tree states it. A token whose
/// host states nothing more specific is a plain read, which is what
/// [`OccurrenceRole::ValueReference`] means.
fn php_occurrence_role(node: Node<'_>) -> Option<OccurrenceRole> {
    if node.kind() != "name" {
        return None;
    }
    let parent = node.parent()?;
    if parent.kind() == "namespace_name" {
        // A namespace path's segments are path segments; only the tail of the
        // path a `namespace` statement declares names the module itself.
        let is_tail = last_named_child(parent).is_some_and(|tail| tail.id() == node.id());
        return Some(if is_tail && php_namespace_name_declares(parent) {
            OccurrenceRole::DeclarationName
        } else {
            OccurrenceRole::PathSegment
        });
    }

    let (subject, host) = php_role_subject(node)?;
    let field = field_name_in_parent(host, subject);
    let role = match host.kind() {
        "function_definition"
        | "method_declaration"
        | "class_declaration"
        | "interface_declaration"
        | "trait_declaration"
        | "enum_declaration"
        | "enum_case"
        | "property_element"
            if field == Some("name") =>
        {
            OccurrenceRole::DeclarationName
        }
        // `const A = 1, B = A;` puts the declared name first and the value
        // expression after it, with no field on either.
        "const_element" => {
            if first_child_named_kind(host, "name").is_some_and(|first| first.id() == subject.id())
            {
                OccurrenceRole::DeclarationName
            } else {
                OccurrenceRole::ValueReference
            }
        }
        "simple_parameter" | "variadic_parameter" | "property_promotion_parameter"
            if field == Some("name") =>
        {
            OccurrenceRole::Binder
        }
        // Every child of a closure's `use (...)` clause is a captured name.
        "anonymous_function_use_clause" => OccurrenceRole::Binder,
        "catch_clause" if field == Some("name") => OccurrenceRole::Binder,
        "static_variable_declaration" if field == Some("name") => OccurrenceRole::Binder,
        "global_declaration" => OccurrenceRole::Binder,
        "namespace_use_clause" => {
            if field == Some("alias") {
                OccurrenceRole::ImportAlias
            } else {
                OccurrenceRole::ImportTarget
            }
        }
        // The written class names of a signature, a hierarchy clause, a trait
        // `use` inside a class body, an attribute, and `new C`.
        "named_type"
        | "base_clause"
        | "class_interface_clause"
        | "use_declaration"
        | "attribute" => OccurrenceRole::TypeOperand,
        "object_creation_expression" if subject.kind() == "name" => OccurrenceRole::TypeOperand,
        "member_call_expression"
        | "nullsafe_member_call_expression"
        | "member_access_expression"
        | "nullsafe_member_access_expression"
        | "scoped_call_expression"
        | "scoped_property_access_expression" => match field {
            Some("name") => OccurrenceRole::MemberPosition,
            Some("object") | Some("scope") => OccurrenceRole::ReceiverPosition,
            _ => OccurrenceRole::ValueReference,
        },
        // `C::CONST` and `C::class` name no fields; the owner comes first and
        // the constant last, which is the only thing the grammar states.
        "class_constant_access_expression" => {
            if last_named_child(host).is_some_and(|tail| tail.id() == subject.id()) {
                OccurrenceRole::MemberPosition
            } else {
                OccurrenceRole::ReceiverPosition
            }
        }
        "argument" if field == Some("name") => OccurrenceRole::LabelOrKey,
        _ if php_is_binding_target(subject, host) => OccurrenceRole::Binder,
        _ => OccurrenceRole::ValueReference,
    };
    Some(role)
}

/// How a PHP fact of `kind` participates in the file's lexical scope tree.
///
/// PHP scopes variables by *function*, not by block: a name first assigned
/// inside a `foreach`, `while` or `catch` is still in effect after that
/// statement ends, so none of those open a scope here even though the C-family
/// default opens one for each. What does open a scope is a callable (its
/// parameters and locals), a class-like body (its members), and a
/// `namespace` (the `use` names it imports). The file scope the derivation
/// layer synthesizes is the unbraced `namespace N;` scope as well: that form
/// replaces the file's namespace from its own statement to the end of the
/// file rather than opening a body.
fn php_scope_formation(kind: NormalizedKind) -> ScopeFormation {
    if kind.satisfies(NormalizedKind::Class) {
        ScopeFormation::MemberScope
    } else if kind.satisfies(NormalizedKind::Callable) || kind == NormalizedKind::Module {
        ScopeFormation::BindingScope
    } else {
        ScopeFormation::NotAScope
    }
}

/// The interval that runs from the end of `after` to the end of `scope`.
fn php_after(after: Node<'_>, scope: Range) -> Range {
    Range {
        start_byte: after.end_byte(),
        end_byte: scope.end_byte,
        start_line: after.end_position().row + 1,
        end_line: scope.end_line,
    }
}

/// The binding one PHP binder token introduces, and the interval it is in
/// effect over.
///
/// PHP has two activation shapes and no third. A parameter -- of a function, a
/// method, a closure, or an arrow function, including a promoted constructor
/// parameter, a variadic one, a by-reference one and one with a default -- is
/// bound before the body runs, so it is `ScopeWide` over the callable. A
/// closure's `use (...)` capture is bound the same way, at the moment the
/// closure is created, so it is also `ScopeWide` and never in effect outside
/// the closure.
///
/// Everything else is a local, and a PHP local comes into existence where it
/// is first written and lasts to the end of its function: `SourceOrder`. That
/// covers an assignment target, a `foreach` key or value, a `catch` variable,
/// a `list()`/`[...]` destructuring element, a `static` variable and a
/// `global` declaration. Each states its own end byte rather than a shared
/// one, because the constructs differ in where the binding completes: an
/// assignment binds after its right-hand side, while a `foreach` or `catch`
/// binder must already be in effect inside the body that follows it.
fn php_binding_activation(binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
    let form = nearest_ancestor(binder, |kind| {
        matches!(
            kind,
            "simple_parameter"
                | "variadic_parameter"
                | "property_promotion_parameter"
                | "anonymous_function_use_clause"
                | "catch_clause"
                | "static_variable_declaration"
                | "global_declaration"
                | "foreach_statement"
                | "assignment_expression"
                | "reference_assignment_expression"
        )
    })?;
    match form.kind() {
        "simple_parameter"
        | "variadic_parameter"
        | "property_promotion_parameter"
        | "anonymous_function_use_clause" => Some(BindingActivation {
            kind: BindingKind::Parameter,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
        "catch_clause" => Some(BindingActivation {
            kind: BindingKind::CatchOrResource,
            hoisting: HoistingClass::SourceOrder,
            activation: php_after(binder, scope),
        }),
        "foreach_statement" => Some(BindingActivation {
            kind: BindingKind::LoopVariable,
            hoisting: HoistingClass::SourceOrder,
            activation: php_after(binder, scope),
        }),
        _ => Some(BindingActivation {
            kind: BindingKind::Local,
            hoisting: HoistingClass::SourceOrder,
            activation: php_after(form, scope),
        }),
    }
}

/// PHP resolves an imported name at compile time, but sequentially: the manual
/// states that `use` must sit in the outermost scope of a file or inside a
/// `namespace` declaration "because the importing is done at compile time and
/// not runtime, so it cannot be block scoped", and the position of the `use`
/// decides which code can see the name -- a reference written above it does
/// not resolve through it. The interval is therefore the end of the
/// declaration to the end of the namespace scope it is written in, the same
/// shape Scala's block-local import states (#2925).
fn php_import_binder_activation(declaration: Range, scope: Range) -> ImportActivation {
    ImportActivation::from_declaration(declaration, scope)
}

/// PHP derives every axis this producer owns: its scope tree comes from the
/// callable, class-like and namespace facts in [`PHP_KIND_TABLE`], every
/// binder it classifies states an interval through [`php_binding_activation`],
/// every `use` clause carries a parser-derived structured path, and a file's
/// namespace is written in the source. The two candidate axes stay
/// unsupported: the PHP resolver records selected member candidates but no
/// per-tier rejected set.
static PHP_LEXICAL_ENVIRONMENT_SUPPORT: LexicalEnvironmentSupport = LexicalEnvironmentSupport::NONE
    .supported(EnvironmentAxis::Scopes)
    .supported(EnvironmentAxis::BindingIntervals)
    .supported(EnvironmentAxis::ImportBinders)
    .supported(EnvironmentAxis::PackageClause)
    .supported(EnvironmentAxis::CandidateSelection);

// Ignore comments and recovery placeholders when deriving positional grammar roles.
fn php_named_children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    named_children_iter(node)
        .filter(|child| !child.is_extra() && !child.is_missing() && !child.is_error())
}

fn php_role(sink: &mut RoleSink<'_>, role: Role, node: Option<Node<'_>>) {
    if let Some(node) = node.filter(|n| !n.is_missing() && !n.is_error() && !n.is_extra()) {
        if role == Role::Operator {
            let kind = node.kind();
            let text = &sink.source()[node.byte_range()];
            if !node.is_named()
                && kind
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                && kind != text
                && kind.eq_ignore_ascii_case(text)
            {
                sink.canonical_operator_node(node, kind);
            } else {
                sink.role_named(role, node, node);
            }
            return;
        }
        let mut node = node;
        while matches!(node.kind(), "expression" | "parenthesized_expression") {
            let Some(child) = php_named_children(node).next() else {
                break;
            };
            node = child;
        }
        attach_role_with_derived_name(sink, role, node, expression_name_node);
    }
}

fn php_operator(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("operator").or_else(|| {
        children_iter(node).find(|child| {
            !child.is_named()
                && !child.is_extra()
                && !child.is_missing()
                && !matches!(child.kind(), "(" | ")" | ";" | "," | "`")
        })
    })
}

// The grammar nests comma sequences to the right. Parentheses remain intact:
// only sequence nodes belonging to the written list are flattened.
fn php_sequence_values<'tree>(
    mut node: Node<'tree>,
    visit: &mut impl FnMut(Node<'tree>) -> bool,
) -> bool {
    loop {
        if node.kind() != "sequence_expression" {
            return node.is_missing() || node.is_error() || node.is_extra() || visit(node);
        }
        let mut children = php_named_children(node).peekable();
        let mut tail = None;
        while let Some(child) = children.next() {
            if children.peek().is_none() {
                tail = Some(child);
            } else if !visit(child) {
                return false;
            }
        }
        let Some(next) = tail else { return true };
        node = next;
    }
}

fn php_for_test(node: Node<'_>) -> Option<Node<'_>> {
    let mut condition = node.child_by_field_name("condition")?;
    if condition.has_error() || condition.is_missing() {
        return None;
    }
    while condition.kind() == "sequence_expression" {
        condition = php_named_children(condition).last()?;
    }
    Some(condition)
}

// Only children through the written closing parenthesis belong to the header.
// A recovered body must not invalidate otherwise intact header operands.
fn php_foreach_header(node: Node<'_>) -> (Option<Node<'_>>, Option<Node<'_>>) {
    let mut iterable = None;
    let mut binder = None;
    let mut count = 0;
    let mut closed = false;
    for child in children_iter(node) {
        if child.is_error() || child.is_missing() || child.has_error() {
            return (None, None);
        }
        if child.is_extra() {
            continue;
        }
        if child.kind() == ")" {
            closed = true;
            break;
        }
        if child.is_named() {
            count += 1;
            match count {
                1 => iterable = Some(child),
                2 => binder = Some(child),
                _ => return (None, None),
            }
        }
    }
    if !closed || count != 2 {
        return (None, None);
    }
    let binding = binder.and_then(|node| {
        if node.kind() == "pair" {
            php_named_children(node).last()
        } else {
            Some(node)
        }
    });
    (iterable, binding)
}

fn php_entry_parts(node: Node<'_>) -> (Option<Node<'_>>, Option<Node<'_>>) {
    if node.has_error() {
        return (None, None);
    }
    let arrow = children_iter(node).find(|c| c.kind() == "=>" && !c.is_missing());
    if let Some(arrow) = arrow {
        (
            php_named_children(node).find(|c| c.end_byte() <= arrow.start_byte()),
            php_named_children(node).find(|c| c.start_byte() >= arrow.end_byte()),
        )
    } else {
        (None, php_named_children(node).next())
    }
}

impl StructuralSpec for PhpStructuralSpec {
    fn loop_child_frequency(&self, node: Node<'_>, child: Node<'_>) -> LoopChildFrequency {
        use LoopChildFrequency::{OncePerEntry, PerIteration, Unknown};
        let is_field = |field| {
            node.children_by_field_name(field, &mut node.walk())
                .any(|n| n == child)
        };
        match node.kind() {
            "for_statement" if is_field("initialize") => OncePerEntry,
            "for_statement" if is_field("condition") || is_field("update") || is_field("body") => {
                PerIteration
            }
            "foreach_statement" if is_field("body") => PerIteration,
            "foreach_statement" => {
                // The grammar gives the collection and binder no fields: they are
                // the first and second non-extra named header children, respectively.
                let body = node.child_by_field_name("body");
                let mut header = (0..node.named_child_count())
                    .filter_map(|i| node.named_child(i))
                    .filter(|n| !n.is_extra() && Some(*n) != body);
                match (header.next(), header.next(), header.next()) {
                    (Some(collection), Some(_), None) if child == collection => OncePerEntry,
                    (Some(_), Some(binding), None) if child == binding => PerIteration,
                    _ => Unknown,
                }
            }
            "while_statement" | "do_statement" if is_field("condition") || is_field("body") => {
                PerIteration
            }
            _ => Unknown,
        }
    }

    fn language(&self) -> Language {
        Language::Php
    }

    fn supports_string_literal_value(&self) -> bool {
        true
    }

    fn string_literal_value_may_be_absent(&self, node: Node<'_>, source: &str) -> bool {
        matches!(
            node.kind(),
            "string" | "encapsed_string" | "heredoc" | "nowdoc"
        ) && php_string_literal_value(node, source).is_none()
    }

    fn string_literal_value(&self, node: Node<'_>, source: &str) -> Option<String> {
        php_string_literal_value(node, source)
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
        brokk_bifrost_core::analyzer::structural::admission::try_bounded_string(
            node.end_byte() - node.start_byte(),
            admission,
            || php_string_literal_value(node, source),
        )
    }

    fn try_string_literal_value_may_be_absent(
        &self,
        node: Node<'_>,
        source: &str,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<bool, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        if !matches!(
            node.kind(),
            "string" | "encapsed_string" | "heredoc" | "nowdoc"
        ) {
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
            None => Ok(php_string_literal_value(node, source).is_none()),
        }
    }

    fn supports_integer_literal_value(&self) -> bool {
        true
    }

    fn integer_literal_value(&self, node: Node<'_>, source: &str) -> Option<IntegerLiteralValue> {
        php_integer_literal_value(node, source)
    }

    fn extra_emitted_kinds(&self) -> &'static [NormalizedKind] {
        // Refinement and embedded-leaf outputs beyond the grammar kind table.
        &[
            NormalizedKind::Constructor,
            NormalizedKind::Declaration,
            NormalizedKind::NumericLiteral,
            NormalizedKind::Comparison,
            NormalizedKind::InstanceOf,
        ]
    }

    fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
        PHP_KIND_TABLE
    }

    fn refine_kind(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        _enclosing: Option<NormalizedKind>,
        source: &str,
        _context: &CallSiteContext,
    ) -> NormalizedKind {
        if kind == NormalizedKind::UnaryExpression && is_signed_numeric_unary(node) {
            NormalizedKind::NumericLiteral
        } else if kind == NormalizedKind::BinaryExpression {
            match node.child_by_field_name("operator").map(|op| op.kind()) {
                Some(op) if op.eq_ignore_ascii_case("instanceof") => NormalizedKind::InstanceOf,
                Some("==" | "===" | "!=" | "!==" | "<>" | "<" | "<=" | ">" | ">=" | "<=>") => {
                    NormalizedKind::Comparison
                }
                _ => kind,
            }
        } else if kind == NormalizedKind::Method
            && node
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(source.as_bytes()).ok())
                .is_some_and(php_is_constructor_name)
        {
            NormalizedKind::Constructor
        } else if kind == NormalizedKind::Assignment
            && match node.kind() {
                "property_element" => node.child_by_field_name("default_value").is_none(),
                "const_element" => const_element_value(node).is_none(),
                _ => false,
            }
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
        // An initialized PHP `property_element` or `const_element` keeps
        // primary kind `Assignment` for `:left`/`:right` queries and also
        // satisfies `Declaration` (#15165). Uninitialized elements refine to
        // `Declaration` alone, and pure assignment expressions stay
        // `Assignment` alone.
        (primary_kind == NormalizedKind::Assignment
            && matches!(node.kind(), "property_element" | "const_element"))
        .then_some(NormalizedKind::Declaration)
    }

    fn should_extract(&self, node: Node<'_>, kind: NormalizedKind) -> bool {
        if node.kind() == "array_element_initializer"
            && node
                .parent()
                .is_none_or(|p| p.kind() != "array_creation_expression")
        {
            return false;
        }
        if kind == NormalizedKind::NumericLiteral {
            if node.kind() == "unary_op_expression" {
                return is_signed_numeric_unary(node);
            }
            if is_numeric_literal_node(node) && is_inside_signed_numeric_wrapper(node) {
                return false;
            }
        }

        true
    }

    fn certified_role_kinds(&self, role: Role) -> &'static [NormalizedKind] {
        match role {
            Role::Parameters => &[
                NormalizedKind::Function,
                NormalizedKind::Method,
                NormalizedKind::Constructor,
                NormalizedKind::Lambda,
            ],
            _ => &[],
        }
    }

    fn supports_kind(&self, kind: NormalizedKind) -> bool {
        matches!(
            kind,
            NormalizedKind::Constructor
                | NormalizedKind::SyntaxError
                | NormalizedKind::NumericLiteral
                | NormalizedKind::Comparison
                | NormalizedKind::InstanceOf
        ) || self
            .kind_table()
            .iter()
            .any(|(_, fact_kind)| fact_kind.satisfies(kind))
    }

    fn supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        use NormalizedKind::*;
        &[
            (Assignment, Role::Operator),
            (BinaryExpression, Role::Operator),
            (Comparison, Role::Operator),
            (UnaryExpression, Role::Operator),
            (Match, Role::Test),
            (Match, Role::Body),
            (MatchArm, Role::Element),
            (MatchArm, Role::Value),
            (CollectionEntry, Role::Key),
            (CollectionEntry, Role::Value),
            (Include, Role::Operator),
            (Include, Role::Operand),
            (Output, Role::Operator),
            (Output, Role::Arg),
            (ShellCommand, Role::Part),
            (Exit, Role::Value),
            (If, Role::Body),
            (Loop, Role::Test),
            (WhileLoop, Role::Test),
            // A foreach header has an iterable and never has a written test.
            (ForLoop, Role::Test),
            (ForLoop, Role::Binding),
        ]
    }

    fn occurrence_role_support(&self) -> &OccurrenceRoleSupport {
        &PHP_OCCURRENCE_ROLE_SUPPORT
    }

    fn lexical_environment_support(&self) -> &LexicalEnvironmentSupport {
        &PHP_LEXICAL_ENVIRONMENT_SUPPORT
    }

    fn scope_formation(&self, kind: NormalizedKind) -> ScopeFormation {
        php_scope_formation(kind)
    }

    fn binding_activation(&self, binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
        php_binding_activation(binder, scope)
    }

    fn import_binder_activation(
        &self,
        declaration: Range,
        scope: Range,
        _scope_kind: Option<NormalizedKind>,
    ) -> ImportActivation {
        php_import_binder_activation(declaration, scope)
    }

    fn materialization_support(&self) -> &DeclarationMaterializationSupport {
        &NO_MATERIALIZATION_SUPPORT
    }

    /// A PHP `use` at file scope imports a name into this file and nothing
    /// more: the language has no form that re-exports an imported name to
    /// another file, so every token of a `namespace_use_declaration` is a
    /// plain import hop. A `use` inside a class body is trait composition,
    /// which is a different node and introduces no import binder.
    fn indirection_relation(
        &self,
        token: Node<'_>,
        _source: &str,
        _surface: &CuratedExportSurface,
    ) -> Option<RouteHopKind> {
        nearest_ancestor(token, |kind| kind == "namespace_use_declaration")
            .map(|_| RouteHopKind::Import)
    }

    /// PHP classifies a path segment only inside a `namespace_name`, and PHP
    /// has no nested classes, so a backslash-separated qualifier is always a
    /// namespace. The general `PathPrefix` answer would be true but weaker
    /// than what this grammar states (#3064).
    fn occurrence_namespace(
        &self,
        role: OccurrenceRole,
        declares: Option<NormalizedKind>,
    ) -> Option<Namespace> {
        module_path_occurrence_namespace(role, declares)
    }

    fn reference_edge_support(&self) -> &ReferenceEdgeSupport {
        &INVERSE_REFERENCE_EDGE_SUPPORT
    }

    fn identity_route_support(&self) -> &IdentityRouteSupport {
        &NO_IDENTITY_ROUTE_SUPPORT
    }

    fn extract(&self, node: Node<'_>, kind: NormalizedKind, sink: &mut RoleSink<'_>) {
        if let Some(role) = php_occurrence_role(node) {
            sink.occurrence_role(node, role);
        }

        if matches!(
            kind,
            NormalizedKind::Function
                | NormalizedKind::Method
                | NormalizedKind::Constructor
                | NormalizedKind::Lambda
        ) {
            let list = node
                .child_by_field_name("parameters")
                .filter(|list| list.kind() == "formal_parameters")
                .ok_or_else(|| RoleCoverageGaps::new(RoleCoverageGap::Recovery));
            let gaps = if list.as_ref().is_ok_and(|list| list.has_error()) {
                vec![RoleCoverageGap::Recovery]
            } else {
                Vec::new()
            };
            sink.covered_list(Role::Parameters, list, &gaps, |child| match child.kind() {
                "simple_parameter" | "variadic_parameter" | "property_promotion_parameter" => {
                    CoveredChildDisposition::Include(child)
                }
                _ => CoveredChildDisposition::Gap(RoleCoverageGap::UnrepresentedChild),
            });
        }

        match kind {
            NormalizedKind::Parameter => {
                if let Some(name) = node
                    .child_by_field_name("name")
                    .and_then(expression_name_node)
                {
                    sink.set_name(name);
                }
                attach_decorators(sink, node);
            }
            NormalizedKind::Match => {
                php_role(sink, Role::Test, node.child_by_field_name("condition"));
                php_role(sink, Role::Body, node.child_by_field_name("body"));
            }
            NormalizedKind::MatchArm => {
                if let Some(list) = node.child_by_field_name("conditional_expressions") {
                    for child in php_named_children(list) {
                        if !sink.should_continue() {
                            break;
                        }
                        php_role(sink, Role::Element, Some(child));
                    }
                }
                php_role(
                    sink,
                    Role::Value,
                    node.child_by_field_name("return_expression"),
                );
            }
            NormalizedKind::CollectionLiteral => {
                for child in php_named_children(node) {
                    if !sink.should_continue() {
                        break;
                    }
                    php_role(sink, Role::Element, Some(child));
                }
            }
            NormalizedKind::CollectionEntry => {
                let (key, value) = php_entry_parts(node);
                php_role(sink, Role::Key, key);
                php_role(sink, Role::Value, value);
            }
            NormalizedKind::Include => {
                php_role(sink, Role::Operator, php_operator(node));
                php_role(sink, Role::Operand, php_named_children(node).next());
            }
            NormalizedKind::Output => {
                php_role(sink, Role::Operator, php_operator(node));
                for child in php_named_children(node) {
                    if !sink.should_continue() {
                        break;
                    }
                    if !php_sequence_values(child, &mut |arg| {
                        if !sink.should_continue() {
                            return false;
                        }
                        php_role(sink, Role::Arg, Some(arg));
                        true
                    }) {
                        break;
                    }
                }
            }
            NormalizedKind::ShellCommand => {
                for child in php_named_children(node) {
                    if !sink.should_continue() {
                        break;
                    }
                    php_role(sink, Role::Part, Some(child));
                }
            }
            NormalizedKind::Exit => {
                php_role(sink, Role::Value, php_named_children(node).next());
            }
            NormalizedKind::If => {
                php_role(sink, Role::Test, node.child_by_field_name("condition"));
                let body = node.child_by_field_name("body");
                php_role(sink, Role::Body, body);
                php_role(sink, Role::Consequence, body);
                let mut cursor = node.walk();
                for alt in node.children_by_field_name("alternative", &mut cursor) {
                    if !sink.should_continue() {
                        break;
                    }
                    let target = if alt.kind() == "else_clause" {
                        alt.child_by_field_name("body")
                    } else {
                        Some(alt)
                    };
                    php_role(sink, Role::Alternative, target);
                }
            }
            NormalizedKind::Loop | NormalizedKind::WhileLoop => {
                let test = if node.kind() == "for_statement" {
                    php_for_test(node)
                } else {
                    node.child_by_field_name("condition")
                };
                php_role(sink, Role::Test, test);
            }
            NormalizedKind::ForLoop => {
                let (iterable, binding) = php_foreach_header(node);
                php_role(sink, Role::Iterable, iterable);
                php_role(sink, Role::Binding, binding);
            }
            NormalizedKind::Switch => {
                php_role(sink, Role::Test, node.child_by_field_name("condition"));
                php_role(sink, Role::Body, node.child_by_field_name("body"));
            }
            NormalizedKind::Case => {
                let value = node.child_by_field_name("value");
                php_role(sink, Role::Test, value);
                for child in
                    php_named_children(node).filter(|c| value.is_none_or(|v| v.id() != c.id()))
                {
                    if !sink.should_continue() {
                        break;
                    }
                    php_role(sink, Role::Body, Some(child));
                }
            }
            NormalizedKind::Cast => {
                php_role(sink, Role::Type, node.child_by_field_name("type"));
                php_role(sink, Role::Value, node.child_by_field_name("value"));
            }
            NormalizedKind::UnaryExpression => {
                php_role(sink, Role::Operator, php_operator(node));
                php_role(
                    sink,
                    Role::Operand,
                    node.child_by_field_name("argument")
                        .or_else(|| php_named_children(node).next()),
                );
            }
            NormalizedKind::SpreadElement => {
                php_role(sink, Role::Value, php_named_children(node).next());
            }
            NormalizedKind::BinaryExpression
            | NormalizedKind::Comparison
            | NormalizedKind::InstanceOf => {
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                if kind == NormalizedKind::InstanceOf {
                    php_role(sink, Role::Operand, left);
                    php_role(sink, Role::Type, right);
                } else {
                    php_role(sink, Role::Left, left);
                    php_role(sink, Role::Right, right);
                    php_role(sink, Role::Operator, php_operator(node));
                }
            }
            NormalizedKind::Subscript => {
                let mut children = php_named_children(node);
                php_role(sink, Role::Object, children.next());
                for index in children {
                    if !sink.should_continue() {
                        break;
                    }
                    php_role(sink, Role::Indices, Some(index));
                }
            }
            NormalizedKind::Call => {
                let function = if node.kind() == "object_creation_expression" {
                    object_creation_callee(node)
                } else {
                    node.child_by_field_name("function")
                        .or_else(|| node.child_by_field_name("name"))
                };
                if let Some(function) = function {
                    attach_terminal_callee(
                        sink,
                        function,
                        terminal_callee_leaf(function, callee_spine_step),
                    );
                }
                let receiver = match node.kind() {
                    "member_call_expression" | "nullsafe_member_call_expression" => {
                        node.child_by_field_name("object")
                    }
                    "scoped_call_expression" => node.child_by_field_name("scope"),
                    _ => None,
                };
                if let Some(receiver) = receiver {
                    attach_role_with_derived_name(
                        sink,
                        Role::Receiver,
                        receiver,
                        expression_name_node,
                    );
                }
                let arguments = if node.kind() == "object_creation_expression" {
                    object_creation_arguments(node)
                } else {
                    node.child_by_field_name("arguments")
                };
                if let Some(arguments) = arguments {
                    attach_argument_roles(sink, arguments);
                }
            }
            NormalizedKind::FieldAccess => {
                let field = if node.kind() == "class_constant_access_expression" {
                    last_named_child(node)
                } else {
                    node.child_by_field_name("name")
                };
                if let Some(field) = field {
                    attach_role_with_derived_name(sink, Role::Field, field, expression_name_node);
                    if let Some(name) = expression_name_node(field) {
                        sink.set_name(name);
                    }
                }
                let object = if node.kind() == "class_constant_access_expression" {
                    first_named_child(node)
                } else {
                    node.child_by_field_name("object")
                        .or_else(|| node.child_by_field_name("scope"))
                };
                if let Some(object) = object {
                    attach_role_with_derived_name(sink, Role::Object, object, expression_name_node);
                }
            }
            NormalizedKind::Function
            | NormalizedKind::Method
            | NormalizedKind::Constructor
            | NormalizedKind::Class
            | NormalizedKind::Module => {
                // A namespace's `name` is a `namespace_name`, so the fact
                // takes its terminal segment the same way a qualified call or
                // import does. Every other declaration head names a bare
                // `name`, which `expression_name_node` returns unchanged.
                if let Some(name) = node.child_by_field_name("name") {
                    sink.set_name(expression_name_node(name).unwrap_or(name));
                }
                attach_decorators(sink, node);
            }
            NormalizedKind::Lambda => attach_decorators(sink, node),
            NormalizedKind::Declaration => match node.kind() {
                "property_element" => {
                    if let Some(name) = node.child_by_field_name("name")
                        && let Some(name) = expression_name_node(name)
                    {
                        sink.set_name(name);
                    }
                    attach_decorators(sink, node);
                }
                "const_element" => {
                    if let Some(name) = first_child_named_kind(node, "name") {
                        sink.set_name(name);
                    }
                    attach_decorators(sink, node);
                }
                _ => {}
            },
            NormalizedKind::Assignment => {
                if node.kind() == "reference_assignment_expression" {
                    let mut tokens =
                        children_iter(node).filter(|child| !child.is_named() && !child.is_extra());
                    let first = tokens.next();
                    let second = tokens.next();
                    if let (Some(first), Some(second), None) = (first, second, tokens.next())
                        && first.kind() == "="
                        && second.kind() == "&"
                        && !first.is_missing()
                        && !first.is_error()
                        && !second.is_missing()
                        && !second.is_error()
                    {
                        sink.canonical_operator(
                            brokk_bifrost_core::analyzer::common::span_from_nodes(first, second),
                            "=&",
                        );
                    }
                } else {
                    attach_operator_role(sink, node, &["="], Some);
                }
                match node.kind() {
                    "property_element" => {
                        if let Some(name) = node.child_by_field_name("name") {
                            attach_role_with_derived_name(
                                sink,
                                Role::Left,
                                name,
                                expression_name_node,
                            );
                            if let Some(name) = expression_name_node(name) {
                                sink.set_name(name);
                            }
                        }
                        if let Some(value) = node.child_by_field_name("default_value") {
                            let value = expression_target_node(value);
                            attach_role_with_derived_name(
                                sink,
                                Role::Right,
                                value,
                                expression_name_node,
                            );
                        }
                        attach_decorators(sink, node);
                    }
                    "const_element" => {
                        if let Some(name) = first_child_named_kind(node, "name") {
                            sink.role_named(Role::Left, name, name);
                            sink.set_name(name);
                        }
                        if let Some(value) = const_element_value(node) {
                            attach_role_with_derived_name(
                                sink,
                                Role::Right,
                                value,
                                expression_name_node,
                            );
                        }
                        attach_decorators(sink, node);
                    }
                    _ => {
                        if let Some(left) = node.child_by_field_name("left") {
                            let left = expression_target_node(left);
                            attach_role_with_derived_name(
                                sink,
                                Role::Left,
                                left,
                                expression_name_node,
                            );
                            add_php_assignment_names(sink, left);
                        }
                        if let Some(right) = node.child_by_field_name("right") {
                            let right = expression_target_node(right);
                            attach_role_with_derived_name(
                                sink,
                                Role::Right,
                                right,
                                expression_name_node,
                            );
                        }
                    }
                }
            }
            NormalizedKind::Import => attach_import_modules(sink, node),
            NormalizedKind::Decorator => {
                if let Some(name) = first_named_child(node) {
                    attach_terminal_callee(sink, name, expression_name_node(name));
                }
                if let Some(arguments) = node.child_by_field_name("parameters") {
                    attach_argument_roles(sink, arguments);
                }
            }
            NormalizedKind::Identifier => match expression_name_node(node) {
                Some(name) => sink.set_name(name),
                None => sink.set_name(node),
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PHP_STRUCTURAL_SPEC, php_occurrence_role};
    use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;
    use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
    use tree_sitter::Parser;

    fn parse(source: &str) -> tree_sitter::Tree {
        let tree = parse_allow_errors(source);
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        tree
    }

    fn parse_allow_errors(source: &str) -> tree_sitter::Tree {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("PHP grammar is valid");
        parser.parse(source, None).expect("PHP source parses")
    }

    fn role_texts(
        source: &str,
        syntax: &str,
        kind: super::NormalizedKind,
        role: super::Role,
    ) -> Vec<String> {
        role_texts_from_tree(source, &parse(source), syntax, kind, role)
    }

    fn role_texts_from_tree(
        source: &str,
        tree: &tree_sitter::Tree,
        syntax: &str,
        kind: super::NormalizedKind,
        role: super::Role,
    ) -> Vec<String> {
        use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
        use brokk_bifrost_core::analyzer::structural::spec::{PendingRoleTargetKind, RoleSink};
        use brokk_bifrost_core::analyzer::tree_walk::{ParentIndex, children_iter};
        let root = tree.root_node();
        let mut nodes = vec![root];
        let mut i = 0;
        while i < nodes.len() {
            let node = nodes[i];
            nodes.extend(children_iter(node));
            i += 1;
        }
        let node = *nodes
            .iter()
            .find(|n| n.kind() == syntax)
            .expect("syntax node");
        let parents = ParentIndex::new(root);
        let mut facts = PrimarySourceFactCollector::new(source);
        let mut sink = RoleSink::new(source, &mut facts, usize::MAX, None, &parents);
        PHP_STRUCTURAL_SPEC.extract(node, kind, &mut sink);
        sink.into_parts()
            .2
            .into_iter()
            .filter(|entry| entry.role == role)
            .map(|entry| {
                let PendingRoleTargetKind::Node(id) = entry.target else {
                    panic!("expected node role")
                };
                let target = nodes.iter().find(|n| n.id() == id).expect("role target");
                source[target.start_byte()..target.end_byte()].to_owned()
            })
            .collect()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18787: PHP unpack was omitted from structural argument roles"
    )]
    fn php_unpack_has_structural_spread_argument_role() {
        use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
        use brokk_bifrost_core::analyzer::structural::facts::ArgumentMode;
        use brokk_bifrost_core::analyzer::structural::spec::RoleSink;
        use brokk_bifrost_core::analyzer::tree_walk::{ParentIndex, children_iter};
        let source = "<?php f(...$xs);";
        let tree = parse(source);
        let root = tree.root_node();
        let mut nodes = vec![root];
        let mut index = 0;
        while index < nodes.len() {
            nodes.extend(children_iter(nodes[index]));
            index += 1;
        }
        let call = *nodes
            .iter()
            .find(|node| node.kind() == "function_call_expression")
            .unwrap();
        let parents = ParentIndex::new(root);
        let mut facts = PrimarySourceFactCollector::new(source);
        let mut sink = RoleSink::new(source, &mut facts, usize::MAX, None, &parents);
        PHP_STRUCTURAL_SPEC.extract(call, super::NormalizedKind::Call, &mut sink);
        let roles = sink.into_parts().2;
        assert!(
            roles
                .iter()
                .any(|role| role.role == super::Role::Arg && role.mode == ArgumentMode::Spread),
            "{roles:?}"
        );
    }

    #[test]
    fn foreach_header_roles_survive_body_recovery_but_reject_header_recovery() {
        use super::{NormalizedKind as K, Role as R};
        let source = "<?php foreach (/*a*/ $xs /*b*/ as /*c*/ $key => &$value) { $x = ; }";
        let tree = parse_allow_errors(source);
        assert!(tree.root_node().has_error());
        assert_eq!(
            role_texts_from_tree(source, &tree, "foreach_statement", K::ForLoop, R::Iterable),
            ["$xs"]
        );
        assert_eq!(
            role_texts_from_tree(source, &tree, "foreach_statement", K::ForLoop, R::Binding),
            ["&$value"]
        );

        for source in [
            "<?php foreach ($xs as $key => /*gap*/ ) {}",
            "<?php foreach ($xs /*gap*/ as $value + ) {}",
        ] {
            let tree = parse_allow_errors(source);
            assert!(tree.root_node().has_error());
            assert!(
                role_texts_from_tree(source, &tree, "foreach_statement", K::ForLoop, R::Iterable)
                    .is_empty(),
                "{source}"
            );
            assert!(
                role_texts_from_tree(source, &tree, "foreach_statement", K::ForLoop, R::Binding)
                    .is_empty(),
                "{source}"
            );
        }
    }

    #[test]
    fn if_alternatives_expose_else_bodies_and_elseif_nodes() {
        use super::{NormalizedKind as K, Role as R};
        assert_eq!(
            role_texts(
                "<?php if ($x) {} else /*c*/ { echo 1; }",
                "if_statement",
                K::If,
                R::Alternative
            ),
            ["{ echo 1; }"]
        );
        assert_eq!(
            role_texts(
                "<?php if ($x): echo 1; else: echo 2; endif;",
                "if_statement",
                K::If,
                R::Alternative
            ),
            [": echo 2;"]
        );
        assert_eq!(
            role_texts(
                "<?php if ($x) {} elseif ($y) {} else {}",
                "if_statement",
                K::If,
                R::Alternative
            ),
            ["elseif ($y) {}", "{}"]
        );
    }

    #[test]
    fn collection_elements_respect_role_sink_limit() {
        use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
        use brokk_bifrost_core::analyzer::structural::spec::{RoleSink, RoleSinkStop};
        use brokk_bifrost_core::analyzer::tree_walk::{ParentIndex, children_iter};
        let source = "<?php $x = [1, 2, 3];";
        let tree = parse(source);
        let root = tree.root_node();
        let mut nodes = vec![root];
        let mut i = 0;
        while i < nodes.len() {
            let node = nodes[i];
            nodes.extend(children_iter(node));
            i += 1;
        }
        let collection = *nodes
            .iter()
            .find(|n| n.kind() == "array_creation_expression")
            .unwrap();
        let parents = ParentIndex::new(root);
        let mut facts = PrimarySourceFactCollector::new(source);
        let mut sink = RoleSink::new(source, &mut facts, 1, None, &parents);
        PHP_STRUCTURAL_SPEC.extract(
            collection,
            super::NormalizedKind::CollectionLiteral,
            &mut sink,
        );
        let (_, _, roles, _, _, stop) = sink.into_parts();
        assert_eq!(roles.len(), 1);
        assert_eq!(stop, Some(RoleSinkStop::Exceeded));
    }

    #[test]
    fn structural_roles_follow_php_grammar() {
        use super::{NormalizedKind as K, Role as R};
        assert_eq!(
            role_texts(
                "<?php echo $a, $b, $c, $d;",
                "echo_statement",
                K::Output,
                R::Arg
            ),
            ["$a", "$b", "$c", "$d"]
        );
        assert_eq!(
            role_texts(
                "<?php for (; $a, $b, $c; ) {}",
                "for_statement",
                K::Loop,
                R::Test
            ),
            ["$c"]
        );
        assert!(
            role_texts(
                "<?php while (true) { break 2; }",
                "break_statement",
                K::Break,
                R::Label
            )
            .is_empty()
        );
        assert!(
            role_texts(
                "<?php while (true) { continue 2; }",
                "continue_statement",
                K::Continue,
                R::Label
            )
            .is_empty()
        );
        assert_eq!(
            role_texts(
                "<?php foreach (/* c */ $xs as $k => &$v) {}",
                "foreach_statement",
                K::ForLoop,
                R::Iterable
            ),
            ["$xs"]
        );
        assert_eq!(
            role_texts(
                "<?php foreach ($xs as $k => &$v) {}",
                "foreach_statement",
                K::ForLoop,
                R::Binding
            ),
            ["&$v"]
        );
        assert_eq!(
            role_texts(
                "<?php $a = [/* c */ 'k' => $v];",
                "array_element_initializer",
                K::CollectionEntry,
                R::Key
            ),
            ["'k'"]
        );
        assert_eq!(
            role_texts(
                "<?php $a = [/* c */ 'k' => $v];",
                "array_element_initializer",
                K::CollectionEntry,
                R::Value
            ),
            ["$v"]
        );
        assert_eq!(
            role_texts(
                "<?php switch ($x) { default: break; }",
                "switch_statement",
                K::Switch,
                R::Body
            ),
            ["{ default: break; }"]
        );
        assert_eq!(
            role_texts(
                "<?php $x = match ($v) { default => 1 };",
                "match_expression",
                K::Match,
                R::Body
            ),
            ["{ default => 1 }"]
        );
        assert!(super::PHP_KIND_TABLE.contains(&("switch_block", K::Block)));
        assert!(super::PHP_KIND_TABLE.contains(&("match_block", K::Block)));
    }

    #[test]
    fn signed_integer_literals_are_collected_once_with_canonical_values() {
        use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
        use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollector;
        use brokk_bifrost_core::analyzer::structural::spec::CompiledKinds;
        use brokk_bifrost_core::analyzer::tree_walk::{ParentIndex, named_children_iter};

        for (spelling, expected) in [("-42", "-42"), ("-0", "0"), ("+42", "42")] {
            let source = format!("<?php $x = {spelling};");
            let tree = parse(&source);
            let root = tree.root_node();
            let grammar = tree_sitter_php::LANGUAGE_PHP.into();
            let kinds = CompiledKinds::compile(&grammar, super::PHP_KIND_TABLE);
            let context = PHP_STRUCTURAL_SPEC.call_site_context(root, &source);
            let mut source_facts = PrimarySourceFactCollector::new(&source);
            let mut collector = StructuralFactCollector::new(
                &PHP_STRUCTURAL_SPEC,
                &source,
                &context,
                ParentIndex::new(root),
                usize::MAX,
                None,
            );
            let mut pending = vec![(root, None)];
            while let Some((node, enclosing)) = pending.pop() {
                let parent = collector
                    .enter_syntax(node, enclosing, &kinds, &mut source_facts)
                    .unwrap();
                let mut children: Vec<_> = named_children_iter(node).collect();
                children.reverse();
                pending.extend(children.into_iter().map(|child| (child, parent)));
            }
            let rows = collector.finish(root).unwrap();
            let numbers: Vec<_> = rows
                .nodes()
                .iter()
                .filter(|node| node.kind == super::NormalizedKind::NumericLiteral)
                .collect();
            assert_eq!(
                numbers.len(),
                1,
                "{spelling} emitted duplicate or missing numeric facts"
            );
            assert_eq!(
                numbers[0]
                    .integer_literal_value
                    .as_ref()
                    .and_then(|value| value.signed_decimal())
                    .as_deref(),
                Some(expected),
                "{spelling}"
            );
        }
    }

    fn identifier_roles(source: &str) -> Vec<(String, Option<OccurrenceRole>)> {
        let tree = parse(source);
        let mut pending = vec![tree.root_node()];
        let mut identifiers = Vec::new();
        while let Some(node) = pending.pop() {
            if node.kind() == "name" {
                identifiers.push((
                    node.utf8_text(source.as_bytes())
                        .expect("name has valid source span")
                        .to_owned(),
                    php_occurrence_role(node),
                ));
            }
            pending.extend(
                (0..node.named_child_count())
                    .rev()
                    .filter_map(|index| node.named_child(index)),
            );
        }
        identifiers
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "847cee536608: quicksilver round 9 on brokk-bifrost-php: comments are not foreach operands or constructor callees"
    )]
    fn comments_do_not_change_header_roles_or_constructor_callees() {
        for header in [
            "$rows as $value",
            "/*lead*/ $rows as $value",
            "$rows as /*gap*/ $value",
            "/*lead*/ $rows as /*gap*/ $key => $value",
            "$rows as [$key, $value]",
        ] {
            let source = format!("<?php foreach ({header}) {{}} new /*note*/ Target();");
            let roles = identifier_roles(&source);
            assert_eq!(
                roles.iter().find(|(name, _)| name == "rows").unwrap().1,
                Some(OccurrenceRole::ValueReference),
                "{header}"
            );
            for (name, role) in &roles {
                if matches!(name.as_str(), "key" | "value") {
                    assert_eq!(*role, Some(OccurrenceRole::Binder), "{header}: {name}");
                }
            }
            let tree = parse(&source);
            let mut pending = vec![tree.root_node()];
            let mut calls = 0;
            while let Some(node) = pending.pop() {
                if node.kind() == "object_creation_expression" {
                    calls += 1;
                    let callee = super::object_creation_callee(node).unwrap();
                    assert_eq!(callee.kind(), "name");
                    assert_eq!(callee.utf8_text(source.as_bytes()).unwrap(), "Target");
                }
                brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(
                    node,
                    &mut pending,
                );
            }
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn grammar_import_ancestry_and_class_namespace_are_distinct() {
        use brokk_bifrost_core::analyzer::structural::{
            kinds::NormalizedKind,
            occurrences::Namespace,
            routes::{CuratedExportSurface, RouteHopKind},
        };
        let source = "<?php namespace App; use Vendor\\Target as Alias; class Direct {} function f() { new Direct(); new Alias(); }";
        let tree = parse(source);
        let mut pending = vec![tree.root_node()];
        let mut imports = Vec::new();
        let mut direct = Vec::new();
        while let Some(node) = pending.pop() {
            if node.kind() == "name" {
                let text = node.utf8_text(source.as_bytes()).unwrap();
                let hop = PHP_STRUCTURAL_SPEC.indirection_relation(
                    node,
                    source,
                    &CuratedExportSurface::Absent,
                );
                if matches!(text, "Vendor" | "Target") {
                    imports.push(hop);
                }
                if text == "Direct" {
                    direct.push(hop);
                }
                if text == "Direct" && node.parent().unwrap().kind() == "class_declaration" {
                    let role = php_occurrence_role(node).unwrap();
                    assert_eq!(role, OccurrenceRole::DeclarationName);
                    assert_eq!(
                        PHP_STRUCTURAL_SPEC.occurrence_namespace(role, Some(NormalizedKind::Class)),
                        Some(Namespace::Type)
                    );
                }
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(
                node,
                &mut pending,
            );
        }
        assert_eq!(
            imports,
            [Some(RouteHopKind::Import), Some(RouteHopKind::Import)]
        );
        assert_eq!(direct, [None, None]);
    }

    #[test]
    fn grammar_numeric_wrappers_and_property_defaults() {
        use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
        let source = "<?php -1.25; +2.5; - /*gap*/ 3.75; + /*gap*/ 2; -3; 4.5; class C { public int $unset; public int $set = 3; }";
        let tree = parse(source);
        let mut pending = vec![tree.root_node()];
        let mut numbers = Vec::new();
        let mut assignments = Vec::new();
        let mut declarations = Vec::new();
        let context =
            brokk_bifrost_core::analyzer::structural::callable::CallSiteContext::default();
        while let Some(node) = pending.pop() {
            if matches!(node.kind(), "unary_op_expression" | "integer" | "float")
                && PHP_STRUCTURAL_SPEC.should_extract(node, NormalizedKind::NumericLiteral)
            {
                numbers.push(node.utf8_text(source.as_bytes()).unwrap());
            }
            if node.kind() == "property_element"
                && PHP_STRUCTURAL_SPEC.should_extract(node, NormalizedKind::Assignment)
            {
                let refined = PHP_STRUCTURAL_SPEC.refine_kind(
                    node,
                    NormalizedKind::Assignment,
                    None,
                    source,
                    &context,
                );
                let text = node.utf8_text(source.as_bytes()).unwrap();
                match refined {
                    NormalizedKind::Assignment => {
                        assert_eq!(
                            PHP_STRUCTURAL_SPEC.secondary_kind(node, refined),
                            Some(NormalizedKind::Declaration)
                        );
                        assignments.push(text);
                    }
                    NormalizedKind::Declaration => {
                        assert_eq!(PHP_STRUCTURAL_SPEC.secondary_kind(node, refined), None);
                        declarations.push(text);
                    }
                    other => panic!("unexpected refined kind for property_element: {other:?}"),
                }
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(
                node,
                &mut pending,
            );
        }
        assert_eq!(
            numbers,
            [
                "-1.25",
                "+2.5",
                "- /*gap*/ 3.75",
                "+ /*gap*/ 2",
                "-3",
                "4.5",
                "3"
            ]
        );
        assert_eq!(assignments, ["$set = 3"]);
        assert_eq!(declarations, ["$unset"]);
    }

    #[test]
    fn member_positions_follow_php_member_fields_only() {
        let source = r#"<?php
            class Service {
                public string $field;
                public function run(string $label): void {}
                public static function build(): self { }
            }

            function caller(Service $service, string $label, array $items): void {
                $service->run(label: $label);
                $service?->field;
                Service::build();
                Service::$field;
                Service::class;
                $items['run'];
                $service->field;
            }
        "#;

        let identifiers = identifier_roles(source);
        let members = identifiers
            .iter()
            .filter_map(|(spelling, role)| {
                (*role == Some(OccurrenceRole::MemberPosition)).then_some(spelling.as_str())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            members,
            ["run", "field", "build", "field", "class", "field"]
        );

        for spelling in ["Service", "service", "label", "items", "caller", "run"] {
            let matching = identifiers
                .iter()
                .filter(|(name, _)| name == spelling)
                .collect::<Vec<_>>();
            assert!(
                matching
                    .iter()
                    .any(|(_, role)| { *role != Some(OccurrenceRole::MemberPosition) }),
                "{spelling} has a non-member occurrence in the fixture"
            );
        }
    }

    #[test]
    fn php_support_declares_exactly_the_roles_the_classifier_answers() {
        let support = PHP_STRUCTURAL_SPEC.occurrence_role_support();
        for role in [
            OccurrenceRole::DeclarationName,
            OccurrenceRole::Binder,
            OccurrenceRole::LabelOrKey,
            OccurrenceRole::TypeOperand,
            OccurrenceRole::PathSegment,
            OccurrenceRole::ImportAlias,
            OccurrenceRole::ImportTarget,
            OccurrenceRole::ReceiverPosition,
            OccurrenceRole::MemberPosition,
            OccurrenceRole::ValueReference,
        ] {
            assert!(support.is_supported(role), "{role} must be declared");
        }
        // PHP's grammar establishes neither of these: it has no pattern
        // syntax, and nothing in it generates declarations elsewhere.
        assert!(!support.is_supported(OccurrenceRole::PatternPosition));
        assert!(!support.is_supported(OccurrenceRole::GeneratedSource));
    }

    #[test]
    fn php_classifies_binders_imports_and_declaration_names() {
        let source = r#"<?php
            namespace App\Util;

            use App\Model\Widget as Gadget;
            use function App\Support\helper;

            const LIMIT = 10;

            class Service {
                public string $field;

                public function __construct(private Gadget $gadget) {}

                public function run(string $label, int ...$rest): void {
                    $total = 0;
                    static $seen = 0;
                    global $registry;
                    foreach ([1] as $key => $value) {
                        $total = $total + $value + $key;
                    }
                    [$first, $second] = [1, 2];
                    try {
                        helper($label);
                    } catch (\RuntimeException $error) {
                        $total = $first + $second + $error->getCode() + $seen;
                    }
                    $adder = function (int $addend) use ($total, &$registry) {
                        return $addend + $total;
                    };
                    $twice = fn(int $once) => $once * 2;
                    $this->field = $adder(1) + $twice(2);
                }
            }
        "#;

        let identifiers = identifier_roles(source);
        let spelled = |role: OccurrenceRole| {
            let mut found = identifiers
                .iter()
                .filter_map(|(spelling, actual)| {
                    (*actual == Some(role)).then_some(spelling.as_str())
                })
                .collect::<Vec<_>>();
            found.sort_unstable();
            found.dedup();
            found
        };

        assert_eq!(
            spelled(OccurrenceRole::Binder),
            [
                "addend", "adder", "error", "first", "gadget", "key", "label", "once", "registry",
                "rest", "second", "seen", "total", "twice", "value"
            ],
            "every parameter, capture, local, loop, catch and destructuring binder"
        );
        assert_eq!(spelled(OccurrenceRole::ImportAlias), ["Gadget"]);
        assert_eq!(spelled(OccurrenceRole::ImportTarget), ["Widget", "helper"]);
        assert_eq!(
            spelled(OccurrenceRole::DeclarationName),
            ["LIMIT", "Service", "Util", "__construct", "field", "run"],
            "the namespace tail, the class, its members and the constant"
        );
        assert!(
            spelled(OccurrenceRole::PathSegment).contains(&"App"),
            "a namespace path's leading segments are path segments"
        );
        assert!(
            !spelled(OccurrenceRole::Binder).contains(&"this"),
            "`$this` is a receiver, never a binder"
        );
        assert!(
            spelled(OccurrenceRole::MemberPosition).contains(&"field"),
            "`$this->field` is a member position"
        );
    }
    #[test]
    fn recovery_grammar_keeps_call_result_use_open_at_exact_byte_spans() {
        use super::PhpCallResultUseIndex;
        use brokk_bifrost_core::analyzer::structural::result_use::{
            CallResultUse, CallResultUseOpenReason,
        };
        let source = "<?php /* \u{03c0} */ @((discard())); $x = consume(); return result(); wrapper(argument()); broken($x +); missing(,); trailing() +";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(root.has_error());
        let index = PhpCallResultUseIndex::new(root);
        let mut pending = vec![root];
        let mut calls = Vec::new();
        while let Some(node) = pending.pop() {
            pending.extend(
                (0..node.named_child_count())
                    .rev()
                    .map(|i| node.named_child(i).unwrap()),
            );
            if node.kind() == "function_call_expression" {
                calls.push(node);
            }
        }
        assert_eq!(calls.len(), 8, "{}", root.to_sexp());
        for (call, (spelling, expected)) in calls.into_iter().zip([
            ("discard()", CallResultUse::Discarded),
            ("consume()", CallResultUse::Consumed),
            ("result()", CallResultUse::Consumed),
            ("wrapper(argument())", CallResultUse::Discarded),
            ("argument()", CallResultUse::Consumed),
            (
                "broken($x +)",
                CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax),
            ),
            (
                "missing(,)",
                CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax),
            ),
            (
                "trailing()",
                CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax),
            ),
        ]) {
            assert_eq!(call.utf8_text(source.as_bytes()).unwrap(), spelling);
            let start = source.find(spelling).unwrap();
            assert_eq!(call.byte_range(), start..start + spelling.len());
            match spelling {
                "broken($x +)" => {
                    let args = call.child_by_field_name("arguments").unwrap();
                    assert_eq!(args.named_child(1).unwrap().kind(), "ERROR");
                }
                "missing(,)" => {
                    let args = call.child_by_field_name("arguments").unwrap();
                    let argument = args.named_child(0).unwrap();
                    assert_eq!(argument.kind(), "argument");
                    let missing = argument.named_child(0).unwrap();
                    assert_eq!(missing.kind(), "name");
                    assert!(missing.is_missing());
                }
                "trailing()" => assert!(call.parent().unwrap().is_error()),
                _ => assert!(!call.has_error()),
            }
            let site = index.at_span(start, start + spelling.len()).unwrap();
            assert_eq!(
                (site.start_byte, site.end_byte),
                (start, start + spelling.len())
            );
            assert_eq!(site.default_use(), expected, "{spelling}");
        }
    }

    #[test]
    fn recovery_grammar_retains_only_structured_membership_names() {
        use crate::graph::resolver::is_recovered_membership_reference;
        for (expression, kind, names) in [
            ("$x->field", "member_access_expression", vec!["field"]),
            (
                "$x?->safe",
                "nullsafe_member_access_expression",
                vec!["safe"],
            ),
            ("$x->call()", "member_call_expression", vec!["call"]),
            (
                "$x?->invoke()",
                "nullsafe_member_call_expression",
                vec!["invoke"],
            ),
            ("A\\B::go()", "scoped_call_expression", vec!["A", "B"]),
            ("$x->$dynamic", "member_access_expression", vec![]),
            ("garbage", "name", vec![]),
            ("function ($binder) {}", "anonymous_function", vec![]),
        ] {
            let source = format!("<?php ( {expression}");
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let root = tree.root_node();
            let error = root.named_child(1).unwrap();
            assert!(error.is_error(), "{}", root.to_sexp());
            let recovered = error.named_child(0).unwrap();
            assert_eq!(recovered.kind(), kind);
            if kind.starts_with("member_") || kind.starts_with("nullsafe_") {
                let name = recovered.child_by_field_name("name").unwrap();
                assert_eq!(
                    name.kind(),
                    if names.is_empty() {
                        "variable_name"
                    } else {
                        "name"
                    }
                );
            }
            if kind == "scoped_call_expression" {
                assert_eq!(
                    recovered.child_by_field_name("scope").unwrap().kind(),
                    "qualified_name"
                );
            }
            let mut pending = vec![recovered];
            let mut actual = Vec::new();
            let mut visited_names = 0;
            while let Some(node) = pending.pop() {
                pending.extend(
                    (0..node.named_child_count())
                        .rev()
                        .map(|i| node.named_child(i).unwrap()),
                );
                if node.kind() == "name" {
                    visited_names += 1;
                    let mut ancestor = node.parent();
                    while ancestor.is_some_and(|n| !n.is_error()) {
                        ancestor = ancestor.unwrap().parent();
                    }
                    assert_eq!(ancestor, Some(error));
                    if is_recovered_membership_reference(node) {
                        let text = node.utf8_text(source.as_bytes()).unwrap();
                        let start = source.find(text).unwrap();
                        assert_eq!(node.byte_range(), start..start + text.len());
                        actual.push(text);
                    }
                }
            }
            assert!(visited_names > 0);
            assert_eq!(actual, names, "{source}");
        }
    }

    #[test]
    fn literal_grammar_preserves_php_single_quote_values_and_leaves_other_forms_unknown() {
        let source = concat!(
            r#"<?php
'plain';
'quote\' slash\\';
'literal\n\t\xE9\101\u{41}';
'caf"#,
            "\u{00e9}",
            r#"';
'dollar $x';
"plain";
"\n\t\x41\101\u{41}";
"\xE9\351";
"unknown\q";
"interpolated $x";
<<<TXT
line\n\t\x41\101\u{41}
TXT;
<<<'RAW'
line\n $x
RAW;
"#
        );
        let tree = parse(source);
        let root = tree.root_node();
        let expected = [
            ("string", Some("plain")),
            ("string", Some("quote' slash\\")),
            ("string", Some(r"literal\n\t\xE9\101\u{41}")),
            ("string", Some("caf\u{00e9}")),
            ("string", Some("dollar $x")),
            ("encapsed_string", Some("plain")),
            ("encapsed_string", Some("\n\tAAA")),
            ("encapsed_string", None),
            ("encapsed_string", Some(r"unknown\q")),
            ("encapsed_string", None),
            ("heredoc", Some("line\n\tAAA")),
            ("nowdoc", Some(r"line\n $x")),
        ];
        assert_eq!(root.named_child_count(), expected.len() + 1);
        for (i, (kind, value)) in expected.into_iter().enumerate() {
            let statement = root.named_child(i + 1).unwrap();
            assert_eq!(statement.kind(), "expression_statement");
            let literal = statement.named_child(0).unwrap();
            assert_eq!(literal.kind(), kind);
            if i == 1 {
                assert_eq!(literal.named_child(1).unwrap().kind(), "escape_sequence");
                assert_eq!(literal.named_child(3).unwrap().kind(), "escape_sequence");
            }
            if i == 6 {
                assert!(
                    (0..literal.named_child_count()).all(|j| literal
                        .named_child(j)
                        .unwrap()
                        .kind()
                        == "escape_sequence")
                );
            }
            if i == 9 {
                assert_eq!(literal.named_child(1).unwrap().kind(), "variable_name");
            }
            if kind == "heredoc" || kind == "nowdoc" {
                assert_eq!(
                    literal.child_by_field_name("value").unwrap().kind(),
                    if kind == "heredoc" {
                        "heredoc_body"
                    } else {
                        "nowdoc_body"
                    }
                );
            }
            // PHP only unescapes backslash and quote in single quotes. Other
            // grammar kinds have no supported scalar extractor yet; in particular,
            // byte escapes above ASCII must not invent UTF-8 scalar values.
            assert_eq!(
                PHP_STRUCTURAL_SPEC
                    .string_literal_value(literal, source)
                    .as_deref(),
                value
            );
            assert_eq!(
                PHP_STRUCTURAL_SPEC.string_literal_value_may_be_absent(literal, source),
                value.is_none()
            );
        }
    }
    #[test]
    fn fixed_php_string_values_and_indentation() {
        let cases = [
            (r#"b'one\'two'"#, Some("one'two")),
            (r#"B"""#, Some("")),
            (
                r#""\n\r\t\v\e\f\\\$\"""#,
                Some("\n\r\t\u{b}\u{1b}\u{c}\\$\""),
            ),
            (r#""\x41\101\u{41}\u{000041}""#, Some("AAAA")),
            (r#""\xC3\xA9""#, Some("é")),
            (r#""\xE9\351""#, None),
            (r#""\x80""#, None),
            (r#""\400""#, Some("\0")),
            (r#""\501""#, Some("A")),
            (r#""\600""#, None),
            (r#""\703\651""#, Some("é")),
            (r#""\\\X41""#, Some("\\A")),
            ("<<<E\n  \\501\n  E", Some("A")),
            ("<<< \"E\"\n  ok\n  E", Some("ok")),
            ("<<< 'E'\n  ok\n  E", Some("ok")),
            (r#""\u{D800}""#, None),
            (r#""\u{xyz}""#, None),
            (r#""\u{}""#, None),
            (r#""$x""#, None),
            ("<<<'E'\nE", Some("")),
            ("<<<'E'\n \n  E", Some("")),
            ("<<<'E'\n    \n  E", Some("  ")),
            ("<<<'E'\n\t\n  E", None),
            ("<<<'E'\n x\n  E", None),
            ("<<<'E'\n x\n \tE", None),
            ("<<<E\n\\tfoo\n\tE", None),
            ("<<<E\n  abc\\\\def \\\"\n  E", Some("abc\\def \\\"")),
            ("<<<E\n  $x\n  E", None),
            ("<<<E\n  a\n\n  b\n  E", Some("a\n\nb")),
            ("<<<E\n  \\u{xyz}\n  E", None),
            ("<<<'E'\r\n  a\r\n  b\r\n  E", Some("a\r\nb")),
            ("<<<\"E\"\n  quoted\n  E", Some("quoted")),
            ("<<<\"E\n  bad\n  E", None),
            ("<<<E\"\n  bad\n  E", None),
            ("<<<'E'\n  a\n \n  E", Some("a\n")),
            ("<<<'E'\n  a\n    \n  E", Some("a\n  ")),
            ("<<<E\n  a\n    \n  E", Some("a\n  ")),
            ("<<<E\n    \n  a\n  E", Some("  \na")),
            ("<<<E\n  a\n \n  b\n  E", Some("a\n\nb")),
            ("<<<E\n  \t\n  E", Some("\t")),
            ("<<<'E'\n\n  E", Some("")),
            ("<<<'E'\n\n\n  E", Some("\n")),
            ("<<<E\n  \\\\u{xyz}\n  E", Some("\\u{xyz}")),
            ("<<<E\n  \\\\\\u{xyz}\n  E", None),
            ("<<<E\n  \\\\x41\n  E", Some("\\x41")),
            ("<<<E\n  \\\\\\x41\n  E", Some("\\A")),
            ("<<<E\n  a\\\n  E", Some("a\\")),
            (r#""\{$x}""#, None),
            (r#""{a}""#, Some("{a}")),
            (r#""$ ""#, Some("$ ")),
            (r#""\'""#, Some("\\'")),
            (r#""\`""#, Some("\\`")),
            (r#""\\u{xyz}""#, Some("\\u{xyz}")),
            (r#""\\\u{xyz}""#, None),
            (r#""\X41""#, Some("A")),
            (r#""\X4""#, Some("\x04")),
            (r#""\X4g""#, Some("\x04g")),
            (r#""\XC3\XA9""#, Some("é")),
            (r#""\X80""#, None),
            (r#""\XZZ""#, Some("\\XZZ")),
            (r#""\\X41""#, Some("\\X41")),
            (r#""\U{41}""#, Some("\\U{41}")),
            ("<<<E\n  \\X41\n  E", Some("A")),
            ("<<<E\n  \\\\X41\n  E", Some("\\X41")),
            ("<<<E\n  \\\\\\X41\n  E", Some("\\A")),
            ("<<<E\n  \\u{41}\n  E", Some("A")),
            ("<<<\nE\ntext\nE", None),
            ("<<<\rE\rtext\rE", None),
            ("<<<\" E\"\ntext\nE", None),
            ("<<<' E'\ntext\nE", None),
            ("<<<0E\ntext\n0E", None),
            ("<<<  \t E\n  ok\n  E", Some("ok")),
            ("<<<'E'\rtext\rE", Some("text")),
            ("<<<'E'\r  a\r  b\r  E", Some("a\rb")),
            ("<<<E\r  a\r  \\X41\r  E", Some("a\rA")),
            ("<<<'E'\r \r  E", Some("")),
            ("<<<'E'\r\r  E", Some("")),
            ("<<<'E'\r\r\r  E", Some("\r")),
            ("<<<'E'\r x\r  E", None),
            ("<<<'E'\r  a\r    \r  E", Some("a\r  ")),
        ];
        for (literal, expected) in cases {
            let source = format!("<?php {literal};");
            let tree = parse(&source);
            let statement = tree.root_node().named_child(1).unwrap();
            let node = statement.named_child(0).unwrap();
            assert_eq!(
                PHP_STRUCTURAL_SPEC
                    .string_literal_value(node, &source)
                    .as_deref(),
                expected,
                "{literal:?}: {}",
                tree.root_node().to_sexp()
            );
        }
    }
}

#[cfg(test)]
mod literal_admission_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::structural::admission::{StructuralAdmission, vec_bytes};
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
    fn literal_decoder_refuses_before_allocating() {
        for (source, kind) in [
            ("<?php $x = 'abc';", "string"),
            ("<?php $x = \"abc\";", "encapsed_string"),
            ("<?php $x = <<<E\nabc\nE;", "heredoc"),
            ("<?php $x = <<<'E'\nabc\nE;", "nowdoc"),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let mut literal = None;
            brokk_bifrost_core::analyzer::tree_walk::walk_tree_preorder(
                tree.root_node(),
                true,
                |node| {
                    if node.kind() == kind {
                        literal = Some(node);
                    }
                    brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
                },
            );
            let literal = literal.expect("literal fixture");
            let mut budget = Budget { live: 0, limit: 0 };
            assert!(
                PHP_STRUCTURAL_SPEC
                    .try_string_literal_value(literal, source, Some(&mut budget))
                    .is_err()
            );
            assert_eq!(budget.live, 0);
            budget.limit = usize::MAX;
            let value = PHP_STRUCTURAL_SPEC
                .try_string_literal_value(literal, source, Some(&mut budget))
                .unwrap()
                .unwrap();
            assert_eq!(value, "abc");
            let bytes = vec_bytes::<u8>(value.capacity()).unwrap();
            assert_eq!(budget.live, bytes);
            drop(value);
            budget.release(bytes);
            assert_eq!(budget.live, 0);
        }
    }
}
