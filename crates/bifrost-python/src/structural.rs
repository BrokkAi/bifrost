//! Python structural spec: maps tree-sitter-python node types onto the
//! normalized kind vocabulary and extracts role edges from AST fields.
//! See `src/analyzer/structural/spec.rs` for the contract and
//! `.agent/ISSUE_328_SEARCH_AST_EXECPLAN.md` for the design.

use brokk_bifrost_core::analyzer::common::node_source_text;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    CalleeSpineStep, attach_argument_role_with_derived_name, attach_operator_role,
    attach_role_with_derived_name, attach_terminal_callee, field_name_in_parent, nearest_ancestor,
    node_range, terminal_callee_leaf,
};
use brokk_bifrost_core::analyzer::structural::callable::CallSiteContext;
use brokk_bifrost_core::analyzer::structural::edges::{
    DEEP_REFERENCE_EDGE_SUPPORT, ReferenceEdgeSupport,
};
use brokk_bifrost_core::analyzer::structural::facts::{
    AssignmentSequenceKind, AssignmentShape, IntegerLiteralValue, Span,
    decode_integer_literal_digits,
};
use brokk_bifrost_core::analyzer::structural::kinds::{
    KindRoleSupport, NormalizedKind, Role, RoleCoverage, RoleCoverageGap,
};
use brokk_bifrost_core::analyzer::structural::materialization::{
    DeclarationMaterializationSupport, PYTHON_MATERIALIZATION_SUPPORT, SourceExportBinding,
    SourceExportBindingKind, SourceExportFact, SourceExportFacts, SourceExportLocalDefinition,
};
use brokk_bifrost_core::analyzer::structural::occurrences::{
    Namespace, OccurrenceRole, OccurrenceRoleSupport, module_path_occurrence_namespace,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    BindingActivation, BindingKind, BindingScopeCandidate, BindingScopeSelection,
    DEEP_LEXICAL_ENVIRONMENT_SUPPORT, HoistingClass, LexicalEnvironmentSupport, ScopeFormation,
    default_scope_formation,
};
use brokk_bifrost_core::analyzer::structural::routes::{
    CuratedExportSurface, DEEP_IDENTITY_AXES, IdentityRouteSupport, RouteHopKind,
};
use brokk_bifrost_core::analyzer::structural::spec::{
    BindingScopeSelector, CollectionCoverage, CollectionElement, ComparisonOperator,
    KindRoleCapabilityTable, LoopChildFrequency, RoleSink, StructuralSpec,
};
use brokk_bifrost_core::analyzer::tree_walk::named_children_iter;
use brokk_bifrost_core::analyzer::{Language, Range};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::text_utils::nfkc_normalize;
use tree_sitter::Node;

use crate::bindings::{
    PythonDirectScopeBindingKind, is_comprehension, python_direct_scope_bindings_bounded,
    python_executable_scope_children, python_receiver_canonical_name,
};
use crate::resolution::visit_comprehension_iteration_targets;
use crate::syntax::{
    expression_name_node, python_conditional_expression_operands, python_deferred_annotation_facts,
    python_is_identifier, python_keyword_argument_label, python_plain_string_literal,
};

#[derive(Debug, Default)]
pub struct PythonStructuralSpec;

pub static PYTHON_STRUCTURAL_SPEC: PythonStructuralSpec = PythonStructuralSpec;

/// Tree-sitter interleaves grammar extras (`comment`, `line_continuation`)
/// between the operands of a Python node wherever whitespace is allowed. A
/// backslash newline is the `line_continuation` extra, so an operand that is
/// selected by position among every named child can land on an extra instead.
/// Structural roles and shapes describe the operands, so selection skips extras.
pub(crate) fn python_first_named_operand(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| !child.is_extra())
}

/// Peel Python's transparent type wrappers while ignoring grammar extras.
pub(crate) fn python_unwrap_type(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "type" {
        let Some(operand) = python_first_named_operand(node) else {
            break;
        };
        node = operand;
    }
    node
}

fn attach_python_argument_roles(sink: &mut RoleSink<'_>, arguments: Node<'_>) {
    if arguments.kind() == "generator_expression" {
        attach_argument_role_with_derived_name(sink, arguments, structural_expression_name_node);
        return;
    }
    for index in 0..arguments.named_child_count() {
        if !sink.should_continue() {
            break;
        }
        let Some(argument) = arguments.named_child(index) else {
            continue;
        };
        if argument.is_extra() {
            continue;
        }
        match argument.kind() {
            "keyword_argument" => {
                if let (Some(keyword), Some(value)) = (
                    argument.child_by_field_name("name"),
                    argument.child_by_field_name("value"),
                ) {
                    sink.kwarg(keyword, value);
                }
            }
            "list_splat" | "dictionary_splat" if python_literal_pack_arguments(argument, sink) => {}
            _ => attach_argument_role_with_derived_name(
                sink,
                argument,
                structural_expression_name_node,
            ),
        }
    }
}

pub(crate) fn python_parenthesized_expression_child(node: Node<'_>) -> Option<Node<'_>> {
    assert_eq!(node.kind(), "parenthesized_expression");
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

fn structural_expression_name_node<'tree>(expression: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = expression;
    loop {
        match current.kind() {
            "parenthesized_expression" => current = python_parenthesized_expression_child(current)?,
            "attribute" => current = current.child_by_field_name("attribute")?,
            "call" => current = current.child_by_field_name("function")?,
            _ => return expression_name_node(current),
        }
    }
}

/// The expression inside `node`'s parentheses, or `node` itself.
pub fn python_unwrap_parenthesized(node: Node<'_>) -> Node<'_> {
    brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression_with(
        node,
        python_parenthesized_expression_child,
    )
}

/// Unwrap transparent grouping parentheses on a Python assignment target
/// (`(value) = 1`, `(self.field) = 1`), stopping at real tuple unpacking
/// patterns that carry a comma separator (`(a, b) = ...`, `(a,) = ...`).
pub(crate) fn python_assignment_name_node<'tree>(target: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = target;
    loop {
        current = python_unwrap_parenthesized(current);
        if current.kind() == "tuple_pattern" {
            let mut cursor = current.walk();
            let has_comma = current
                .children(&mut cursor)
                .any(|child| !child.is_named() && child.kind() == ",");
            if has_comma {
                return None;
            }
            let mut named_cursor = current.walk();
            let mut children = current
                .named_children(&mut named_cursor)
                .filter(|child| !child.is_extra());
            let only_child = children.next()?;
            if children.next().is_some() {
                return None;
            }
            current = only_child;
            continue;
        }
        return structural_expression_name_node(current);
    }
}

/// Visit Python assignment target leaves in source order, traversing unpacking
/// patterns and transparent grouping parentheses.
pub(crate) fn python_assignment_targets(target: Node<'_>) -> Vec<Node<'_>> {
    let mut stack = vec![target];
    let mut targets = Vec::new();
    while let Some(current) = stack.pop() {
        let current = python_unwrap_parenthesized(current);
        match current.kind() {
            "tuple_pattern" | "pattern_list" | "list_pattern" | "list_splat_pattern"
            | "splat_pattern" | "as_pattern_target" | "tuple" | "list" | "list_splat" => {
                let mut cursor = current.walk();
                let mut children: Vec<_> = current
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra())
                    .collect();
                children.reverse();
                stack.extend(children);
            }
            _ => targets.push(current),
        }
    }
    targets
}

fn add_python_assignment_names(sink: &mut RoleSink<'_>, target: Node<'_>) {
    for current in python_assignment_targets(target) {
        if let Some(name) = structural_expression_name_node(current) {
            sink.add_name(name);
        }
    }
}

fn python_unstarred_sequence_shape(node: Node<'_>, starred_node_kinds: &[&str]) -> (u32, bool) {
    let mut unstarred_count = 0u32;
    let mut starred = false;
    for index in 0..node.named_child_count() {
        let child = node
            .named_child(index)
            .expect("named child index is below the named child count");
        if child.is_extra() {
            continue;
        }
        match child.kind() {
            kind if starred_node_kinds.contains(&kind) => starred = true,
            _ => unstarred_count += 1,
        }
    }
    (unstarred_count, starred)
}

/// Expand only displays whose argument names and cardinality are known from
/// syntax. Validate the entire pack before attaching any ordinary arguments.
fn python_literal_pack_arguments(argument: Node<'_>, sink: &mut RoleSink<'_>) -> bool {
    let Some(operand) = python_first_named_operand(argument) else {
        return false;
    };
    let operand = python_unwrap_parenthesized(operand);
    match (argument.kind(), operand.kind()) {
        ("list_splat", "tuple" | "list") => {
            let mut cursor = operand.walk();
            let elements: Vec<_> = operand
                .named_children(&mut cursor)
                .filter(|child| !child.is_extra())
                .collect();
            if elements
                .iter()
                .any(|element| element.kind() == "list_splat")
            {
                return false;
            }
            for element in elements {
                attach_argument_role_with_derived_name(
                    sink,
                    element,
                    structural_expression_name_node,
                );
            }
            true
        }
        ("dictionary_splat", "dictionary") => {
            let mut entries = Vec::new();
            let mut indices = HashMap::default();
            let mut cursor = operand.walk();
            for pair in operand
                .named_children(&mut cursor)
                .filter(|child| !child.is_extra())
            {
                if pair.kind() != "pair" {
                    return false;
                }
                let (Some(key), Some(value)) = (
                    pair.child_by_field_name("key"),
                    pair.child_by_field_name("value"),
                ) else {
                    return false;
                };
                let Some(name) = python_plain_string_literal(key, sink.source()) else {
                    return false;
                };
                // Plain strings have no escapes. Select their content using
                // grammar nodes, including the zero-width content of "".
                let mut key_cursor = key.walk();
                let Some(content) = key
                    .named_children(&mut key_cursor)
                    .find(|child| matches!(child.kind(), "string_content" | "string_end"))
                else {
                    return false;
                };
                let span = Span {
                    start_byte: content.start_byte(),
                    end_byte: content.start_byte() + name.len(),
                };
                // Dict construction overwrites duplicate keys without moving
                // their insertion position. Only the retained value is passed.
                if let Some(&index) = indices.get(name) {
                    entries[index] = (span, value);
                } else {
                    indices.insert(name, entries.len());
                    entries.push((span, value));
                }
            }
            for (keyword, value) in entries {
                sink.kwarg_span(keyword, value);
            }
            true
        }
        _ => false,
    }
}

fn python_assignment_target_shape(node: Node<'_>) -> Option<(AssignmentSequenceKind, u32, bool)> {
    let node = python_unwrap_parenthesized(node);
    let kind = match node.kind() {
        "tuple_pattern" | "pattern_list" => AssignmentSequenceKind::Tuple,
        "list_pattern" => AssignmentSequenceKind::List,
        _ => return None,
    };
    let (count, starred) =
        python_unstarred_sequence_shape(node, &["list_splat_pattern", "splat_pattern"]);
    Some((kind, count, starred))
}

fn python_assignment_value_shape(node: Node<'_>) -> Option<(AssignmentSequenceKind, u32, bool)> {
    let node = python_unwrap_parenthesized(node);
    let kind = match node.kind() {
        "tuple" | "expression_list" => AssignmentSequenceKind::Tuple,
        "list" => AssignmentSequenceKind::List,
        _ => return None,
    };
    let (count, starred) = python_unstarred_sequence_shape(node, &["list_splat"]);
    Some((kind, count, starred))
}

fn python_assignment_shape(node: Node<'_>) -> Option<AssignmentShape> {
    if node.kind() != "assignment" {
        return None;
    }
    let (target_kind, target_unstarred_count, target_starred) =
        python_assignment_target_shape(node.child_by_field_name("left")?)?;
    let (value_kind, value_unstarred_count, value_starred) =
        python_assignment_value_shape(node.child_by_field_name("right")?)?;
    Some(AssignmentShape {
        target_kind,
        value_kind,
        target_unstarred_count,
        value_unstarred_count,
        target_starred,
        value_starred,
    })
}

fn python_integer_literal_value(node: Node<'_>, source: &str) -> Option<IntegerLiteralValue> {
    if node.kind() != "integer" {
        return None;
    }

    let text = node_source_text(node, source).as_bytes();
    let (radix, digits) = match (text.first(), text.get(1)) {
        (Some(b'0'), Some(b'b' | b'B')) => (2u32, &text[2..]),
        (Some(b'0'), Some(b'o' | b'O')) => (8u32, &text[2..]),
        (Some(b'0'), Some(b'x' | b'X')) => (16u32, &text[2..]),
        _ => (10u32, text),
    };
    decode_integer_literal_digits(radix, digits)
}

/// The canonical literal key a Python dict entry names.
///
/// The value forms follow Python's own literal key equality: integer
/// magnitudes are canonical decimal (so `0x10`, `1_0` and `16` agree), a bool
/// is an integer (`True == 1`), and a string is the decoded value (so equal
/// spellings agree). `None` and negative integers stay distinct forms; a
/// float, tuple, bytes or any other key expression is not classified.
#[derive(Debug, PartialEq, Eq)]
pub enum PythonDictionaryKeyValue {
    String(String),
    Integer { negative: bool, magnitude: String },
    Boolean(bool),
    None,
}

impl PythonDictionaryKeyValue {
    fn equals(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::String(left), Self::String(right)) => left == right,
            (Self::None, Self::None) => true,
            (
                Self::Integer {
                    negative: left_negative,
                    magnitude: left_magnitude,
                },
                Self::Integer {
                    negative: right_negative,
                    magnitude: right_magnitude,
                },
            ) => left_negative == right_negative && left_magnitude == right_magnitude,
            (Self::Boolean(value), Self::Boolean(other)) => value == other,
            (
                Self::Boolean(value),
                Self::Integer {
                    negative,
                    magnitude,
                },
            )
            | (
                Self::Integer {
                    negative,
                    magnitude,
                },
                Self::Boolean(value),
            ) => !negative && magnitude == if *value { "1" } else { "0" },
            _ => false,
        }
    }
}

fn python_string_key_value(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() == "concatenated_string" {
        let mut value = String::with_capacity(node.end_byte() - node.start_byte());
        let mut cursor = node.walk();
        for part in node
            .named_children(&mut cursor)
            .filter(|part| !part.is_extra())
        {
            if part.kind() != "string" {
                return None;
            }
            value.push_str(&python_string_key_value(part, source)?);
        }
        return Some(value);
    }
    if node.kind() != "string" {
        return None;
    }

    let mut raw = false;
    let mut content = String::with_capacity(node.end_byte() - node.start_byte());
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "string_start" => {
                let start = node_source_text(child, source).as_bytes();
                let prefix_end = start
                    .iter()
                    .position(|byte| matches!(byte, b'\'' | b'"'))
                    .unwrap_or(start.len());
                let prefix = std::str::from_utf8(&start[..prefix_end]).ok()?;
                if !prefix.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                    return None;
                }
                let mut is_raw = false;
                for byte in prefix.bytes().map(|byte| byte.to_ascii_lowercase()) {
                    if matches!(byte, b'b' | b'f') {
                        return None;
                    }
                    is_raw |= byte == b'r';
                }
                raw = is_raw;
            }
            "string_content" => content.push_str(node_source_text(child, source)),
            "escape_sequence" => content.push_str(node_source_text(child, source)),
            "string_end" => {}
            _ => return None,
        }
    }
    python_decode_string_content(&content, raw)
}

fn python_decode_string_content(content: &str, raw: bool) -> Option<String> {
    if raw {
        return Some(content.to_owned());
    }
    let mut chars = content.chars().peekable();
    let mut decoded = String::with_capacity(content.len());
    while let Some(character) = chars.next() {
        if character != '\\' {
            decoded.push(character);
            continue;
        }
        let escaped = chars.next()?;
        let replacement = match escaped {
            '\n' => continue,
            '\r' => {
                chars.next_if_eq(&'\n')?;
                continue;
            }
            '\\' => '\\',
            '\'' => '\'',
            '"' => '"',
            'a' => '\u{0007}',
            'b' => '\u{0008}',
            'f' => '\u{000c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\u{000b}',
            'x' => python_escape_codepoint(&mut chars, 2)?,
            'u' => python_escape_codepoint(&mut chars, 4)?,
            'U' => python_escape_codepoint(&mut chars, 8)?,
            'N' => return None,
            '0'..='7' => {
                let mut value = escaped.to_digit(8)?;
                for _ in 0..2 {
                    let Some(next) = chars.peek().copied().filter(char::is_ascii_digit) else {
                        break;
                    };
                    let Some(digit) = next.to_digit(8) else {
                        break;
                    };
                    chars.next();
                    value = value * 8 + digit;
                }
                char::from_u32(value)?
            }
            other => {
                decoded.push('\\');
                other
            }
        };
        decoded.push(replacement);
    }
    Some(decoded)
}

fn python_escape_codepoint(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    digits: usize,
) -> Option<char> {
    let mut value = 0u32;
    for _ in 0..digits {
        value = value
            .checked_mul(16)?
            .checked_add(chars.next()?.to_digit(16)?)?;
    }
    char::from_u32(value)
}

/// Classify one literal dict key, including a parenthesized key and adjacent
/// string concatenation. Returns `None` for any key expression whose runtime
/// value is not a plain builtin literal, so callers keep it dynamic.
/// The raw content of a string key the base lowering already treated as an
/// exact Property: a direct, un-prefixed, non-concatenated string literal on
/// one source line. Physical CR, LF and CRLF line ends are rejected because
/// Python normalizes them before decoding. Escapes keep their source spelling,
/// matching the base lowering's key.
pub fn python_exact_dictionary_string_key<'source>(
    node: Node<'_>,
    source: &'source str,
) -> Option<&'source str> {
    if node.kind() != "string" {
        return None;
    }
    let bytes = source.as_bytes().get(node.start_byte()..node.end_byte())?;
    if bytes.contains(&b'\r') || bytes.contains(&b'\n') {
        return None;
    }
    let content = python_plain_string_literal(node, source)?;
    // With no backslash the raw content and the decoded value are the same,
    // so two spellings of one Python string name one cell.
    if content.contains('\\') {
        return None;
    }
    Some(content)
}

pub fn python_dictionary_key_value(
    node: Node<'_>,
    source: &str,
) -> Option<PythonDictionaryKeyValue> {
    python_dictionary_key_value_with_admission(node, source, None)
        .expect("unbounded Python dictionary key")
}

fn python_dictionary_key_value_with_admission(
    node: Node<'_>,
    source: &str,
    admission: Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    >,
) -> Result<
    Option<PythonDictionaryKeyValue>,
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
> {
    let node = python_unwrap_parenthesized(node);
    if matches!(node.kind(), "string" | "concatenated_string") {
        return Ok(PYTHON_STRUCTURAL_SPEC
            .try_string_literal_value(node, source, admission)?
            .map(PythonDictionaryKeyValue::String));
    }
    if matches!(node.kind(), "true" | "false") {
        return Ok(Some(PythonDictionaryKeyValue::Boolean(
            node.kind() == "true",
        )));
    }
    if node.kind() == "none" {
        return Ok(Some(PythonDictionaryKeyValue::None));
    }

    let (integer, negative) = if node.kind() == "unary_operator" {
        let Some(operator) = node.child_by_field_name("operator") else {
            return Ok(None);
        };
        match node_source_text(operator, source) {
            "+" => (
                python_unwrap_parenthesized(match node.child_by_field_name("argument") {
                    Some(node) => node,
                    None => return Ok(None),
                }),
                false,
            ),
            "-" => (
                python_unwrap_parenthesized(match node.child_by_field_name("argument") {
                    Some(node) => node,
                    None => return Ok(None),
                }),
                true,
            ),
            _ => return Ok(None),
        }
    } else {
        (node, false)
    };
    if integer.kind() != "integer" {
        return Ok(None);
    }
    let Some(value) =
        PYTHON_STRUCTURAL_SPEC.try_integer_literal_value(integer, source, admission)?
    else {
        return Ok(None);
    };
    let Some(magnitude) = value.decimal else {
        return Ok(None);
    };
    let negative = negative && magnitude != "0";
    Ok(Some(PythonDictionaryKeyValue::Integer {
        negative,
        magnitude,
    }))
}

fn python_duplicate_dictionary_key(node: Node<'_>, source: &str) -> Option<bool> {
    python_duplicate_dictionary_key_with_admission(node, source, None)
        .expect("unbounded Python duplicate key")
}

fn python_duplicate_dictionary_key_with_admission(
    node: Node<'_>,
    source: &str,
    admission: Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    >,
) -> Result<Option<bool>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
    use brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame;
    if node.kind() != "pair" {
        return Ok(None);
    }
    let Some(dictionary) = node.parent().filter(|parent| parent.kind() == "dictionary") else {
        return Ok(None);
    };
    let Some(key_node) = node.child_by_field_name("key") else {
        return Ok(None);
    };
    let mut frame = admission.map(AdmissionFrame::new);
    let current = if let Some(frame) = &mut frame {
        python_dictionary_key_value_with_admission(key_node, source, Some(frame))?
    } else {
        python_dictionary_key_value_with_admission(key_node, source, None)?
    };
    let Some(current_key) = current else {
        return Ok(None);
    };
    let mut earlier_unknown = false;
    let mut all_entries = dictionary.walk();
    let has_unpacked_entry = dictionary
        .named_children(&mut all_entries)
        .any(|entry| !entry.is_extra() && entry.kind() != "pair");
    let mut cursor = dictionary.walk();
    for entry in dictionary.named_children(&mut cursor) {
        if entry.id() == node.id() {
            return Ok(if earlier_unknown || has_unpacked_entry {
                None
            } else {
                Some(false)
            });
        }
        match entry.kind() {
            "pair" => {
                let (equal, unknown) = if let Some(key) = entry.child_by_field_name("key") {
                    if let Some(frame) = &mut frame {
                        let mut temporary = AdmissionFrame::new(frame);
                        let previous = python_dictionary_key_value_with_admission(
                            key,
                            source,
                            Some(&mut temporary),
                        )?;
                        (
                            previous
                                .as_ref()
                                .is_some_and(|previous| current_key.equals(previous)),
                            previous.is_none(),
                        )
                    } else {
                        let previous =
                            python_dictionary_key_value_with_admission(key, source, None)?;
                        (
                            previous
                                .as_ref()
                                .is_some_and(|previous| current_key.equals(previous)),
                            previous.is_none(),
                        )
                    }
                } else {
                    (false, true)
                };
                if equal {
                    return Ok(Some(true));
                }
                earlier_unknown |= unknown;
            }
            _ if entry.is_extra() => {}
            _ => {
                earlier_unknown = true;
            }
        }
    }
    Ok(None)
}

#[derive(Clone, Copy)]
pub struct PythonComparisonShape<'tree> {
    pub operator_count: usize,
    pub operand_count: usize,
    pub left: Option<Node<'tree>>,
    pub right: Option<Node<'tree>>,
    pub operator: Option<Node<'tree>>,
}

fn canonical_comparison_operator(kind: &str) -> Option<&'static str> {
    match kind {
        "not in" => Some("not in"),
        "is not" => Some("is not"),
        _ => None,
    }
}

/// Read comparison operands and operator tokens from the grammar node. Python
/// comparison operators are repeated fields; named operator aliases such as
/// `is not` are distinguished from operands by their field name.
pub fn python_comparison_shape(node: Node<'_>) -> PythonComparisonShape<'_> {
    let mut operator_count = 0usize;
    let mut operand_count = 0usize;
    let mut left = None;
    let mut right = None;
    let mut operator = None;
    visit_python_comparison_children(node, |child, is_operator| {
        if is_operator {
            operator_count += 1;
            operator.get_or_insert(child);
        } else if child.is_named() && !child.is_extra() {
            operand_count += 1;
            if left.is_none() {
                left = Some(child);
            } else if right.is_none() {
                right = Some(child);
            }
        }
        true
    });
    debug_assert!(
        node.has_error() || operand_count == operator_count.saturating_add(1),
        "well-formed Python comparison must have one more operand than operators: {node:?}"
    );
    PythonComparisonShape {
        operator_count,
        operand_count,
        left,
        right,
        operator,
    }
}

/// Shared grammar-field traversal for singular roles and transient domains.
pub(crate) fn visit_python_comparison_children<'tree>(
    node: Node<'tree>,
    mut visit: impl FnMut(Node<'tree>, bool) -> bool,
) -> bool {
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            if !visit(cursor.node(), cursor.field_name() == Some("operators")) {
                return false;
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    true
}

/// Whether a wrapper is a constant form used by comparison-of-constants:
/// parenthesized scalar literals and unary signs over numeric literals. This
/// deliberately does not fold arbitrary expressions such as `1 + 2`.
fn python_comparison_constant(node: Node<'_>) -> bool {
    let mut current = node;
    let mut signed = false;
    loop {
        match current.kind() {
            "parenthesized_expression" => {
                let Some(expression) = python_parenthesized_expression_child(current) else {
                    return false;
                };
                current = expression;
            }
            "unary_operator" => {
                if !current
                    .child_by_field_name("operator")
                    .is_some_and(|operator| matches!(operator.kind(), "+" | "-"))
                {
                    return false;
                }
                let Some(argument) = current.child_by_field_name("argument") else {
                    return false;
                };
                signed = true;
                current = argument;
            }
            "integer" | "float" => return true,
            "true" | "false" | "none" => return !signed,
            "string" | "concatenated_string" => {
                return !signed && python_plain_string_constant(current);
            }
            _ => return false,
        }
    }
}

/// Accept ordinary string tokens and implicit literal concatenation, but not
/// interpolated strings. Tree structure, rather than source-text scanning,
/// distinguishes the interpolation form.
fn python_plain_string_constant(node: Node<'_>) -> bool {
    let mut pending = vec![node];
    let mut saw_string = false;
    while let Some(current) = pending.pop() {
        match current.kind() {
            "string" => {
                saw_string = true;
                let mut cursor = current.walk();
                if current
                    .named_children(&mut cursor)
                    .any(|child| child.kind() == "interpolation")
                {
                    return false;
                }
            }
            "concatenated_string" => {
                let mut cursor = current.walk();
                let mut parts = 0;
                for child in current.named_children(&mut cursor) {
                    if child.kind() != "string" {
                        return false;
                    }
                    parts += 1;
                    pending.push(child);
                }
                if parts == 0 {
                    return false;
                }
            }
            _ => return false,
        }
    }
    saw_string
}

/// Grammar node-type → normalized kind. Every name here must exist in the
/// tree-sitter-python grammar; `tests::python_kind_table_matches_grammar`
/// asserts that, so a grammar bump that renames a node fails loudly.
pub const PYTHON_KIND_TABLE: &[(&str, NormalizedKind)] = &[
    ("call", NormalizedKind::Call),
    ("attribute", NormalizedKind::FieldAccess),
    ("function_definition", NormalizedKind::Function),
    ("lambda", NormalizedKind::Lambda),
    ("await", NormalizedKind::Await),
    ("yield", NormalizedKind::Yield),
    ("module", NormalizedKind::Module),
    ("class_definition", NormalizedKind::Class),
    ("assignment", NormalizedKind::Assignment),
    ("binary_operator", NormalizedKind::BinaryExpression),
    ("boolean_operator", NormalizedKind::BinaryExpression),
    ("comparison_operator", NormalizedKind::Comparison),
    ("assert_statement", NormalizedKind::Assertion),
    ("conditional_expression", NormalizedKind::If),
    // These wrappers are emitted as literals only for supported constant
    // forms; `should_extract` rejects computed or interpolated expressions.
    ("parenthesized_expression", NormalizedKind::Literal),
    ("unary_operator", NormalizedKind::Literal),
    // The implicit `__exit__` of a `with` statement runs at the construct's
    // own exit, so the statement is the source fact the resource-lifecycle
    // selector names for that release.
    ("with_statement", NormalizedKind::ResourceRelease),
    ("import_statement", NormalizedKind::Import),
    ("import_from_statement", NormalizedKind::Import),
    ("identifier", NormalizedKind::Identifier),
    ("string", NormalizedKind::StringLiteral),
    ("concatenated_string", NormalizedKind::StringLiteral),
    ("integer", NormalizedKind::NumericLiteral),
    ("float", NormalizedKind::NumericLiteral),
    ("true", NormalizedKind::BooleanLiteral),
    ("false", NormalizedKind::BooleanLiteral),
    ("none", NormalizedKind::NullLiteral),
    ("return_statement", NormalizedKind::Return),
    ("raise_statement", NormalizedKind::Throw),
    ("except_clause", NormalizedKind::Catch),
    ("if_statement", NormalizedKind::If),
    ("for_statement", NormalizedKind::ForLoop),
    ("list", NormalizedKind::ListLiteral),
    ("set", NormalizedKind::CollectionLiteral),
    ("dictionary", NormalizedKind::CollectionLiteral),
    ("tuple", NormalizedKind::TupleLiteral),
    ("pair", NormalizedKind::ObjectProperty),
    ("while_statement", NormalizedKind::WhileLoop),
    // Python's indented suite.
    ("block", NormalizedKind::Block),
    ("decorator", NormalizedKind::Decorator),
    ("comment", NormalizedKind::Comment),
];

/// Attach `decorators` edges for a definition wrapped in Python's
/// `decorated_definition` node (which itself is not normalized).
fn attach_decorators(sink: &mut RoleSink<'_>, definition: Node<'_>) {
    let Some(parent) = definition.parent() else {
        return;
    };
    if parent.kind() != "decorated_definition" {
        return;
    }
    for index in 0..parent.named_child_count() {
        let Some(child) = parent.named_child(index) else {
            continue;
        };
        if child.kind() == "decorator" {
            attach_role_with_derived_name(
                sink,
                Role::Decorator,
                child,
                structural_expression_name_node,
            );
        }
    }
}

static PYTHON_OCCURRENCE_ROLE_SUPPORT: OccurrenceRoleSupport = OccurrenceRoleSupport::NONE
    .supported(OccurrenceRole::DeclarationName)
    .supported(OccurrenceRole::Binder)
    .supported(OccurrenceRole::LabelOrKey)
    .supported(OccurrenceRole::TypeOperand)
    .supported(OccurrenceRole::PathSegment)
    .supported(OccurrenceRole::ImportAlias)
    .supported(OccurrenceRole::ImportTarget)
    .supported(OccurrenceRole::ReceiverPosition)
    .supported(OccurrenceRole::MemberPosition)
    .supported(OccurrenceRole::ValueReference)
    .supported(OccurrenceRole::GlobalDirective)
    .supported(OccurrenceRole::NonlocalDirective);

/// Whether a `dotted_name` names an imported module rather than an ordinary
/// attribute chain, which decides whether its tail is an import target.
///
/// `relative_import` is the wrapper the grammar puts around the module name of
/// `from .impl import x`. It is the same import target as the `pkg.impl` of
/// `from pkg.impl import x`, so it passes through like the other wrappers.
fn python_dotted_name_is_import(dotted_name: Node<'_>) -> bool {
    let mut current = dotted_name;
    loop {
        let Some(parent) = current.parent() else {
            return false;
        };
        match parent.kind() {
            "import_statement" | "import_from_statement" | "future_import_statement" => {
                return true;
            }
            "aliased_import" | "dotted_name" | "relative_import" => current = parent,
            _ => return false,
        }
    }
}

/// Classify one Python identifier token by its AST position.
///
/// Python has no separate type-identifier node, so annotation operands are
/// recognized by their enclosing `type` node — the same field the parser uses
/// to separate `def f(x: T)`'s binder from its annotation.
fn python_occurrence_role(node: Node<'_>) -> Option<OccurrenceRole> {
    if node.kind() != "identifier" {
        return None;
    }
    let parent = node.parent()?;
    let field = field_name_in_parent(parent, node);
    let role = match parent.kind() {
        "global_statement" => OccurrenceRole::GlobalDirective,
        "nonlocal_statement" => OccurrenceRole::NonlocalDirective,
        "function_definition" | "class_definition" if field == Some("name") => {
            OccurrenceRole::DeclarationName
        }
        // Every annotation, return type and type-alias operand is wrapped in a
        // `type` node; `generic_type`/`type_parameter` nest inside one.
        "type" | "generic_type" | "type_parameter" | "constrained_type" | "union_type" => {
            OccurrenceRole::TypeOperand
        }
        "parameters"
        | "lambda_parameters"
        | "typed_parameter"
        | "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "tuple_pattern"
        | "list_pattern"
        | "pattern_list"
        | "as_pattern_target" => OccurrenceRole::Binder,
        "default_parameter" | "typed_default_parameter" if field == Some("name") => {
            OccurrenceRole::Binder
        }
        "for_statement" | "for_in_clause" if field == Some("left") => OccurrenceRole::Binder,
        "assignment" if field == Some("left") => OccurrenceRole::Binder,
        "named_expression" if field == Some("name") => OccurrenceRole::Binder,
        "keyword_argument" if python_keyword_argument_label(node) => OccurrenceRole::LabelOrKey,
        "attribute" => match field {
            Some("attribute") => OccurrenceRole::MemberPosition,
            Some("object") => OccurrenceRole::ReceiverPosition,
            _ => OccurrenceRole::ValueReference,
        },
        "aliased_import" if field == Some("alias") => OccurrenceRole::ImportAlias,
        "import_from_statement" if field == Some("name") => OccurrenceRole::ImportTarget,
        "dotted_name" => {
            let is_tail =
                parent.named_child(parent.named_child_count().saturating_sub(1)) == Some(node);
            match (is_tail, python_dotted_name_is_import(parent)) {
                (true, true) => OccurrenceRole::ImportTarget,
                (true, false) => OccurrenceRole::ValueReference,
                (false, _) => OccurrenceRole::PathSegment,
            }
        }
        _ => OccurrenceRole::ValueReference,
    };
    Some(role)
}

/// Whether `node` is the identifier token that binds one formal parameter.
///
/// Tree-sitter uses a bare identifier directly under `parameters` or
/// `lambda_parameters`, and wrapper nodes for annotations, defaults, and
/// splats. The shared label helper selects the exact name child for each
/// wrapper so identifiers in annotations/default values do not become
/// parameter facts.
fn python_identifier_is_parameter(node: Node<'_>) -> bool {
    if node.kind() != "identifier" {
        return false;
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "parameters" | "lambda_parameters" => return true,
            "typed_parameter"
            | "default_parameter"
            | "typed_default_parameter"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "keyword_separator" => {
                if crate::declarations::python_parameter_label_node(parent) != Some(node) {
                    return false;
                }
                current = parent;
            }
            _ => return false,
        }
    }
    false
}

/// The binding one Python binder token introduces, and the interval it is in
/// effect over.
///
/// Python's function locals are scope-categorical rather than positional: a
/// name assigned anywhere in a function body is a local of that function for
/// the whole body, which is why a read above the assignment is an
/// `UnboundLocalError` rather than a read of an outer name. That is exactly
/// `ScopeWide`. The one positional exception is a comprehension target, which
/// lives in the comprehension's own implicit scope; the same exception
/// `analyzer::python::bindings` records as `PythonComprehensionBinding`.
fn python_binding_activation(binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
    // A walrus target is an ordinary local of the scope selected by
    // `python_binding_scope_selection`. Decide it before the forms below: a
    // walrus inside a default value, loop header or `with` item would
    // otherwise inherit the enclosing form's parameter, loop or pattern kind.
    if python_is_walrus_target(binder) {
        return Some(BindingActivation {
            kind: BindingKind::Local,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        });
    }
    // A binder outside every form below is an ordinary assignment target --
    // the members of a module-level or block-level `a, b = ...` pattern list,
    // for example -- and Python's scope-categorical rule makes it a local of
    // its declaring scope for the whole scope. Answering `None` here made the
    // whole file's lexical environment incomplete as soon as one such binder
    // existed (scripts/test-cost/greedy.py's `s, k = heapq.heappop(heap)` at
    // module scope), which failed every code-smells gate that derived it.
    let Some(form) = nearest_ancestor(binder, |kind| {
        matches!(
            kind,
            "parameters"
                | "lambda_parameters"
                | "assignment"
                | "for_statement"
                | "for_in_clause"
                | "as_pattern"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
        )
    }) else {
        return Some(BindingActivation {
            kind: BindingKind::Local,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        });
    };
    match form.kind() {
        "parameters" | "lambda_parameters" => Some(BindingActivation {
            kind: BindingKind::Parameter,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
        "assignment" => Some(BindingActivation {
            kind: BindingKind::Local,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
        "for_in_clause" => {
            // A comprehension clause binds only inside the comprehension.
            let comprehension = nearest_ancestor(form, |kind| {
                matches!(
                    kind,
                    "list_comprehension"
                        | "set_comprehension"
                        | "dictionary_comprehension"
                        | "generator_expression"
                )
            })?;
            Some(BindingActivation {
                kind: BindingKind::LoopVariable,
                hoisting: HoistingClass::DeclaredHead,
                activation: node_range(comprehension),
            })
        }
        "for_statement" => Some(BindingActivation {
            kind: BindingKind::LoopVariable,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
        "as_pattern" => Some(BindingActivation {
            kind: BindingKind::PatternBinder,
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

/// Whether `binder` is the target name of a walrus (`named_expression`).
fn python_is_walrus_target(binder: Node<'_>) -> bool {
    binder.parent().is_some_and(|parent| {
        parent.kind() == "named_expression" && parent.child_by_field_name("name") == Some(binder)
    })
}

/// The owner of a walrus target among its enclosing scopes (PEP 572).
///
/// Comprehensions are not lexical-environment scopes here, so a walrus in a
/// comprehension already reaches the enclosing execution scope. Default
/// values, annotations and class bases are evaluated in the scope enclosing
/// the definition, so a function, lambda or class owns the target only when
/// its body contains it. An `except` clause is a Catch scope for its alias,
/// but a walrus in its body is a local of the enclosing scope. The selected
/// owner is answered only when the target is a plain local of it.
///
/// The directive names of each function and the iteration targets of each
/// comprehension are collected once per file, when a walrus first needs them.
struct PythonBindingScopeSelector<'a> {
    source: &'a str,
    /// Function node id -> the names its `global` and `nonlocal` statements
    /// declare.
    directive_names: HashMap<usize, HashSet<String>>,
    /// Comprehension node id -> the names its `for` clauses bind.
    iteration_targets: HashMap<usize, HashSet<String>>,
}

impl BindingScopeSelector for PythonBindingScopeSelector<'_> {
    fn select(
        &mut self,
        binder: Node<'_>,
        candidate: BindingScopeCandidate<'_>,
    ) -> BindingScopeSelection {
        if !python_is_walrus_target(binder) {
            return BindingScopeSelection::Use;
        }
        let owner = match candidate {
            BindingScopeCandidate::File { root } => root,
            BindingScopeCandidate::Syntax(scope) => match scope.kind() {
                "except_clause" => return BindingScopeSelection::Continue,
                "function_definition" | "lambda" | "class_definition" => {
                    let Some(body) = scope.child_by_field_name("body") else {
                        return BindingScopeSelection::Unknown;
                    };
                    if !(body.start_byte() <= binder.start_byte()
                        && binder.end_byte() <= body.end_byte())
                    {
                        return BindingScopeSelection::Continue;
                    }
                    scope
                }
                _ => return BindingScopeSelection::Unknown,
            },
        };
        if self.walrus_is_plain_local(binder, owner) {
            BindingScopeSelection::Use
        } else {
            BindingScopeSelection::Unknown
        }
    }
}

impl PythonBindingScopeSelector<'_> {
    /// Whether a walrus target executed in `owner` binds an ordinary local
    /// of it.
    ///
    /// It does not when CPython rejects it (PEP 572: in a comprehension
    /// iterable, rebinding an enclosing comprehension's iteration target, or
    /// in a comprehension executed in a class body), when it is in an
    /// annotation (rejected when annotations are postponed or deferred, and
    /// never executed in a function-local variable annotation), or when a
    /// `global` or `nonlocal` directive of the owning function redirects the
    /// write to another scope. The lexical environment does not model the
    /// redirect, so the binding is left unknown rather than published as a
    /// local.
    fn walrus_is_plain_local(&mut self, binder: Node<'_>, owner: Node<'_>) -> bool {
        // Python compares identifiers after NFKC normalization.
        let name = python_receiver_canonical_name(binder, self.source);
        let mut in_comprehension = false;
        let mut current = binder;
        while let Some(parent) = current.parent() {
            if parent == owner {
                break;
            }
            match parent.kind() {
                // Every annotation, return type and type-alias side is a
                // `type` node.
                "type" => return false,
                // Ask for the field only on the kind that uses it: a field
                // lookup scans the parent's children.
                "for_in_clause" if field_name_in_parent(parent, current) == Some("right") => {
                    return false;
                }
                kind if is_comprehension(kind) => {
                    in_comprehension = true;
                    if self.iteration_targets(parent).contains(name.as_ref()) {
                        return false;
                    }
                }
                _ => {}
            }
            current = parent;
        }
        match owner.kind() {
            "class_definition" => !in_comprehension,
            "function_definition" => !self.directive_names(owner).contains(name.as_ref()),
            _ => true,
        }
    }

    fn iteration_targets(&mut self, comprehension: Node<'_>) -> &HashSet<String> {
        let source = self.source;
        self.iteration_targets
            .entry(comprehension.id())
            .or_insert_with(|| {
                let mut names = HashSet::default();
                visit_comprehension_iteration_targets(comprehension, source, |target| {
                    names.insert(nfkc_normalize(target).into_owned());
                });
                names
            })
    }

    /// The names the `global` and `nonlocal` statements of `function` declare.
    /// The walk covers the function's own execution scope and skips nested
    /// function, class and lambda bodies, which own their own directives.
    fn directive_names(&mut self, function: Node<'_>) -> &HashSet<String> {
        let source = self.source;
        self.directive_names
            .entry(function.id())
            .or_insert_with(|| {
                let mut names = HashSet::default();
                let mut pending: Vec<Node<'_>> =
                    function.child_by_field_name("body").into_iter().collect();
                while let Some(node) = pending.pop() {
                    if matches!(node.kind(), "global_statement" | "nonlocal_statement") {
                        names.extend(
                            named_children_iter(node)
                                .filter(|name| name.kind() == "identifier")
                                .map(|name| {
                                    python_receiver_canonical_name(name, source).into_owned()
                                }),
                        );
                        continue;
                    }
                    pending.extend(python_executable_scope_children(node));
                }
                names
            })
    }
}

/// The text one plain string literal denotes, or `None` when the literal is
/// not plain: an f-string interpolation, an escape sequence this reader does
/// not decode, or an implicit concatenation. `None` is never an empty name --
/// it is "this value is computed", which makes the whole surface unreadable.
/// Whether every member of a curated surface was read from the parse tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadableSurface {
    Yes,
    No,
}

#[derive(Debug, Clone)]
struct PythonExportMember {
    name: String,
    range: Range,
}

/// Collect the members of an `__all__` value into `names`, reporting whether
/// every member was readable. Only a list or tuple display of plain string
/// literals is; anything else is a value the source computes.
fn python_collect_all_members(
    value: Node<'_>,
    source: &str,
    members: &mut Vec<PythonExportMember>,
    step: &mut dyn FnMut() -> bool,
) -> Option<ReadableSurface> {
    if !matches!(value.kind(), "list" | "tuple") {
        return Some(ReadableSurface::No);
    }
    let mut readable = ReadableSurface::Yes;
    let mut cursor = value.walk();
    for element in value.named_children(&mut cursor) {
        if !step() {
            return None;
        }
        if element.is_extra() {
            continue;
        }
        for _ in 0..element.named_child_count() {
            if !step() {
                return None;
            }
        }
        match python_plain_string_literal(element, source) {
            Some(text) => {
                members.push(PythonExportMember {
                    name: text.to_owned(),
                    range: node_range(element),
                });
            }
            None => readable = ReadableSurface::No,
        }
    }
    Some(readable)
}

fn python_module_export_bindings(
    root: Node<'_>,
    source: &str,
    step: &mut dyn FnMut() -> bool,
) -> Option<HashMap<Box<str>, SourceExportBinding>> {
    let mut bindings = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !step() {
            return None;
        }
        for binding in python_direct_scope_bindings_bounded(node, source, &mut *step)? {
            if !step() {
                return None;
            }
            let name = node_source_text(binding.declaration, source);
            if name.is_empty() {
                continue;
            }
            let kind = match binding.kind {
                PythonDirectScopeBindingKind::ClassDeclaration => SourceExportBindingKind::Class,
                PythonDirectScopeBindingKind::FunctionDeclaration => {
                    SourceExportBindingKind::Function
                }
                PythonDirectScopeBindingKind::Import => SourceExportBindingKind::Import,
                PythonDirectScopeBindingKind::Other => SourceExportBindingKind::Binding,
            };
            bindings.push(SourceExportBinding {
                name: name.to_owned(),
                kind,
                range: node_range(binding.declaration),
            });
        }
        for child in python_executable_scope_children(node) {
            if !step() {
                return None;
            }
            stack.push(child);
        }
    }
    bindings.sort_unstable_by_key(|binding| binding.range.start_byte);
    let mut by_name = HashMap::default();
    for binding in bindings {
        if !step() {
            return None;
        }
        by_name
            .entry(binding.name.clone().into())
            .or_insert(binding);
    }
    Some(by_name)
}

/// Read literal export members, refusing positive members when other uses or
/// dynamic namespace writes can change the surface.
#[cfg(test)]
fn python_source_export_facts(root: Node<'_>, source: &str) -> SourceExportFacts {
    python_source_export_facts_bounded(root, source, &mut || true)
        .expect("unbounded export collection")
        .0
}

fn python_source_export_facts_bounded(
    root: Node<'_>,
    source: &str,
    step: &mut dyn FnMut() -> bool,
) -> Option<(SourceExportFacts, bool)> {
    let hazards =
        crate::source_facts::PythonDynamicHazards::collect_bounded(root, source, &mut *step)?;
    let mut dynamic = false;
    let mut wildcard = false;
    let mut all_nodes = Vec::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if !step() {
            return None;
        }
        dynamic |= crate::source_facts::python_module_dynamic_write_candidate_bounded(
            node, source, &hazards, &mut *step,
        )?;
        wildcard |= node.kind() == "wildcard_import";
        if node.kind() == "identifier" && node_source_text(node, source) == "__all__" {
            let parent = node.parent();
            let other_attribute = parent.is_some_and(|parent| {
                parent.kind() == "attribute"
                    && parent.child_by_field_name("attribute") == Some(node)
                    && parent
                        .child_by_field_name("object")
                        .is_some_and(|object| !hazards.may_be_module(object))
            });
            let import_name = parent
                .filter(|parent| parent.kind() == "dotted_name")
                .and_then(|name| name.parent().map(|parent| (name, parent)))
                .is_some_and(|(name, parent)| {
                    parent.kind() == "aliased_import"
                        && parent.child_by_field_name("name") == Some(name)
                        && parent
                            .parent()
                            .is_some_and(|import| import.kind() == "import_from_statement")
                });
            if !other_attribute
                && !import_name
                && !crate::syntax::python_keyword_argument_label(node)
            {
                all_nodes.push(node.id());
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !step() {
                return None;
            }
            pending.push(child);
        }
    }
    let mut folded = HashSet::default();
    let names_all = |node: Option<Node<'_>>| {
        node.is_some_and(|node| {
            node.kind() == "identifier" && node_source_text(node, source) == "__all__"
        })
    };
    let mut members = Vec::new();
    let mut stated = false;
    let mut readable = ReadableSurface::Yes;
    let module_bindings = python_module_export_bindings(root, source, step)?;
    // A namespace value can escape through operations beyond the modeled
    // loads, so it keeps the definition inventory incomplete.
    let definitions_complete =
        !(dynamic || hazards.namespace_reached() || wildcard || root.has_error());
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        if !step() {
            return None;
        }
        if statement.kind() == "ERROR"
            && crate::syntax::python_contains_all_identifier_bounded(statement, source, &mut *step)?
        {
            stated = true;
            readable = ReadableSurface::No;
            continue;
        }
        if statement.kind() != "expression_statement" {
            continue;
        }
        let mut inner = statement.walk();
        for expression in statement.named_children(&mut inner) {
            if !step() {
                return None;
            }
            match expression.kind() {
                "ERROR"
                    if crate::syntax::python_contains_all_identifier_bounded(
                        expression, source, &mut *step,
                    )? =>
                {
                    stated = true;
                    readable = ReadableSurface::No;
                }
                "assignment" | "augmented_assignment" => {
                    if !names_all(expression.child_by_field_name("left")) {
                        continue;
                    }
                    folded.insert(expression.child_by_field_name("left").unwrap().id());
                    stated = true;
                    let Some(value) = expression.child_by_field_name("right") else {
                        let mut cursor = expression.walk();
                        let mut has_assignment_operator = false;
                        for child in expression.children(&mut cursor) {
                            if !step() {
                                return None;
                            }
                            has_assignment_operator |= child.kind() == "=";
                        }
                        let annotation_only = expression.kind() == "assignment"
                            && expression.child_by_field_name("type").is_some()
                            && !has_assignment_operator
                            && !expression.has_error();
                        if !annotation_only {
                            readable = ReadableSurface::No;
                        }
                        continue;
                    };
                    if expression.kind() == "assignment" {
                        members.clear();
                        readable = ReadableSurface::Yes;
                    }
                    let extends = expression.kind() == "assignment"
                        || expression
                            .child_by_field_name("operator")
                            .is_some_and(|operator| operator.kind() == "+=");
                    if !extends {
                        members.clear();
                    }
                    if !extends
                        || python_collect_all_members(value, source, &mut members, step)?
                            == ReadableSurface::No
                    {
                        readable = ReadableSurface::No;
                    }
                }
                "call" => {
                    let Some(function) = expression.child_by_field_name("function") else {
                        continue;
                    };
                    if function.kind() == "attribute"
                        && names_all(function.child_by_field_name("object"))
                    {
                        folded.insert(function.child_by_field_name("object").unwrap().id());
                        stated = true;
                        members.clear();
                        readable = ReadableSurface::No;
                    }
                }
                _ => {}
            }
        }
    }

    let mut uncertain = dynamic || hazards.namespace_reached();
    for id in all_nodes {
        if !step() {
            return None;
        }
        uncertain |= !folded.contains(&id);
    }
    if uncertain {
        stated = true;
        members.clear();
        readable = ReadableSurface::No;
    }
    let mut names = HashSet::default();
    let mut exports = Vec::new();
    if stated {
        for member in members {
            if !step() {
                return None;
            }
            if !names.insert(member.name.clone()) {
                continue;
            }
            let local_definition = match module_bindings.get(member.name.as_str()) {
                Some(binding) => SourceExportLocalDefinition::Defined {
                    binding: binding.clone(),
                },
                None if definitions_complete => SourceExportLocalDefinition::Undefined,
                None => SourceExportLocalDefinition::Unknown,
            };
            exports.push(SourceExportFact {
                range: member.range,
                exported_name: member.name,
                local_definition,
            });
        }
    }
    if !step() {
        return None;
    }
    Some((
        SourceExportFacts {
            exports,
            declared: stated,
            complete: !stated || readable == ReadableSurface::Yes,
            definitions_complete,
        },
        uncertain,
    ))
}

#[cfg(test)]
fn python_curated_export_surface(root: Node<'_>, source: &str) -> CuratedExportSurface {
    python_source_exports(root, source, &mut || true).unwrap().1
}

fn python_source_exports(
    root: Node<'_>,
    source: &str,
    step: &mut dyn FnMut() -> bool,
) -> Option<(Option<SourceExportFacts>, CuratedExportSurface)> {
    let (facts, uncertain) = python_source_export_facts_bounded(root, source, step)?;
    let surface = if uncertain {
        CuratedExportSurface::Unreadable
    } else if !facts.declared {
        CuratedExportSurface::Absent
    } else {
        let mut names = HashSet::default();
        for export in &facts.exports {
            if !step() {
                return None;
            }
            names.insert(export.exported_name.clone());
        }
        if facts.complete {
            CuratedExportSurface::Listed(names)
        } else if names.is_empty() {
            CuratedExportSurface::Unreadable
        } else {
            CuratedExportSurface::PartiallyListed(names)
        }
    };
    Some((Some(facts), surface))
}

/// Which indirection relation one Python import token participates in.
///
/// Python's grammar names no re-export, so the relation follows the explicit
/// re-export rules the typing ecosystem already enforces (PEP 484 stub
/// semantics, applied by pyright and mypy in strict mode), which makes this
/// relation agree with what a type checker calls public:
///
/// 1. A name on the module's `__all__` is a re-export of whatever binding the
///    module gives that name.
/// 2. The redundant-alias forms `from x import y as y` and `import x as x`
///    are re-exports.
/// 3. `from x import *` is one star hop that forwards the public surface of
///    `x`; the expansion is the import machinery's work, not this producer's,
///    so the hop is recorded on the module reference and nothing is
///    enumerated here.
/// 4. Every other import is an ordinary import, including a plain
///    `from .impl import helper` in a package `__init__.py` that states no
///    `__all__`. The facade convention alone does not make a name public, and
///    a consumer that wants every name a facade imports already has the
///    import relation.
///
/// `None` is the answer for a name whose membership only an unreadable
/// `__all__` could settle; the file's relations then report incomplete rather
/// than guessing either way.
fn python_indirection_relation(
    token: Node<'_>,
    source: &str,
    surface: &CuratedExportSurface,
) -> Option<RouteHopKind> {
    let statement = nearest_ancestor(token, |kind| {
        matches!(
            kind,
            "import_statement" | "import_from_statement" | "future_import_statement"
        )
    })?;
    // The statement's own child that holds this token: a `module_name` field,
    // or one `name` field of the import list.
    let mut clause = token;
    while let Some(parent) = clause.parent() {
        if parent.id() == statement.id() {
            break;
        }
        clause = parent;
    }

    if field_name_in_parent(statement, clause) == Some("module_name") {
        // `from x import a` binds `a`, not `x`, so the module reference
        // forwards nothing -- unless the import is the star form, whose one
        // hop forwards the whole surface of `x`.
        let mut cursor = statement.walk();
        let star = statement
            .children(&mut cursor)
            .any(|child| child.kind() == "wildcard_import");
        return Some(if star {
            RouteHopKind::ReExport
        } else {
            RouteHopKind::Import
        });
    }

    let bound = match clause.kind() {
        "aliased_import" => {
            let name = clause.child_by_field_name("name")?;
            let alias = clause.child_by_field_name("alias")?;
            if node_source_text(name, source) == node_source_text(alias, source) {
                return Some(RouteHopKind::ReExport);
            }
            alias
        }
        // `import a.b.c` binds the top package `a`; `from m import a` binds
        // the single-segment name the import list spells.
        "dotted_name" if statement.kind() == "import_statement" => clause.named_child(0)?,
        "dotted_name" => clause,
        _ => return None,
    };
    match surface.lists(node_source_text(bound, source)) {
        Some(true) => Some(RouteHopKind::ReExport),
        Some(false) => Some(RouteHopKind::Import),
        None => None,
    }
}

/// Grammar steps for the shared call-callee spine. A value expression has no step.
pub fn callee_spine_step(kind: &str) -> Option<CalleeSpineStep> {
    use CalleeSpineStep::{Field, Name};
    match kind {
        "parenthesized_expression" => Some(CalleeSpineStep::Operand(
            python_parenthesized_expression_child,
        )),
        "identifier" => Some(Name),
        "attribute" => Some(Field("attribute")),
        _ => None,
    }
}

const PYTHON_KIND_ROLE_CAPABILITIES: KindRoleCapabilityTable = KindRoleCapabilityTable::new(&[
    (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Receiver, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Arg, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Kwarg, KindRoleSupport::Total),
    (NormalizedKind::Decorator, Role::Arg, KindRoleSupport::Total),
    (
        NormalizedKind::Decorator,
        Role::Kwarg,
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
        NormalizedKind::BinaryExpression,
        Role::Left,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::BinaryExpression,
        Role::Right,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::BinaryExpression,
        Role::Operator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Comparison,
        Role::Left,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Comparison,
        Role::Right,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Comparison,
        Role::Operator,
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
        NormalizedKind::Class,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Lambda,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Module,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Parameter,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Import,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (NormalizedKind::Import, Role::Module, KindRoleSupport::Total),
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
        NormalizedKind::CollectionLiteral,
        Role::Element,
        KindRoleSupport::CheckedPerFact,
    ),
    (
        NormalizedKind::TupleLiteral,
        Role::Element,
        KindRoleSupport::CheckedPerFact,
    ),
    (
        NormalizedKind::ListLiteral,
        Role::Element,
        KindRoleSupport::CheckedPerFact,
    ),
    (NormalizedKind::Return, Role::Value, KindRoleSupport::Total),
    (NormalizedKind::Throw, Role::Value, KindRoleSupport::Total),
    (
        NormalizedKind::Assertion,
        Role::Test,
        KindRoleSupport::Total,
    ),
    (NormalizedKind::If, Role::Test, KindRoleSupport::Total),
    (
        NormalizedKind::ForLoop,
        Role::Iterable,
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
    // A `concatenated_string` records every `string` child, a `string` every
    // replacement field expression, and any other string literal has no parts.
    (
        NormalizedKind::StringLiteral,
        Role::Part,
        KindRoleSupport::Total,
    ),
]);

impl StructuralSpec for PythonStructuralSpec {
    fn kind_role_capabilities(&self) -> Option<&'static KindRoleCapabilityTable> {
        Some(&PYTHON_KIND_ROLE_CAPABILITIES)
    }

    fn certified_role_kinds(&self, role: Role) -> &'static [NormalizedKind] {
        if role == Role::Element {
            &[
                NormalizedKind::ListLiteral,
                NormalizedKind::TupleLiteral,
                NormalizedKind::CollectionLiteral,
            ]
        } else {
            &[]
        }
    }

    fn decorator_callee_is_implicit_application(&self) -> bool {
        true
    }

    fn boolean_literal_is_reserved(&self) -> bool {
        true
    }

    fn null_literal_is_reserved(&self) -> bool {
        true
    }

    fn language(&self) -> Language {
        Language::Python
    }

    fn loop_child_frequency(&self, loop_node: Node<'_>, child: Node<'_>) -> LoopChildFrequency {
        use LoopChildFrequency::{OncePerEntry, PerIteration, Unknown};
        let is_field = |field| loop_node.child_by_field_name(field) == Some(child);
        match loop_node.kind() {
            "for_statement" if is_field("right") || is_field("alternative") => OncePerEntry,
            "for_statement" if is_field("left") || is_field("body") => PerIteration,
            "while_statement" if is_field("alternative") => OncePerEntry,
            "while_statement" if is_field("condition") || is_field("body") => PerIteration,
            _ => Unknown,
        }
    }

    fn supports_boolean_literal_value(&self) -> bool {
        true
    }

    fn supports_string_literal_parenthesized(&self) -> bool {
        true
    }

    fn supports_string_literal_value(&self) -> bool {
        true
    }

    fn string_literal_has_no_str_value(&self, spelling: &str) -> bool {
        // A bytes literal (`b"..."`, `rb"..."`) is not a `str`; an f-string is
        // a `str` with a run-time value and stays undecided.
        let mut prefix = spelling
            .bytes()
            .take_while(u8::is_ascii_alphabetic)
            .map(|byte| byte.to_ascii_lowercase());
        matches!(
            (prefix.next(), prefix.next(), prefix.next()),
            (Some(b'b'), None, None)
                | (Some(b'b'), Some(b'r'), None)
                | (Some(b'r'), Some(b'b'), None)
        )
    }

    fn string_literal_value(&self, node: Node<'_>, source: &str) -> Option<String> {
        python_string_key_value(node, source)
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
        use brokk_bifrost_core::analyzer::structural::admission::{
            AdmissionFrame, reserve_array, vec_bytes,
        };
        let Some(admission) = admission else {
            return Ok(python_string_key_value(node, source));
        };
        let mut frame = AdmissionFrame::new(admission);
        // Each concatenation owns one output buffer. Each ordinary string
        // owns its source-content buffer and its decoded result concurrently.
        // Every such capacity is at most its selected node's byte length.
        brokk_bifrost_core::analyzer::tree_walk::try_walk_named_children_preorder(node, |child| {
            let bytes = child.end_byte() - child.start_byte();
            match child.kind() {
                "concatenated_string" => reserve_array::<u8>(bytes, &mut frame)?,
                "string" => {
                    reserve_array::<u8>(bytes, &mut frame)?;
                    reserve_array::<u8>(bytes, &mut frame)?;
                }
                _ => {}
            }
            Ok(())
        })?;
        let value = python_string_key_value(node, source);
        if let Some(value) = &value {
            frame.transfer(vec_bytes::<u8>(value.capacity())?);
        }
        Ok(value)
    }

    fn supports_assignment_shape(&self) -> bool {
        true
    }

    fn assignment_shape(&self, node: Node<'_>) -> Option<AssignmentShape> {
        python_assignment_shape(node)
    }

    fn supports_integer_literal_value(&self) -> bool {
        true
    }

    fn integer_literal_value(&self, node: Node<'_>, source: &str) -> Option<IntegerLiteralValue> {
        python_integer_literal_value(node, source)
    }

    fn supports_duplicate_dictionary_keys(&self) -> bool {
        true
    }

    fn duplicate_dictionary_key(&self, node: Node<'_>, source: &str) -> Option<bool> {
        python_duplicate_dictionary_key(node, source)
    }

    fn try_duplicate_dictionary_key(
        &self,
        node: Node<'_>,
        source: &str,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<Option<bool>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        python_duplicate_dictionary_key_with_admission(node, source, admission)
    }

    fn string_literal_parenthesized(&self, node: Node<'_>) -> Option<bool> {
        if !matches!(node.kind(), "string" | "concatenated_string") {
            return None;
        }
        let mut current = node;
        let mut parenthesized = false;
        while let Some(parent) = current.parent() {
            if parent.kind() != "parenthesized_expression" {
                break;
            }
            assert_eq!(python_parenthesized_expression_child(parent), Some(current));
            current = parent;
            parenthesized = true;
        }
        Some(parenthesized)
    }

    fn reference_edge_support(&self) -> &ReferenceEdgeSupport {
        &DEEP_REFERENCE_EDGE_SUPPORT
    }

    fn identity_route_support(&self) -> &IdentityRouteSupport {
        // `import x as y` is an alias, and `python_indirection_relation`
        // states which imports re-export (issue #1649).
        static SUPPORT: IdentityRouteSupport = DEEP_IDENTITY_AXES
            .supported_relation(RouteHopKind::Alias)
            .supported_relation(RouteHopKind::Import)
            .supported_relation(RouteHopKind::Export)
            .supported_relation(RouteHopKind::ReExport)
            .supported_relation(RouteHopKind::NestedOwner);
        &SUPPORT
    }

    /// Python's one qualified-path chain is `dotted_name`, which is flat
    /// rather than left-nested: its named children are the segments in order.
    fn qualified_path_root<'tree>(&self, token: Node<'tree>) -> Option<Node<'tree>> {
        if token.kind() != "identifier" {
            return None;
        }
        token
            .parent()
            .filter(|parent| parent.kind() == "dotted_name")
    }

    fn path_segment_tokens<'tree>(&self, root: Node<'tree>) -> Vec<Node<'tree>> {
        if root.kind() != "dotted_name" {
            return Vec::new();
        }
        let mut cursor = root.walk();
        root.named_children(&mut cursor)
            .filter(|child| child.kind() == "identifier")
            .collect()
    }

    fn indirection_relation(
        &self,
        token: Node<'_>,
        source: &str,
        surface: &CuratedExportSurface,
    ) -> Option<RouteHopKind> {
        python_indirection_relation(token, source, surface)
    }

    fn scope_formation(&self, kind: NormalizedKind) -> ScopeFormation {
        match kind {
            // The normalized module fact is the file root, not a nested scope.
            // Top-level imports and assignments belong to the synthetic file scope.
            NormalizedKind::Module => ScopeFormation::NotAScope,
            // Python blocks do not introduce local-variable scopes. Names
            // assigned in an if/loop/try body remain function or module locals.
            NormalizedKind::Block | NormalizedKind::ForLoop | NormalizedKind::WhileLoop => {
                ScopeFormation::NotAScope
            }
            _ => default_scope_formation(kind),
        }
    }

    fn extra_emitted_kinds(&self) -> &'static [NormalizedKind] {
        // Refinement and embedded regex facts beyond the grammar kind table.
        &[
            NormalizedKind::ComparisonChain,
            NormalizedKind::Method,
            NormalizedKind::Parameter,
            NormalizedKind::RegexAlternation,
            NormalizedKind::RegexAnchor,
            NormalizedKind::RegexCharacterClass,
            NormalizedKind::RegexCharacterRange,
            NormalizedKind::RegexEscape,
            NormalizedKind::RegexGroup,
            NormalizedKind::RegexIncomplete,
            NormalizedKind::RegexLiteral,
            NormalizedKind::RegexPattern,
            NormalizedKind::RegexQuantifier,
            NormalizedKind::RegexRiskBackspaceEscape,
            NormalizedKind::RegexRiskBadTag,
            NormalizedKind::RegexRiskDuplicateClassCharacter,
            NormalizedKind::RegexRiskExponential,
            NormalizedKind::RegexRiskHostname,
            NormalizedKind::RegexRiskIncompleteSpecialGroup,
            NormalizedKind::RegexRiskPolynomial,
            NormalizedKind::RegexRiskRange,
            NormalizedKind::RegexRiskUnmatchableCaret,
            NormalizedKind::RegexRiskUnmatchableDollar,
            NormalizedKind::RegexSequence,
            NormalizedKind::RegexWildcard,
        ]
    }

    fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
        PYTHON_KIND_TABLE
    }

    fn refine_kind(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        _enclosing: Option<NormalizedKind>,
        _source: &str,
        _context: &CallSiteContext,
    ) -> NormalizedKind {
        match kind {
            NormalizedKind::Identifier if python_identifier_is_parameter(node) => {
                NormalizedKind::Parameter
            }
            NormalizedKind::Function if crate::syntax::python_method_owner(node).is_some() => {
                NormalizedKind::Method
            }
            NormalizedKind::Comparison if python_comparison_shape(node).operator_count > 1 => {
                NormalizedKind::ComparisonChain
            }
            _ => kind,
        }
    }

    fn should_extract(&self, node: Node<'_>, kind: NormalizedKind) -> bool {
        if kind == NormalizedKind::Module && node.byte_range().is_empty() {
            return false;
        }
        match node.kind() {
            "parenthesized_expression" | "unary_operator" => {
                kind == NormalizedKind::Literal && python_comparison_constant(node)
            }
            _ => kind != NormalizedKind::Assignment || node.child_by_field_name("right").is_some(),
        }
    }

    fn supported_kind_operator_values(&self) -> &'static [(NormalizedKind, &'static str)] {
        &[(NormalizedKind::Assignment, "=")]
    }

    fn supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        // Augmented and walrus assignments are not normalized, and comparison
        // chains have no operator-role extractor.
        &[
            (NormalizedKind::BinaryExpression, Role::Operator),
            (NormalizedKind::Comparison, Role::Operator),
        ]
    }

    fn supports_kind(&self, kind: NormalizedKind) -> bool {
        brokk_bifrost_core::analyzer::structural::spec::supports_kind_from_table(
            kind,
            &[
                NormalizedKind::Method,
                // Module facts select the parser's file root for Python policies.
                NormalizedKind::Module,
                NormalizedKind::Parameter,
                NormalizedKind::SyntaxError,
                NormalizedKind::ComparisonChain,
                NormalizedKind::RegexPattern,
                NormalizedKind::RegexSequence,
                NormalizedKind::RegexGroup,
                NormalizedKind::RegexAlternation,
                NormalizedKind::RegexCharacterClass,
                NormalizedKind::RegexCharacterRange,
                NormalizedKind::RegexQuantifier,
                NormalizedKind::RegexAnchor,
                NormalizedKind::RegexEscape,
                NormalizedKind::RegexLiteral,
                NormalizedKind::RegexWildcard,
                NormalizedKind::RegexRiskHostname,
                NormalizedKind::RegexRiskRange,
                NormalizedKind::RegexRiskBadTag,
                NormalizedKind::RegexRiskExponential,
                NormalizedKind::RegexIncomplete,
                NormalizedKind::RegexRiskBackspaceEscape,
                NormalizedKind::RegexRiskDuplicateClassCharacter,
                NormalizedKind::RegexRiskUnmatchableCaret,
                NormalizedKind::RegexRiskUnmatchableDollar,
                NormalizedKind::RegexRiskIncompleteSpecialGroup,
                NormalizedKind::RegexRiskPolynomial,
            ],
            self.kind_table(),
        )
    }

    fn occurrence_role_support(&self) -> &OccurrenceRoleSupport {
        &PYTHON_OCCURRENCE_ROLE_SUPPORT
    }

    fn lexical_environment_support(&self) -> &LexicalEnvironmentSupport {
        &DEEP_LEXICAL_ENVIRONMENT_SUPPORT
    }

    fn materialization_support(&self) -> &DeclarationMaterializationSupport {
        &PYTHON_MATERIALIZATION_SUPPORT
    }

    fn source_exports(
        &self,
        root: Node<'_>,
        source: &str,
        step: &mut dyn FnMut() -> bool,
    ) -> Option<(Option<SourceExportFacts>, CuratedExportSurface)> {
        python_source_exports(root, source, step)
    }

    fn binding_scope_selector<'a>(&'a self, source: &'a str) -> Box<dyn BindingScopeSelector + 'a> {
        Box::new(PythonBindingScopeSelector {
            source,
            directive_names: HashMap::default(),
            iteration_targets: HashMap::default(),
        })
    }

    fn binding_activation(&self, binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
        python_binding_activation(binder, scope)
    }

    /// Python only classifies a scope segment inside a `dotted_name`, and every
    /// non-tail segment of a dotted name is a module.
    fn occurrence_namespace(
        &self,
        role: OccurrenceRole,
        declares: Option<NormalizedKind>,
    ) -> Option<Namespace> {
        module_path_occurrence_namespace(role, declares)
    }

    fn embedded_leaf_facts(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        source: &str,
        cancellation: Option<&CancellationToken>,
        sink: &mut brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafSink<'_>,
    ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        if kind == NormalizedKind::Module {
            return crate::regex::module_assigned_facts_admitted(node, source, sink);
        }
        if kind == NormalizedKind::Call {
            return crate::regex::embedded_facts_admitted(node, source, sink);
        }
        if kind != NormalizedKind::StringLiteral {
            return Ok(());
        }

        crate::regex::embedded_facts_admitted(node, source, sink)?;
        if node.kind() != "string" {
            return Ok(());
        }

        python_deferred_annotation_facts(node, source, cancellation, sink)
    }

    fn comparison_operator_spans(
        &self,
        node: Node<'_>,
        step: &mut dyn FnMut() -> bool,
    ) -> Option<Vec<ComparisonOperator>> {
        if !step() || node.kind() != "comparison_operator" || node.has_error() || node.is_missing()
        {
            return None;
        }
        let mut operators = Vec::new();
        let mut operands = 0usize;
        let complete = visit_python_comparison_children(node, |child, is_operator| {
            if !step() || child.is_missing() || child.has_error() {
                return false;
            }
            if is_operator {
                if child.start_byte() >= child.end_byte() {
                    return false;
                }
                operators.push(ComparisonOperator {
                    span: Span {
                        start_byte: child.start_byte(),
                        end_byte: child.end_byte(),
                    },
                    canonical_name: canonical_comparison_operator(child.kind()),
                });
            } else if child.is_named() && !child.is_extra() {
                operands += 1;
            }
            true
        });
        (complete
            && !operators.is_empty()
            && operands == operators.len().saturating_add(1)
            && step())
        .then_some(operators)
    }

    fn extract(&self, node: Node<'_>, kind: NormalizedKind, sink: &mut RoleSink<'_>) {
        if let Some(role) = python_occurrence_role(node) {
            sink.occurrence_role(node, role);
        }
        match kind {
            NormalizedKind::Call => {
                if let Some(function) = node.child_by_field_name("function") {
                    // A call's own name is its callee's, so
                    // { "kind": "call", "name": "eval" } reads naturally.
                    attach_terminal_callee(
                        sink,
                        function,
                        terminal_callee_leaf(function, callee_spine_step),
                    );
                    let function = python_unwrap_parenthesized(function);
                    if function.kind() == "attribute"
                        && let Some(object) = function.child_by_field_name("object")
                    {
                        attach_role_with_derived_name(
                            sink,
                            Role::Receiver,
                            object,
                            structural_expression_name_node,
                        );
                    }
                }
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    attach_python_argument_roles(sink, arguments);
                }
            }
            NormalizedKind::FieldAccess => {
                if let Some(attribute) = node.child_by_field_name("attribute") {
                    sink.set_name(attribute);
                    sink.role_named(Role::Field, attribute, attribute);
                }
                if let Some(object) = node.child_by_field_name("object") {
                    attach_role_with_derived_name(
                        sink,
                        Role::Object,
                        object,
                        structural_expression_name_node,
                    );
                }
            }
            NormalizedKind::Function | NormalizedKind::Method | NormalizedKind::Class => {
                if let Some(name) = node.child_by_field_name("name") {
                    sink.set_name(name);
                }
                attach_decorators(sink, node);
            }
            NormalizedKind::Assignment => {
                attach_operator_role(sink, node, &["="], Some);
                if let Some(left) = node.child_by_field_name("left") {
                    attach_role_with_derived_name(
                        sink,
                        Role::Left,
                        left,
                        python_assignment_name_node,
                    );
                    add_python_assignment_names(sink, left);
                }
                if let Some(right) = node.child_by_field_name("right") {
                    attach_role_with_derived_name(
                        sink,
                        Role::Right,
                        right,
                        structural_expression_name_node,
                    );
                }
            }
            NormalizedKind::BinaryExpression => {
                if let Some(left) = node.child_by_field_name("left") {
                    attach_role_with_derived_name(
                        sink,
                        Role::Left,
                        left,
                        structural_expression_name_node,
                    );
                }
                if let Some(right) = node.child_by_field_name("right") {
                    attach_role_with_derived_name(
                        sink,
                        Role::Right,
                        right,
                        structural_expression_name_node,
                    );
                }
                if let Some(operator) = node.child_by_field_name("operator") {
                    sink.role_named(Role::Operator, operator, operator);
                }
            }
            NormalizedKind::Comparison => {
                let shape = python_comparison_shape(node);
                if shape.operator_count == 1 && shape.operand_count == 2 {
                    if let Some(left) = shape.left {
                        attach_role_with_derived_name(
                            sink,
                            Role::Left,
                            left,
                            structural_expression_name_node,
                        );
                    }
                    if let Some(right) = shape.right {
                        attach_role_with_derived_name(
                            sink,
                            Role::Right,
                            right,
                            structural_expression_name_node,
                        );
                    }
                    if let Some(operator) = shape.operator {
                        let canonical = canonical_comparison_operator(operator.kind());
                        if let Some(canonical) = canonical {
                            sink.canonical_operator_node(operator, canonical);
                        } else {
                            sink.role_named(Role::Operator, operator, operator);
                        }
                    }
                }
            }
            NormalizedKind::Assertion => {
                if let Some(test) = python_first_named_operand(node) {
                    sink.role(Role::Test, test);
                }
            }
            NormalizedKind::If => {
                // The grammar names the `if` statement condition, but its
                // conditional expression has no fields: its three named
                // operands are value, condition, and alternative. Grammar
                // extras (`comment`, `line_continuation`) can be interleaved
                // between them, so select among the operands (#4797).
                let test = if node.kind() == "conditional_expression" {
                    let [consequence, test, alternative] =
                        python_conditional_expression_operands(node)
                            .expect("conditional expression operands");
                    sink.role(Role::Consequence, consequence);
                    sink.role(Role::Alternative, alternative);
                    Some(test)
                } else {
                    node.child_by_field_name("condition")
                };
                if let Some(test) = test {
                    sink.role(Role::Test, test);
                }
            }
            NormalizedKind::Return => {
                if let Some(value) = python_first_named_operand(node) {
                    sink.role(Role::Value, value);
                }
            }
            NormalizedKind::Throw => {
                if let Some(value) = python_first_named_operand(node) {
                    sink.role(Role::Value, value);
                }
            }
            NormalizedKind::Import => match node.kind() {
                "import_from_statement" => {
                    if let Some(module) = node.child_by_field_name("module_name") {
                        sink.role_named(Role::Module, module, module);
                    }
                }
                _ => {
                    for index in 0..node.named_child_count() {
                        if !sink.should_continue() {
                            break;
                        }
                        let Some(child) = node.named_child(index) else {
                            continue;
                        };
                        match child.kind() {
                            "dotted_name" => sink.role_named(Role::Module, child, child),
                            "aliased_import" => {
                                if let Some(name) = child.child_by_field_name("name") {
                                    sink.role_named(Role::Module, name, name);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            },
            NormalizedKind::Identifier | NormalizedKind::Parameter => sink.set_name(node),
            NormalizedKind::Decorator => {
                if let Some(expression) =
                    python_first_named_operand(node).map(python_unwrap_parenthesized)
                {
                    if let Some(name) = structural_expression_name_node(expression) {
                        sink.set_name(name);
                        if python_is_identifier(expression) || expression.kind() == "attribute" {
                            sink.role_named(Role::Callee, expression, name);
                        }
                    }
                    if expression.kind() == "call"
                        && let Some(arguments) = expression.child_by_field_name("arguments")
                    {
                        attach_python_argument_roles(sink, arguments);
                    }
                }
            }
            NormalizedKind::ForLoop => {
                if let Some(right) = node.child_by_field_name("right") {
                    attach_role_with_derived_name(
                        sink,
                        Role::Iterable,
                        right,
                        structural_expression_name_node,
                    );
                }
            }
            NormalizedKind::CollectionLiteral
            | NormalizedKind::TupleLiteral
            | NormalizedKind::ListLiteral => {
                sink.collection_elements(
                    node,
                    CollectionCoverage::After(RoleCoverage::Complete),
                    |child| child.is_extra(),
                    |child, _| {
                        let element = python_unwrap_parenthesized(child);
                        let plain = matches!(
                            element.kind(),
                            "comparison_operator"
                                | "not_operator"
                                | "boolean_operator"
                                | "lambda"
                                | "conditional_expression"
                                | "named_expression"
                                | "as_pattern"
                                | "await"
                                | "yield"
                                | "binary_operator"
                                | "identifier"
                                | "keyword_identifier"
                                | "string"
                                | "concatenated_string"
                                | "integer"
                                | "float"
                                | "true"
                                | "false"
                                | "none"
                                | "unary_operator"
                                | "attribute"
                                | "subscript"
                                | "call"
                                | "list"
                                | "list_comprehension"
                                | "dictionary"
                                | "dictionary_comprehension"
                                | "set"
                                | "set_comprehension"
                                | "tuple"
                                | "parenthesized_expression"
                                | "generator_expression"
                                | "ellipsis"
                        ) || (node.kind() == "dictionary" && element.kind() == "pair");
                        if plain {
                            CollectionElement::Include(element)
                        } else {
                            CollectionElement::IncludeWithGap(
                                element,
                                RoleCoverageGap::UnrepresentedChild,
                            )
                        }
                    },
                    structural_expression_name_node,
                );
            }
            NormalizedKind::ObjectProperty => {
                if let Some(key) = node.child_by_field_name("key") {
                    sink.role(Role::Key, key);
                }
                if let Some(value) = node.child_by_field_name("value") {
                    sink.role(Role::Value, value);
                }
            }
            NormalizedKind::StringLiteral if node.kind() == "concatenated_string" => {
                for index in 0..node.named_child_count() {
                    let Some(part) = node.named_child(index) else {
                        continue;
                    };
                    if part.kind() == "string" {
                        sink.role(Role::Part, part);
                    }
                }
            }
            NormalizedKind::StringLiteral => {
                // The format spec of a replacement field can hold further
                // replacement fields: `f"{value:{width}}"`.
                let mut cursor = node.walk();
                let mut depth = usize::from(cursor.goto_first_child());
                while depth > 0 && sink.should_continue() {
                    let child = cursor.node();
                    if matches!(
                        child.kind(),
                        "interpolation" | "format_specifier" | "format_expression"
                    ) {
                        if let Some(expression) = child.child_by_field_name("expression") {
                            sink.role(Role::Part, expression);
                        }
                        if cursor.goto_first_child() {
                            depth += 1;
                            continue;
                        }
                    }
                    while depth > 0 && !cursor.goto_next_sibling() {
                        cursor.goto_parent();
                        depth -= 1;
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#18508: metadata strings in Python annotations produced deferred type operands")]
    fn quoted_annotation_type_operands() {
        use brokk_bifrost_core::analyzer::structural::spec::EmbeddedLeafSink;
        use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, walk_tree_preorder};

        for (annotation, expected) in [
            (r#"Annotated[int, "Meta"]"#, &[][..]),
            (r#"Annotated["User", "Meta"]"#, &["User"]),
            (r#"Literal["Meta"]"#, &[]),
            (r#"Outer["User"].Inner"#, &["User"]),
            (r#"Outer["User"].Mid.Inner"#, &["User"]),
            // Without parentheses tree-sitter recovers the second index as a separate list.
            (r#"(Outer["User"]["Inner"])"#, &["User", "Inner"]),
            (r#"Annotated[int, Outer["Meta"].Inner]"#, &[]),
            (r#""Meta".__class__"#, &[]),
            (r#""Meta"[0]"#, &[]),
            (r#"("Meta").__class__"#, &[]),
            (r#"("Meta")[0]"#, &[]),
            (r#"tuple[*tuple["User"]]"#, &["User"]),
            (r#"tuple[*Annotated["User", "Meta"]]"#, &["User"]),
            (r#"Annotated["User", "Meta"] | None"#, &["User"]),
            (r#""User" if flag else "Meta""#, &[]),
            (r#"Callable[[*"User"], "Ret"]"#, &["User", "Ret"]),
            (r#"(typing).Annotated[int, "Meta"]"#, &[]),
            (r#"Annotated[(int, "Meta")]"#, &[]),
            (r#"Annotated[(int, "User"), "Meta"]"#, &["User"]),
            (r#"typing_extensions.Annotated[int, "Meta"]"#, &[]),
            (r#"typing_extensions.Literal["Meta"]"#, &[]),
            (r#"other.Annotated[int, "User"]"#, &["User"]),
            (r#"other.Literal["User"]"#, &["User"]),
            (r#"Annotated[int, Field(description="User")]"#, &[]),
        ] {
            let source = format!("x: {annotation}\n");
            let tree = parse_python(&source);
            let root = tree.root_node();
            assert!(!root.has_error(), "{annotation}: {}", root.to_sexp());
            let mut sink = EmbeddedLeafSink::new(None);
            walk_tree_preorder(root, true, |node| {
                if node.kind() == "string" {
                    PYTHON_STRUCTURAL_SPEC
                        .embedded_leaf_facts(
                            node,
                            NormalizedKind::StringLiteral,
                            &source,
                            None,
                            &mut sink,
                        )
                        .unwrap();
                }
                WalkControl::Continue
            });
            let facts = sink.finish();
            let operands = facts
                .iter()
                .filter(|fact| fact.occurrence_role == Some(OccurrenceRole::TypeOperand))
                .map(|fact| &source[fact.range.start_byte..fact.range.end_byte])
                .collect::<Vec<_>>();
            assert_eq!(operands, expected, "{annotation}: {}", root.to_sexp());
        }
    }

    #[test]
    fn collection_grammar_and_coverage() {
        use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
        use brokk_bifrost_core::analyzer::structural::spec::RoleSinkStop;
        use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;
        for (source, owner_kind, child_kinds, incomplete) in [
            ("x = []", "list", vec![], false),
            ("x = ()", "tuple", vec![], false),
            ("x = {}", "dictionary", vec![], false),
            ("x = (a,)", "tuple", vec!["identifier"], false),
            (
                "x = [a, 'b', 2, f(), a.b, [1],]",
                "list",
                vec![
                    "identifier",
                    "string",
                    "integer",
                    "call",
                    "attribute",
                    "list",
                ],
                false,
            ),
            (
                "x = {(a), b}",
                "set",
                vec!["parenthesized_expression", "identifier"],
                false,
            ),
            ("x = {'a': 1,}", "dictionary", vec!["pair"], false),
            ("x = [*a]", "list", vec!["list_splat"], true),
            ("x = {**a}", "dictionary", vec!["dictionary_splat"], true),
            (
                "x = [-1, 0, 1]",
                "list",
                vec!["unary_operator", "integer", "integer"],
                false,
            ),
            ("x = [-a]", "list", vec!["unary_operator"], false),
            (
                "def g():\n    x = [(yield 1)]\n",
                "list",
                vec!["parenthesized_expression"],
                false,
            ),
            (
                "x = [(a := 1), a[0]]",
                "list",
                vec!["parenthesized_expression", "subscript"],
                false,
            ),
            ("x = [1, , 2]", "list", vec!["integer", "integer"], true),
        ] {
            let tree = parse_python(source);
            let owner = node_of_kind(tree.root_node(), owner_kind)
                .unwrap_or_else(|| panic!("{source}: {}", tree.root_node().to_sexp()));
            let mut cursor = owner.walk();
            let children: Vec<_> = owner
                .named_children(&mut cursor)
                .filter(|n| !n.is_extra())
                .collect();
            assert_eq!(
                children.iter().map(|n| n.kind()).collect::<Vec<_>>(),
                child_kinds,
                "{source}"
            );
            if let Some(pair) = children.iter().find(|n| n.kind() == "pair") {
                assert_eq!(pair.child_by_field_name("key").unwrap().kind(), "string");
                assert_eq!(pair.child_by_field_name("value").unwrap().kind(), "integer");
            }
            let parents = ParentIndex::new(tree.root_node());
            let mut facts = PrimarySourceFactCollector::new(source);
            let mut sink = RoleSink::new(source, &mut facts, usize::MAX, None, &parents);
            let kind = match owner_kind {
                "list" => NormalizedKind::ListLiteral,
                "tuple" => NormalizedKind::TupleLiteral,
                _ => NormalizedKind::CollectionLiteral,
            };
            PYTHON_STRUCTURAL_SPEC.extract(owner, kind, &mut sink);
            let (_, _, roles, _, coverage, stop) = sink.into_parts();
            assert_eq!(stop, None, "{source}");
            assert_eq!(roles.len(), children.len(), "{source}");
            assert_eq!(coverage.len(), 1, "{source}");
            assert_eq!(
                matches!(coverage[0].1, RoleCoverage::Incomplete(_)),
                incomplete,
                "{source}"
            );
        }
        let source = "x = [a # trailing comment\n]";
        let tree = parse_python(source);
        let owner = node_of_kind(tree.root_node(), "list").unwrap();
        let parents = ParentIndex::new(tree.root_node());
        let mut facts = PrimarySourceFactCollector::new(source);
        let mut sink = RoleSink::new(source, &mut facts, 1, None, &parents);
        PYTHON_STRUCTURAL_SPEC.extract(owner, NormalizedKind::ListLiteral, &mut sink);
        let (_, _, roles, _, coverage, stop) = sink.into_parts();
        assert_eq!(stop, None);
        assert_eq!(roles.len(), 1);
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].1, RoleCoverage::Complete);
        let source = "x = [a, b]";
        let tree = parse_python(source);
        let owner = node_of_kind(tree.root_node(), "list").unwrap();
        let parents = ParentIndex::new(tree.root_node());
        let mut facts = PrimarySourceFactCollector::new(source);
        let mut sink = RoleSink::new(source, &mut facts, 1, None, &parents);
        PYTHON_STRUCTURAL_SPEC.extract(owner, NormalizedKind::ListLiteral, &mut sink);
        let (_, _, _, _, coverage, stop) = sink.into_parts();
        assert_eq!(stop, Some(RoleSinkStop::Exceeded));
        assert!(coverage.is_empty());
        for source in [
            "x = [a for a in b]",
            "x = {a for a in b}",
            "x = {a:b for a in b}",
            "x = (a for a in b)",
            "x = a, b",
            "x = (a)",
        ] {
            let tree = parse_python(source);
            let root = tree.root_node();
            assert!(!root.has_error(), "{source}: {}", root.to_sexp());
            for owner in ["list", "tuple", "set", "dictionary"] {
                assert!(
                    node_of_kind(root, owner).is_none(),
                    "{source}: {}",
                    root.to_sexp()
                );
            }
        }
    }

    fn node_of_kind<'tree>(root: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == kind {
                return Some(node);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        None
    }

    fn string_literal_parenthesization(root: Node<'_>) -> (usize, usize) {
        let mut pending = vec![root];
        let mut string_count = 0;
        let mut parenthesized_count = 0;
        while let Some(node) = pending.pop() {
            if matches!(node.kind(), "string" | "concatenated_string") {
                string_count += 1;
                if PYTHON_STRUCTURAL_SPEC
                    .string_literal_parenthesized(node)
                    .expect("Python string-literal parenthesization is supported")
                {
                    parenthesized_count += 1;
                }
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        (string_count, parenthesized_count)
    }

    fn parse_python(source: &str) -> tree_sitter::Tree {
        crate::declarations::parse_python_tree(source).expect("Python source tree")
    }

    #[test]
    // Review case for #16963: A backslash escape named a different cell than its decoded spelling.
    fn exact_dictionary_string_key_rejects_escapes_and_unifies_quote_forms() {
        for (source, expected) in [
            ("d['ab']", Some("ab")),
            ("d[\"ab\"]", Some("ab")),
            ("d['''ab''']", Some("ab")),
            ("d['a\\x62']", None),
        ] {
            let tree = parse_python(source);
            let string = node_of_kind(tree.root_node(), "string").expect("string literal");
            assert_eq!(
                python_exact_dictionary_string_key(string, source),
                expected,
                "{source:?}"
            );
        }
    }

    #[test]
    // Review case for #16963: A lone CR inside a string key was not a rejected key.
    fn exact_dictionary_string_key_rejects_physical_cr_and_lf() {
        for (source, expected) in [
            ("d['''a\rb''']", None),
            ("d['''a\nb''']", None),
            ("d['''a\r\nb''']", None),
            ("d['ab']", Some("ab")),
            ("d['a\\nb']", None),
        ] {
            let tree = parse_python(source);
            let string = node_of_kind(tree.root_node(), "string").expect("string literal");
            assert_eq!(
                python_exact_dictionary_string_key(string, source),
                expected,
                "{source:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "6b123df7cc68: quicksilver round 6 on brokk-bifrost-python: __all__ replacement retained old exports"
    )]
    fn qs6_all_replacement_and_extension() {
        for (source, expected) in [
            ("__all__ = ['old']\n__all__ = ['new']\n", vec!["new"]),
            (
                "__all__ = ['old']\n__all__ += ['new']\n",
                vec!["old", "new"],
            ),
            ("__all__ = computed\n__all__ = ['new']\n", vec!["new"]),
        ] {
            let tree = parse_python(source);
            let facts = python_source_export_facts(tree.root_node(), source);
            assert_eq!(
                facts
                    .exports
                    .iter()
                    .map(|e| e.exported_name.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
            assert!(facts.complete, "{source}: {facts:?}");
        }
    }

    #[test]
    #[hardwon(
        "6b123df7cc68: quicksilver round 6 on brokk-bifrost-python: named extras made literal exports and concatenations unreadable"
    )]
    fn qs6_literal_extras_grammar_boundary() {
        let source =
            "__all__ = [\n 'first', # comment\n 'second',\n]\nVALUE = ('a' # comment\n 'b')\n";
        let tree = parse_python(source);
        assert!(!tree.root_node().has_error());
        let facts = python_source_export_facts(tree.root_node(), source);
        assert!(facts.complete, "{facts:?}");
        assert_eq!(
            facts
                .exports
                .iter()
                .map(|e| e.exported_name.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        let concat = node_of_kind(tree.root_node(), "concatenated_string").unwrap();
        assert_eq!(
            python_string_key_value(concat, source).as_deref(),
            Some("ab")
        );
    }

    #[test]
    fn qs6_structural_literal_grammar_matrix() {
        // Expected values follow CPython ast literal values; f/named-escape
        // strings remain unsupported rather than inventing a decoded value.
        for (literal, expected) in [
            (r#""{{key}}""#, Some("{{key}}")),
            (r#""{key}""#, Some("{key}")),
            (r#"f"{{key}}""#, None),
            (r#"f"plain""#, None),
            (r#"f"{key}""#, None),
            (r#""\N{LATIN CAPITAL LETTER A}""#, None),
            (r#""A""#, Some("A")),
            (
                r#""\n{LATIN CAPITAL LETTER A}""#,
                Some("\n{LATIN CAPITAL LETTER A}"),
            ),
        ] {
            let source = format!("value = {literal}\n");
            let tree = parse_python(&source);
            let node = node_of_kind(tree.root_node(), "string").unwrap();
            assert_eq!(
                python_string_key_value(node, &source).as_deref(),
                expected,
                "{literal}"
            );
        }
        for (rhs, kind, count, starred) in [
            ("[1, 2]", AssignmentSequenceKind::List, 2, false),
            ("(1, 2)", AssignmentSequenceKind::Tuple, 2, false),
            ("1, 2", AssignmentSequenceKind::Tuple, 2, false),
            ("[1, *items]", AssignmentSequenceKind::List, 1, true),
            ("(1, *items)", AssignmentSequenceKind::Tuple, 1, true),
        ] {
            let source = format!("a, *b = {rhs}\n");
            let tree = parse_python(&source);
            let assignment = node_of_kind(tree.root_node(), "assignment").unwrap();
            assert_eq!(
                python_assignment_value_shape(assignment.child_by_field_name("right").unwrap()),
                Some((kind, count, starred)),
                "{rhs}"
            );
        }
        for (value, constant) in [
            ("((True))", true),
            ("(False)", true),
            ("((None))", true),
            ("-None", false),
            ("-1", true),
            ("f'{value}'", false),
        ] {
            let source = format!("left == {value}\n");
            let tree = parse_python(&source);
            let comparison = node_of_kind(tree.root_node(), "comparison_operator").unwrap();
            let operand = comparison.named_child(1).unwrap();
            assert_eq!(python_comparison_constant(operand), constant, "{value}");
        }
    }

    #[test]
    #[hardwon("#18914: deferred and reflective writes invalidate structural export members")]
    fn structural_exports_refuse_unfolded_uses() {
        for source in [
            "__all__ = ['a']\nglobals()['__all__'] = []\n",
            "import sys\n__all__ = ['a']\nsetattr(sys.modules[__name__], '__all__', [])\n",
            "globals()[k] = v\n",
            "__all__ = ['a']\nns = globals()\nglobals()['ns'].update(__all__=[])\n",
            "__all__ = ['a']\ndef f(): __all__.append('x')\n",
            "__all__ = ['a']\ndef f():\n global __all__\n __all__ = ['x']\n",
            "__all__ = ['a']\nif c: __all__.remove('a')\n",
            "__all__ = ['a']\ndel __all__\n",
            "import sys\nsys.modules[__name__].__all__.append('x')\n",
            "import sys\nm = sys.modules[__name__]\nm.__all__.append('x')\n",
            "__import__(__name__).__all__ = []\n",
            "from x import __all__\n",
            "__all__ = ['a']\nif c: __all__ += ['b']\n",
            "__all__ = ['a']\nglobals().update(__all__=[])\n",
        ] {
            let tree = parse_python(source);
            let facts = python_source_export_facts(tree.root_node(), source);
            assert!(
                facts.declared && !facts.complete && facts.exports.is_empty(),
                "{source}: {facts:?}"
            );
            assert!(
                matches!(
                    python_curated_export_surface(tree.root_node(), source),
                    CuratedExportSurface::Unreadable
                ),
                "{source}"
            );
        }
        let source = "other.__all__\n";
        let tree = parse_python(source);
        assert!(matches!(
            python_curated_export_surface(tree.root_node(), source),
            CuratedExportSurface::Absent
        ));
        let source = "from .x import __all__ as x_all\n__all__ = ['a']\n__all__ += x_all\n";
        let tree = parse_python(source);
        assert!(
            matches!(python_curated_export_surface(tree.root_node(), source), CuratedExportSurface::PartiallyListed(names) if names.len() == 1 && names.contains("a"))
        );
        let source = "from .x import __all__ as x_all\n__all__ = ['a']\nf(__all__=1)\n";
        let tree = parse_python(source);
        assert!(
            matches!(python_curated_export_surface(tree.root_node(), source), CuratedExportSurface::Listed(names) if names.len() == 1 && names.contains("a"))
        );
        for source in [
            "__all__ = ['a']\n__all__ += ['b']\n",
            "from x import *\n__all__ = ['a']\n",
        ] {
            let tree = parse_python(source);
            let facts = python_source_export_facts(tree.root_node(), source);
            assert!(facts.complete && !facts.exports.is_empty());
            assert!(matches!(
                python_curated_export_surface(tree.root_node(), source),
                CuratedExportSurface::Listed(_)
            ));
            if source.starts_with("from") {
                assert!(!facts.definitions_complete);
            }
        }
    }

    #[test]
    #[hardwon("#18977: namespace value loads hide writes from export classification")]
    fn namespace_value_writes_invalidate_exports() {
        for body in [
            "ns = globals()\nglobals()['ns'].update({})",
            "ns = globals()\nglobals().get('ns').clear()",
            "ns = globals()\nglobals()[name].clear()",
            "ns = vars()\nvars()['ns'].clear()",
            "ns = locals()\nlocals()['ns'].clear()",
            "ns = globals()\nfor v in globals().values(): v.clear()",
            "ns = globals()\nfor k, v in globals().items(): v.clear()",
            "ns = globals()\n[v.update(__all__=[]) for k, v in globals().items() if k == 'ns']",
            "ns = globals()\nview = globals().values()\nfor v in view: v.clear()",
            "ns = globals()\nview = globals().items()\nfor k, v in view: v.clear()",
            "ns = globals()\nfor pair in globals().items(): pair[1].clear()",
            "ns = globals()\nns['ns']['ns'].clear()",
        ] {
            let source = format!("__all__ = ['a']\n{body}\n");
            let tree = parse_python(&source);
            let facts = python_source_export_facts(tree.root_node(), &source);
            assert!(!facts.complete, "{body}: {facts:?}");
            assert!(
                matches!(
                    python_curated_export_surface(tree.root_node(), &source),
                    CuratedExportSurface::Unreadable
                ),
                "{body}"
            );
        }
        for body in [
            "d = {}\nd['x'].update({})",
            "d = {}\nfor v in d.values(): v.clear()",
        ] {
            let source = format!("__all__ = ['a']\n{body}\n");
            let tree = parse_python(&source);
            assert!(
                matches!(
                    python_curated_export_surface(tree.root_node(), &source),
                    CuratedExportSurface::Listed(_)
                ),
                "{body}"
            );
        }
    }

    #[test]
    #[hardwon("#18914: a stopped hazard collection cannot certify export membership")]
    fn bounded_structural_exports_refuse_stopped_collection() {
        let source = "__all__ = ['a']\nglobals()['__all__'] = []\n";
        let tree = parse_python(source);
        assert!(python_source_exports(tree.root_node(), source, &mut || false).is_none());
        let mut steps = 1;
        assert!(
            python_module_export_bindings(tree.root_node(), source, &mut || {
                if steps == 0 {
                    false
                } else {
                    steps -= 1;
                    true
                }
            })
            .is_none()
        );
    }

    #[test]
    #[hardwon("#18914: a namespace alias loaded by key hid a dynamic definition")]
    fn namespace_alias_loaded_by_key_keeps_definitions_incomplete() {
        let source = "__all__ = ['late']\nns = globals()\nglobals()['ns'].update(late=1)\n";
        let tree = parse_python(source);
        let facts = python_source_export_facts(tree.root_node(), source);
        assert!(!facts.definitions_complete, "{facts:?}");
        assert!(
            facts.declared && !facts.complete && facts.exports.is_empty(),
            "{facts:?}"
        );
        assert!(matches!(
            python_curated_export_surface(tree.root_node(), source),
            CuratedExportSurface::Unreadable
        ));
    }

    #[test]
    fn qs6_source_export_namespace_shapes() {
        for (statement, dynamic) in [
            ("", false),
            (
                "import sys as runtime\nsetattr(runtime.modules[__name__], 'late', 1)\n",
                true,
            ),
            ("setattr(__import__(__name__), 'late', 1)\n", true),
            (
                "import sys as runtime\nalias = runtime.modules[__name__]\nsetattr(alias, 'late', 1)\n",
                true,
            ),
            ("globals()['late'] = 1\n", true),
        ] {
            let source = format!("__all__ = ['late']\n{statement}");
            let tree = parse_python(&source);
            let facts = python_source_export_facts(tree.root_node(), &source);
            assert_eq!(facts.definitions_complete, !dynamic, "{source}");
            if dynamic {
                assert!(facts.exports.is_empty(), "{facts:?}");
                assert!(!facts.complete);
            } else {
                assert!(matches!(
                    facts.exports[0].local_definition,
                    SourceExportLocalDefinition::Undefined
                ));
            }
        }
        let source = "__all__ =\n";
        let tree = parse_python(source);
        assert!(!python_source_export_facts(tree.root_node(), source).definitions_complete);
    }

    #[test]
    fn qs6_binding_kind_grammar_inventory() {
        let source = "def run(parameter):\n scalar = 1\n left, right = (1, 2)\n for loop in ():\n  pass\n values = [comp for comp in ()]\n";
        let tree = parse_python(source);
        let mut pending = vec![tree.root_node()];
        let mut found = Vec::new();
        while let Some(node) = pending.pop() {
            if node.kind() == "identifier" {
                let text = node_source_text(node, source);
                if text == "comp" && node.parent().unwrap().kind() != "for_in_clause" {
                    continue;
                }
                if let Some(expected) = match text {
                    "parameter" => Some(BindingKind::Parameter),
                    "scalar" | "left" | "right" => Some(BindingKind::Local),
                    "loop" | "comp" => Some(BindingKind::LoopVariable),
                    _ => None,
                } {
                    let activation =
                        python_binding_activation(node, node_range(tree.root_node())).unwrap();
                    assert_eq!(activation.kind, expected, "{text}: {}", node.to_sexp());
                    found.push(text);
                }
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        assert_eq!(found.len(), 6);
    }

    #[test]
    fn missing_python_all_value_is_incomplete_after_parser_recovery() {
        let source = "__all__ =\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python parser");
        let tree = parser.parse(source, None).expect("Python source tree");
        let root = tree.root_node();
        let facts = python_source_export_facts(root, source);

        assert!(facts.declared, "recovered AST: {}", root.to_sexp());
        assert!(!facts.complete, "recovered AST: {}", root.to_sexp());
    }

    #[test]
    fn parenthesized_string_literals_allow_comment_children() {
        for (case, source) in [
            (
                "one comment between concatenated strings",
                "VALUE = (\n    r\"\\.\"  # dot\n    r\"(?!-)\"\n)\n",
            ),
            (
                "several comments between concatenated strings",
                "VALUE = (\n    r\"a\"  # first\n    # between\n    r\"b\"  # second\n    # trailing\n)\n",
            ),
            (
                "comment before the string",
                "VALUE = (\n    # starts below\n    r\"value\"\n)\n",
            ),
            (
                "nested parentheses with a comment",
                "VALUE = (\n    (\n        # nested\n        r\"value\"  # closes inner value\n    )\n)\n",
            ),
        ] {
            let tree = parse_python(source);
            let root = tree.root_node();
            assert!(!root.has_error(), "{case}: {}", root.to_sexp());
            let (string_count, parenthesized_count) = string_literal_parenthesization(root);
            assert!(string_count > 0, "{case}: {}", root.to_sexp());
            assert!(parenthesized_count > 0, "{case}: {}", root.to_sexp());
        }

        let tree = parse_python("VALUE = (\n    # comment\n    1  # trailing comment\n)\n");
        let mut pending = vec![tree.root_node()];
        let parenthesized = loop {
            let node = pending.pop().expect("parenthesized expression exists");
            if node.kind() == "parenthesized_expression" {
                break node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        };
        assert!(python_comparison_constant(parenthesized));
        assert_eq!(python_unwrap_parenthesized(parenthesized).kind(), "integer");
    }

    #[test]
    #[hardwon(
        "#4797: a backslash continuation before `else` counted as a fourth conditional-expression operand"
    )]
    fn conditional_expression_selects_condition_past_extras() {
        for (case, source) in [
            (
                "line continuation",
                "def f(a, b):\n    return a if b \\\n        else c\n",
            ),
            (
                "comment",
                "def f(a, b, c):\n    return (a if b\n            # why not\n            else c)\n",
            ),
            (
                "plain",
                "def f(a, b, c):\n    return (a if b\n            else c)\n",
            ),
        ] {
            let tree = parse_python(source);
            let root = tree.root_node();
            assert!(!root.has_error(), "{case}: {}", root.to_sexp());
            let conditional = node_of_kind(root, "conditional_expression").unwrap_or_else(|| {
                panic!("{case}: no conditional expression in {}", root.to_sexp())
            });
            let test = python_conditional_expression_operands(conditional)
                .expect("conditional expression operands")[1];
            assert_eq!(test.kind(), "identifier", "{case}");
            assert_eq!(
                test.utf8_text(source.as_bytes()).unwrap(),
                "b",
                "{case}: {}",
                root.to_sexp()
            );
        }
    }

    #[test]
    #[hardwon(
        "#4797: a line continuation inside parentheses hid the sole operand from the parenthesization check"
    )]
    fn parenthesized_expression_skips_line_continuation() {
        let source = "VALUE = (\n    \"value\"\\\n)\n";
        let tree = parse_python(source);
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let string = node_of_kind(root, "string").expect("string literal");
        assert_eq!(
            PYTHON_STRUCTURAL_SPEC.string_literal_parenthesized(string),
            Some(true),
            "{}",
            root.to_sexp()
        );
    }

    #[test]
    #[hardwon("#4797: a line continuation in a dict literal disabled duplicate-key detection")]
    fn duplicate_dictionary_key_skips_extras() {
        let source = "D = {1: 2, \\\n 1: 3}\n";
        let tree = parse_python(source);
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let dictionary = node_of_kind(root, "dictionary").expect("dictionary literal");
        let mut cursor = dictionary.walk();
        let pairs: Vec<Node<'_>> = dictionary
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "pair")
            .collect();
        assert_eq!(pairs.len(), 2, "{}", root.to_sexp());
        assert_eq!(
            PYTHON_STRUCTURAL_SPEC.duplicate_dictionary_key(pairs[1], source),
            Some(true),
            "{}",
            root.to_sexp()
        );
    }

    #[test]
    fn duplicate_dictionary_key_admits_nested_string_and_integer_values() {
        use brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission;
        use brokk_bifrost_core::execution_memory_budget::{
            MemoryBudgetExceeded, MemoryBudgetScope,
        };
        struct Budget {
            live: usize,
            peak: usize,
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
                self.peak = self.peak.max(self.live);
                Ok(())
            }
            fn release(&mut self, bytes: usize) {
                self.live -= bytes;
            }
        }
        for source in [
            r#"D = {"foo" "bar": 1, "foo\x62ar": 2}"#,
            "D = {0x10000000000000001: 1, (18446744073709551617): 2}",
        ] {
            let tree = parse_python(source);
            assert!(!tree.root_node().has_error());
            let dictionary = node_of_kind(tree.root_node(), "dictionary").unwrap();
            let mut cursor = dictionary.walk();
            let pair = dictionary
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "pair")
                .last()
                .unwrap();
            let mut budget = Budget {
                live: 0,
                peak: 0,
                limit: usize::MAX,
            };
            assert_eq!(
                PYTHON_STRUCTURAL_SPEC
                    .try_duplicate_dictionary_key(pair, source, Some(&mut budget))
                    .unwrap(),
                Some(true)
            );
            assert_eq!(budget.live, 0);
            for limit in 0..budget.peak {
                let mut denied = Budget {
                    live: 0,
                    peak: 0,
                    limit,
                };
                assert!(
                    PYTHON_STRUCTURAL_SPEC
                        .try_duplicate_dictionary_key(pair, source, Some(&mut denied))
                        .is_err(),
                    "limit {limit}"
                );
                assert_eq!(denied.live, 0);
            }
        }
    }

    #[test]
    fn django_domain_validator_strings_parse_without_parenthesization_panics() {
        let source = r#"
class DomainNameValidator(RegexValidator):
    message = _("Enter a valid domain name.")
    ul = "\u00a1-\uffff"  # Unicode letters range (must not be a raw string).
    # Host patterns.
    hostname_re = (
        r"[a-z" + ul + r"0-9](?:[a-z" + ul + r"0-9-]{0,61}[a-z" + ul + r"0-9])?"
    )
    # Max length for domain name labels is 63 characters per RFC 1034 sec. 3.1.
    domain_re = r"(?:\.(?!-)[a-z" + ul + r"0-9-]{1,63}(?<!-))*"
    # Top-level domain.
    tld_no_fqdn_re = (
        r"\."  # dot
        r"(?!-)"  # can't start with a dash
        r"(?:[a-z" + ul + "-]{2,63}"  # domain label
        r"|xn--[a-z0-9]{1,59})"  # or punycode label
        r"(?<!-)"  # can't end with a dash
    )
    tld_re = tld_no_fqdn_re + r"\.?"
    ascii_only_hostname_re = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    ascii_only_domain_re = r"(?:\.(?!-)[a-zA-Z0-9-]{1,63}(?<!-))*"
    ascii_only_tld_re = (
        r"\."  # dot
        r"(?!-)"  # can't start with a dash
        r"(?:[a-zA-Z0-9-]{2,63})"  # domain label
        r"(?<!-)"  # can't end with a dash
        r"\.?"  # may have a trailing dot
    )
"#;
        let tree = parse_python(source);
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let (string_count, parenthesized_count) = string_literal_parenthesization(root);
        assert!(string_count > 0, "{}", root.to_sexp());
        assert!(parenthesized_count > 0, "{}", root.to_sexp());
    }

    #[test]
    fn string_decoder_admits_all_concatenation_buffers() {
        use brokk_bifrost_core::analyzer::structural::admission::{StructuralAdmission, vec_bytes};
        use brokk_bifrost_core::execution_memory_budget::{
            MemoryBudgetExceeded, MemoryBudgetScope,
        };
        struct Budget {
            live: usize,
            peak: usize,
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
                self.peak = self.peak.max(self.live);
                Ok(())
            }
            fn release(&mut self, bytes: usize) {
                self.live -= bytes;
            }
        }
        let source = r#"value = "foo\x64" r"bar" "baz""#;
        let tree = parse_python(source);
        assert!(!tree.root_node().has_error());
        let mut literal = None;
        brokk_bifrost_core::analyzer::tree_walk::walk_tree_preorder(
            tree.root_node(),
            true,
            |node| {
                if node.kind() == "concatenated_string" {
                    literal = Some(node);
                }
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
            },
        );
        let literal = literal.expect("concatenated literal");
        let mut budget = Budget {
            live: 0,
            peak: 0,
            limit: usize::MAX,
        };
        let value = PYTHON_STRUCTURAL_SPEC
            .try_string_literal_value(literal, source, Some(&mut budget))
            .unwrap()
            .unwrap();
        assert_eq!(value, "foodbarbaz");
        let peak = budget.peak;
        let retained = vec_bytes::<u8>(value.capacity()).unwrap();
        assert_eq!(budget.live, retained);
        drop(value);
        budget.release(retained);
        for limit in 0..peak {
            let mut denied = Budget {
                live: 0,
                peak: 0,
                limit,
            };
            assert!(
                PYTHON_STRUCTURAL_SPEC
                    .try_string_literal_value(literal, source, Some(&mut denied))
                    .is_err()
            );
            assert_eq!(denied.live, 0, "limit {limit}");
        }
    }

    #[test]
    fn decoded_string_values_match_python_escape_and_concatenation_semantics() {
        for (source, expected) in [
            (
                r#"MIDDLEWARE = "\x64jango.middleware.csrf.CsrfViewMiddleware""#,
                Some("django.middleware.csrf.CsrfViewMiddleware"),
            ),
            (
                r#"MIDDLEWARE = "django.middleware.csrf." "CsrfViewMiddleware""#,
                Some("django.middleware.csrf.CsrfViewMiddleware"),
            ),
            (
                r#"MIDDLEWARE = b"django.middleware.csrf.CsrfViewMiddleware""#,
                None,
            ),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_python::LANGUAGE.into())
                .expect("Python parser");
            let tree = parser.parse(source, None).expect("Python source tree");
            let mut pending = vec![tree.root_node()];
            let assignment = loop {
                let node = pending.pop().expect("Python tree has an assignment");
                if node.kind() == "assignment" {
                    break node;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            };
            let value = assignment
                .child_by_field_name("right")
                .expect("assignment value");
            assert_eq!(
                python_string_key_value(value, source).as_deref(),
                expected,
                "{}",
                tree.root_node().to_sexp()
            );
        }
    }
    #[test]
    fn qs6_flat_import_paths_follow_grammar_fields_and_byte_ranges() {
        let source = "# \u{e9}\nimport alpha.beta.gamma as alias\nfrom alpha.beta import gamma\nalpha.beta\n";
        let tree = parse_python(source);
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let import = root.named_child(1).unwrap();
        assert_eq!(import.kind(), "import_statement");
        let aliased = import.child_by_field_name("name").unwrap();
        assert_eq!(aliased.kind(), "aliased_import");
        let dotted = aliased.child_by_field_name("name").unwrap();
        assert_eq!(dotted.kind(), "dotted_name");
        let tokens = PYTHON_STRUCTURAL_SPEC.path_segment_tokens(dotted);
        let start = source.find("alpha").unwrap();
        assert_eq!(
            tokens
                .iter()
                .map(|node| (node.kind(), node.byte_range()))
                .collect::<Vec<_>>(),
            vec![
                ("identifier", start..start + 5),
                ("identifier", start + 6..start + 10),
                ("identifier", start + 11..start + 16)
            ]
        );
        for token in tokens {
            assert_eq!(
                PYTHON_STRUCTURAL_SPEC.qualified_path_root(token),
                Some(dotted)
            );
        }
        let alias = aliased.child_by_field_name("alias").unwrap();
        assert_eq!(node_source_text(alias, source), "alias");
        assert!(PYTHON_STRUCTURAL_SPEC.qualified_path_root(alias).is_none());
        let from = root.named_child(2).unwrap();
        let module = from.child_by_field_name("module_name").unwrap();
        assert_eq!(module.kind(), "dotted_name");
        assert_eq!(
            PYTHON_STRUCTURAL_SPEC
                .path_segment_tokens(module)
                .iter()
                .map(|n| node_source_text(*n, source))
                .collect::<Vec<_>>(),
            vec!["alpha", "beta"]
        );
        let attribute = root.named_child(3).unwrap().named_child(0).unwrap();
        assert_eq!(attribute.kind(), "attribute");
        assert!(
            PYTHON_STRUCTURAL_SPEC
                .path_segment_tokens(attribute)
                .is_empty()
        );
        assert!(
            PYTHON_STRUCTURAL_SPEC
                .qualified_path_root(attribute.child_by_field_name("attribute").unwrap())
                .is_none()
        );
    }

    #[test]
    fn qs6_syntactic_reexports_obey_redundant_aliases_and_all_membership() {
        for (all, listed, ordinary) in [
            ("", Some(RouteHopKind::Import), Some(RouteHopKind::Import)),
            (
                "__all__ = ['z']\n",
                Some(RouteHopKind::ReExport),
                Some(RouteHopKind::Import),
            ),
            ("__all__ = dynamic()\n", None, None),
        ] {
            let source = format!(
                "# \u{e9}\nimport a.b\nimport x as x\nfrom x import y as y\nfrom x import y as z\nfrom x import *\n{all}"
            );
            let tree = parse_python(&source);
            let root = tree.root_node();
            assert!(!root.has_error(), "{}", root.to_sexp());
            let surface = PYTHON_STRUCTURAL_SPEC
                .source_exports(root, &source, &mut || true)
                .unwrap()
                .1;
            for (index, field, expected) in [
                (1, "name", ordinary),
                (2, "name", Some(RouteHopKind::ReExport)),
                (3, "name", Some(RouteHopKind::ReExport)),
                (4, "name", listed),
                (5, "module_name", Some(RouteHopKind::ReExport)),
            ] {
                let clause = root
                    .named_child(index)
                    .unwrap()
                    .child_by_field_name(field)
                    .unwrap();
                let name = if clause.kind() == "aliased_import" {
                    clause.child_by_field_name("name").unwrap()
                } else {
                    clause
                };
                assert_eq!(name.kind(), "dotted_name");
                let token = name.named_child(0).unwrap();
                assert_eq!(token.kind(), "identifier");
                assert_eq!(
                    PYTHON_STRUCTURAL_SPEC.indirection_relation(token, &source, &surface),
                    expected,
                    "{}",
                    clause.to_sexp()
                );
            }
        }
    }
}

#[cfg(test)]
mod kind_role_table_invariants {
    use super::*;

    #[test]
    fn declared_pairs_are_reachable_valid_and_well_typed() {
        for spec in [&PYTHON_STRUCTURAL_SPEC as &dyn StructuralSpec] {
            let table = spec.kind_role_capabilities().expect("adapter opted in");
            for &(kind, role, support) in table.entries() {
                assert!(spec.emits_kind(kind), "{:?} {:?}", kind, role);
                assert!(role.valid_for(kind), "{:?} {:?}", kind, role);
                assert!(support.valid_for_role(role), "{:?} {:?}", kind, role);
            }
        }
    }
}
