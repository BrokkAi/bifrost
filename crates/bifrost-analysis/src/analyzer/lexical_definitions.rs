//! Query-local resolution for lexical definitions that are deliberately not
//! persisted as [`CodeUnit`](super::CodeUnit)s.
//!
//! Parameter bindings belong to a callable invocation, not to the workspace
//! symbol graph.  Resolving them from the current syntax tree keeps overlays
//! authoritative and avoids adding short-lived lexical facts to the store.

use brokk_bifrost_core::analyzer::tree_walk::{node_range, push_bounded_nodes};
use brokk_bifrost_cpp::graph::resolver::{
    declaration_declarator, guard_requirements_hold_at_reference, preprocessor_guard_environment,
};
use tree_sitter::Node;

use super::languages::{
    LexicalPatternBindings, LocalDeclarationVisibility, language_support_for_hook,
};
pub use super::semantic::FormalParameterPassingMode;
use super::{DeclarationKind, Language, Range};

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum LexicalBindingResolution {
    Parameter(LexicalDefinition),
    OtherLocal(LexicalDefinition),
}

#[derive(Clone, Copy)]
struct ParameterBinding<'tree> {
    name: Node<'tree>,
    declaration: Node<'tree>,
    kind: DeclarationKind,
}

/// Grammar-owned syntax supplied to the shared formal traversal.
#[doc(hidden)]
pub struct ParameterSyntax<'tree> {
    pub anchor: Node<'tree>,
    pub name: Node<'tree>,
    pub variadic: bool,
}

struct ParameterDeclaration<'tree> {
    declaration: Node<'tree>,
    names: Vec<Node<'tree>>,
    kind: DeclarationKind,
    positions: usize,
    variadic: Option<FormalVariadicKind>,
}

pub use crate::analyzer::semantic::lexical_definitions::FormalParameterSlot;

pub use crate::analyzer::semantic::lexical_definitions::FormalVariadicKind;

pub use crate::analyzer::semantic::lexical_definitions::PythonMethodBinding;

pub use crate::analyzer::semantic::lexical_definitions::FormalParameterLayout;

/// Return the formal parameter slots owned by the callable at
/// `declaration_range`. The result is syntax-derived so it remains correct for
/// overlays and does not require parameter declarations to be persisted as
/// workspace symbols.
pub fn formal_parameter_slots(
    language: Language,
    root: Node<'_>,
    source: &str,
    declaration_range: &Range,
) -> Option<FormalParameterLayout> {
    let owner = parameter_owner_for_range(language, root, declaration_range)?;
    formal_parameter_slots_for_owner(language, owner, source)
}

/// Return formal parameter slots for a callable node already selected by the
/// caller. Semantic lowerers should prefer this entry point because their
/// procedure inventory already owns the exact callable and need not rescan the
/// syntax tree to rediscover it.
#[doc(hidden)]
pub fn formal_parameter_slots_for_owner(
    language: Language,
    owner: Node<'_>,
    source: &str,
) -> Option<FormalParameterLayout> {
    formal_parameter_slots_for_owner_bounded(language, owner, source, || true)
}

/// Return formal parameter slots together with the exact declaration node that
/// produced each slot. The node is retained from the same binding traversal as
/// the slot, so callers that already hold the prepared tree can attach
/// structural identities without joining by ranges, names, or ordinals.
#[doc(hidden)]
pub fn formal_parameter_slots_for_owner_with_nodes<'tree>(
    language: Language,
    owner: Node<'tree>,
    source: &str,
) -> Option<Vec<(FormalParameterSlot, Node<'tree>)>> {
    formal_parameter_slots_for_owner_with_nodes_bounded(language, owner, source, || true)
        .map(|(layout, nodes)| layout.slots.into_iter().zip(nodes).collect())
}

/// Written formal slots, even when Rust configuration can change their positions.
#[doc(hidden)]
pub enum WrittenFormalParameterSlots<'tree> {
    Layout(Vec<(FormalParameterSlot, Node<'tree>)>),
    ConfigurationDependent(Vec<(FormalParameterSlot, Node<'tree>)>),
}

#[doc(hidden)]
pub fn written_formal_parameter_slots_for_owner<'tree>(
    language: Language,
    owner: Node<'tree>,
    source: &str,
) -> Option<WrittenFormalParameterSlots<'tree>> {
    let (layout, nodes, cfg) =
        written_formal_parameter_slots_for_owner_bounded(language, owner, source, || true)?;
    let slots = layout.slots.into_iter().zip(nodes).collect();
    Some(if cfg {
        WrittenFormalParameterSlots::ConfigurationDependent(slots)
    } else {
        WrittenFormalParameterSlots::Layout(slots)
    })
}

/// Metered form of [`formal_parameter_slots_for_owner`] for receiver
/// resolution. Every syntax node or child inspected by parameter/decorator
/// discovery must first pass `scope_step`; `None` therefore means either the
/// callable shape was unsupported or the caller's session stopped.
#[doc(hidden)]
pub fn formal_parameter_slots_for_owner_bounded(
    language: Language,
    owner: Node<'_>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<FormalParameterLayout> {
    formal_parameter_slots_for_owner_with_nodes_bounded(language, owner, source, &mut scope_step)
        .map(|(layout, _)| layout)
}

/// Parameter slots with their exact nodes, with a preflight over the Rust
/// parameter syntax that also accounts for the shared helper's local scans.
#[doc(hidden)]
pub fn rust_formal_parameter_slots_with_nodes_bounded<'tree>(
    owner: Node<'tree>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<(FormalParameterLayout, Vec<Node<'tree>>)> {
    if let Some(parameters) = owner.child_by_field_name("parameters") {
        for _ in parameters.start_byte()..parameters.end_byte() {
            if !scope_step() {
                return None;
            }
        }
        let mut pending = vec![parameters];
        while let Some(node) = pending.pop() {
            if !scope_step() {
                return None;
            }
            for child in node.named_children(&mut node.walk()) {
                if !scope_step() {
                    return None;
                }
                pending.push(child);
            }
        }
    }
    formal_parameter_slots_for_owner_with_nodes_bounded(Language::Rust, owner, source, scope_step)
}

fn formal_parameter_slots_for_owner_with_nodes_bounded<'tree>(
    language: Language,
    owner: Node<'tree>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<(FormalParameterLayout, Vec<Node<'tree>>)> {
    let (layout, nodes, cfg) =
        written_formal_parameter_slots_for_owner_bounded(language, owner, source, &mut scope_step)?;
    (!cfg).then_some((layout, nodes))
}

fn written_formal_parameter_slots_for_owner_bounded<'tree>(
    language: Language,
    owner: Node<'tree>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<(FormalParameterLayout, Vec<Node<'tree>>, bool)> {
    if !scope_step() || !is_parameter_owner(language, owner.kind()) {
        return None;
    }
    let python_binding = if language == Language::Python {
        Some(python_method_binding_with_step(
            owner,
            source,
            &mut scope_step,
        )?)
    } else {
        None
    };
    let declarations =
        parameter_declarations_for_owner_with_step(language, owner, source, &mut scope_step)?;
    let has_cfg_formal = language == Language::Rust
        && (declarations.iter().any(|declaration| {
            brokk_bifrost_rust::syntax::node_has_cfg_attribute(declaration.declaration, source)
        }) || owner
            .child_by_field_name("parameters")
            .is_some_and(|parameters| {
                brokk_bifrost_rust::syntax::rust_parameter_list_has_cfg_attribute(
                    parameters, source,
                )
            }));

    let mut slots: Vec<(FormalParameterSlot, Node<'tree>)> = Vec::new();
    for declaration in declarations {
        let names = declaration
            .names
            .iter()
            .filter(|name| !(language == Language::Rust && name.kind() == "_"))
            .map(|name| source.get(name.byte_range()).map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        let receiver = declaration.kind == DeclarationKind::ReceiverParameter;
        let declaration_range = node_range(declaration.declaration);
        if !scope_step() {
            return None;
        }
        let passing_mode = formal_parameter_passing_mode(language, declaration.declaration);
        if !scope_step() {
            return None;
        }
        let default_range = parameter_default_range(language, declaration.declaration);
        for position in 0..declaration.positions {
            slots.push((
                FormalParameterSlot {
                    names: if language == Language::Go {
                        names.get(position).cloned().into_iter().collect()
                    } else {
                        names.clone()
                    },
                    declaration_range,
                    receiver,
                    variadic: declaration.variadic,
                    passing_mode,
                    default_range,
                },
                declaration.declaration,
            ));
        }
    }
    let (slots, nodes): (Vec<_>, Vec<_>) = slots.into_iter().unzip();
    Some((
        FormalParameterLayout {
            slots,
            python_binding,
        },
        nodes,
        has_cfg_formal,
    ))
}

fn formal_parameter_passing_mode(
    language: Language,
    parameter: Node<'_>,
) -> FormalParameterPassingMode {
    use FormalParameterPassingMode::{NamedOnly, PositionalOnly, PositionalOrNamed};

    if language != Language::Python {
        return PositionalOrNamed;
    }
    match is_variadic_parameter(language, parameter) {
        Some(FormalVariadicKind::Positional) => return PositionalOnly,
        Some(FormalVariadicKind::Keyword) => return NamedOnly,
        Some(FormalVariadicKind::Both) => return PositionalOrNamed,
        None => {}
    }
    let Some(parameters) = parameter.parent() else {
        return PositionalOrNamed;
    };
    let mut cursor = parameters.walk();
    let siblings = parameters.named_children(&mut cursor).collect::<Vec<_>>();
    if siblings.iter().any(|sibling| {
        sibling.kind() == "positional_separator" && parameter.end_byte() <= sibling.start_byte()
    }) {
        return PositionalOnly;
    }
    if siblings.iter().any(|sibling| {
        (sibling.kind() == "keyword_separator"
            || is_variadic_parameter(language, *sibling) == Some(FormalVariadicKind::Positional))
            && sibling.end_byte() <= parameter.start_byte()
    }) {
        return NamedOnly;
    }
    PositionalOrNamed
}

/// The decorators that bind `owner` are the `decorator` children of the
/// `decorated_definition` whose `definition` field is `owner` itself. That
/// structural relation is the whole test (#2495).
///
/// The previous form additionally required the `decorated_definition` to lie
/// inside the caller's `declaration_range`. A caller that passes a *declaration*
/// range, such as `formal_parameter_slots`, spans the decorators and satisfied
/// it; a caller that passes the `function_definition`'s own range -- which every
/// Python semantic and lexical caller does -- never could, because the decorators
/// sit above that node. `@staticmethod` and `@classmethod` were therefore read as
/// instance methods there, and the first formal was bound as the receiver: a
/// static method's first argument had no formal to bind, which left every call
/// of it open.
fn python_method_binding_with_step(
    owner: Node<'_>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<PythonMethodBinding> {
    let decorated = owner.parent().filter(|parent| {
        parent.kind() == "decorated_definition"
            && parent.child_by_field_name("definition") == Some(owner)
    });
    // Without `@staticmethod` or `@classmethod` the name decides: Python makes
    // `__new__` in a class namespace static, so `Fac.__new__(Other)` binds `cls`
    // to `Other` and a `cls.x = ...` store is not a write on `Fac` (#22976). The
    // class namespace includes class-level suites such as `if`, `try` and `with`;
    // the nearest enclosing function or class decides.
    let implicit_binding = |scope_step: &mut dyn FnMut() -> bool| {
        let is_new = owner
            .child_by_field_name("name")
            .and_then(|name| source.get(name.byte_range()))
            .is_some_and(
                brokk_bifrost_python::declarations::python_method_name_is_implicitly_static,
            );
        if !is_new {
            return Some(PythonMethodBinding::Instance);
        }
        let mut scope = owner.parent();
        while let Some(node) = scope {
            if !scope_step() {
                return None;
            }
            match node.kind() {
                "class_definition" => return Some(PythonMethodBinding::Static),
                "function_definition" | "lambda" => break,
                _ => scope = node.parent(),
            }
        }
        Some(PythonMethodBinding::Instance)
    };
    let Some(decorated) = decorated else {
        return implicit_binding(scope_step);
    };
    let mut stack = Vec::new();
    let mut cursor = decorated.walk();
    for child in decorated.named_children(&mut cursor) {
        if !scope_step() {
            return None;
        }
        if child.kind() == "decorator" {
            stack.push(child);
        }
    }
    while let Some(node) = stack.pop() {
        if !scope_step() {
            return None;
        }
        if node.kind() == "identifier" {
            match source.get(node.byte_range()) {
                Some("staticmethod") => return Some(PythonMethodBinding::Static),
                Some("classmethod") => return Some(PythonMethodBinding::Class),
                _ => {}
            }
        }
        if !push_named_children_with_step(node, &[], &mut stack, scope_step) {
            return None;
        }
    }
    implicit_binding(scope_step)
}

#[doc(hidden)]
pub fn parameter_owner_for_range<'tree>(
    language: Language,
    root: Node<'tree>,
    declaration_range: &Range,
) -> Option<Node<'tree>> {
    let mut best: Option<(usize, Node<'tree>)> = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.end_byte() <= declaration_range.start_byte
            || node.start_byte() >= declaration_range.end_byte
        {
            continue;
        }
        if is_parameter_owner(language, node.kind())
            && node.start_byte() >= declaration_range.start_byte
            && node.end_byte() <= declaration_range.end_byte
        {
            let distance = node
                .start_byte()
                .abs_diff(declaration_range.start_byte)
                .saturating_add(node.end_byte().abs_diff(declaration_range.end_byte));
            if best.is_none_or(|(best_distance, _)| distance < best_distance) {
                best = Some((distance, node));
            }
        }
        push_named_children(node, &mut stack);
    }
    best.map(|(_, owner)| owner)
}

/// Best-effort lexical binding at the supplied byte range. `None` includes an
/// unavailable layout or visibility proof, so it does not prove absence.
/// Consumers that authorize indexed or outer lookup from absence must use
/// [`resolve_lexical_binding_with_visibility`] and preserve its refusal.
/// A nearer local declaration is reported separately from a parameter.
#[doc(hidden)]
pub fn resolve_lexical_binding(
    language: Language,
    root: Node<'_>,
    source: &str,
    focus_start: usize,
    focus_end: usize,
    identifier: &str,
) -> Option<LexicalBindingResolution> {
    resolve_lexical_binding_with_visibility(
        language,
        root,
        source,
        focus_start,
        focus_end,
        identifier,
    )
    .ok()
    .flatten()
}

/// Resolve a lexical binding while preserving an unavailable parameter layout
/// or pattern visibility as a refusal, distinct from a proved absent binding.
#[doc(hidden)]
pub fn resolve_lexical_binding_with_visibility(
    language: Language,
    root: Node<'_>,
    source: &str,
    focus_start: usize,
    focus_end: usize,
    identifier: &str,
) -> Result<Option<LexicalBindingResolution>, LexicalBindingUnproven> {
    if language == Language::None
        || focus_start > focus_end
        || focus_end > source.len()
        || identifier.is_empty()
    {
        return if language == Language::Rust {
            Err(LexicalBindingUnproven::Unknown)
        } else {
            Ok(None)
        };
    }

    let Some(focus) = smallest_named_node(root, focus_start, focus_end) else {
        return if language == Language::Rust {
            Err(LexicalBindingUnproven::Unknown)
        } else {
            Ok(None)
        };
    };
    if language == Language::Cpp
        && let Some(definition) = c_label_binding(focus, source, identifier)
    {
        return Ok(Some(LexicalBindingResolution::OtherLocal(definition)));
    }
    resolve_lexical_binding_from_focus_with_visibility(
        language,
        focus,
        source,
        focus_start,
        identifier,
    )
}

/// Resolve a C statement label from the label/goto grammar nodes that own it.
///
/// C labels have function scope, unlike ordinary block-local declarations. The
/// enclosing `function_definition` is therefore the ownership boundary used
/// for both the goto and its declaration. The declaration remains out of the
/// persisted `CodeUnit` graph; it is a query-local lexical destination, like a
/// parameter or local variable.
fn c_label_binding(focus: Node<'_>, source: &str, identifier: &str) -> Option<LexicalDefinition> {
    let parent = focus.parent()?;
    let is_goto =
        parent.kind() == "goto_statement" && parent.child_by_field_name("label") == Some(focus);
    let is_declaration =
        parent.kind() == "labeled_statement" && parent.child_by_field_name("label") == Some(focus);
    if (!is_goto && !is_declaration)
        || focus.kind() != "statement_identifier"
        || source.get(focus.byte_range())? != identifier
    {
        return None;
    }

    let mut owner = Some(parent);
    while let Some(node) = owner {
        if matches!(node.kind(), "function_definition" | "lambda_expression") {
            let mut stack = vec![node];
            while let Some(candidate) = stack.pop() {
                if candidate.kind() == "labeled_statement"
                    && let Some(label) = candidate.child_by_field_name("label")
                    && label.kind() == "statement_identifier"
                    && source.get(label.byte_range())? == identifier
                {
                    return Some(LexicalDefinition {
                        source_file: None,
                        identifier: identifier.to_owned(),
                        kind: DeclarationKind::StatementLabel,
                        name_range: node_range(label),
                        declaration_range: node_range(candidate),
                    });
                }
                if candidate != node
                    && matches!(
                        candidate.kind(),
                        "function_definition" | "lambda_expression"
                    )
                {
                    continue;
                }
                let mut cursor = candidate.walk();
                stack.extend(candidate.named_children(&mut cursor));
            }
            return None;
        }
        owner = node.parent();
    }
    // A parser root that is not attached to a function cannot prove label
    // ownership. Do not fall back to a same-file spelling search.
    None
}

/// Resolve a C label at an AST identifier range. This is public because the
/// reference differential and query surfaces share the same query-local label
/// identity without publishing labels as workspace code units.
pub fn resolve_c_label_definition(
    root: Node<'_>,
    source: &str,
    start_byte: usize,
    end_byte: usize,
    identifier: &str,
) -> Option<LexicalDefinition> {
    let focus = smallest_named_node(root, start_byte, end_byte)?;
    c_label_binding(focus, source, identifier)
}

/// Return exact goto operand ranges that bind to `target_definition`.
///
/// C labels are function-local, so this walk is deliberately bounded by the
/// caller's one source tree. It never searches source text for a matching
/// spelling.
pub struct CLabelUsageRanges {
    pub ranges: Vec<Range>,
    pub truncated: bool,
    pub cancelled: bool,
}

pub fn c_label_usage_ranges(
    root: Node<'_>,
    source: &str,
    target_definition: &LexicalDefinition,
    max_ranges: usize,
    mut cancelled: impl FnMut() -> bool,
) -> CLabelUsageRanges {
    let mut ranges = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if cancelled() {
            return CLabelUsageRanges {
                ranges,
                truncated: false,
                cancelled: true,
            };
        }
        if node.kind() == "goto_statement"
            && let Some(label) = node.child_by_field_name("label")
            && let Some(identifier) = source.get(label.byte_range())
            && let Some(definition) = c_label_binding(label, source, identifier)
            && definition.name_range == target_definition.name_range
        {
            if ranges.len() == max_ranges {
                return CLabelUsageRanges {
                    ranges,
                    truncated: true,
                    cancelled: false,
                };
            }
            ranges.push(node_range(label));
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    ranges.sort();
    CLabelUsageRanges {
        ranges,
        truncated: false,
        cancelled: false,
    }
}

/// Resolve a lexical binding when a language adapter has structurally proven
/// that a grammar recovery node, rather than the smallest named leaf, carries
/// the value role at `focus_start`.
/// `None` includes refusal; proof-sensitive consumers use the typed variant.
#[doc(hidden)]
pub fn resolve_lexical_binding_from_focus(
    language: Language,
    focus: Node<'_>,
    source: &str,
    focus_start: usize,
    identifier: &str,
) -> Option<LexicalBindingResolution> {
    resolve_lexical_binding_from_focus_with_visibility(
        language,
        focus,
        source,
        focus_start,
        identifier,
    )
    .ok()
    .flatten()
}

/// Lexical resolution was refused: the focus, parameter layout, or pattern
/// visibility is unproven. This does not establish absence of a local.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub enum LexicalBindingUnproven {
    /// The binding or its visibility could not be established.
    Unknown,
    /// Syntax proves this is not a value use, so it cannot capture a local.
    /// A member/type lookup may still apply at this position.
    NonLexicalFocus,
}

/// The same lexical search, preserving a binding refusal for consumers that
/// must not reinterpret it as a proved field or absent capture.
#[doc(hidden)]
pub fn resolve_lexical_binding_from_focus_with_visibility(
    language: Language,
    focus: Node<'_>,
    source: &str,
    focus_start: usize,
    identifier: &str,
) -> Result<Option<LexicalBindingResolution>, LexicalBindingUnproven> {
    // Legacy visibility consumers distinguish a non-value syntax role from
    // complete lexical absence. Preserve that distinction at this boundary.
    if let Some(LexicalBindingUnproven::NonLexicalFocus) =
        lexical_focus_refusal(language, focus, &Node::parent)
    {
        return Err(LexicalBindingUnproven::NonLexicalFocus);
    }
    resolve_lexical_binding_with_candidate_index(
        language,
        focus,
        source,
        focus_start,
        identifier,
        None,
        &Node::parent,
    )
    .into_legacy()
}

/// A complete lexical search distinguishes absence from an unproven search.
#[derive(Debug)]
#[doc(hidden)]
pub enum LexicalLookupOutcome {
    Binding(LexicalBindingResolution),
    ProvenNonLocal,
    Unresolved(LexicalBindingUnproven),
}

impl LexicalLookupOutcome {
    /// Preserve the legacy caller policy where refusal and absence are handled
    /// by the caller's existing fallback rather than as capture evidence.
    pub fn into_legacy(self) -> Result<Option<LexicalBindingResolution>, LexicalBindingUnproven> {
        match self {
            Self::Binding(binding) => Ok(Some(binding)),
            Self::ProvenNonLocal => Ok(None),
            Self::Unresolved(reason) => Err(reason),
        }
    }
}

/// The shared lexical search with optional exact-tree structural preparation.
/// Admission must be performed by the owner before retaining preparation.
#[doc(hidden)]
pub fn resolve_lexical_binding_with_candidate_index<'tree>(
    language: Language,
    focus: Node<'tree>,
    source: &str,
    focus_start: usize,
    identifier: &str,
    index: Option<&mut LexicalScopeCandidateIndex>,
    parent_of: &dyn Fn(&Node<'tree>) -> Option<Node<'tree>>,
) -> LexicalLookupOutcome {
    // Error recovery and missing nodes cannot establish absence. Checking each
    // enclosing node covers recovery on the lexical path itself.
    if language == Language::Rust {
        let mut cursor = Some(focus);
        while let Some(node) = cursor {
            if node.is_error() || node.is_missing() {
                return LexicalLookupOutcome::Unresolved(LexicalBindingUnproven::Unknown);
            }
            cursor = parent_of(&node);
        }
    }
    match search_lexical_binding_with_candidate_index(
        language,
        focus,
        source,
        focus_start,
        identifier,
        index,
        parent_of,
    ) {
        Ok(Some(binding)) => LexicalLookupOutcome::Binding(binding),
        Ok(None) | Err(LexicalBindingUnproven::NonLexicalFocus) => {
            LexicalLookupOutcome::ProvenNonLocal
        }
        Err(reason) => LexicalLookupOutcome::Unresolved(reason),
    }
}

fn search_lexical_binding_with_candidate_index<'tree>(
    language: Language,
    focus: Node<'tree>,
    source: &str,
    focus_start: usize,
    identifier: &str,
    mut index: Option<&mut LexicalScopeCandidateIndex>,
    parent_of: &dyn Fn(&Node<'tree>) -> Option<Node<'tree>>,
) -> Result<Option<LexicalBindingResolution>, LexicalBindingUnproven> {
    // A grammar-inserted MISSING node, such as the iterable of a recovered
    // `for (String key : )`, is zero-width and focused at its own start. Its
    // empty name matches no binding; an unproven enclosing owner still refuses.
    debug_assert!(
        focus.start_byte() <= focus_start
            && (focus_start < focus.end_byte()
                || (focus.is_missing() && focus_start == focus.end_byte()))
    );
    if let Some(refusal) = lexical_focus_refusal(language, focus, parent_of) {
        return Err(refusal);
    }
    let mut ancestors = Vec::new();
    let mut cursor = Some(focus);
    while let Some(node) = cursor {
        // Rust's modeled binding containers enumerate their children. A new
        // grammar pattern must not become a proof of absence by omission.
        if language == Language::Rust
            && (is_lexical_scope(language, node.kind())
                || is_parameter_owner(language, node.kind())
                || matches!(
                    node.kind(),
                    "if_expression" | "while_expression" | "match_arm" | "for_expression"
                ))
        {
            let unproven_start = if !is_parameter_owner(language, node.kind()) {
                match index.as_deref_mut() {
                    Some(index) => index.unproven_scope_start(language, node, source),
                    None => rust_scope_unproven_start(node),
                }
            } else {
                rust_scope_unproven_start(node)
            };
            if unproven_start.is_some_and(|start| start <= focus_start) {
                return Err(LexicalBindingUnproven::Unknown);
            }
        }
        ancestors.push(node);
        cursor = parent_of(&node);
    }

    let patterns = language_support_for_hook(language, "lexical_pattern_bindings")
        .and_then(|support| support.lexical_pattern_bindings());
    // Walk lexical scopes from the focus outwards.  A local in an inner block
    // must win before an enclosing callable's parameters are considered.
    for (depth, node) in ancestors.iter().enumerate() {
        // A header binder sits outside the body block, so the statement that
        // owns it answers for the child the walk came up through.
        if let Some(child) = depth.checked_sub(1).map(|below| ancestors[below])
            && let Some(definition) = header_binding(
                language,
                *node,
                child,
                focus,
                source,
                focus_start,
                identifier,
            )
        {
            return Ok(Some(LexicalBindingResolution::OtherLocal(definition)));
        }
        if (is_lexical_scope(language, node.kind())
            || patterns.is_some_and(|patterns| (patterns.is_scope)(node.kind())))
            && let Some(definition) = scope_matching_local_prepared(
                language,
                *node,
                source,
                focus,
                focus_start,
                identifier,
                patterns,
                index.as_deref_mut(),
            )?
        {
            return Ok(Some(LexicalBindingResolution::OtherLocal(definition)));
        }

        if is_parameter_owner(language, node.kind())
            && let Some(binding) = matching_parameter(language, *node, source, identifier)?
        {
            return Ok(Some(LexicalBindingResolution::Parameter(
                LexicalDefinition {
                    source_file: None,
                    identifier: identifier.to_owned(),
                    kind: binding.kind,
                    name_range: node_range(binding.name),
                    declaration_range: node_range(binding.declaration),
                },
            )));
        }
    }

    // The focus can still sit in a function body the parser cut loose from its
    // own function node, in which case none of its ancestors is that function.
    if language == Language::Cpp
        && let Some(fragment) = cpp_recovered_function_body(focus, focus_start, parent_of)
    {
        if let Some(body) = fragment.child_by_field_name("body")
            && let Some(definition) = scope_matching_local_prepared(
                language,
                body,
                source,
                focus,
                focus_start,
                identifier,
                patterns,
                index,
            )?
        {
            return Ok(Some(LexicalBindingResolution::OtherLocal(definition)));
        }
        if let Some(binding) = matching_parameter(language, fragment, source, identifier)? {
            return Ok(Some(LexicalBindingResolution::Parameter(
                LexicalDefinition {
                    source_file: None,
                    identifier: identifier.to_owned(),
                    kind: binding.kind,
                    name_range: node_range(binding.name),
                    declaration_range: node_range(binding.declaration),
                },
            )));
        }
    }

    Ok(None)
}

/// The function a C statement belongs to when the parser closed that function
/// early.
///
/// tree-sitter ends a C `function_definition` at the wrong brace when a
/// preprocessor conditional cuts an `if`/`else` chain -- the option-parsing
/// loop in mbedtls's `programs/ssl/ssl_client2.c` wraps whole `else if` clauses
/// in `#if ... #endif` (#2984), and `library/ssl_tls13_server.c` writes
/// `} else` immediately before `#endif` (#3091) -- and parses the rest of that
/// body as file-scope items beside the function node. The statements it cut
/// loose still see the fragment's declarations and parameters, so answer with
/// the fragment.
///
/// `focus` is the reference. C admits declarations and preprocessor
/// conditionals at file scope but never a statement, so a statement outside
/// every callable is the parser's recovery of a body it could not close. The
/// proof is that no ancestor of the reference is a callable, that one of them
/// is a statement, and that some ancestor holds a `function_definition` ending
/// before the reference with an orphaned statement after it.
#[doc(hidden)]
pub fn cpp_recovered_function_body<'tree>(
    focus: Node<'tree>,
    focus_start: usize,
    parent_of: &dyn Fn(&Node<'tree>) -> Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    let mut ancestors = Vec::new();
    let mut cursor = Some(focus);
    while let Some(node) = cursor {
        ancestors.push(node);
        cursor = parent_of(&node);
    }
    if ancestors
        .iter()
        .any(|node| is_parameter_owner(Language::Cpp, node.kind()))
        || !ancestors
            .iter()
            .any(|node| CPP_RECOVERED_BODY_STATEMENTS.contains(&node.kind()))
    {
        return None;
    }
    for container in ancestors {
        let mut fragment = None;
        let mut orphaned = false;
        for item in cpp_file_scope_items(container, focus_start) {
            if item.kind() == "function_definition" {
                // A definition the parser did close ends the orphaned run.
                if item.end_byte() > focus_start {
                    break;
                }
                fragment = Some(item);
                orphaned = false;
                continue;
            }
            if fragment.is_some() && CPP_RECOVERED_BODY_STATEMENTS.contains(&item.kind()) {
                orphaned = true;
            }
        }
        if orphaned {
            return fragment;
        }
    }
    None
}

/// The file-scope items `container` holds up to `focus_start`, in source order,
/// with preprocessor conditionals flattened away.
///
/// A conditional's arms hold file-scope items themselves, so a `#if` is
/// transparent while reading that sequence. mbedtls's
/// `library/ssl_tls13_server.c` needs the transparency: the statements the
/// parser cut loose from `ssl_tls13_parse_client_hello` sit two `#if` levels
/// below the conditional that holds the truncated function node, so their
/// relation to it is indirect (#3091).
fn cpp_file_scope_items<'tree>(container: Node<'tree>, focus_start: usize) -> Vec<Node<'tree>> {
    let mut cursor = container.walk();
    let mut pending: Vec<Node<'tree>> = container.named_children(&mut cursor).collect();
    pending.reverse();
    let mut items = Vec::new();
    // `pending` holds the remaining items in reverse source order, so the first
    // one past the reference ends the sequence.
    while let Some(item) = pending.pop() {
        if item.start_byte() > focus_start {
            break;
        }
        if CPP_TRANSPARENT_PREPROCESSOR_BRANCHES.contains(&item.kind()) {
            let resume = pending.len();
            let mut branch = item.walk();
            pending.extend(item.named_children(&mut branch));
            pending[resume..].reverse();
            continue;
        }
        items.push(item);
    }
    items
}

/// The C preprocessor conditionals whose arms hold file-scope items.
const CPP_TRANSPARENT_PREPROCESSOR_BRANCHES: &[&str] = &[
    "preproc_elif",
    "preproc_elifdef",
    "preproc_else",
    "preproc_if",
    "preproc_ifdef",
];

/// C statement kinds that no file scope admits, so the parser only emits one
/// there while recovering a function body it closed early.
const CPP_RECOVERED_BODY_STATEMENTS: &[&str] = &[
    "break_statement",
    "case_statement",
    "compound_statement",
    "continue_statement",
    "do_statement",
    "expression_statement",
    "for_statement",
    "goto_statement",
    "if_statement",
    "labeled_statement",
    "return_statement",
    "switch_statement",
    "while_statement",
];

fn smallest_named_node(root: Node<'_>, start: usize, end: usize) -> Option<Node<'_>> {
    let end = end.max(start.saturating_add(1)).min(root.end_byte());
    root.named_descendant_for_byte_range(start, end)
        .or_else(|| root.descendant_for_byte_range(start, end))
}

fn lexical_focus_refusal<'tree>(
    language: Language,
    focus: Node<'tree>,
    parent_of: &dyn Fn(&Node<'tree>) -> Option<Node<'tree>>,
) -> Option<LexicalBindingUnproven> {
    let mut current = focus;
    while let Some(parent) = parent_of(&current) {
        if language == Language::Rust
            && parent.kind() == "field_pattern"
            && parent.child_by_field_name("pattern") == Some(current)
        {
            // A struct-pattern payload declares a binder (or names a pattern
            // item), rather than reading an outer local. Guards are outside
            // this field and retain ordinary value-position lookup.
            return Some(LexicalBindingUnproven::NonLexicalFocus);
        }

        if ["type", "return_type", "superclass", "interfaces"]
            .into_iter()
            .any(|field| parent.child_by_field_name(field) == Some(current))
        {
            // Syntax proves this is not a value use, even if its token is an
            // identifier (for example module in module::Type).
            return Some(LexicalBindingUnproven::NonLexicalFocus);
        }
        if is_parameter_declaration(language, parent.kind())
            || is_parameter_owner(language, parent.kind())
            || is_lexical_scope(language, parent.kind())
        {
            break;
        }
        current = parent;
    }
    if language_support_for_hook(language, "focus_resolves_lexically")
        .is_some_and(|support| !support.focus_resolves_lexically(focus))
    {
        return Some(
            if language == Language::Rust && matches!(focus.kind(), "identifier" | "self") {
                // A refused possible value use must not silently lose a capture.
                LexicalBindingUnproven::Unknown
            } else {
                LexicalBindingUnproven::NonLexicalFocus
            },
        );
    }
    None
}

fn matching_parameter<'tree>(
    language: Language,
    owner: Node<'tree>,
    source: &str,
    identifier: &str,
) -> Result<Option<ParameterBinding<'tree>>, LexicalBindingUnproven> {
    if language_support_for_hook(language, "parameter_owner_has_lexical_bindings")
        .is_some_and(|support| !support.parameter_owner_has_lexical_bindings(owner))
    {
        return Ok(None);
    }
    let roots = parameter_roots_with_step(language, owner, &mut || true)
        .expect("unbounded parameter traversal cannot stop");
    // C++ writes a callable's parameter list in its declarator. An owner with
    // no list there declares no parameters: parser recovery builds such a
    // `function_definition` around a namespace-opening or class-decorating
    // macro token, and its body holds namespace-scope declarations. It has no
    // formal layout, but it shadows nothing. A malformed written list still
    // refuses below.
    if language == Language::Cpp && roots.0.is_empty() {
        return Ok(None);
    }
    // Collect the whole owner before matching. A later malformed declaration
    // cannot turn an earlier name into a complete binding decision.
    let declarations =
        parameter_declarations_from_roots(language, owner, roots, source, &mut || true)
            .ok_or(LexicalBindingUnproven::Unknown)?;
    for declaration in declarations {
        for name in declaration.names {
            if identifier_matches(language, name, source, identifier) {
                return Ok(Some(ParameterBinding {
                    name,
                    declaration: declaration.declaration,
                    kind: declaration.kind,
                }));
            }
        }
    }
    Ok(None)
}

fn parameter_declarations_for_owner_with_step<'tree>(
    language: Language,
    owner: Node<'tree>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Vec<ParameterDeclaration<'tree>>> {
    let roots = parameter_roots_with_step(language, owner, scope_step)?;
    parameter_declarations_from_roots(language, owner, roots, source, scope_step)
}

fn parameter_declarations_from_roots<'tree>(
    language: Language,
    owner: Node<'tree>,
    (ordinary_roots, receiver_roots): (Vec<Node<'tree>>, Vec<Node<'tree>>),
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Vec<ParameterDeclaration<'tree>>> {
    let lambda = is_lambda_owner(language, owner.kind());
    if ordinary_roots.is_empty()
        && matches!(language, Language::Go | Language::Rust | Language::Cpp)
        && !(language == Language::Cpp && owner.kind() == "lambda_expression" && !owner.has_error())
    {
        return None;
    }
    let mut declarations = Vec::new();
    for (root, forced_kind) in ordinary_roots.into_iter().map(|root| (root, None)).chain(
        receiver_roots
            .into_iter()
            .map(|root| (root, Some(DeclarationKind::ReceiverParameter))),
    ) {
        declarations.extend(parameter_declarations_with_step(
            language,
            root,
            lambda,
            forced_kind,
            source,
            scope_step,
        )?);
    }
    declarations.sort_by_key(|declaration| {
        (
            declaration.declaration.start_byte(),
            declaration.declaration.end_byte(),
        )
    });
    Some(declarations)
}

fn parameter_roots_with_step<'tree>(
    language: Language,
    owner: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<(Vec<Node<'tree>>, Vec<Node<'tree>>)> {
    let owner = match language_support_for_hook(language, "formal_parameter_source_owner") {
        Some(support) => support.formal_parameter_source_owner(owner, scope_step)?,
        None => owner,
    };
    let mut ordinary_roots = Vec::new();
    for field in ["parameters", "parameter", "class_parameters"] {
        if !push_field_children_with_step(owner, field, &mut ordinary_roots, scope_step) {
            return None;
        }
    }
    if language == Language::CSharp
        && matches!(
            owner.kind(),
            "class_declaration" | "struct_declaration" | "record_declaration"
        )
    {
        let mut cursor = owner.walk();
        for child in owner.named_children(&mut cursor) {
            if !scope_step() {
                return None;
            }
            if child.kind() == "parameter_list" {
                ordinary_roots.push(child);
            }
        }
    }
    // Kotlin's grammar exposes no `parameters` field, so the field-based
    // lookup above finds nothing. A callable's list is an ordinary named child
    // (`function_value_parameters`, `lambda_parameters`); a
    // `primary_constructor` is itself the container of its `class_parameter`s;
    // and a `setter` holds its single parameter directly.
    if language == Language::Kotlin {
        if is_parameter_container(language, owner.kind()) || owner.kind() == "setter" {
            ordinary_roots.push(owner);
        } else {
            let mut cursor = owner.walk();
            for child in owner.named_children(&mut cursor) {
                if !scope_step() {
                    return None;
                }
                if is_parameter_container(language, child.kind()) {
                    ordinary_roots.push(child);
                }
            }
        }
    }

    let mut receiver_roots = Vec::new();
    if !push_field_children_with_step(owner, "receiver", &mut receiver_roots, scope_step) {
        return None;
    }

    // C++ stores the parameter list below the callable declarator rather than
    // directly on the function/lambda node.
    if language == Language::Cpp
        && let Some(declarator) = owner.child_by_field_name("declarator")
    {
        let mut stack = vec![declarator];
        while let Some(node) = stack.pop() {
            if !scope_step() {
                return None;
            }
            if matches!(node.kind(), "parameter_list" | "parameters") {
                ordinary_roots.push(node);
                continue;
            }
            if !push_named_children_with_step(node, &[], &mut stack, scope_step) {
                return None;
            }
        }
    }
    Some((ordinary_roots, receiver_roots))
}

fn is_variadic_parameter(language: Language, parameter: Node<'_>) -> Option<FormalVariadicKind> {
    use FormalVariadicKind::{Both, Keyword, Positional};
    use brokk_bifrost_python::declarations::PythonParameterSplat;
    let kind = parameter.kind();
    match language {
        Language::Java => (kind == "spread_parameter").then_some(Positional),
        Language::Go => (kind == "variadic_parameter_declaration").then_some(Positional),
        Language::JavaScript | Language::TypeScript => (kind == "rest_pattern"
            || parameter
                .child_by_field_name("pattern")
                .is_some_and(|pattern| pattern.kind() == "rest_pattern"))
        .then_some(Positional),
        Language::Python => {
            match brokk_bifrost_python::declarations::python_parameter_splat(parameter) {
                Some(PythonParameterSplat::Positional) => Some(Positional),
                Some(PythonParameterSplat::Keyword) => Some(Keyword),
                None => None,
            }
        }
        Language::Rust => (kind == "variadic_parameter").then_some(Positional),
        Language::Php => (kind == "variadic_parameter").then_some(Both),
        Language::Ruby => match kind {
            "splat_parameter" => Some(Positional),
            "hash_splat_parameter" => Some(Keyword),
            _ => None,
        },
        // Kotlin spells varargs as a `vararg` parameter modifier rather than a
        // distinct parameter node kind, so no kind maps to a variadic slot.
        Language::Cpp | Language::Scala | Language::CSharp | Language::Kotlin | Language::None => {
            None
        }
    }
}

/// Whether `language` writes a callable's receiver into its declared parameter
/// list, so a layout with no receiver slot *proves* the callable takes no
/// receiver (issue #2499).
///
/// Rust spells it `self`, Go spells it in the receiver clause, and Python
/// spells it as the first ordinary parameter -- in all three, the declaration
/// is complete about it. Every other language here binds an instance receiver
/// implicitly, so an absent receiver slot says nothing: Java's
/// `receiver_parameter` exists to carry annotations and is almost never
/// written, and TypeScript's `this` parameter is optional in the same way. A
/// caller that needs the answer for one of those languages must read the
/// declaration's published receiver contract instead.
pub fn receiver_is_declared_parameter(language: Language) -> bool {
    match language {
        Language::Rust | Language::Go | Language::Python => true,
        Language::Java
        | Language::JavaScript
        | Language::TypeScript
        | Language::Kotlin
        | Language::Scala
        | Language::CSharp
        | Language::Cpp
        | Language::Php
        | Language::Ruby
        | Language::None => false,
    }
}

/// The span of the default expression `parameter` declares, read as a named
/// field of the parameter node (issue #2499).
///
/// Every entry below is a grammar field whose only content is the written
/// default: Python's `value`, TypeScript's `value`, JavaScript's
/// `assignment_pattern` right-hand side, and the `default_value` field Scala,
/// C++ and PHP all spell the same way. A positional grammar shape is handled
/// structurally by its registered language capability. A language without
/// either form -- C#, whose default is an
/// unnamed `expression` child among modifiers and attributes -- reports
/// `None` rather than a guess, and simply mints no `defaulted` binding row.
///
/// Java, Go and Rust have no parameter defaults in the language, so `None`
/// there is the complete answer rather than a gap.
fn parameter_default_range(language: Language, parameter: Node<'_>) -> Option<Range> {
    let value = crate::analyzer::languages::language_knowledge(language)
        .and_then(|support| support.positional_parameter_default(parameter))
        .or_else(|| match language {
            Language::Python | Language::Ruby => parameter.child_by_field_name("value"),
            Language::JavaScript | Language::TypeScript => parameter
                .child_by_field_name("value")
                .or_else(|| parameter.child_by_field_name("right")),
            Language::Scala | Language::Cpp | Language::Php => {
                parameter.child_by_field_name("default_value")
            }
            Language::Java
            | Language::Go
            | Language::Rust
            | Language::CSharp
            | Language::Kotlin
            | Language::None => None,
        });
    value.map(node_range)
}

#[cfg(test)]
fn parameter_bindings<'tree>(
    language: Language,
    root: Node<'tree>,
    lambda: bool,
    forced_kind: Option<DeclarationKind>,
    source: &str,
) -> Vec<ParameterBinding<'tree>> {
    parameter_bindings_with_step(language, root, lambda, forced_kind, source, &mut || true)
        .expect("valid fixture parameter declarations")
}

#[cfg(test)]
fn parameter_bindings_with_step<'tree>(
    language: Language,
    root: Node<'tree>,
    lambda: bool,
    forced_kind: Option<DeclarationKind>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Vec<ParameterBinding<'tree>>> {
    let declarations =
        parameter_declarations_with_step(language, root, lambda, forced_kind, source, scope_step)?;
    Some(
        declarations
            .into_iter()
            .flat_map(|declaration| {
                declaration
                    .names
                    .into_iter()
                    .map(move |name| ParameterBinding {
                        name,
                        declaration: declaration.declaration,
                        kind: declaration.kind,
                    })
            })
            .collect(),
    )
}

fn parameter_declarations_with_step<'tree>(
    language: Language,
    root: Node<'tree>,
    lambda: bool,
    forced_kind: Option<DeclarationKind>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Vec<ParameterDeclaration<'tree>>> {
    if !scope_step() {
        return None;
    }
    let mut declarations = Vec::new();
    if !is_parameter_container(language, root.kind())
        && is_direct_parameter_binding(language, root.kind())
    {
        let kind = forced_kind.unwrap_or(if lambda {
            DeclarationKind::LambdaParameter
        } else {
            DeclarationKind::Parameter
        });
        declarations.push(ParameterDeclaration {
            names: binding_name_nodes_with_step(language, root, true, scope_step)?,
            declaration: root,
            kind,
            positions: 1,
            variadic: is_variadic_parameter(language, root),
        });
        return Some(declarations);
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !scope_step() {
            return None;
        }
        // The C++ formal-role reader below refuses every recovery node except
        // the exact shapes it proves, so it owns that decision for C++ lists.
        if is_parameter_container(language, node.kind())
            && (node.is_missing() || node.has_error() && language != Language::Cpp)
        {
            return None;
        }
        if node != root && is_parameter_owner(language, node.kind()) {
            continue;
        }
        if language == Language::Rust && matches!(node.kind(), "attributes" | "attribute_item") {
            continue;
        }

        if is_parameter_container(language, node.kind())
            && let Some(syntax) = language_support_for_hook(language, "formal_parameter_syntax")
                .and_then(|support| support.formal_parameter_syntax(node, scope_step))
        {
            for formal in syntax? {
                declarations.push(ParameterDeclaration {
                    declaration: formal.anchor,
                    names: vec![formal.name],
                    kind: forced_kind.unwrap_or(if lambda {
                        DeclarationKind::LambdaParameter
                    } else {
                        DeclarationKind::Parameter
                    }),
                    positions: 1,
                    variadic: formal.variadic.then_some(FormalVariadicKind::Positional),
                });
            }
            continue;
        }

        if language == Language::Go && node.kind() == "parameter_list" {
            // The Go adapter already classifies each grouped declaration by its
            // grammar fields. Its type child points back to the exact
            // declaration, including when no name was written.
            for child in node.children(&mut node.walk()) {
                if !scope_step() {
                    return None;
                }
                if child.has_error() || child.is_missing() {
                    return None;
                }
                if child.is_named()
                    && !matches!(
                        child.kind(),
                        "parameter_declaration" | "variadic_parameter_declaration" | "comment"
                    )
                {
                    return None;
                }
                for field_child in child.children(&mut child.walk()) {
                    if !scope_step() || field_child.has_error() || field_child.is_missing() {
                        return None;
                    }
                }
            }
            for syntax in brokk_bifrost_go::declarations::go_parameter_syntax(node) {
                if !scope_step() {
                    return None;
                }
                let ty = syntax.type_node?;
                let declaration = ty.parent()?;
                if !matches!(
                    declaration.kind(),
                    "parameter_declaration" | "variadic_parameter_declaration"
                ) || declaration.child_by_field_name("type") != Some(ty)
                    || ty.has_error()
                    || ty.is_missing()
                {
                    return None;
                }
                let positions = syntax.name_nodes.len().max(1);
                declarations.push(ParameterDeclaration {
                    declaration,
                    names: syntax.name_nodes,
                    kind: forced_kind.unwrap_or(if lambda {
                        DeclarationKind::LambdaParameter
                    } else {
                        DeclarationKind::Parameter
                    }),
                    positions,
                    variadic: syntax.variadic.then_some(FormalVariadicKind::Positional),
                });
            }
            continue;
        }

        if language == Language::Cpp && matches!(node.kind(), "parameter_list" | "parameters") {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if !scope_step() {
                    return None;
                }
                match brokk_bifrost_cpp::declarations::cpp_formal_role_with_step(
                    child,
                    source,
                    &mut *scope_step,
                ) {
                    Ok(brokk_bifrost_cpp::declarations::CppFormalRole::Declared {
                        parameter,
                        name,
                        receiver,
                        variadic,
                        ..
                    }) => {
                        declarations.push(ParameterDeclaration {
                            names: name.into_iter().collect(),
                            declaration: parameter,
                            kind: if receiver {
                                DeclarationKind::ReceiverParameter
                            } else {
                                forced_kind.unwrap_or(if lambda {
                                    DeclarationKind::LambdaParameter
                                } else {
                                    DeclarationKind::Parameter
                                })
                            },
                            positions: 1,
                            variadic: variadic.then_some(FormalVariadicKind::Positional),
                        });
                    }
                    Ok(brokk_bifrost_cpp::declarations::CppFormalRole::Ellipsis) => {
                        declarations.push(ParameterDeclaration {
                            names: Vec::new(),
                            declaration: child,
                            kind: DeclarationKind::Parameter,
                            positions: 1,
                            variadic: Some(FormalVariadicKind::Positional),
                        });
                    }
                    Ok(
                        brokk_bifrost_cpp::declarations::CppFormalRole::Void
                        | brokk_bifrost_cpp::declarations::CppFormalRole::Other,
                    ) => {}
                    Err(_) => return None,
                }
            }
            continue;
        }

        if is_parameter_declaration(language, node.kind()) {
            if node.has_error() || node.is_missing() {
                return None;
            }
            let required_fields: &[&str] = match (language, node.kind()) {
                (Language::Go, _) => &["type"],
                (Language::Rust, "parameter") => &["pattern", "type"],
                _ => &[],
            };
            for field in required_fields {
                if !scope_step()
                    || node
                        .child_by_field_name(field)
                        .is_none_or(|child| child.has_error() || child.is_missing())
                {
                    return None;
                }
            }
            let kind = forced_kind.unwrap_or_else(|| {
                if (language == Language::Rust
                    && brokk_bifrost_rust::declarations::rust_parameter_is_receiver(node))
                    || (language == Language::Java && node.kind() == "receiver_parameter")
                {
                    DeclarationKind::ReceiverParameter
                } else if lambda {
                    DeclarationKind::LambdaParameter
                } else {
                    DeclarationKind::Parameter
                }
            });
            let names = binding_name_nodes_with_step(language, node, true, scope_step)?;
            let positions = if language == Language::Go {
                names.len().max(1)
            } else {
                1
            };
            declarations.push(ParameterDeclaration {
                names,
                declaration: node,
                kind,
                positions,
                variadic: {
                    if !scope_step() {
                        return None;
                    }
                    is_variadic_parameter(language, node)
                },
            });
            continue;
        }

        // Several grammars represent untyped lambda/closure parameters as a
        // naked binding pattern directly beneath their parameter container.
        if is_parameter_container(language, root.kind())
            && node != root
            && (is_direct_parameter_binding(language, node.kind())
                || language == Language::Rust
                    && root.kind() == "closure_parameters"
                    && node.kind() == "_")
        {
            declarations.push(ParameterDeclaration {
                names: if node.kind() == "_" {
                    Vec::new()
                } else {
                    binding_name_nodes_with_step(language, node, true, scope_step)?
                },
                declaration: node,
                kind: forced_kind.unwrap_or(if lambda {
                    DeclarationKind::LambdaParameter
                } else {
                    DeclarationKind::Parameter
                }),
                positions: 1,
                variadic: is_variadic_parameter(language, node),
            });
            continue;
        }

        if language == Language::Rust && node.kind() == "closure_parameters" {
            for child in node.children(&mut node.walk()) {
                if !scope_step() {
                    return None;
                }
                if child.kind() == "_" || child.is_named() {
                    stack.push(child);
                }
            }
        } else if !push_named_children_with_step(node, &[], &mut stack, scope_step) {
            return None;
        }
    }
    Some(declarations)
}

/// Structural preparation. Shared entries live in the provider retention budget
/// and use content and structural scope keys; eviction only causes rebuilding.
#[derive(Default)]
#[doc(hidden)]
pub struct LexicalScopeCandidateIndex {
    scopes: crate::hash::HashMap<usize, IndexedLexicalScope>,
    shared: Option<(LexicalIndexCache, crate::analyzer::semantic::StableDigest)>,
    work: LexicalIndexWork,
}

/// Deterministic work owned by this exact-tree index, never global telemetry.
#[derive(Debug, Default, Clone, Copy)]
pub struct LexicalIndexWork {
    pub scope_builds: usize,
    pub build_visits: usize,
    pub candidate_examinations: usize,
}

/// Provider-owned, content-keyed and evictable structural scope cache.
#[doc(hidden)]
pub type LexicalIndexCache = brokk_bifrost_core::retention_budget::BudgetRegion<
    crate::analyzer::semantic::StableDigest,
    IndexedLexicalScope,
>;

#[doc(hidden)]
pub fn lexical_index_cache(
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> LexicalIndexCache {
    budget.region("semantic.lexical_indexes", None)
}

impl LexicalScopeCandidateIndex {
    pub fn shared(
        cache: LexicalIndexCache,
        content: crate::analyzer::semantic::StableDigest,
    ) -> Self {
        Self {
            shared: Some((cache, content)),
            ..Self::default()
        }
    }
    fn shared_scope(
        &mut self,
        language: Language,
        scope: Node<'_>,
        source: &str,
    ) -> brokk_bifrost_core::retention_budget::BudgetedValue<IndexedLexicalScope> {
        let (cache, content) = self.shared.as_ref().expect("shared index owns its region");
        let mut key = crate::analyzer::semantic::LengthDelimitedDigest::new(b"lexical.scope.v1");
        key.push(content.as_bytes());
        key.push(&scope.start_byte().to_le_bytes());
        key.push(&scope.end_byte().to_le_bytes());
        key.push(&scope.kind_id().to_le_bytes());
        let key = key.finish();
        if let Some(value) = cache.get(&key) {
            brokk_bifrost_core::retention_budget::BudgetedValue::Retained(value)
        } else {
            let prepared = IndexedLexicalScope::build(language, scope, source);
            {
                self.work.scope_builds += 1;
                self.work.build_visits += prepared.nodes.len();
            }
            cache.insert(key, prepared)
        }
    }

    fn unproven_scope_start(
        &mut self,
        language: Language,
        scope: Node<'_>,
        source: &str,
    ) -> Option<usize> {
        if self.shared.is_some() {
            self.shared_scope(language, scope, source).unproven_start
        } else {
            let prepared = self.scopes.entry(scope.id()).or_insert_with(|| {
                let prepared = IndexedLexicalScope::build(language, scope, source);
                self.work.scope_builds += 1;
                self.work.build_visits += prepared.nodes.len();
                prepared
            });
            prepared.unproven_start
        }
    }

    pub fn work(&self) -> LexicalIndexWork {
        self.work
    }
}

#[derive(Default)]
pub struct IndexedLexicalScope {
    // The earliest unmodeled binding syntax in this exact immutable scope.
    // Keep the absence proof with the existing budgeted preparation so a
    // warm indexed lookup does not rescan the scope for each name.
    unproven_start: Option<usize>,
    nodes: Vec<IndexedLexicalNode>,
    names: crate::hash::HashMap<String, Vec<usize>>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for IndexedLexicalScope {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::hash::allocated_vec_slot_bytes(&self.nodes)
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(String, Vec<usize>)>(
                self.names.capacity(),
            )
            + self
                .names
                .iter()
                .map(|(name, entries)| {
                    allocation_size(name.capacity())
                        + brokk_bifrost_core::hash::allocated_vec_slot_bytes(entries)
                })
                .sum::<usize>()
    }
}

type SelectedLexicalPaths<'a> =
    crate::hash::HashMap<(usize, usize, u16), Vec<&'a IndexedLexicalNode>>;

struct IndexedLexicalNode {
    id: (usize, usize, u16),
    range: std::ops::Range<usize>,
    parent: Option<usize>,
}

impl IndexedLexicalScope {
    fn build(language: Language, scope: Node<'_>, source: &str) -> Self {
        let patterns = language_support_for_hook(language, "lexical_pattern_bindings")
            .and_then(|support| support.lexical_pattern_bindings());
        let mut result = Self {
            unproven_start: (language == Language::Rust)
                .then(|| rust_scope_unproven_start(scope))
                .flatten(),
            ..Self::default()
        };
        let mut stack = Vec::new();
        stack.extend(
            (0..scope.named_child_count())
                .rev()
                .map(|i| (scope.named_child(i).expect("named child exists"), None)),
        );
        while let Some((node, parent)) = stack.pop() {
            let index = result.nodes.len();
            result.nodes.push(IndexedLexicalNode {
                id: (node.start_byte(), node.end_byte(), node.kind_id()),
                range: node.byte_range(),
                parent,
            });
            let mut names = Vec::new();
            if matches!(language, Language::JavaScript | Language::TypeScript)
                && matches!(
                    node.kind(),
                    "function_declaration" | "generator_function_declaration" | "class_declaration"
                )
                && let Some(name) = node.child_by_field_name("name")
            {
                names.push(name);
            }
            // This check precedes pruning just as hoisting does in the reference.
            if is_parameter_owner(language, node.kind())
                || is_nested_scope(language, node.kind())
                || is_parameter_declaration(language, node.kind())
            {
                for name in names {
                    result.add_name(language, name, source, index);
                }
                continue;
            }
            if let Some(declaration) = patterns.and_then(|p| (p.declaration_for_name)(node))
                && (!is_local_declaration(language, declaration.kind())
                    || declaration.id() == scope.id())
            {
                // A local declaration already contributes its binders under
                // the declaration node below. The pattern hook would add the
                // same declaration again under the name node, charging one
                // candidate twice. A pattern scope that is itself the local
                // declaration has no such node among its indexed children,
                // so keep that entry.
                names.push(node);
            }
            if is_local_declaration(language, node.kind()) {
                names.extend(binding_name_nodes(language, node, false));
            }
            for name in names {
                result.add_name(language, name, source, index);
            }
            // Focus-dependent pruning is deliberately deferred to lookup.
            // Retain the ancestor chain once, rather than copying it per name.
            stack.extend((0..node.named_child_count()).rev().map(|i| {
                (
                    node.named_child(i).expect("named child exists"),
                    Some(index),
                )
            }));
        }
        result
    }

    fn add_name(&mut self, language: Language, name: Node<'_>, source: &str, index: usize) {
        if let Some(text) = source.get(name.byte_range()) {
            let text = if language == Language::Php {
                text.strip_prefix('$').unwrap_or(text)
            } else {
                text
            };
            self.names.entry(text.to_owned()).or_default().push(index);
        }
    }

    fn selected_paths(
        &self,
        language: Language,
        identifier: &str,
    ) -> Option<SelectedLexicalPaths<'_>> {
        let identifier = if language == Language::Php {
            identifier.strip_prefix('$').unwrap_or(identifier)
        } else {
            identifier
        };
        let mut selected = crate::hash::HashSet::default();
        for &candidate in self.names.get(identifier).into_iter().flatten() {
            let mut cursor = Some(candidate);
            while let Some(index) = cursor {
                if !selected.insert(index) {
                    break;
                }
                cursor = self.nodes[index].parent;
            }
        }
        let mut selected: Vec<_> = selected.into_iter().collect();
        selected.sort_unstable();
        // Tree-sitter can nest nodes that share a byte range and kind during
        // error recovery. Keying children by that structural id would then
        // merge two parents' buckets and could re-visit a node through its own
        // bucket. The reference walk has no such mapping, so fall back to it.
        let mut ids = crate::hash::HashSet::default();
        if selected
            .iter()
            .any(|&index| !ids.insert(self.nodes[index].id))
        {
            return None;
        }
        let mut children =
            crate::hash::HashMap::<(usize, usize, u16), Vec<&IndexedLexicalNode>>::default();
        for index in selected {
            let node = &self.nodes[index];
            let parent = node
                .parent
                .map(|i| self.nodes[i].id)
                .unwrap_or((usize::MAX, 0, 0));
            children.entry(parent).or_default().push(node);
        }
        Some(children)
    }
}

fn candidate_children<'tree>(
    scope: Node<'tree>,
    node: Node<'tree>,
    selected: Option<&SelectedLexicalPaths<'_>>,
) -> Vec<Node<'tree>> {
    if let Some(selected) = selected {
        let key = if node.id() == scope.id() {
            (usize::MAX, 0, 0)
        } else {
            (node.start_byte(), node.end_byte(), node.kind_id())
        };
        return selected
            .get(&key)
            .into_iter()
            .flatten()
            .rev()
            .map(|entry| {
                let mut found = scope
                    .named_descendant_for_byte_range(entry.range.start, entry.range.end)
                    .expect("indexed node belongs to scope");
                while (found.start_byte(), found.end_byte(), found.kind_id()) != entry.id {
                    found = found.parent().expect("indexed node id belongs to scope");
                }
                found
            })
            .collect();
    }
    (0..node.named_child_count())
        .rev()
        .map(|i| node.named_child(i).expect("named child exists"))
        .collect()
}

/// The header binder of `identifier` that `statement` makes visible at the
/// focus, where `child` is the child of `statement` on the path to the focus.
/// Every binder is visible in the body. In a sequential header a binder is
/// also visible in the binders after it, but not in its own declaration, and
/// the nearest preceding one wins. A focus on a binder name is that binder's
/// own declaration site; anywhere else in the statement no binder is visible.
fn header_binding(
    language: Language,
    statement: Node<'_>,
    child: Node<'_>,
    focus: Node<'_>,
    source: &str,
    focus_start: usize,
    identifier: &str,
) -> Option<LexicalDefinition> {
    let header = language_support_for_hook(language, "scope_header")?.scope_header(statement)?;
    let in_body = child.id() == header.body.id();
    let in_sequential_header = header
        .sequential_header
        .is_some_and(|region| region.id() == child.id());
    let definition = |name: Node<'_>, declaration: Node<'_>| LexicalDefinition {
        source_file: None,
        identifier: identifier.to_owned(),
        kind: local_declaration_kind(declaration.kind()),
        name_range: node_range(name),
        declaration_range: node_range(declaration),
    };
    let mut nearest = None;
    for binder in &header.binders {
        for name in binding_name_nodes(language, binder.pattern, false) {
            if !identifier_matches(language, name, source, identifier) {
                continue;
            }
            if name.id() == focus.id() {
                return Some(definition(name, binder.declaration));
            }
            if (in_body || (in_sequential_header && binder.declaration.end_byte() <= focus_start))
                && nearest.is_none_or(|(best, _): (Node<'_>, Node<'_>)| {
                    name.start_byte() > best.start_byte()
                })
            {
                nearest = Some((name, binder.declaration));
            }
        }
    }
    nearest.map(|(name, declaration)| definition(name, declaration))
}

/// The declaration nodes of the header binders `node` owns, recorded so that
/// a scan of an enclosing block does not read them as ordinary locals. The
/// scan visits a statement before its descendants, so a binder is recorded
/// before the scan reaches it.
fn record_header_binders(
    support: Option<&'static dyn crate::analyzer::languages::LanguageSupport>,
    node: Node<'_>,
    header_binders: &mut Vec<usize>,
) {
    if let Some(header) = support.and_then(|support| support.scope_header(node)) {
        header_binders.extend(header.binders.iter().map(|binder| binder.declaration.id()));
    }
}

fn rust_scope_unproven_start(scope: Node<'_>) -> Option<usize> {
    let mut earliest: Option<usize> = None;
    let mut pending = vec![scope];
    while let Some(part) = pending.pop() {
        if part != scope
            && (is_nested_scope(Language::Rust, part.kind())
                || is_parameter_owner(Language::Rust, part.kind()))
        {
            continue;
        }
        // Missing/error declarations and unsupported generic or macro
        // patterns cannot prove that no local was introduced. Macro
        // invocations and definitions themselves are intentionally excluded.
        if part.is_error()
            || part.is_missing()
            || matches!(
                part.kind(),
                "generic_pattern"
                    | "token_binding_pattern"
                    | "token_repetition_pattern"
                    | "token_tree_pattern"
            )
        {
            earliest = Some(earliest.map_or(part.start_byte(), |at| at.min(part.start_byte())));
        }
        if !matches!(part.kind(), "macro_invocation" | "macro_definition") {
            push_named_children(part, &mut pending);
        }
    }
    earliest
}

fn rust_declaration_not_yet_visible(language: Language, node: Node<'_>, focus: usize) -> bool {
    language == Language::Rust
        && node.end_byte() > focus
        && !(node.kind() == "for_expression"
            && node
                .child_by_field_name("body")
                .is_some_and(|body| body.start_byte() <= focus && focus < body.end_byte()))
}

/// The local binder in `scope` that a read of `identifier` at `focus_start`
/// resolves to. The nearest declaration whose bound name precedes the focus
/// wins; a hoisted declaration name (JS/TS function or class, or a JS/TS `var`
/// binder anywhere in the enclosing callable) is the fallback because source
/// order does not limit its visibility.
#[allow(clippy::too_many_arguments)]
fn scope_matching_local(
    language: Language,
    scope: Node<'_>,
    source: &str,
    focus: Node<'_>,
    focus_start: usize,
    identifier: &str,
    patterns: Option<LexicalPatternBindings>,
) -> Result<Option<LexicalDefinition>, LexicalBindingUnproven> {
    // Read the guards from the reference itself. A recovered function body is
    // not an ancestor of the statements the parser cut loose from it, so
    // locating the reference inside `scope` would answer `None` there and drop
    // the guard test that keeps a contradicting branch's declaration out.
    let reference_guards = (language == Language::Cpp)
        .then(|| preprocessor_guard_environment(focus, source))
        .flatten();
    let mut nearest_before: Option<(Node<'_>, Node<'_>)> = None;
    let mut first_any: Option<(Node<'_>, Node<'_>)> = None;
    let mut hoisted: Option<(Node<'_>, Node<'_>)> = None;
    let header_support = language_support_for_hook(language, "scope_header");
    let mut header_binders = Vec::new();
    let mut stack = Vec::new();
    stack.extend((0..scope.named_child_count()).rev().map(|index| {
        (
            scope.named_child(index).expect("named child exists"),
            true,
            true,
        )
    }));
    while let Some((node, ordinary_bindings_visible, pattern_bindings_visible)) = stack.pop() {
        record_header_binders(header_support, node, &mut header_binders);
        // Function declarations are hoisted and class declarations shadow through their TDZ,
        // so source order does not limit declaration-name visibility.
        if hoisted.is_none()
            && js_ts_scope_declaration_matches(language, node, source, identifier)
            && let Some(name) = node.child_by_field_name("name")
        {
            hoisted = Some((name, node));
        }
        if is_parameter_owner(language, node.kind())
            || is_nested_scope(language, node.kind())
            || is_parameter_declaration(language, node.kind())
        {
            continue;
        }
        if let Some(patterns) = patterns
            && (patterns.is_scope)(node.kind())
            && !is_local_declaration(language, node.kind())
        {
            // Inspect pattern binders in every admitted scope. Ordinary
            // locals remain confined; a pattern can cross this boundary only
            // when its language permits it and proves reference visibility.
            let contains_focus = node.start_byte() <= focus_start && focus_start < node.end_byte();
            let bindings_visible = pattern_bindings_visible
                && (contains_focus || (patterns.bindings_may_escape_scope)(node.kind()));
            stack.extend((0..node.named_child_count()).rev().map(|index| {
                (
                    node.named_child(index).expect("named child exists"),
                    false,
                    bindings_visible,
                )
            }));
            continue;
        }
        let starts_after_focus = node.start_byte() > focus_start;
        let support = language_support_for_hook(language, "local_declaration_binding_scope");
        let binding_scope =
            support.and_then(|support| support.local_declaration_binding_scope(node));
        if starts_after_focus
            && binding_scope.is_none()
            && !support
                .is_some_and(|support| support.knowledge().scans_local_declarations_after_focus())
        {
            continue;
        }
        if pattern_bindings_visible
            && let Some(patterns) = patterns
            && let Some(declaration) = (patterns.declaration_for_name)(node)
            && node.start_byte() < focus_start
            && identifier_matches(language, node, source, identifier)
            && nearest_before.is_none_or(|(best, _)| node.start_byte() > best.start_byte())
            && (patterns.visible_at)(declaration, focus).ok_or(LexicalBindingUnproven::Unknown)?
        {
            nearest_before = Some((node, declaration));
        }
        if is_local_declaration(language, node.kind()) {
            if binding_scope.is_some_and(|binding| binding.scope.id() != scope.id()) {
                continue;
            }
            if starts_after_focus && binding_scope.is_none() {
                continue;
            }
            if rust_declaration_not_yet_visible(language, node, focus_start) {
                continue;
            }
            if crate::analyzer::languages::language_knowledge(language)
                .is_some_and(|support| support.skips_local_declaration(node, source))
            {
                continue;
            }
            if language == Language::Cpp
                && reference_guards.as_ref().is_some_and(|reference| {
                    !preprocessor_guard_environment(node, source).is_some_and(|required| {
                        guard_requirements_hold_at_reference(&required, Some(reference))
                    })
                })
            {
                continue;
            }
            if language == Language::Scala
                && node.kind() == "enumerator"
                && !scala_enumerator_binding_visible_at(node, focus_start)
            {
                continue;
            }
            if language == Language::Scala
                && matches!(node.kind(), "val_definition" | "var_definition")
                && (!scala_has_value_definition_keyword(node)
                    || node.child_by_field_name("pattern").is_none())
            {
                continue;
            }
            // A header binder is visible only through its statement's header
            // (`header_binding`); its pattern binders are still read below.
            let names = if header_binders.contains(&node.id()) {
                Vec::new()
            } else {
                binding_name_nodes(language, node, false)
            };
            for name in names {
                if !identifier_matches(language, name, source, identifier)
                    || (!ordinary_bindings_visible
                        && patterns
                            .and_then(|patterns| (patterns.declaration_for_name)(name))
                            .is_none())
                {
                    continue;
                }
                if let Some(patterns) = patterns
                    && let Some(pattern) = (patterns.declaration_for_name)(name)
                    && (!pattern_bindings_visible
                        || !(patterns.visible_at)(pattern, focus)
                            .ok_or(LexicalBindingUnproven::Unknown)?)
                {
                    continue;
                }
                if first_any.is_none() {
                    first_any = Some((name, node));
                }
                if name.start_byte() < focus_start
                    && nearest_before.is_none_or(|(best, _)| name.start_byte() > best.start_byte())
                {
                    nearest_before = Some((name, node));
                }
            }
            if patterns.is_some()
                && node.start_byte() <= focus_start
                && focus_start < node.end_byte()
            {
                stack.extend((0..node.named_child_count()).rev().map(|index| {
                    (
                        node.named_child(index).expect("named child exists"),
                        false,
                        pattern_bindings_visible,
                    )
                }));
            }
            continue;
        }
        stack.extend((0..node.named_child_count()).rev().map(|index| {
            (
                node.named_child(index).expect("named child exists"),
                ordinary_bindings_visible,
                pattern_bindings_visible,
            )
        }));
    }
    let Some((name, declaration)) = nearest_before
        .or(first_any)
        .or(hoisted)
        .or_else(|| js_ts_hoisted_var_binder(language, scope, source, focus_start, identifier))
    else {
        return Ok(None);
    };
    Ok(Some(LexicalDefinition {
        source_file: None,
        identifier: identifier.to_owned(),
        kind: if patterns
            .and_then(|patterns| (patterns.declaration_for_name)(name))
            .is_some()
        {
            DeclarationKind::PatternVariable
        } else {
            local_declaration_kind(declaration.kind())
        },
        name_range: node_range(name),
        declaration_range: node_range(declaration),
    }))
}

#[allow(clippy::too_many_arguments)]
fn scope_matching_local_prepared(
    language: Language,
    scope: Node<'_>,
    source: &str,
    focus: Node<'_>,
    focus_start: usize,
    identifier: &str,
    patterns: Option<LexicalPatternBindings>,
    index: Option<&mut LexicalScopeCandidateIndex>,
) -> Result<Option<LexicalDefinition>, LexicalBindingUnproven> {
    if index.is_none() {
        return scope_matching_local(
            language,
            scope,
            source,
            focus,
            focus_start,
            identifier,
            patterns,
        );
    }
    // Read the guards from the reference itself. A recovered function body is
    // not an ancestor of the statements the parser cut loose from it, so
    // locating the reference inside `scope` would answer `None` there and drop
    // the guard test that keeps a contradicting branch's declaration out.
    let reference_guards = (language == Language::Cpp)
        .then(|| preprocessor_guard_environment(focus, source))
        .flatten();
    let mut nearest_before: Option<(Node<'_>, Node<'_>)> = None;
    let mut first_any: Option<(Node<'_>, Node<'_>)> = None;
    let mut hoisted: Option<(Node<'_>, Node<'_>)> = None;
    let mut shared_value = None;
    let prepared = index.and_then(|index| {
        let prepared = if index.shared.is_some() {
            shared_value = Some(index.shared_scope(language, scope, source));
            if matches!(
                shared_value,
                Some(brokk_bifrost_core::retention_budget::BudgetedValue::RequestOwned { .. })
            ) {
                return None;
            }
            &**shared_value.as_ref().unwrap()
        } else {
            index.scopes.entry(scope.id()).or_insert_with(|| {
                let prepared = IndexedLexicalScope::build(language, scope, source);
                {
                    index.work.scope_builds += 1;
                    index.work.build_visits += prepared.nodes.len();
                }
                prepared
            })
        };
        #[cfg(any(test, feature = "test-support"))]
        {
            let name = if language == Language::Php {
                identifier.strip_prefix('$').unwrap_or(identifier)
            } else {
                identifier
            };
            index.work.candidate_examinations += prepared.names.get(name).map_or(0, Vec::len);
        }
        Some(prepared)
    });
    let selected = prepared
        .as_ref()
        .and_then(|scope| scope.selected_paths(language, identifier));
    let header_support = language_support_for_hook(language, "scope_header");
    let mut header_binders = Vec::new();
    let mut stack = Vec::new();
    stack.extend(
        candidate_children(scope, scope, selected.as_ref())
            .into_iter()
            .map(|node| (node, true, true)),
    );
    while let Some((node, ordinary_bindings_visible, pattern_bindings_visible)) = stack.pop() {
        record_header_binders(header_support, node, &mut header_binders);
        // Function declarations are hoisted and class declarations shadow through their TDZ,
        // so source order does not limit declaration-name visibility.
        if hoisted.is_none()
            && js_ts_scope_declaration_matches(language, node, source, identifier)
            && let Some(name) = node.child_by_field_name("name")
        {
            hoisted = Some((name, node));
        }
        if is_parameter_owner(language, node.kind())
            || is_nested_scope(language, node.kind())
            || is_parameter_declaration(language, node.kind())
        {
            continue;
        }
        if let Some(patterns) = patterns
            && (patterns.is_scope)(node.kind())
            && !is_local_declaration(language, node.kind())
        {
            // Inspect pattern binders in every admitted scope. Ordinary
            // locals remain confined; a pattern can cross this boundary only
            // when its language permits it and proves reference visibility.
            let contains_focus = node.start_byte() <= focus_start && focus_start < node.end_byte();
            let bindings_visible = pattern_bindings_visible
                && (contains_focus || (patterns.bindings_may_escape_scope)(node.kind()));
            stack.extend(
                candidate_children(scope, node, selected.as_ref())
                    .into_iter()
                    .map(|child| (child, false, bindings_visible)),
            );
            continue;
        }
        let starts_after_focus = node.start_byte() > focus_start;
        let support = language_support_for_hook(language, "local_declaration_binding_scope");
        let binding_scope =
            support.and_then(|support| support.local_declaration_binding_scope(node));
        if starts_after_focus
            && binding_scope.is_none()
            && !support
                .is_some_and(|support| support.knowledge().scans_local_declarations_after_focus())
        {
            continue;
        }
        if pattern_bindings_visible
            && let Some(patterns) = patterns
            && let Some(declaration) = (patterns.declaration_for_name)(node)
            && node.start_byte() < focus_start
            && identifier_matches(language, node, source, identifier)
            && nearest_before.is_none_or(|(best, _)| node.start_byte() > best.start_byte())
            && (patterns.visible_at)(declaration, focus).ok_or(LexicalBindingUnproven::Unknown)?
        {
            nearest_before = Some((node, declaration));
        }
        if is_local_declaration(language, node.kind()) {
            if binding_scope.is_some_and(|binding| binding.scope.id() != scope.id()) {
                continue;
            }
            if starts_after_focus && binding_scope.is_none() {
                continue;
            }
            if rust_declaration_not_yet_visible(language, node, focus_start) {
                continue;
            }
            if crate::analyzer::languages::language_knowledge(language)
                .is_some_and(|support| support.skips_local_declaration(node, source))
            {
                continue;
            }
            if language == Language::Cpp
                && reference_guards.as_ref().is_some_and(|reference| {
                    !preprocessor_guard_environment(node, source).is_some_and(|required| {
                        guard_requirements_hold_at_reference(&required, Some(reference))
                    })
                })
            {
                continue;
            }
            if language == Language::Scala
                && node.kind() == "enumerator"
                && !scala_enumerator_binding_visible_at(node, focus_start)
            {
                continue;
            }
            if language == Language::Scala
                && matches!(node.kind(), "val_definition" | "var_definition")
                && (!scala_has_value_definition_keyword(node)
                    || node.child_by_field_name("pattern").is_none())
            {
                continue;
            }
            // A header binder is visible only through its statement's header
            // (`header_binding`); its pattern binders are still read below.
            let names = if header_binders.contains(&node.id()) {
                Vec::new()
            } else {
                binding_name_nodes(language, node, false)
            };
            for name in names {
                if !identifier_matches(language, name, source, identifier)
                    || (!ordinary_bindings_visible
                        && patterns
                            .and_then(|patterns| (patterns.declaration_for_name)(name))
                            .is_none())
                {
                    continue;
                }
                if let Some(patterns) = patterns
                    && let Some(pattern) = (patterns.declaration_for_name)(name)
                    && (!pattern_bindings_visible
                        || !(patterns.visible_at)(pattern, focus)
                            .ok_or(LexicalBindingUnproven::Unknown)?)
                {
                    continue;
                }
                if first_any.is_none() {
                    first_any = Some((name, node));
                }
                if name.start_byte() < focus_start
                    && nearest_before.is_none_or(|(best, _)| name.start_byte() > best.start_byte())
                {
                    nearest_before = Some((name, node));
                }
            }
            if patterns.is_some()
                && node.start_byte() <= focus_start
                && focus_start < node.end_byte()
            {
                stack.extend(
                    candidate_children(scope, node, selected.as_ref())
                        .into_iter()
                        .map(|child| (child, false, pattern_bindings_visible)),
                );
            }
            continue;
        }
        stack.extend(
            candidate_children(scope, node, selected.as_ref())
                .into_iter()
                .map(|child| (child, ordinary_bindings_visible, pattern_bindings_visible)),
        );
    }
    let Some((name, declaration)) = nearest_before
        .or(first_any)
        .or(hoisted)
        .or_else(|| js_ts_hoisted_var_binder(language, scope, source, focus_start, identifier))
    else {
        return Ok(None);
    };
    Ok(Some(LexicalDefinition {
        source_file: None,
        identifier: identifier.to_owned(),
        kind: if patterns
            .and_then(|patterns| (patterns.declaration_for_name)(name))
            .is_some()
        {
            DeclarationKind::PatternVariable
        } else {
            local_declaration_kind(declaration.kind())
        },
        name_range: node_range(name),
        declaration_range: node_range(declaration),
    }))
}

/// Best-effort declaration kind for a local binder, keyed by the declaration
/// node's grammar kind across languages. Anything unrecognized is an ordinary
/// local variable.
fn local_declaration_kind(kind: &str) -> DeclarationKind {
    match kind {
        "catch_formal_parameter" | "catch_clause" | "catch_declaration" | "catch_block" => {
            DeclarationKind::CatchParameter
        }
        "enhanced_for_statement"
        | "for_in_statement"
        | "for_each_statement"
        | "for_statement"
        | "for_expression"
        | "range_clause"
        | "enumerator" => DeclarationKind::EnhancedForVariable,
        "resource" => DeclarationKind::ResourceVariable,
        "type_pattern" | "case_clause" => DeclarationKind::PatternVariable,
        _ => DeclarationKind::LocalVariable,
    }
}

fn js_ts_scope_declaration_matches(
    language: Language,
    node: Node<'_>,
    source: &str,
    identifier: &str,
) -> bool {
    if !matches!(language, Language::JavaScript | Language::TypeScript)
        || !matches!(
            node.kind(),
            "function_declaration" | "generator_function_declaration" | "class_declaration"
        )
    {
        return false;
    }
    node.child_by_field_name("name")
        .is_some_and(|name| identifier_matches(language, name, source, identifier))
}

/// The `var` binder for `identifier` that JS/TS hoists over `scope`.
///
/// `scope_matching_local` reads declarations in source order and prunes nested
/// blocks, which is right for `let`/`const` but wrong for `var`: a `var` binds
/// to its enclosing callable, so it is visible before its declaration and after
/// the inner block that declares it. Nested callables are pruned because a
/// `var` inside one binds there instead; `js_ts_var_declarator_binding_scope`
/// stays the authority on both the `var`-versus-lexical distinction and the
/// scope a binder attaches to.
fn js_ts_hoisted_var_binder<'tree>(
    language: Language,
    scope: Node<'tree>,
    source: &str,
    focus_start: usize,
    identifier: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    if !matches!(language, Language::JavaScript | Language::TypeScript) {
        return None;
    }
    let mut nearest_before: Option<(Node<'tree>, Node<'tree>)> = None;
    let mut earliest_after: Option<(Node<'tree>, Node<'tree>)> = None;
    let mut stack = Vec::new();
    push_named_children(scope, &mut stack);
    while let Some(node) = stack.pop() {
        if is_parameter_owner(language, node.kind()) {
            continue;
        }
        if node.kind() == "variable_declarator"
            && language_support_for_hook(language, "local_declaration_binding_scope")
                .and_then(|support| support.local_declaration_binding_scope(node))
                .is_some_and(|binding| {
                    binding.visibility == LocalDeclarationVisibility::Hoisted
                        && binding.scope.start_byte() <= scope.start_byte()
                        && scope.end_byte() <= binding.scope.end_byte()
                })
        {
            for name in binding_name_nodes(language, node, false) {
                if !identifier_matches(language, name, source, identifier) {
                    continue;
                }
                if name.start_byte() < focus_start {
                    if nearest_before.is_none_or(|(best, _)| name.start_byte() > best.start_byte())
                    {
                        nearest_before = Some((name, node));
                    }
                } else if earliest_after
                    .is_none_or(|(best, _)| name.start_byte() < best.start_byte())
                {
                    earliest_after = Some((name, node));
                }
            }
        }
        push_named_children(node, &mut stack);
    }
    nearest_before.or(earliest_after)
}

fn scala_enumerator_binding_visible_at(enumerator: Node<'_>, focus_start: usize) -> bool {
    let Some(pattern) = enumerator
        .named_child(0)
        .filter(|child| child.kind() != "guard")
    else {
        return false;
    };
    // A focus inside the binder pattern is the binding's own declaration site.
    // `alpha` in `alpha <- xs` and in `both = f(alpha)` declares `alpha`, so it
    // answers the enumerator itself; before #1856 it fell through to the
    // enclosing scope and to the file's wildcard imports instead.
    if pattern.start_byte() <= focus_start && focus_start < pattern.end_byte() {
        return true;
    }
    // Elsewhere the binder is in scope only after its right-hand side ends, so
    // `for { alpha <- f(alpha) }` still reads the outer `alpha`.
    enumerator
        .named_children(&mut enumerator.walk())
        .find(|child| child.start_byte() >= pattern.end_byte() && child.kind() != "guard")
        .is_some_and(|expression| expression.end_byte() <= focus_start)
}

fn scala_has_value_definition_keyword(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| matches!(child.kind(), "val" | "var"))
}

fn binding_name_nodes(language: Language, declaration: Node<'_>, parameter: bool) -> Vec<Node<'_>> {
    binding_name_nodes_with_step(language, declaration, parameter, &mut || true)
        .expect("unbounded binding traversal cannot stop")
}

fn binding_name_nodes_with_step<'tree>(
    language: Language,
    declaration: Node<'tree>,
    parameter: bool,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Vec<Node<'tree>>> {
    if let Some(name) = language_support_for_hook(language, "pattern_binding_name_provider")
        .and_then(|support| support.pattern_binding_name_provider())
        .and_then(|provider| provider(declaration))
    {
        if !scope_step() {
            return None;
        }
        return Some(vec![name]);
    }
    if language == Language::Ruby && parameter {
        return brokk_bifrost_ruby::syntax::ruby_parameter_binding_name_nodes(declaration, || {
            scope_step()
        });
    }

    let mut roots = Vec::new();
    if language == Language::Scala && declaration.kind() == "enumerator" {
        // tree-sitter-scala represents both generators (`pattern <- expression`)
        // and value enumerators (`pattern = expression`) with an `enumerator`
        // node. Its first named child is the binding pattern; guard-only
        // enumerators instead begin with a `guard` and declare nothing.
        if let Some(pattern) = declaration
            .named_child(0)
            .filter(|child| child.kind() != "guard")
        {
            if !scope_step() {
                return None;
            }
            roots.push(pattern);
        }
    }
    if language == Language::Cpp {
        // C++ tree-sitter exposes only the first comma-separated declarator
        // through the `declarator` field. Later declarators are unfielded
        // direct children, so use the shared declaration-shape helper rather
        // than silently omitting their lexical bindings.
        let mut cursor = declaration.walk();
        for child in declaration.named_children(&mut cursor) {
            if !scope_step() {
                return None;
            }
            if let Some(declarator) = declaration_declarator(declaration, child) {
                roots.push(declarator);
            }
        }
    } else {
        for field in ["name", "pattern", "declarator", "left"] {
            if !push_field_children_with_step(declaration, field, &mut roots, scope_step) {
                return None;
            }
        }
    }

    // Some wrappers deliberately have no named field (Python typed params,
    // Java spread params, Rust self params, and naked pattern nodes).
    if roots.is_empty() {
        roots.push(declaration);
    }

    let mut names = Vec::new();
    for root in roots {
        collect_binding_leaves_with_step(language, root, parameter, &mut names, scope_step)?;
    }
    if names.is_empty() && language == Language::Rust && declaration.kind() == "parameter" {
        if !scope_step() {
            return None;
        }
        if let Some(pattern) = declaration
            .child_by_field_name("pattern")
            .filter(|pattern| pattern.kind() == "_")
        {
            names.push(pattern);
        }
    }
    names.sort_by_key(Node::start_byte);
    names.dedup_by_key(|node| (node.start_byte(), node.end_byte()));
    Some(names)
}

fn collect_binding_leaves_with_step<'tree>(
    language: Language,
    root: Node<'tree>,
    parameter: bool,
    output: &mut Vec<Node<'tree>>,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<()> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !scope_step() {
            return None;
        }
        if is_binding_leaf(language, node.kind()) {
            output.push(node);
            continue;
        }

        // A Kotlin local `val`/`var` is a `property_declaration` whose bound
        // names live in a nested `variable_declaration`. Only those children may
        // be descended into: the initializer is a sibling of them, so a general
        // walk would collect the identifiers *inside* the initializer as if
        // they were bound names (`val x = someName` would declare `someName`).
        if language == Language::Kotlin && node.kind() == "property_declaration" {
            let mut cursor = node.walk();
            let bound: Vec<_> = node
                .named_children(&mut cursor)
                .filter(|child| {
                    matches!(
                        child.kind(),
                        "variable_declaration" | "multi_variable_declaration"
                    )
                })
                .collect();
            for child in bound {
                if !scope_step() {
                    return None;
                }
                stack.push(child);
            }
            continue;
        }

        if language == Language::Rust && node.kind() == "field_pattern" {
            let mut pattern = Vec::new();
            if !push_field_children_with_step(node, "pattern", &mut pattern, scope_step) {
                return None;
            }
            if pattern.is_empty()
                && !push_field_children_with_step(node, "name", &mut pattern, scope_step)
            {
                return None;
            }
            stack.extend(pattern);
            continue;
        }

        let mut selected = Vec::new();
        for field in binding_child_fields(language, node.kind(), parameter) {
            if !push_field_children_with_step(node, field, &mut selected, scope_step) {
                return None;
            }
        }
        if selected.is_empty()
            && binding_container(language, node.kind())
            && !push_named_children_with_step(
                node,
                binding_excluded_child_fields(language, node.kind()),
                &mut selected,
                scope_step,
            )
        {
            return None;
        }
        stack.extend(selected);
    }
    Some(())
}

/// Fields of a binding container that name a constructor or an annotation,
/// not a binding. The fallback that pushes every named child of a container
/// must skip them. The constructor path of a Rust tuple-struct or struct
/// pattern (`Some` in `Some(x)`) names a type, not a binding.
#[doc(hidden)]
pub fn binding_excluded_child_fields(language: Language, kind: &str) -> &'static [&'static str] {
    match (language, kind) {
        (Language::Rust, "tuple_struct_pattern" | "struct_pattern") => &["type"],
        _ => &[],
    }
}

fn binding_child_fields(
    language: Language,
    kind: &str,
    parameter: bool,
) -> &'static [&'static str] {
    match (language, kind) {
        (Language::Cpp, _) => &["declarator"],
        (Language::JavaScript | Language::TypeScript, "assignment_pattern") => &["left"],
        (Language::JavaScript | Language::TypeScript, "pair_pattern") => &["value"],
        (Language::JavaScript | Language::TypeScript, "object_assignment_pattern") => &["left"],
        (Language::Rust, "field_pattern") => &["pattern", "name"],
        (Language::Python, "default_parameter" | "typed_default_parameter") => &["name"],
        (Language::Php, _) if parameter => &["name"],
        (_, _) => &["name", "pattern", "argument", "left"],
    }
}

fn push_field_children_with_step<'tree>(
    node: Node<'tree>,
    field: &str,
    output: &mut Vec<Node<'tree>>,
    scope_step: &mut impl FnMut() -> bool,
) -> bool {
    for index in 0..node.child_count() {
        if !scope_step() {
            return false;
        }
        if node.field_name_for_child(index as u32) == Some(field)
            && let Some(child) = node.child(index)
            && child.is_named()
        {
            output.push(child);
        }
    }
    true
}

fn push_named_children<'tree>(node: Node<'tree>, output: &mut Vec<Node<'tree>>) {
    let _ = push_named_children_with_step(node, &[], output, &mut || true);
}

/// Push the named children of `node` except those under one of
/// `excluded_fields`. Excluded fields are looked up by field name, so the
/// exclusion is structural, not positional.
fn push_named_children_with_step<'tree>(
    node: Node<'tree>,
    excluded_fields: &[&str],
    output: &mut Vec<Node<'tree>>,
    scope_step: &mut impl FnMut() -> bool,
) -> bool {
    let excluded = excluded_fields
        .iter()
        .filter_map(|field| node.child_by_field_name(field))
        .map(|child| child.id())
        .collect::<Vec<_>>();
    let mut cursor = node.walk();
    push_bounded_nodes(
        node.named_children(&mut cursor)
            .filter(|child| !excluded.contains(&child.id())),
        output,
        scope_step,
    )
}

fn identifier_matches(language: Language, node: Node<'_>, source: &str, identifier: &str) -> bool {
    let Some(text) = source.get(node.byte_range()) else {
        return false;
    };
    if language == Language::Php {
        text == identifier
            || text.strip_prefix('$') == Some(identifier)
            || identifier.strip_prefix('$') == Some(text)
    } else {
        text == identifier
    }
}

fn is_parameter_owner(language: Language, kind: &str) -> bool {
    if is_lambda_owner(language, kind) {
        return true;
    }

    if let Some(kinds) = language_support_for_hook(language, "formal_parameter_owner_kinds")
        .and_then(|support| support.formal_parameter_owner_kinds())
    {
        return kinds.contains(&kind);
    }
    match language {
        Language::Go => matches!(
            kind,
            "function_declaration" | "method_declaration" | "method_elem"
        ),
        Language::Cpp => matches!(kind, "function_definition" | "function_declarator"),
        Language::JavaScript | Language::TypeScript => matches!(
            kind,
            "function_declaration"
                | "generator_function_declaration"
                | "generator_function"
                | "method_definition"
        ),
        Language::Python => kind == "function_definition",
        Language::Rust => matches!(kind, "function_item" | "function_signature_item"),
        Language::Php => matches!(kind, "function_definition" | "method_declaration"),
        Language::Scala => matches!(
            kind,
            "function_definition"
                | "function_declaration"
                | "class_definition"
                | "trait_definition"
                | "object_definition"
                | "enum_definition"
        ),
        Language::CSharp => matches!(
            kind,
            "method_declaration"
                | "constructor_declaration"
                | "destructor_declaration"
                | "operator_declaration"
                | "conversion_operator_declaration"
                | "indexer_declaration"
                | "local_function_statement"
                | "class_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "record_struct_declaration"
        ),
        Language::Ruby => matches!(kind, "method" | "singleton_method"),
        Language::Kotlin => matches!(
            kind,
            "function_declaration" | "secondary_constructor" | "primary_constructor" | "setter"
        ),
        _ => false,
    }
}

fn is_lambda_owner(language: Language, kind: &str) -> bool {
    match language {
        Language::Java => kind == "lambda_expression",
        Language::Go => kind == "func_literal",
        Language::Cpp => kind == "lambda_expression",
        Language::JavaScript | Language::TypeScript => {
            matches!(kind, "arrow_function" | "function_expression")
        }
        Language::Python => kind == "lambda",
        Language::Rust => kind == "closure_expression",
        Language::Php => matches!(kind, "anonymous_function" | "arrow_function"),
        Language::Scala => kind == "lambda_expression",
        Language::CSharp => matches!(kind, "lambda_expression" | "anonymous_method_expression"),
        Language::Ruby => matches!(kind, "lambda" | "block"),
        Language::Kotlin => matches!(kind, "lambda_literal" | "anonymous_function"),
        Language::None => false,
    }
}

fn is_parameter_declaration(language: Language, kind: &str) -> bool {
    match language {
        Language::Java => matches!(
            kind,
            "formal_parameter" | "spread_parameter" | "receiver_parameter"
        ),
        Language::Go => matches!(
            kind,
            "parameter_declaration" | "variadic_parameter_declaration"
        ),
        Language::Cpp => matches!(
            kind,
            "parameter_declaration" | "optional_parameter_declaration"
        ),
        Language::JavaScript => matches!(kind, "assignment_pattern" | "rest_pattern"),
        Language::TypeScript => matches!(
            kind,
            "required_parameter" | "optional_parameter" | "assignment_pattern" | "rest_pattern"
        ),
        Language::Python => matches!(
            kind,
            "default_parameter"
                | "typed_parameter"
                | "typed_default_parameter"
                | "list_splat_pattern"
                | "dictionary_splat_pattern"
        ),
        Language::Rust => matches!(kind, "parameter" | "self_parameter" | "variadic_parameter"),
        Language::Php => matches!(
            kind,
            "simple_parameter" | "variadic_parameter" | "property_promotion_parameter"
        ),
        Language::Scala => matches!(kind, "parameter" | "class_parameter" | "binding"),
        Language::CSharp => matches!(kind, "parameter" | "implicit_parameter"),
        Language::Ruby => matches!(
            kind,
            "optional_parameter"
                | "keyword_parameter"
                | "splat_parameter"
                | "hash_splat_parameter"
                | "block_parameter"
                | "destructured_parameter"
        ),
        Language::Kotlin => matches!(
            kind,
            "parameter" | "class_parameter" | "parameter_with_optional_type"
        ),
        Language::None => false,
    }
}

fn is_parameter_container(language: Language, kind: &str) -> bool {
    match language {
        Language::Java => matches!(kind, "formal_parameters" | "inferred_parameters"),
        Language::Go => kind == "parameter_list",
        Language::Cpp => matches!(kind, "parameter_list" | "parameters"),
        Language::JavaScript | Language::TypeScript => kind == "formal_parameters",
        Language::Python => matches!(kind, "parameters" | "lambda_parameters"),
        Language::Rust => matches!(kind, "parameters" | "closure_parameters"),
        Language::Php => kind == "formal_parameters",
        Language::Scala => matches!(kind, "parameters" | "class_parameters" | "bindings"),
        Language::CSharp => matches!(kind, "parameter_list" | "bracketed_parameter_list"),
        Language::Ruby => matches!(
            kind,
            "method_parameters" | "lambda_parameters" | "block_parameters"
        ),
        Language::Kotlin => matches!(
            kind,
            "function_value_parameters" | "lambda_parameters" | "primary_constructor"
        ),
        Language::None => false,
    }
}

fn is_direct_parameter_binding(language: Language, kind: &str) -> bool {
    match language {
        Language::Java
        | Language::Go
        | Language::Cpp
        | Language::Python
        | Language::Scala
        | Language::CSharp
        | Language::Ruby => {
            matches!(kind, "identifier" | "operator_identifier")
        }
        Language::Kotlin => kind == "simple_identifier",
        Language::JavaScript | Language::TypeScript => {
            is_binding_leaf(language, kind) || binding_container(language, kind)
        }
        Language::Rust => binding_container(language, kind) || kind == "identifier",
        Language::Php => kind == "name",
        Language::None => false,
    }
}

fn is_binding_leaf(language: Language, kind: &str) -> bool {
    match language {
        Language::Php => matches!(kind, "variable_name" | "name"),
        Language::Rust => matches!(kind, "identifier" | "self" | "shorthand_field_identifier"),
        Language::Java => matches!(kind, "identifier" | "this"),
        Language::Scala => matches!(kind, "identifier" | "operator_identifier"),
        Language::JavaScript | Language::TypeScript => {
            // `undefined` is a legal binding name in JS/TS; tree-sitter parses
            // that token as its own node kind instead of `identifier` (#17176).
            matches!(
                kind,
                "identifier" | "shorthand_property_identifier_pattern" | "undefined"
            )
        }
        // Kotlin spells every binding name `simple_identifier`; it has no
        // plain `identifier` leaf (that kind is the dotted qualified name used
        // by package and import headers).
        Language::Kotlin => kind == "simple_identifier",
        _ => kind == "identifier",
    }
}

fn binding_container(language: Language, kind: &str) -> bool {
    match language {
        Language::JavaScript | Language::TypeScript => matches!(
            kind,
            "array_pattern"
                | "object_pattern"
                | "assignment_pattern"
                | "object_assignment_pattern"
                | "pair_pattern"
                | "rest_pattern"
                | "required_parameter"
                | "optional_parameter"
        ),
        Language::Java => matches!(kind, "spread_parameter" | "receiver_parameter"),
        Language::Python => matches!(
            kind,
            "tuple_pattern" | "list_splat_pattern" | "dictionary_splat_pattern" | "typed_parameter"
        ),
        Language::Rust => matches!(
            kind,
            "tuple_pattern"
                | "tuple_struct_pattern"
                | "struct_pattern"
                | "field_pattern"
                | "reference_pattern"
                | "mut_pattern"
                | "slice_pattern"
                | "captured_pattern"
                | "ref_pattern"
                | "self_parameter"
                | "or_pattern"
                | "match_pattern"
        ),
        Language::Ruby => kind == "destructured_parameter",
        // Kotlin parameter and binding nodes carry no name field, so the leaf
        // walk has to descend through them to reach the `simple_identifier`.
        // `multi_variable_declaration` is a destructuring binding and holds
        // several.
        Language::Kotlin => matches!(
            kind,
            "parameter"
                | "class_parameter"
                | "parameter_with_optional_type"
                | "variable_declaration"
                | "multi_variable_declaration"
        ),
        Language::Php => kind == "variable_name",
        Language::Go => kind == "expression_list",
        Language::Cpp => matches!(
            kind,
            "identifier"
                | "pointer_declarator"
                | "reference_declarator"
                | "array_declarator"
                | "parenthesized_declarator"
        ),
        _ => false,
    }
}

fn is_lexical_scope(language: Language, kind: &str) -> bool {
    match language {
        Language::Java => matches!(kind, "block" | "switch_block"),
        Language::Go => kind == "block",
        Language::Cpp => kind == "compound_statement",
        Language::JavaScript | Language::TypeScript => {
            matches!(kind, "statement_block" | "switch_body")
        }
        Language::Python => matches!(kind, "block" | "module"),
        Language::Rust => kind == "block",
        Language::Php => kind == "compound_statement",
        Language::Scala => matches!(kind, "block" | "indented_block"),
        Language::CSharp => matches!(kind, "block" | "switch_body"),
        Language::Ruby => matches!(kind, "body_statement" | "do_block" | "block"),
        Language::Kotlin => matches!(
            kind,
            "function_body" | "statements" | "control_structure_body"
        ),
        Language::None => false,
    }
}

fn is_nested_scope(language: Language, kind: &str) -> bool {
    is_lexical_scope(language, kind)
        || match language {
            Language::Java => matches!(kind, "class_body" | "interface_body" | "enum_body"),
            Language::Cpp => matches!(kind, "class_specifier" | "namespace_definition"),
            Language::JavaScript | Language::TypeScript => matches!(kind, "class_body"),
            Language::Python => matches!(kind, "class_definition"),
            Language::Php => matches!(kind, "declaration_list"),
            Language::Scala => matches!(kind, "template_body" | "case_block"),
            Language::CSharp => matches!(kind, "declaration_list"),
            Language::Ruby => matches!(kind, "class" | "module"),
            Language::Kotlin => matches!(kind, "class_body" | "enum_class_body"),
            _ => false,
        }
}

fn is_local_declaration(language: Language, kind: &str) -> bool {
    match language {
        Language::Java => matches!(
            kind,
            "variable_declarator"
                | "catch_formal_parameter"
                | "resource"
                | "enhanced_for_statement"
                | "type_pattern"
        ),
        Language::Go => matches!(kind, "var_spec" | "short_var_declaration" | "range_clause"),
        Language::Cpp => matches!(kind, "declaration" | "init_declarator" | "condition_clause"),
        Language::JavaScript | Language::TypeScript => matches!(
            kind,
            "variable_declarator" | "catch_clause" | "for_in_statement"
        ),
        // Assignment in Python/PHP/Ruby may merely rebind an existing
        // parameter.  Without a distinct declaration construct it must not be
        // misclassified as a fresh shadow.
        Language::Python | Language::Php | Language::Ruby => false,
        Language::Rust => matches!(kind, "let_declaration" | "for_expression"),
        Language::Scala => matches!(
            kind,
            "val_definition" | "var_definition" | "enumerator" | "case_clause"
        ),
        Language::CSharp => matches!(
            kind,
            "variable_declarator"
                | "for_each_statement"
                | "catch_declaration"
                | "declaration_expression"
        ),
        // A local `val`/`var` in Kotlin reuses `property_declaration`; its
        // bound name lives in the nested `variable_declaration` node, and
        // `catch_block`/`for_statement` introduce their own bindings.
        Language::Kotlin => matches!(
            kind,
            "property_declaration"
                | "variable_declaration"
                | "multi_variable_declaration"
                | "catch_block"
                | "for_statement"
        ),
        Language::None => false,
    }
}

pub use brokk_bifrost_store_api::lexical_definition::LexicalDefinition;

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    use crate::analyzer::test_support::first_named_kind;

    #[test]
    #[hardwon("#10738: nested recovery nodes sharing one structural id risk the reference walk")]
    fn duplicate_structural_ids_fall_back_to_the_reference_walk() {
        let mut scope = IndexedLexicalScope::default();
        for _ in 0..2 {
            scope.nodes.push(IndexedLexicalNode {
                id: (0, 10, 1),
                range: 0..10,
                parent: None,
            });
        }
        scope.names.insert("x".to_owned(), vec![0, 1]);
        assert!(scope.selected_paths(Language::Rust, "x").is_none());
    }

    #[test]
    fn formal_layouts_preserve_grammar_declaration_boundaries() {
        let _rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            Language::JavaScript,
            Language::TypeScript,
            Language::Java,
            Language::Rust,
        ]);
        for (language, grammar, source, owner_kind, parameter_kinds, expected) in [
            (
                Language::JavaScript,
                tree_sitter_javascript::LANGUAGE.into(),
                "function f({x,y}) {}",
                "function_declaration",
                vec!["object_pattern"],
                vec![vec!["x", "y"]],
            ),
            (
                Language::TypeScript,
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                "function f({x,y}: S) {}",
                "function_declaration",
                vec!["required_parameter"],
                vec![vec!["x", "y"]],
            ),
            (
                Language::Rust,
                tree_sitter_rust::LANGUAGE.into(),
                "fn f(S { field }: S, S { field: local }: S) {}",
                "function_item",
                vec!["parameter", "parameter"],
                vec![vec!["field"], vec!["local"]],
            ),
            (
                Language::Rust,
                tree_sitter_rust::LANGUAGE.into(),
                "fn f() { let c = |x,y| x; }",
                "closure_expression",
                vec!["identifier", "identifier"],
                vec![vec!["x"], vec!["y"]],
            ),
            (
                Language::Java,
                tree_sitter_java::LANGUAGE.into(),
                "class C { void f(C this, int x) {} }",
                "method_declaration",
                vec!["receiver_parameter", "formal_parameter"],
                vec![vec!["this"], vec!["x"]],
            ),
            (
                Language::Java,
                tree_sitter_java::LANGUAGE.into(),
                "class C { void f(String... args) {} }",
                "method_declaration",
                vec!["spread_parameter"],
                vec![vec!["args"]],
            ),
            (
                Language::Java,
                tree_sitter_java::LANGUAGE.into(),
                "class C { Object f = (x,y) -> x; }",
                "lambda_expression",
                vec!["identifier", "identifier"],
                vec![vec!["x"], vec!["y"]],
            ),
        ] {
            let mut parser = Parser::new();
            parser.set_language(&grammar).unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let owner = first_named_kind(tree.root_node(), owner_kind);
            let parameters = owner.child_by_field_name("parameters").unwrap();
            let mut cursor = parameters.walk();
            let declarations = parameters.named_children(&mut cursor).collect::<Vec<_>>();
            assert_eq!(
                declarations.iter().map(Node::kind).collect::<Vec<_>>(),
                parameter_kinds,
                "{source}"
            );
            if language == Language::Java && owner_kind == "method_declaration" {
                let mut bindings = parameter_bindings(language, parameters, false, None, source);
                bindings.sort_by_key(|binding| binding.declaration.start_byte());
                assert_eq!(bindings.len(), declarations.len());
                for (binding, (declaration, names)) in
                    bindings.iter().zip(declarations.iter().zip(&expected))
                {
                    assert_eq!(binding.declaration, *declaration);
                    assert_eq!(
                        binding.kind == DeclarationKind::ReceiverParameter,
                        declaration.kind() == "receiver_parameter"
                    );
                    assert_eq!(binding.name.utf8_text(source.as_bytes()).unwrap(), names[0]);
                }
                continue;
            }
            let slots =
                formal_parameter_slots_for_owner_with_nodes(language, owner, source).unwrap();
            assert_eq!(slots.len(), declarations.len(), "{source}");
            for ((slot, declaration), (grammar_declaration, names)) in
                slots.iter().zip(declarations.iter().zip(expected))
            {
                assert_eq!(declaration, grammar_declaration, "{source}");
                assert_eq!(slot.names, names, "{source}");
                assert_eq!(
                    slot.receiver,
                    grammar_declaration.kind() == "receiver_parameter"
                );
            }
        }
    }

    #[test]
    fn nested_java_scopes_do_not_export_local_names() {
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Java]);
        for (source, scope_kind) in [
            (
                "class C { int x; void m() { switch(0) { case 0: int x = 1; use(x); } use(x); } }",
                "switch_block",
            ),
            (
                "class C { int x; void m() { enum E { A; int x; } use(x); } }",
                "enum_body",
            ),
        ] {
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_java::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let scope = first_named_kind(tree.root_node(), scope_kind);
            let declaration = first_named_kind(scope, "variable_declarator");
            let name = declaration.child_by_field_name("name").unwrap();
            assert_eq!(name.kind(), "identifier");
            assert_eq!(name.utf8_text(source.as_bytes()).unwrap(), "x");
            assert!(scope.start_byte() <= name.start_byte());
            assert!(name.end_byte() <= scope.end_byte());
            let focus = source.rfind("use(x)").unwrap() + 4;
            assert!(scope.end_byte() < focus);
            let result = resolve_lexical_binding(
                Language::Java,
                tree.root_node(),
                source,
                focus,
                focus + 1,
                "x",
            );
            assert!(result.is_none(), "{source}: {result:?}");
        }
    }

    #[test]
    fn go_binding_lists_agree_with_left_grammar_fields() {
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Go]);
        for (source, kind) in [
            (
                "package p\nfunc f() { x,y := values(); use(x,y) }",
                "short_var_declaration",
            ),
            (
                "package p\nfunc f() { for x,y := range values { use(x,y) } }",
                "range_clause",
            ),
        ] {
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_go::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let declaration = first_named_kind(tree.root_node(), kind);
            let left = declaration.child_by_field_name("left").unwrap();
            assert_eq!(left.kind(), "expression_list");
            let mut cursor = left.walk();
            let expected = left.named_children(&mut cursor).collect::<Vec<_>>();
            assert_eq!(expected.len(), 2);
            assert_eq!(
                binding_name_nodes(Language::Go, declaration, false),
                expected
            );
        }
    }

    #[test]
    fn cpp_recovered_first_statement_retains_its_callable() {
        for separator in ["", "\n"] {
            let source = format!("void f(int x) {{ if(x) {{}} }}{separator}x++;\n");
            let source = source.as_str();
            let complete = "void f(int x) { if(x) {} x++; }";
            let _rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
                Language::Cpp,
            ]);
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_cpp::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let root = tree.root_node();
            let function = root.named_child(0).unwrap();
            assert_eq!(function.kind(), "function_definition");
            let statement = root.named_child(1).unwrap();
            assert_eq!(statement.kind(), "expression_statement");
            assert_eq!(
                statement.start_byte() - function.end_byte(),
                separator.len()
            );
            let focus = first_named_kind(statement, "identifier");
            assert_eq!(focus.start_byte(), statement.start_byte());
            assert_eq!(
                cpp_recovered_function_body(focus, focus.start_byte(), &Node::parent),
                Some(function)
            );
            let complete_tree = parser.parse(complete, None).unwrap();
            let resolve = |root, source: &str, at| {
                let result = resolve_lexical_binding(Language::Cpp, root, source, at, at + 1, "x");
                let Some(LexicalBindingResolution::Parameter(definition)) = result else {
                    panic!("{result:?}")
                };
                definition.name_range
            };
            assert_eq!(
                resolve(root, source, focus.start_byte()),
                resolve(
                    complete_tree.root_node(),
                    complete,
                    complete.rfind("x++").unwrap()
                )
            );
        }
    }

    #[test]
    fn php_parameter_spellings_and_variadics_follow_variable_nodes() {
        use brokk_bifrost_core::analyzer::language_knowledge::{LanguageKnowledge, ParserFlavor};
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Php]);
        let source = "<?php function f($head, &$ref, ...$args) { return $args; }";
        let mut parser = Parser::new();
        parser
            .set_language(&brokk_bifrost_php::PhpKnowledge.parser_language(ParserFlavor::Default))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let owner = first_named_kind(tree.root_node(), "function_definition");
        let layout = formal_parameter_slots_for_owner(Language::Php, owner, source).unwrap();
        assert_eq!(layout.slots.len(), 3);
        assert_eq!(layout.slots[2].variadic, Some(FormalVariadicKind::Both));
        let mut stack = vec![owner.child_by_field_name("parameters").unwrap()];
        let mut count = 0;
        while let Some(node) = stack.pop() {
            if node.kind() == "variable_name" {
                let name = node.named_child(0).unwrap();
                assert_eq!(name.kind(), "name");
                assert!(identifier_matches(
                    Language::Php,
                    node,
                    source,
                    node.utf8_text(source.as_bytes()).unwrap()
                ));
                assert!(identifier_matches(
                    Language::Php,
                    node,
                    source,
                    name.utf8_text(source.as_bytes()).unwrap()
                ));
                count += 1;
            } else {
                push_named_children(node, &mut stack);
            }
        }
        assert_eq!(count, 3);
    }

    #[test]
    fn java_resources_resolve_in_the_try_body() {
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Java]);
        let source = "class C { AutoCloseable r; void m() throws Exception { try(AutoCloseable r = open()) { use(r); } } }";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let resource = first_named_kind(tree.root_node(), "resource");
        let expected = resource.child_by_field_name("name").unwrap();
        let focus = source.rfind("use(r)").unwrap() + 4;
        let result = resolve_lexical_binding(
            Language::Java,
            tree.root_node(),
            source,
            focus,
            focus + 1,
            "r",
        );
        let Some(LexicalBindingResolution::OtherLocal(definition)) = result else {
            panic!("{result:?}")
        };
        assert_eq!(definition.name_range, node_range(expected));
        assert_eq!(definition.kind, DeclarationKind::ResourceVariable);
    }

    #[test]
    #[hardwon(
        "97a35feae74c: quicksilver round 12 on brokk-bifrost-analysis: decorator arguments misclassified method binding"
    )]
    #[ignore = "finds real bug: #7632, decorator arguments classify Python methods"]
    fn decorator_arguments_do_not_classify_python_methods() {
        for (decorator, expected) in [
            ("identity(staticmethod)", PythonMethodBinding::Instance),
            ("identity(classmethod)", PythonMethodBinding::Instance),
            ("staticmethod", PythonMethodBinding::Static),
            ("classmethod", PythonMethodBinding::Class),
        ] {
            let source = format!("class C:\n    @{decorator}\n    def f(self): pass\n");
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_python::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let owner = first_named_kind(tree.root_node(), "function_definition");
            assert_eq!(
                python_method_binding_with_step(owner, &source, &mut || true),
                Some(expected),
                "{decorator}"
            );
        }
    }

    #[test]
    fn an_annotated_python_splat_parameter_is_still_variadic() {
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        let source = concat!(
            "def run(*cmd: str, check: bool = True, **kwargs: object):\n",
            "    return cmd, check, kwargs\n",
            "\n",
            "def bare(*cmd, check=True, **kwargs):\n",
            "    return cmd, check, kwargs\n",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("load Python grammar");
        let tree = parser.parse(source, None).expect("parse Python source");
        let mut definitions = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "function_definition" {
                definitions.push(node);
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert_eq!(definitions.len(), 2);

        // The annotation wraps the splat in a `typed_parameter`, which is the
        // only difference between these two signatures.
        for definition in definitions {
            let layout = formal_parameter_slots_for_owner(Language::Python, definition, source)
                .expect("python function declares formals");
            let shape = layout
                .slots
                .iter()
                .map(|slot| {
                    (
                        slot.unique_name().map(String::from),
                        slot.variadic,
                        slot.passing_mode,
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(
                shape,
                vec![
                    (
                        Some("cmd".to_owned()),
                        Some(FormalVariadicKind::Positional),
                        FormalParameterPassingMode::PositionalOnly
                    ),
                    (
                        Some("check".to_owned()),
                        None,
                        FormalParameterPassingMode::NamedOnly
                    ),
                    (
                        Some("kwargs".to_owned()),
                        Some(FormalVariadicKind::Keyword),
                        FormalParameterPassingMode::NamedOnly
                    ),
                ]
            );
        }
    }

    #[test]
    #[hardwon(
        "#2089: C census resolution lost valid label references across function-scoped lookup"
    )]
    fn c_goto_labels_resolve_within_their_function() {
        let source = "void first(void) { goto end; end: return; }\nvoid second(void) { goto end; end: return; }\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("load C grammar");
        let tree = parser.parse(source, None).expect("parse C source");

        let first_goto = source.find("goto end").expect("first goto") + "goto ".len();
        let second_goto = source.rfind("goto end").expect("second goto") + "goto ".len();
        let first = resolve_lexical_binding(
            Language::Cpp,
            tree.root_node(),
            source,
            first_goto,
            first_goto + "end".len(),
            "end",
        )
        .expect("first goto label should resolve");
        let second = resolve_lexical_binding(
            Language::Cpp,
            tree.root_node(),
            source,
            second_goto,
            second_goto + "end".len(),
            "end",
        )
        .expect("second goto label should resolve");

        let LexicalBindingResolution::OtherLocal(first) = first else {
            panic!("expected lexical label definition");
        };
        let LexicalBindingResolution::OtherLocal(second) = second else {
            panic!("expected lexical label definition");
        };
        assert_eq!(first.kind, DeclarationKind::StatementLabel);
        assert_eq!(second.kind, DeclarationKind::StatementLabel);
        assert_ne!(first.name_range, second.name_range);
        assert_eq!(
            &source[first.name_range.start_byte..first.name_range.end_byte],
            "end"
        );
        assert_eq!(
            &source[second.name_range.start_byte..second.name_range.end_byte],
            "end"
        );
    }

    #[test]
    #[hardwon("#2089: C++ label resolution crossed a nested lambda callable boundary")]
    fn cpp_goto_labels_do_not_cross_lambda_boundaries() {
        let source = "void f() { [] { goto done; done: return; }(); goto done; done: return; }\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("load C++ grammar");
        let tree = parser.parse(source, None).expect("parse C++ source");
        let lambda_goto = source.find("goto done").expect("lambda goto") + "goto ".len();
        let function_goto = source.rfind("goto done").expect("function goto") + "goto ".len();

        let resolve = |offset| {
            let Some(LexicalBindingResolution::OtherLocal(definition)) = resolve_lexical_binding(
                Language::Cpp,
                tree.root_node(),
                source,
                offset,
                offset + "done".len(),
                "done",
            ) else {
                panic!("goto label should resolve");
            };
            definition
        };
        let lambda = resolve(lambda_goto);
        let function = resolve(function_goto);

        assert_ne!(lambda.name_range, function.name_range);
        assert!(lambda.name_range.start_byte < function_goto);
        assert!(function.name_range.start_byte > function_goto);
    }

    #[test]
    fn python_formal_slots_preserve_positional_and_named_regions() {
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        let source = "def invoke(first, /, second, *values, third, **rest):\n    return second\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar");
        let tree = parser.parse(source, None).expect("Python tree");
        let owner = first_named_kind(tree.root_node(), "function_definition");

        let layout = formal_parameter_slots_for_owner(Language::Python, owner, source)
            .expect("Python function must expose formal parameter slots");

        assert_eq!(
            layout
                .slots
                .iter()
                .map(|slot| slot.passing_mode)
                .collect::<Vec<_>>(),
            [
                FormalParameterPassingMode::PositionalOnly,
                FormalParameterPassingMode::PositionalOrNamed,
                FormalParameterPassingMode::PositionalOnly,
                FormalParameterPassingMode::NamedOnly,
                FormalParameterPassingMode::NamedOnly,
            ]
        );
    }

    #[test]
    fn rust_unnamed_parameters_still_occupy_formal_slots() {
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Rust]);
        let source = "fn discard(_: &str) {}\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("Rust grammar");
        let tree = parser.parse(source, None).expect("Rust tree");
        let owner = first_named_kind(tree.root_node(), "function_item");
        let layout = formal_parameter_slots_for_owner(Language::Rust, owner, source)
            .expect("Rust function must expose formal parameter slots");

        assert_eq!(layout.slots.len(), 1);
        assert!(layout.slots[0].names.is_empty());
        assert!(!layout.slots[0].receiver);
    }

    #[test]
    fn bounded_formal_parameter_layout_stops_before_a_wide_parameter_list() {
        let _rules =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        let parameters = (0..64)
            .map(|index| format!("p{index}: int"))
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!("def invoke({parameters}):\n    return p0\n");
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar");
        let tree = parser.parse(&source, None).expect("Python tree");
        let owner = first_named_kind(tree.root_node(), "function_definition");
        let mut remaining = 8usize;

        let limited =
            formal_parameter_slots_for_owner_bounded(Language::Python, owner, &source, || {
                let admitted = remaining > 0;
                remaining = remaining.saturating_sub(1);
                admitted
            });

        assert!(limited.is_none());
        assert_eq!(remaining, 0);

        let complete =
            formal_parameter_slots_for_owner_bounded(Language::Python, owner, &source, || true)
                .expect("ample traversal budget");
        assert_eq!(complete.slots.len(), 64);
        assert_eq!(complete.slots[0].names, ["p0"]);
        assert_eq!(complete.slots[63].names, ["p63"]);
    }
}
