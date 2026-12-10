//! C#'s syntax-level knowledge: name normalization, generic-arity stripping,
//! structured type-node identity, and the node predicates that decide whether an
//! identifier occupies a type, attribute, member or `using`-directive role.
//!
//! Everything here is a pure function of a `tree_sitter::Node`, a `&str` or a
//! [`CodeUnit`]; nothing reaches an analyzer. `analyzer/csharp/mod.rs` in
//! `brokk-bifrost-analysis` re-exports the names its framework call sites and
//! the rest of the C# seam already used.

use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
use brokk_bifrost_core::analyzer::model::{
    CallableArity, DispatchExtensibility, SignatureMetadata,
};
use brokk_bifrost_core::analyzer::semantic_diagnostics::same_node;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::nearest_ancestor_with;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::analyzer::tree_walk::{ParentIndex, named_children_iter};
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex};
use tree_sitter::Node;

/// Whether `this` or `base` is used only as the receiver of a member access.
pub fn is_receiver_only_keyword(node: Node<'_>) -> bool {
    matches!(node.kind(), "this" | "base")
        && node.parent().is_some_and(|parent| {
            parent.kind() == "member_access_expression"
                && parent
                    .child_by_field_name("expression")
                    .is_some_and(|expression| expression == node)
        })
}

/// Interpret nominal declaration kind from the grammar, including record structs.
pub(crate) fn csharp_nominal_kind(
    node: Node<'_>,
) -> brokk_bifrost_core::analyzer::model::ClassLikeKind {
    use brokk_bifrost_core::analyzer::model::ClassLikeKind;
    match node.kind() {
        "record_declaration"
            if {
                let mut cursor = node.walk();
                node.children(&mut cursor)
                    .any(|child| child.kind() == "struct")
            } =>
        {
            ClassLikeKind::Struct
        }
        "class_declaration" | "record_declaration" => ClassLikeKind::Class,
        "struct_declaration" | "record_struct_declaration" => ClassLikeKind::Struct,
        "interface_declaration" => ClassLikeKind::Interface,
        "enum_declaration" => ClassLikeKind::Enum,
        _ => unreachable!("admitted nominal C# declaration"),
    }
}

pub fn csharp_is_member_variable_owner_kind(kind: &str) -> bool {
    matches!(kind, "field_declaration" | "event_field_declaration")
}

pub fn variable_declarator_initializer(declarator: Node<'_>) -> Option<Node<'_>> {
    // The released grammar puts an optional expression after the '=' token.
    // A deconstruction uses tuple_pattern instead of a named identifier field;
    // comments and bracketed_argument_list are not initializer expressions.
    let mut cursor = declarator.walk();
    declarator
        .children(&mut cursor)
        .skip_while(|child| child.kind() != "=")
        .find(|child| child.is_named() && !child.is_extra())
}

pub fn csharp_callable_dispatch_extensibility<'tree>(
    source: &str,
    node: Node<'tree>,
    is_static: bool,
    ancestry: &ParentIndex<'tree>,
) -> DispatchExtensibility {
    if matches!(
        node.kind(),
        "constructor_declaration"
            | "local_function_statement"
            | "lambda_expression"
            | "anonymous_method_expression"
    ) {
        return DispatchExtensibility::Closed;
    }

    let modifier_owner = csharp_enclosing_accessor_owner(node, ancestry).unwrap_or(node);
    csharp_type_member_dispatch_extensibility(
        source,
        modifier_owner,
        is_static,
        csharp_enclosing_callable_type(modifier_owner, ancestry),
    )
}

/// Classify a member using its established type owner. Parser recovery can
/// detach a method into a local-function node, so lexical ancestry alone must
/// not replace the ownership the declaration walk has already established.
pub(crate) fn csharp_type_member_dispatch_extensibility(
    source: &str,
    modifier_owner: Node<'_>,
    is_static: bool,
    owner: Option<Node<'_>>,
) -> DispatchExtensibility {
    let plain_private = csharp_has_modifier(source, modifier_owner, "private")
        && !csharp_has_modifier(source, modifier_owner, "protected");
    if plain_private
        || csharp_has_modifier(source, modifier_owner, "sealed")
        || owner.is_some_and(|owner| {
            matches!(
                owner.kind(),
                "struct_declaration" | "record_struct_declaration"
            ) || csharp_has_modifier(source, owner, "sealed")
        })
    {
        return DispatchExtensibility::Closed;
    }

    let dynamically_dispatched = modifier_owner.kind() == "destructor_declaration"
        || ["virtual", "abstract", "override"]
            .into_iter()
            .any(|modifier| csharp_has_modifier(source, modifier_owner, modifier))
        || owner.is_some_and(|owner| owner.kind() == "interface_declaration" && !is_static);
    if dynamically_dispatched {
        DispatchExtensibility::Open
    } else {
        DispatchExtensibility::Closed
    }
}

pub fn csharp_has_modifier(source: &str, node: Node<'_>, modifier: &str) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).any(|child| {
        child.kind() == "modifier"
            && source
                .get(child.start_byte()..child.end_byte())
                .is_some_and(|text| text == modifier)
    })
}

fn csharp_enclosing_accessor_owner<'tree>(
    node: Node<'tree>,
    ancestry: &ParentIndex<'tree>,
) -> Option<Node<'tree>> {
    (node.kind() == "accessor_declaration")
        .then(|| csharp_accessor_owner(node, |node| ancestry.parent(node)))
        .flatten()
        .filter(|owner| {
            matches!(
                owner.kind(),
                "property_declaration" | "indexer_declaration" | "event_declaration"
            )
        })
}

/// The declaration that owns a C# accessor list.
pub fn csharp_accessor_owner<'tree>(
    node: Node<'tree>,
    mut parent_of: impl FnMut(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    parent_of(node).and_then(parent_of)
}

/// The default accessibility of a member of `node`'s enclosing type.
///
/// C# makes this a property of the *container*, not of the member: a member
/// with no access modifier is `private` in a class, struct or record and
/// `public` in an interface. Passing one default for both made every
/// unmodified interface member read as private, which is what excluded it from
/// method families as a non-inherited member (#1721).
pub fn csharp_default_member_visibility<'tree>(
    node: Node<'tree>,
    ancestry: &ParentIndex<'tree>,
) -> DeclaredVisibility {
    csharp_type_member_default_visibility(csharp_enclosing_callable_type(node, ancestry))
}

pub(crate) fn csharp_type_member_default_visibility(owner: Option<Node<'_>>) -> DeclaredVisibility {
    match owner {
        Some(owner) if owner.kind() == "interface_declaration" => DeclaredVisibility::Public,
        _ => DeclaredVisibility::Private,
    }
}

fn csharp_enclosing_callable_type<'tree>(
    node: Node<'tree>,
    ancestry: &ParentIndex<'tree>,
) -> Option<Node<'tree>> {
    nearest_ancestor_with(
        node,
        |node| ancestry.parent(node),
        |kind| {
            matches!(
                kind,
                "class_declaration"
                    | "struct_declaration"
                    | "record_declaration"
                    | "record_struct_declaration"
                    | "interface_declaration"
            )
        },
    )
}

pub fn csharp_using_directive_is_static(node: Node<'_>) -> bool {
    if node.kind() != "using_directive" {
        return false;
    }
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| child.kind() == "static")
}
pub fn csharp_using_directive_is_global(node: Node<'_>) -> bool {
    if node.kind() != "using_directive" {
        return false;
    }
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| child.kind() == "global")
}

pub fn csharp_using_directive_target(node: Node<'_>, source: &str) -> Option<String> {
    csharp_using_directive_target_node(node)
        .map(|target| csharp_type_node_identity(target, source))
        .filter(|target| !target.is_empty())
}

pub fn csharp_using_directive_target_node(node: Node<'_>) -> Option<Node<'_>> {
    csharp_using_directive_target_node_matching(node, |_| true)
}

pub fn csharp_using_directive_target_node_matching<'tree>(
    node: Node<'tree>,
    mut accepts: impl FnMut(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    if node.kind() != "using_directive" {
        return None;
    }
    let alias = node.child_by_field_name("name");
    // Comments are named extras too; only the non-alias syntax child is the target.
    named_children_iter(node).find(|child| {
        !child.is_extra() && alias.is_none_or(|alias| *child != alias) && accepts(*child)
    })
}

/// Whether `parent` transparently wraps `current` in a C# expression.
pub fn csharp_transparent_expression_parent(current: Node<'_>, parent: Node<'_>) -> bool {
    matches!(
        parent.kind(),
        "parenthesized_expression" | "checked_expression"
    ) || (parent.kind() == "cast_expression"
        && parent.child_by_field_name("value") == Some(current))
}

/// Resolve each direct argument node of a C# generic-name type argument list.
pub fn map_csharp_type_arguments<'tree, T>(
    arguments: Option<Node<'tree>>,
    resolve: impl FnMut(Node<'tree>) -> Option<T>,
) -> Option<Vec<T>> {
    named_children_iter(arguments?)
        .filter(|child| !child.is_extra())
        .map(resolve)
        .collect()
}

pub fn csharp_using_directive_namespace(node: Node<'_>, source: &str) -> Option<String> {
    csharp_using_directive_namespace_node(node)
        .map(|target| csharp_type_node_identity(target, source))
        .filter(|target| !target.is_empty())
}

/// The target node of a plain `using Some.Namespace;`, or `None` for the
/// `using static` and `using Alias = ...` forms, which name a type rather than
/// a namespace.
pub fn csharp_using_directive_namespace_node(node: Node<'_>) -> Option<Node<'_>> {
    (!csharp_using_directive_is_static(node) && node.child_by_field_name("name").is_none())
        .then(|| csharp_using_directive_target_node(node))
        .flatten()
}

pub fn csharp_as_expression_type_operand(parent: Node<'_>, node: Node<'_>) -> bool {
    parent.kind() == "as_expression"
        && parent.child_by_field_name("right").is_some_and(|right| {
            right.start_byte() == node.start_byte() && right.end_byte() == node.end_byte()
        })
}

pub fn csharp_is_expression_type_operand(parent: Node<'_>, node: Node<'_>) -> bool {
    match parent.kind() {
        "is_expression" => parent.child_by_field_name("right").is_some_and(|right| {
            right.start_byte() == node.start_byte() && right.end_byte() == node.end_byte()
        }),
        "is_pattern_expression" => parent
            .child_by_field_name("pattern")
            .is_some_and(|pattern| {
                pattern.start_byte() == node.start_byte()
                    && pattern.end_byte() == node.end_byte()
                    && csharp_pattern_has_structured_type(pattern)
            }),
        "switch_expression_arm" | "switch_section" => {
            parent.named_child(0).is_some_and(|pattern| {
                pattern.start_byte() == node.start_byte()
                    && pattern.end_byte() == node.end_byte()
                    && csharp_pattern_has_structured_type(pattern)
            })
        }
        _ => false,
    }
}

fn csharp_pattern_has_structured_type(mut pattern: Node<'_>) -> bool {
    while matches!(pattern.kind(), "parenthesized_pattern" | "negated_pattern") {
        let Some(inner) = pattern.named_child(0) else {
            return false;
        };
        pattern = inner;
    }
    matches!(
        pattern.kind(),
        "type_pattern" | "declaration_pattern" | "recursive_pattern"
    )
}

pub fn csharp_arity_preserving_full_name(fq_name: &str) -> String {
    let normalized = fq_name
        .strip_prefix("global::")
        .unwrap_or(fq_name)
        .replace(['$', '+'], ".");
    normalize_csharp_constructor_name(normalized)
}

pub fn csharp_normalize_full_name(fq_name: &str) -> String {
    let normalized = fq_name
        .strip_prefix("global::")
        .unwrap_or(fq_name)
        .replace(['$', '+'], ".")
        .split('.')
        .map(strip_csharp_generic_arity)
        .collect::<Vec<_>>()
        .join(".");
    normalize_csharp_constructor_name(normalized)
}

/// Canonicalize a declaration identity without reparsing its rendered name.
///
/// Generic arity and constructor spelling live inside individual semantic
/// segments. `$`/`+` nested-owner separators are already represented by the
/// segment kind, so changing `Nested`/`Companion` to `Type` gives the same dot
/// join as [`csharp_normalize_full_name`] without splitting a string.
pub fn csharp_normalize_fq_name(fq_name: &FqName) -> FqName {
    let interner = segment_interner();
    let mut normalized = FqName::new();
    for (index, &segment_id) in fq_name.segments().iter().enumerate() {
        let (text, kind) = interner.resolve(segment_id);
        let normalized_kind = match kind {
            SegmentKind::Nested | SegmentKind::Companion => SegmentKind::Type,
            other => other,
        };
        let normalized_text = if index + 1 == fq_name.len() && text == "#ctor" {
            normalized
                .last()
                .map(|owner| interner.resolve(owner).0)
                .unwrap_or(text)
        } else {
            strip_csharp_generic_arity(text)
        };
        if !normalized_text.is_empty() {
            normalized.push(interner.intern(normalized_text, normalized_kind));
        }
    }
    normalized
}

fn normalize_csharp_constructor_name(normalized: String) -> String {
    let Some(owner) = normalized.strip_suffix(".#ctor") else {
        return normalized;
    };
    if owner.is_empty() {
        return normalized;
    }

    let constructor_name = owner
        .rfind('.')
        .map(|separator| &owner[separator + 1..])
        .unwrap_or(owner);
    let constructor_name = strip_csharp_generic_arity(constructor_name);
    if constructor_name.is_empty() {
        normalized
    } else {
        format!("{owner}.{constructor_name}")
    }
}

pub fn strip_csharp_generic_arity(segment: &str) -> &str {
    let Some((name, arity)) = segment.rsplit_once('`') else {
        return segment;
    };
    let backticks = 1 + name.bytes().rev().take_while(|byte| *byte == b'`').count();
    let name = name.trim_end_matches('`');
    if !name.is_empty()
        && (1..=2).contains(&backticks)
        && !arity.is_empty()
        && arity.bytes().all(|byte| byte.is_ascii_digit())
    {
        name
    } else {
        segment
    }
}

pub fn csharp_source_identifier(unit: &CodeUnit) -> &str {
    strip_csharp_generic_arity(unit.identifier())
}

pub fn csharp_source_name_segment(segment: &str) -> &str {
    strip_csharp_generic_arity(segment)
}

/// ECMA-334 6.4.3: identifier equality ignores the verbatim prefix,
/// decodes Unicode escapes, then removes Unicode formatting characters.
/// This consumes an identifier value selected by the grammar, never source syntax.
/// The borrowed source-name helpers above strip metadata arity for presentation;
/// this is the shared allocating lookup normalization, before an arity is appended.
pub fn csharp_lookup_identifier(identifier: &str) -> String {
    static ESCAPES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")
            .expect("constant C# identifier escape expression")
    });
    static FORMATTING: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\p{Cf}").expect("constant Unicode formatting category expression")
    });
    let identifier = identifier.strip_prefix('@').unwrap_or(identifier);
    let decoded = ESCAPES.replace_all(identifier, |capture: &regex::Captures<'_>| {
        let digits = capture
            .get(1)
            .or_else(|| capture.get(2))
            .expect("one Unicode escape group");
        let scalar = u32::from_str_radix(digits.as_str(), 16)
            .expect("escape expression selects hexadecimal digits");
        // Preserve an invalid scalar escape as invalid source spelling. It
        // must not alias a valid identifier or panic during parser recovery.
        char::from_u32(scalar).map_or_else(|| capture[0].to_owned(), |value| value.to_string())
    });
    FORMATTING.replace_all(decoded.as_ref(), "").into_owned()
}

pub fn csharp_type_node_identity(node: Node<'_>, source: &str) -> String {
    csharp_type_node_identity_with_terminal_suffix(node, source, "")
}

/// The declared value type spelling, preserving array wrappers on the already
/// normalized type identity. Primary properties and current-expression analysis
/// share this interpretation; `var` does not name a declared type.
pub fn csharp_declared_type_spelling(node: Node<'_>, type_identity: &str) -> Option<String> {
    if node.kind() == "implicit_type" || type_identity.is_empty() {
        return None;
    }
    let mut spelling = type_identity.to_owned();
    let mut current = node;
    while current.kind() == "array_type" {
        spelling.push_str("[]");
        let Some(inner) = current.child_by_field_name("type") else {
            break;
        };
        current = inner;
    }
    Some(spelling)
}

fn csharp_type_node_identity_with_terminal_suffix(
    node: Node<'_>,
    source: &str,
    terminal_suffix: &str,
) -> String {
    csharp_type_node_segments_with_terminal_suffix(node, source, terminal_suffix).join(".")
}

/// The dotted parts of a C# type or namespace name, in order.
///
/// The joined spelling is [`csharp_type_node_identity`]; a caller that has to
/// record the name structurally (a `StructuredImportPath`, for instance) needs
/// the parts themselves and must not recover them by splitting the join, which
/// an extern-alias qualifier or a generic arity marker would defeat.
pub fn csharp_type_node_segments(node: Node<'_>, source: &str) -> Vec<String> {
    csharp_type_node_segments_with_terminal_suffix(node, source, "")
}

/// A type-name segment with the verbatim-identifier `@` escape normalized off.
///
/// The escape is spelling, not identity: `@Wrapper` and `Wrapper` name the same
/// declaration, and the declaration side records the canonical spelling, so a
/// name segment built here has to agree (#2064). The shared sigil gates the
/// strip on the `identifier` leaf kind, so a `predefined_type` is untouched.
/// Read a C# identifier while removing the verbatim-identifier sigil.
pub fn csharp_identifier_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    brokk_bifrost_core::analyzer::common::node_ident_text(
        node,
        source,
        true,
        &crate::declarations::CSHARP_IDENTIFIER_SIGIL,
    )
}

/// The generic arity represented by a tree-sitter `type_argument_list`.
///
/// Bound generic names expose one named `type` child per argument. Unbound
/// names such as `Box<>` and `Pair<,>` expose no named children; their commas
/// are still structured tree children, and C# defines their arity as one more
/// than that comma count. Keeping both shapes here prevents callers from
/// mistaking an unbound generic name for an arity-zero identifier (#2209).
fn csharp_type_argument_arity(arguments: Node<'_>) -> usize {
    debug_assert_eq!(arguments.kind(), "type_argument_list");
    let bound_arity = named_children_iter(arguments)
        .filter(|child| !child.is_extra())
        .count();
    if bound_arity > 0 {
        return bound_arity;
    }
    let mut cursor = arguments.walk();
    arguments
        .children(&mut cursor)
        .filter(|child| child.kind() == ",")
        .count()
        + 1
}

/// One dotted part of a C# type name: the identifier the source spells, and
/// the generic arity that spelling states.
///
/// The two are kept apart until the join because a terminal suffix belongs to
/// the identifier, not to the rendered segment. `[Cache<Payload>]` is the
/// `Attribute` shorthand for `CacheAttribute`1`; appending the suffix to the
/// rendered `Cache`1` produced `Cache`1Attribute`, which names nothing and
/// left every generic attribute's own name unresolved (#3300).
struct CSharpNameSegment {
    identifier: String,
    arity: usize,
}

impl CSharpNameSegment {
    fn render(self) -> String {
        if self.arity == 0 {
            self.identifier
        } else {
            format!("{}`{}", self.identifier, self.arity)
        }
    }
}

fn csharp_type_node_segments_with_terminal_suffix(
    node: Node<'_>,
    source: &str,
    terminal_suffix: &str,
) -> Vec<String> {
    let mut segments: Vec<CSharpNameSegment> = Vec::new();
    let mut stack = vec![node];
    let mut alias_qualified = false;
    while let Some(current) = stack.pop() {
        match current.kind() {
            "qualified_name" | "alias_qualified_name" | "member_access_expression" => {
                alias_qualified |= current.kind() == "alias_qualified_name";
                let qualifier = current
                    .child_by_field_name("qualifier")
                    .or_else(|| current.child_by_field_name("alias"))
                    .or_else(|| current.child_by_field_name("expression"))
                    .or_else(|| current.named_child(0));
                let name = current
                    .child_by_field_name("name")
                    .or_else(|| current.named_child(current.named_child_count().saturating_sub(1)));
                if let Some(name) = name {
                    stack.push(name);
                }
                if let Some(qualifier) = qualifier {
                    stack.push(qualifier);
                }
            }
            "generic_name" => {
                let name = current
                    .child_by_field_name("name")
                    .or_else(|| current.named_child(0));
                let type_arguments = (0..current.named_child_count())
                    .filter_map(|index| current.named_child(index))
                    .find(|child| child.kind() == "type_argument_list");
                if let Some(name) = name {
                    let source_name = csharp_identifier_text(name, source);
                    let arity = type_arguments.map_or(0, csharp_type_argument_arity);
                    if !source_name.is_empty() {
                        segments.push(CSharpNameSegment {
                            identifier: source_name.to_string(),
                            arity,
                        });
                    }
                }
            }
            "nullable_type"
            | "array_type"
            | "pointer_type"
            | "type"
            | "simple_base_type"
            | "primary_constructor_base_type"
            | "type_pattern"
            | "declaration_pattern"
            | "recursive_pattern" => {
                if let Some(inner) = current
                    .child_by_field_name("type")
                    .or_else(|| current.named_child(0))
                {
                    stack.push(inner);
                }
            }
            "parenthesized_pattern" | "negated_pattern" => {
                if let Some(inner) = current.named_child(0) {
                    stack.push(inner);
                }
            }
            // `implicit_type` is the `var` keyword. It names no declaration,
            // but the seeders read the spelling to decide that a local takes
            // its type from its initializer, so it is a segment like any other
            // keyword type rather than a walk failure.
            "identifier" | "predefined_type" | "implicit_type" => {
                let segment = csharp_identifier_text(current, source);
                if !segment.is_empty() {
                    segments.push(CSharpNameSegment {
                        identifier: segment.to_string(),
                        arity: 0,
                    });
                }
            }
            // Anything else is not a name. A tuple, a function pointer, and a
            // `ref` or `scoped` type are types with no dotted spelling at all,
            // and the receiver of `Foo().Bar` is an `invocation_expression`
            // whose value has a type this pass cannot prove. Reading any of
            // them back as source text is the source-text-instead-of-AST
            // pattern, and it hands the visible-type ladder a guaranteed miss
            // spelled out of arbitrary code. Dropping just the bad segment
            // would be worse still -- it would promote `Foo().Bar` to the
            // identity `Bar` -- so the whole walk fails and the caller sees an
            // empty identity to report structurally (#1842).
            _ => return Vec::new(),
        }
    }
    if let Some(terminal) = segments.last_mut() {
        terminal.identifier.push_str(terminal_suffix);
    }
    let mut segments: Vec<String> = segments
        .into_iter()
        .map(CSharpNameSegment::render)
        .collect();
    // An extern-alias qualifier binds tighter than the dots that follow it, so
    // `A::B.C` is three names but only two dot-joined parts. Fold the qualifier
    // into the first segment and every caller can join with '.' unconditionally.
    if alias_qualified && segments.len() > 1 {
        let qualified = format!("{}::{}", segments[0], segments[1]);
        segments.splice(0..2, std::iter::once(qualified));
    }
    segments
}

pub fn csharp_type_reference_root(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        let parent = node.parent()?;
        if csharp_declaration_expression_is_multiplication(parent) {
            return None;
        }
        if let Some(wrapper) = csharp_pattern_type_wrapper(parent, node) {
            node = wrapper;
            continue;
        }
        if matches!(
            parent.kind(),
            "qualified_name"
                | "alias_qualified_name"
                | "generic_name"
                | "nullable_type"
                | "array_type"
                | "pointer_type"
                | "type"
                | "simple_base_type"
                | "primary_constructor_base_type"
        ) {
            node = parent;
            continue;
        }
        if csharp_is_structured_type_role(parent, node)
            || csharp_as_expression_type_operand(parent, node)
            || csharp_is_expression_type_operand(parent, node)
        {
            return Some(node);
        }
        if matches!(
            parent.kind(),
            "type_argument_list" | "base_list" | "explicit_interface_specifier"
        ) || parent.kind() == "object_creation_expression"
        {
            return Some(node);
        }
        if parent.kind() == "using_directive"
            && (parent.child_by_field_name("name").is_some()
                || csharp_using_directive_is_static(parent))
            && csharp_using_directive_target_node(parent)
                .is_some_and(|target| same_node(target, node))
        {
            return Some(node);
        }
        if matches!(
            parent.kind(),
            "class_declaration"
                | "interface_declaration"
                | "struct_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "record_struct_declaration"
        ) && !parent
            .child_by_field_name("name")
            .is_some_and(|name| same_node(name, node))
        {
            return Some(node);
        }
        return None;
    }
}

/// Whether `node` is a `declaration_expression` the grammar produced for a
/// multiplication rather than for a declaration.
///
/// C# admits a declaration expression only as an `out`, `ref`, or `in`
/// argument, and the keyword is a child token of the enclosing `argument`. When
/// the keyword is absent the parse is `Math.Abs(Width * Height)`, which the
/// grammar splits into a `pointer_type` (`Width *`) plus a name (`Height`)
/// because a pointer type and a multiplication share a spelling. Both operands
/// are then values, so the `pointer_type` must not be read as a type reference
/// role at all (#2061).
fn csharp_declaration_expression_is_multiplication(node: Node<'_>) -> bool {
    if node.kind() != "declaration_expression" {
        return false;
    }
    if node
        .child_by_field_name("type")
        .is_none_or(|declared| declared.kind() != "pointer_type")
    {
        return false;
    }
    let Some(argument) = node.parent() else {
        return false;
    };
    if argument.kind() != "argument" {
        return false;
    }
    let mut cursor = argument.walk();
    !argument
        .children(&mut cursor)
        .any(|child| matches!(child.kind(), "out" | "ref" | "in"))
}

fn csharp_pattern_type_wrapper<'tree>(
    parent: Node<'tree>,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    match parent.kind() {
        "type_pattern" | "declaration_pattern" | "recursive_pattern" => parent
            .child_by_field_name("type")
            .filter(|candidate| same_node(*candidate, node))
            .map(|_| parent),
        "parenthesized_pattern" | "negated_pattern" => parent
            .named_child(0)
            .filter(|candidate| same_node(*candidate, node))
            .map(|_| parent),
        _ => None,
    }
}

fn csharp_is_structured_type_role(parent: Node<'_>, node: Node<'_>) -> bool {
    // A tuple element exposes both `type` and `name` identifier children. Keep
    // that distinction declaration-driven: only the grammar's `type` field is
    // a reference, even when the element name has identical text.
    let fields: &[&str] = if parent.kind() == "tuple_element" {
        &["type"]
    } else {
        &["type", "return_type", "returns"]
    };
    fields.iter().any(|field| {
        parent
            .child_by_field_name(field)
            .is_some_and(|candidate| same_node(candidate, node))
    })
}

/// Return the expression that can denote a type in a `nameof(...)` operand.
///
/// C# parses `nameof(Type)` in expression position, so the identifier does not
/// carry one of the ordinary syntax-tree type roles handled by
/// [`csharp_type_reference_root`]. A qualified operand may itself be a type
/// (`nameof(Namespace.Type)`); otherwise its receiver may be the type owner
/// (`nameof(Type.Member)`). Resolution remains responsible for choosing the
/// first valid interpretation and rejecting locals, fields, and other value
/// expressions with the same shape.
pub fn csharp_nameof_type_candidates<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    if node.kind() != "invocation_expression" {
        return None;
    }
    let function = node
        .child_by_field_name("function")
        .or_else(|| node.named_child(0))?;
    if function.kind() != "identifier"
        || source.get(function.start_byte()..function.end_byte())? != "nameof"
    {
        return None;
    }
    let arguments = node.child_by_field_name("arguments").or_else(|| {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .find(|child| child.kind() == "argument_list")
    })?;
    if arguments.named_child_count() != 1 {
        return None;
    }
    let argument = arguments.named_child(0)?;
    let operand = if argument.kind() == "argument" {
        argument
            .child_by_field_name("value")
            .or_else(|| argument.child_by_field_name("expression"))
            .or_else(|| argument.named_child(0))?
    } else {
        argument
    };
    let qualified_owner = if operand.kind() == "member_access_expression" {
        Some(
            operand
                .child_by_field_name("expression")
                .or_else(|| operand.named_child(0))?,
        )
    } else {
        None
    };
    matches!(
        operand.kind(),
        "identifier"
            | "qualified_name"
            | "alias_qualified_name"
            | "generic_name"
            | "member_access_expression"
    )
    .then_some((operand, qualified_owner))
}

pub fn csharp_constant_pattern_type_candidate(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "constant_pattern" {
        return None;
    }
    let mut candidate = node.named_child(0)?;
    while candidate.kind() == "binary_expression" {
        candidate = candidate
            .child_by_field_name("left")
            .or_else(|| candidate.named_child(0))?;
    }
    matches!(
        candidate.kind(),
        "identifier"
            | "qualified_name"
            | "alias_qualified_name"
            | "generic_name"
            | "member_access_expression"
    )
    .then_some(candidate)
}

pub fn csharp_member_access_type_receiver(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "member_access_expression" {
        return None;
    }
    let receiver = csharp_member_access_receiver(node)?;
    matches!(
        receiver.kind(),
        "identifier"
            | "qualified_name"
            | "alias_qualified_name"
            | "generic_name"
            | "member_access_expression"
    )
    .then_some(receiver)
}

pub fn csharp_member_access_receiver(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("expression")
        .or_else(|| node.named_child(0))
}

pub fn csharp_parameter_name_and_type(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    Some((
        node.child_by_field_name("name")?,
        node.child_by_field_name("type")?,
    ))
}

pub fn csharp_type_terminal_identifier(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        match node.kind() {
            "identifier" | "predefined_type" => return Some(node),
            "qualified_name" | "alias_qualified_name" | "member_access_expression" => {
                node = node
                    .child_by_field_name("name")
                    .or_else(|| node.named_child(node.named_child_count().saturating_sub(1)))?;
            }
            "generic_name" => {
                node = node
                    .child_by_field_name("name")
                    .or_else(|| node.named_child(0))?;
            }
            "nullable_type"
            | "array_type"
            | "pointer_type"
            | "type"
            | "simple_base_type"
            | "primary_constructor_base_type"
            | "type_pattern"
            | "declaration_pattern"
            | "recursive_pattern" => {
                node = node
                    .child_by_field_name("type")
                    .or_else(|| node.named_child(0))?;
            }
            "parenthesized_pattern" | "negated_pattern" => node = node.named_child(0)?,
            _ => return None,
        }
    }
}

pub fn csharp_type_leftmost_identifier(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        match node.kind() {
            "identifier" | "predefined_type" => return Some(node),
            "qualified_name" | "alias_qualified_name" | "member_access_expression" => {
                node = node
                    .child_by_field_name("qualifier")
                    .or_else(|| node.child_by_field_name("alias"))
                    .or_else(|| node.child_by_field_name("expression"))
                    .or_else(|| node.named_child(0))?;
            }
            "generic_name" => {
                node = node
                    .child_by_field_name("name")
                    .or_else(|| node.named_child(0))?;
            }
            "nullable_type"
            | "array_type"
            | "pointer_type"
            | "type"
            | "simple_base_type"
            | "primary_constructor_base_type"
            | "type_pattern"
            | "declaration_pattern"
            | "recursive_pattern" => {
                node = node
                    .child_by_field_name("type")
                    .or_else(|| node.named_child(0))?;
            }
            "parenthesized_pattern" | "negated_pattern" => node = node.named_child(0)?,
            _ => return None,
        }
    }
}

/// Whether this accessor declares the implicit write parameter `value`.
pub fn csharp_is_write_accessor(node: Node<'_>) -> bool {
    node.kind() == "accessor_declaration"
        && node
            .child_by_field_name("name")
            .is_some_and(|name| matches!(name.kind(), "set" | "init" | "add" | "remove"))
}

/// Whether `node` is a bare occurrence of `value`, the parameter C# introduces
/// implicitly inside a `set`, `init`, `add` or `remove` accessor.
///
/// `value` is a contextual keyword: the grammar tokenizes it as an ordinary
/// `identifier`, so the accessor it sits in is the only structure that says what
/// it names. C# gives every write accessor one implicit parameter of that
/// spelling, and the language forbids declaring anything else called `value`
/// inside the accessor's scope (CS0136), so a bare `value` under a write
/// accessor always names that parameter and never a declaration of the enclosing
/// type. No declaration index publishes an implicit parameter, so no forward
/// lookup can reach one.
///
/// A qualified `x.value`, a named-argument label `f(value: 1)` and a declaration
/// spelled `value` are excluded: each names something other than the implicit
/// parameter, and each has its own structured answer.
pub fn csharp_implicit_accessor_value(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "identifier"
        || source.get(node.start_byte()..node.end_byte()) != Some("value")
    {
        return false;
    }
    // An object or `with` initializer label names a member of the object
    // being initialized, never the accessor's parameter.
    if csharp_named_argument_label(node).is_some()
        || crate::structural::is_csharp_initializer_label(node)
    {
        return false;
    }
    if node.parent().is_some_and(|parent| {
        matches!(
            parent.kind(),
            "member_access_expression"
                | "member_binding_expression"
                | "qualified_name"
                | "alias_qualified_name"
        ) && parent
            .child_by_field_name("name")
            .is_some_and(|name| same_node(name, node))
    }) {
        return false;
    }
    if csharp_local_binder_name(node) {
        return false;
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() == "accessor_declaration" {
            return csharp_is_write_accessor(parent);
        }
        current = parent;
    }
    false
}

/// Whether `node` names a binding at the point the C# grammar introduces it,
/// for a binding kind C# analysis publishes no CodeUnit for: a pattern binder,
/// a `foreach` variable, a `catch` binder, an `out var` declaration, a
/// deconstruction designation, a tuple element name, a type parameter, a
/// parameter, or a LINQ range variable.
///
/// [`crate::graph::extractor::is_declaration_name`] answers for the declaration
/// names the analyzer DOES index; these are the rest. Every one of them is the
/// grammar's own `name` field (or `foreach`'s `left`), so the role is read off
/// the node rather than guessed from the spelling.
pub fn csharp_local_binder_name(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() == "foreach_statement" {
        return parent
            .child_by_field_name("left")
            .is_some_and(|left| same_node(left, node));
    }
    // `Math.Abs(Width * Height)` parses as a declaration expression whose type is
    // the `pointer_type` `Width *`, which makes `Height` look like an `out var`
    // binder. Neither operand of a multiplication declares anything (#2061).
    if csharp_declaration_expression_is_multiplication(parent) {
        return false;
    }
    matches!(
        parent.kind(),
        "tuple_element"
            | "declaration_pattern"
            | "recursive_pattern"
            | "declaration_expression"
            | "parenthesized_variable_designation"
            | "catch_declaration"
            | "type_parameter"
            | "parameter"
            | "from_clause"
    ) && parent
        .child_by_field_name("name")
        .is_some_and(|name| same_node(name, node))
}

/// Whether `node` occupies a C# TYPE position: a structured type role, or an
/// attribute's name, which the grammar spells outside the type roles even though
/// it denotes an attribute type.
///
/// C# sorts a simple name into a type namespace or a value namespace from syntax
/// alone, and only a type declaration can be the target of a type position.
pub fn csharp_is_type_position(node: Node<'_>) -> bool {
    csharp_type_reference_root(node).is_some() || csharp_attribute_name_node(node).is_some()
}

/// Return the structured name node when `node` is inside a C# attribute's name.
/// Identifiers in an attribute argument deliberately do not count.
pub fn csharp_attribute_name_node(node: Node<'_>) -> Option<Node<'_>> {
    let start = node.start_byte();
    let end = node.end_byte();
    let mut current = node;
    loop {
        if current.kind() == "attribute" {
            return current
                .child_by_field_name("name")
                .filter(|name| name.start_byte() <= start && end <= name.end_byte());
        }
        current = current.parent()?;
    }
}

/// What a C# named-argument label names.
///
/// C# writes two of them, and neither is a type reference or an unqualified
/// member of the enclosing class: `[Svc(Lifetime = ...)]` sets a member of the
/// attribute type, and `Run(Mode: 1)` names a parameter of the callable. Both
/// sit in the grammar's `name` field of their argument node, which is why a
/// label that shares its spelling with a visible type must not answer with that
/// type (#1796).
#[derive(Clone, Copy)]
pub enum CSharpNamedArgumentLabel<'tree> {
    /// An attribute argument's label, carrying the enclosing attribute's name
    /// node so the owning attribute type can be resolved.
    AttributeMember { attribute_name: Node<'tree> },
    /// A call or object-creation argument's label. It names a parameter, which
    /// C# analysis does not index as a declaration.
    Parameter,
}

/// Return what `node` labels when it is a named argument's label.
pub fn csharp_named_argument_label<'tree>(
    node: Node<'tree>,
) -> Option<CSharpNamedArgumentLabel<'tree>> {
    let parent = node.parent()?;
    if parent.child_by_field_name("name") != Some(node) {
        return None;
    }
    match parent.kind() {
        "attribute_argument" => {
            let attribute_name = csharp_attribute_of_argument(parent)
                .and_then(|attribute| attribute.child_by_field_name("name"))?;
            Some(CSharpNamedArgumentLabel::AttributeMember { attribute_name })
        }
        "argument" => Some(CSharpNamedArgumentLabel::Parameter),
        _ => None,
    }
}

/// The `attribute` node an `attribute_argument` belongs to. The grammar nests
/// every attribute argument in one attribute's argument list, so the walk is two
/// fixed steps; error recovery can break that chain, and then the label has no
/// resolvable owner.
fn csharp_attribute_of_argument(argument: Node<'_>) -> Option<Node<'_>> {
    let list = argument.parent()?;
    if list.kind() != "attribute_argument_list" {
        return None;
    }
    let attribute = list.parent()?;
    (attribute.kind() == "attribute").then_some(attribute)
}

/// C# attribute lookup considers both the written type name and the same name
/// with `Attribute` appended to its terminal AST segment. A verbatim identifier
/// suppresses the suffix form.
pub fn csharp_attribute_type_names(name: Node<'_>, source: &str) -> Vec<String> {
    let exact = csharp_type_node_identity(name, source);
    if exact.is_empty() {
        return Vec::new();
    }

    let verbatim = csharp_attribute_terminal_name(name, source)
        .is_some_and(|terminal| terminal.starts_with('@'));
    if verbatim {
        return vec![exact];
    }

    let suffixed = csharp_type_node_identity_with_terminal_suffix(name, source, "Attribute");
    if suffixed == exact {
        vec![exact]
    } else {
        vec![exact, suffixed]
    }
}

pub fn csharp_attribute_terminal_name<'a>(name: Node<'_>, source: &'a str) -> Option<&'a str> {
    let terminal = csharp_attribute_terminal_name_node(name)?;
    source
        .get(terminal.start_byte()..terminal.end_byte())
        .map(str::trim)
        .filter(|terminal| !terminal.is_empty())
}

/// Return the terminal type-name node of a structured C# attribute name.
///
/// Attribute aliases and qualified names must be resolved from their complete
/// name, but a definition request focused on the terminal keeps the resolver's
/// ordinary reference-site selection on the attribute type rather than on a
/// qualified-name wrapper.
pub fn csharp_attribute_terminal_name_node(mut name: Node<'_>) -> Option<Node<'_>> {
    loop {
        let next = match name.kind() {
            "qualified_name" | "alias_qualified_name" => name
                .child_by_field_name("name")
                .or_else(|| name.named_child(name.named_child_count().saturating_sub(1))),
            "generic_name" => name
                .child_by_field_name("name")
                .or_else(|| name.named_child(0)),
            _ => return Some(name),
        }?;
        name = next;
    }
}

#[derive(Clone, Copy)]
pub struct CSharpMemberName<'tree> {
    pub identifier: Node<'tree>,
    pub explicit_generic_arity: Option<usize>,
    pub type_arguments: Option<Node<'tree>>,
}

#[derive(Clone, Copy)]
pub struct CSharpConditionalMemberAccess<'tree> {
    pub receiver: Node<'tree>,
    pub binding: Node<'tree>,
    pub name: Node<'tree>,
}

/// A one-type-argument, one-value-argument generic member call that
/// tree-sitter-c-sharp parsed as relational expressions. In a boolean chain,
/// `receiver.Call<T>(argument) && next` can become `(receiver.Call < T) >
/// ((argument) && next)`: the call argument occupies the `type` field of the
/// recovery `cast_expression`. The structure and operator fields distinguish
/// this grammar ambiguity without parsing source text.
#[derive(Clone, Copy)]
pub struct CSharpRelationalGenericCall<'tree> {
    pub member_access: Node<'tree>,
    pub type_argument: Node<'tree>,
    pub argument: Node<'tree>,
    pub explicit_generic_arity: usize,
    pub call_arity: usize,
}

/// An unqualified one-type-argument, one-value-argument generic call that
/// follows an explicit cast and tree-sitter-c-sharp parsed as two relational
/// expressions. `(T)Convert<T>(value)` becomes `((T)Convert < T) > (value)`:
/// the function identifier is the cast expression's `value`, while the two
/// binary operator fields retain the generic delimiters structurally.
#[derive(Clone, Copy)]
pub struct CSharpCastRelationalGenericCall<'tree> {
    pub function: Node<'tree>,
    pub type_argument: Node<'tree>,
    pub argument: Node<'tree>,
    pub explicit_generic_arity: usize,
    pub call_arity: usize,
}

pub fn csharp_conditional_member_access(
    node: Node<'_>,
) -> Option<CSharpConditionalMemberAccess<'_>> {
    if node.kind() != "conditional_access_expression" {
        return None;
    }
    let receiver = node.child_by_field_name("condition")?;
    let mut cursor = node.walk();
    let binding = node
        .named_children(&mut cursor)
        .find(|child| child.kind() == "member_binding_expression")?;
    let name = binding.child_by_field_name("name")?;
    Some(CSharpConditionalMemberAccess {
        receiver,
        binding,
        name,
    })
}

pub fn csharp_member_name(node: Node<'_>) -> Option<CSharpMemberName<'_>> {
    match node.kind() {
        "identifier" => Some(CSharpMemberName {
            identifier: node,
            explicit_generic_arity: None,
            type_arguments: None,
        }),
        "generic_name" => {
            let identifier = node
                .child_by_field_name("name")
                .or_else(|| node.named_child(0))?;
            let type_arguments = node.child_by_field_name("type_arguments").or_else(|| {
                let mut cursor = node.walk();
                node.named_children(&mut cursor)
                    .find(|child| child.kind() == "type_argument_list")
            })?;
            Some(CSharpMemberName {
                identifier,
                explicit_generic_arity: Some(csharp_type_argument_arity(type_arguments)),
                type_arguments: Some(type_arguments),
            })
        }
        _ => None,
    }
}

pub fn csharp_relational_generic_call(
    member_access: Node<'_>,
) -> Option<CSharpRelationalGenericCall<'_>> {
    if member_access.kind() != "member_access_expression" {
        return None;
    }
    let mut current = member_access;
    let less_than = loop {
        let parent = current.parent()?;
        if parent.kind() == "binary_expression"
            && parent
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "<")
            && parent.child_by_field_name("left").is_some_and(|left| {
                left.start_byte() <= member_access.start_byte()
                    && left.end_byte() == member_access.end_byte()
            })
        {
            break parent;
        }
        current = parent;
    };
    let type_argument = less_than.child_by_field_name("right")?;
    let greater_than = less_than.parent()?;
    if greater_than.kind() != "binary_expression"
        || greater_than.child_by_field_name("left") != Some(less_than)
        || greater_than
            .child_by_field_name("operator")
            .is_none_or(|operator| operator.kind() != ">")
    {
        return None;
    }
    let argument_container = greater_than.child_by_field_name("right")?;
    let argument = csharp_relational_generic_call_argument(argument_container)?;
    Some(CSharpRelationalGenericCall {
        member_access,
        type_argument,
        argument,
        explicit_generic_arity: 1,
        call_arity: 1,
    })
}

fn csharp_relational_generic_call_argument(container: Node<'_>) -> Option<Node<'_>> {
    match container.kind() {
        "cast_expression" => container.child_by_field_name("type"),
        "parenthesized_expression" if container.named_child_count() == 1 => {
            container.named_child(0)
        }
        _ => None,
    }
}

pub fn csharp_relational_generic_call_for_argument(
    argument: Node<'_>,
) -> Option<CSharpRelationalGenericCall<'_>> {
    let argument_container = argument.parent()?;
    if csharp_relational_generic_call_argument(argument_container) != Some(argument) {
        return None;
    }
    let greater_than = argument_container.parent()?;
    let less_than = greater_than.child_by_field_name("left")?;
    let mut member_access = less_than.child_by_field_name("left")?;
    while member_access.kind() != "member_access_expression" {
        let end = member_access.end_byte();
        let mut cursor = member_access.walk();
        let mut ending_children = member_access
            .named_children(&mut cursor)
            .filter(|child| child.end_byte() == end);
        member_access = ending_children.next()?;
        if ending_children.next().is_some() {
            return None;
        }
    }
    let call = csharp_relational_generic_call(member_access)?;
    (call.argument == argument).then_some(call)
}

pub fn csharp_cast_relational_generic_call_for_name(
    identifier: Node<'_>,
) -> Option<CSharpCastRelationalGenericCall<'_>> {
    if identifier.kind() != "identifier" {
        return None;
    }
    let cast = identifier.parent()?;
    if cast.kind() != "cast_expression" || cast.child_by_field_name("value") != Some(identifier) {
        return None;
    }
    let less_than = cast.parent()?;
    if less_than.kind() != "binary_expression"
        || less_than.child_by_field_name("left") != Some(cast)
        || less_than
            .child_by_field_name("operator")
            .is_none_or(|operator| operator.kind() != "<")
    {
        return None;
    }
    let type_argument = less_than.child_by_field_name("right")?;
    let greater_than = less_than.parent()?;
    if greater_than.kind() != "binary_expression"
        || greater_than.child_by_field_name("left") != Some(less_than)
        || greater_than
            .child_by_field_name("operator")
            .is_none_or(|operator| operator.kind() != ">")
    {
        return None;
    }
    let argument_container = greater_than.child_by_field_name("right")?;
    if argument_container.kind() != "parenthesized_expression" {
        return None;
    }
    let argument = csharp_relational_generic_call_argument(argument_container)?;
    Some(CSharpCastRelationalGenericCall {
        function: identifier,
        type_argument,
        argument,
        explicit_generic_arity: 1,
        call_arity: 1,
    })
}

pub fn csharp_unqualified_invocation_for_name(
    identifier: Node<'_>,
) -> Option<(Node<'_>, Option<usize>)> {
    let (function, explicit_generic_arity) = identifier
        .parent()
        .filter(|parent| parent.kind() == "generic_name")
        .and_then(|generic_name| {
            let name = csharp_member_name(generic_name)?;
            (name.identifier == identifier).then_some((generic_name, name.explicit_generic_arity))
        })
        .unwrap_or((identifier, None));
    let invocation = function.parent()?;
    (invocation.kind() == "invocation_expression"
        && invocation.child_by_field_name("function") == Some(function))
    .then_some((invocation, explicit_generic_arity))
}

/// A callable arity is proven only when all primary metadata alternatives agree.
/// Missing metadata and conflicting malformed declarations remain unavailable.
pub fn csharp_callable_arity(index: &dyn CodeUnitIndex, unit: &CodeUnit) -> Option<CallableArity> {
    csharp_callable_arity_from_metadata(&index.signature_metadata(unit))
}

pub fn csharp_callable_arity_from_metadata(
    metadata: &[SignatureMetadata],
) -> Option<CallableArity> {
    let arity = metadata.first()?.callable_arity()?;
    metadata
        .iter()
        .all(|metadata| metadata.callable_arity() == Some(arity))
        .then_some(arity)
}

/// Normalize source type syntax for name lookup, retaining every qualified
/// segment while erasing wrappers and generic arguments structurally.
pub fn normalize_csharp_type_node(node: Node<'_>, source: &str) -> String {
    csharp_type_node_segments(node, source)
        .iter()
        .map(|segment| strip_csharp_generic_arity(segment))
        .collect::<Vec<_>>()
        .join(".")
}

/// Legacy normalization for persisted/display spellings without a syntax node.
/// Source-backed callers should use [`normalize_csharp_type_node`].
pub fn normalize_csharp_type_fragment(reference: &str) -> String {
    let trimmed = reference.trim();
    let without_nullable = trimmed.trim_end_matches('?').trim();
    let without_arrays = without_nullable.trim_end_matches("[]").trim();
    without_arrays
        .split('<')
        .next()
        .unwrap_or(without_arrays)
        .trim()
        .to_string()
}

/// Metadata member name used by C# indexer declarations.
#[doc(hidden)]
pub const CSHARP_INDEXER_MEMBER_NAME: &str = "Item";

/// Whether a case pattern matches every value before any when guard.
#[doc(hidden)]
pub fn csharp_is_irrefutable_pattern(mut pattern: Node<'_>) -> bool {
    while pattern.kind() == "parenthesized_pattern" {
        let Some(inner) = named_children_iter(pattern).find(|child| !child.is_extra()) else {
            return false;
        };
        pattern = inner;
    }
    matches!(pattern.kind(), "discard" | "var_pattern")
        || (pattern.kind() == "declaration_pattern"
            && pattern
                .child_by_field_name("type")
                .is_some_and(|ty| ty.kind() == "implicit_type"))
}

/// ECMA-334 8.2.1 and 8.3.5: predefined keywords alias global System types.
pub const CSHARP_PREDEFINED_SYSTEM_TYPES: &[(&str, &str)] = &[
    ("sbyte", "SByte"),
    ("byte", "Byte"),
    ("short", "Int16"),
    ("ushort", "UInt16"),
    ("int", "Int32"),
    ("uint", "UInt32"),
    ("long", "Int64"),
    ("ulong", "UInt64"),
    ("char", "Char"),
    ("float", "Single"),
    ("double", "Double"),
    ("bool", "Boolean"),
    ("decimal", "Decimal"),
    ("object", "Object"),
    ("string", "String"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind};
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    fn generic_identity(source: &str, spelling: &str) -> String {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .expect("C# grammar loads");
        let tree = parser.parse(source, None).expect("C# source parses");
        let start = source.find(spelling).expect("generic spelling exists");
        let end = start + spelling.len();
        let mut node = tree
            .root_node()
            .named_descendant_for_byte_range(start, end)
            .expect("generic spelling has a named node");
        while node.kind() != "generic_name" {
            node = node.parent().expect("generic_name ancestor exists");
        }
        csharp_type_node_identity(node, source)
    }

    #[test]
    fn structured_generic_identity_preserves_bound_and_unbound_arity() {
        assert_eq!(
            generic_identity("class C { object M() => typeof(Box<>); }", "Box<>"),
            "Box`1"
        );
        assert_eq!(
            generic_identity("class C { object M() => typeof(Pair<,>); }", "Pair<,>"),
            "Pair`2"
        );
        assert_eq!(
            generic_identity("class C { Map<string, int> field; }", "Map<string, int>"),
            "Map`2"
        );
    }

    #[test]
    fn structured_lookup_canonicalization_matches_the_legacy_spelling() {
        let interner = segment_interner();
        let mut name = FqName::new();
        name.push(interner.intern("Demo", SegmentKind::Package));
        name.push(interner.intern("Box`1", SegmentKind::Type));
        name.push(interner.intern("#ctor", SegmentKind::Member));
        let exact = name.display_native(Language::CSharp, interner);
        let structured = csharp_normalize_fq_name(&name).display_native(Language::CSharp, interner);
        assert_eq!(structured, csharp_normalize_full_name(&exact));
        assert_eq!(structured, "Demo.Box.Box");
    }
    #[test]
    #[hardwon(
        "ae2a8d00737b: quicksilver round 8 on brokk-bifrost-csharp: comments changed generic arity and substitutions"
    )]
    fn generic_argument_grammar_excludes_named_extras() {
        for (spelling, expected, arity) in [
            ("Pair<A, /* note */ B>", vec!["A", "B"], 2),
            ("Pair</* first */ A, B /* last */>", vec!["A", "B"], 2),
            ("Box</* note */>", vec![], 1),
            ("Pair</* note */,>", vec![], 2),
        ] {
            let source = format!("class C {{ object M() => typeof({spelling}); }}");
            let tree = crate::test_support::parse_raw_csharp(&source);
            assert!(
                !tree.root_node().has_error(),
                "{}",
                tree.root_node().to_sexp()
            );
            let mut pending = vec![tree.root_node()];
            let mut lists = 0;
            while let Some(node) = pending.pop() {
                if node.kind() == "type_argument_list" {
                    lists += 1;
                    assert!(
                        super::named_children_iter(node)
                            .any(|n| n.kind() == "comment" && n.is_extra())
                    );
                    assert_eq!(super::csharp_type_argument_arity(node), arity, "{spelling}");
                    assert_eq!(
                        super::map_csharp_type_arguments(Some(node), |n| (!n.is_extra())
                            .then(|| n.utf8_text(source.as_bytes()).unwrap().to_owned())),
                        Some(expected.iter().map(|s| s.to_string()).collect()),
                        "{spelling}"
                    );
                }
                pending.extend((0..node.named_child_count()).filter_map(|i| node.named_child(i)));
            }
            assert_eq!(lists, 1);
        }
    }

    #[test]
    #[hardwon(
        "ae2a8d00737b: quicksilver round 8 on brokk-bifrost-csharp: custom event accessors lost virtual dispatch"
    )]
    fn accessor_grammar_retains_owner_dispatch() {
        let source = "class C { public virtual event Action E { add {} remove {} } public virtual int this[int i] { get { return 0; } } public virtual int P { get { return 0; } } }";
        let tree = crate::test_support::parse_raw_csharp(source);
        assert!(!tree.root_node().has_error());
        let ancestry = super::ParentIndex::new(tree.root_node());
        let mut pending = vec![tree.root_node()];
        let mut owners = Vec::new();
        while let Some(node) = pending.pop() {
            if node.kind() == "accessor_declaration" {
                let owner = node.parent().unwrap().parent().unwrap();
                owners.push(owner.kind());
                assert_eq!(
                    super::csharp_enclosing_accessor_owner(node, &ancestry),
                    Some(owner)
                );
                assert_eq!(
                    super::csharp_callable_dispatch_extensibility(source, node, false, &ancestry),
                    super::DispatchExtensibility::Open
                );
            }
            pending.extend((0..node.named_child_count()).filter_map(|i| node.named_child(i)));
        }
        owners.sort();
        assert_eq!(
            owners,
            [
                "event_declaration",
                "event_declaration",
                "indexer_declaration",
                "property_declaration"
            ]
        );
    }

    fn grammar_nodes(root: Node<'_>) -> Vec<Node<'_>> {
        let mut nodes = Vec::new();
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            nodes.push(node);
            pending.extend((0..node.named_child_count()).filter_map(|i| node.named_child(i)));
        }
        nodes
    }

    #[test]
    fn member_container_grammar_controls_dispatch_and_visibility() {
        for (declaration, owner_kind, dispatch, visibility) in [
            (
                "class C { public virtual void M() {} }",
                "class_declaration",
                DispatchExtensibility::Open,
                DeclaredVisibility::Private,
            ),
            (
                "class C : B { public sealed override void M() {} }",
                "class_declaration",
                DispatchExtensibility::Closed,
                DeclaredVisibility::Private,
            ),
            (
                "interface C { void M(); }",
                "interface_declaration",
                DispatchExtensibility::Open,
                DeclaredVisibility::Public,
            ),
            (
                "struct C { public void M() {} }",
                "struct_declaration",
                DispatchExtensibility::Closed,
                DeclaredVisibility::Private,
            ),
        ] {
            let tree = crate::test_support::parse_raw_csharp(declaration);
            assert!(!tree.root_node().has_error());
            let nodes = grammar_nodes(tree.root_node());
            let method = nodes
                .iter()
                .find(|node| node.kind() == "method_declaration")
                .copied()
                .unwrap();
            assert_eq!(method.parent().unwrap().kind(), "declaration_list");
            assert_eq!(
                method.parent().unwrap().parent().unwrap().kind(),
                owner_kind
            );
            let ancestry = ParentIndex::new(tree.root_node());
            assert_eq!(
                csharp_callable_dispatch_extensibility(declaration, method, false, &ancestry),
                dispatch,
                "{declaration}"
            );
            assert_eq!(
                csharp_default_member_visibility(method, &ancestry),
                visibility,
                "{declaration}"
            );
        }
    }

    #[test]
    fn pattern_grammar_separates_types_from_values() {
        for (expression, kind, has_type) in [
            ("x is int", "is_expression", true),
            ("x is Widget {}", "is_pattern_expression", true),
            ("x is Widget y", "is_pattern_expression", true),
            ("x is not (Widget {})", "is_pattern_expression", true),
            ("x is 42", "is_pattern_expression", false),
            ("x is (Constant)", "is_pattern_expression", false),
        ] {
            let source = format!("class C {{ bool M(object x) => {expression}; }}");
            let tree = crate::test_support::parse_raw_csharp(&source);
            assert!(!tree.root_node().has_error());
            let nodes = grammar_nodes(tree.root_node());
            let parent = nodes
                .iter()
                .find(|node| node.kind() == kind)
                .copied()
                .unwrap();
            let operand = parent
                .child_by_field_name(if kind == "is_expression" {
                    "right"
                } else {
                    "pattern"
                })
                .unwrap();
            assert_eq!(
                operand.utf8_text(source.as_bytes()).unwrap(),
                expression.strip_prefix("x is ").unwrap()
            );
            assert_eq!(
                csharp_is_expression_type_operand(parent, operand),
                has_type,
                "{expression}"
            );
            assert!(!csharp_is_expression_type_operand(
                parent,
                parent
                    .child_by_field_name(if kind == "is_expression" {
                        "left"
                    } else {
                        "expression"
                    })
                    .unwrap()
            ));
        }
        let source = "class C { Widget? field; }";
        let tree = crate::test_support::parse_raw_csharp(source);
        let nodes = grammar_nodes(tree.root_node());
        let nullable = nodes
            .iter()
            .find(|node| node.kind() == "nullable_type")
            .copied()
            .unwrap();
        let name = nullable.child_by_field_name("type").unwrap();
        assert_eq!(name.kind(), "identifier");
        assert_eq!(csharp_type_reference_root(name), Some(nullable));

        // A ref wrapper is not itself a dotted identity. Its referent still
        // carries the grammar's type field for diagnostics to inspect.
        let source = "class C { ref Missing M() => throw null; }";
        let tree = crate::test_support::parse_raw_csharp(source);
        assert!(!tree.root_node().has_error());
        let nodes = grammar_nodes(tree.root_node());
        let wrapper = nodes
            .iter()
            .find(|node| node.kind() == "ref_type")
            .copied()
            .unwrap();
        let referent = wrapper.child_by_field_name("type").unwrap();
        assert_eq!(referent.kind(), "identifier");
        assert_eq!(referent.utf8_text(source.as_bytes()).unwrap(), "Missing");
        assert_eq!(csharp_type_reference_root(referent), Some(referent));
    }

    #[test]
    fn generic_attribute_grammar_selects_terminal_identifier() {
        for attribute in ["Cache<Payload>", "N.Cache<Payload>"] {
            let source = format!("[{attribute}] class C {{}}");
            let tree = crate::test_support::parse_raw_csharp(&source);
            assert!(!tree.root_node().has_error());
            let nodes = grammar_nodes(tree.root_node());
            let attribute = nodes
                .iter()
                .find(|n| n.kind() == "attribute")
                .copied()
                .unwrap();
            let name = attribute.child_by_field_name("name").unwrap();
            let generic = nodes
                .iter()
                .find(|n| n.kind() == "generic_name")
                .copied()
                .unwrap();
            assert!(generic.child_by_field_name("name").is_none());
            assert_eq!(generic.named_child(0).unwrap().kind(), "identifier");
            assert_eq!(generic.named_child(1).unwrap().kind(), "type_argument_list");
            let terminal = csharp_attribute_terminal_name_node(name).unwrap();
            assert_eq!(terminal.kind(), "identifier");
            assert_eq!(terminal.utf8_text(source.as_bytes()).unwrap(), "Cache");
            assert_eq!(
                csharp_type_node_identity_with_terminal_suffix(name, &source, "Attribute"),
                if name.kind() == "qualified_name" {
                    "N.CacheAttribute`1"
                } else {
                    "CacheAttribute`1"
                }
            );
        }
    }

    #[test]
    fn callable_metadata_consensus_is_order_independent() {
        let arity = CallableArity::new(0, 1, false);
        let known = SignatureMetadata::new("M(int x = 0)", Vec::new()).with_callable_arity(arity);
        let different = SignatureMetadata::new("M(int x)", Vec::new())
            .with_callable_arity(CallableArity::exact(1));
        let unknown = SignatureMetadata::new("M(...)", Vec::new());
        for alternative in [different, unknown] {
            for metadata in [
                vec![known.clone(), alternative.clone()],
                vec![alternative.clone(), known.clone()],
            ] {
                assert_eq!(
                    csharp_callable_arity_from_metadata(&metadata),
                    None,
                    "conflicting or unavailable metadata cannot prove inapplicability: {metadata:?}"
                );
            }
        }
        assert_eq!(
            csharp_callable_arity_from_metadata(&[known.clone(), known]),
            Some(arity)
        );
        assert_eq!(csharp_callable_arity_from_metadata(&[]), None);
    }

    #[test]
    fn source_type_normalization_preserves_qualified_generic_segments() {
        for (spelling, expected) in [
            ("Widget?", "Widget"),
            ("Widget?[]", "Widget"),
            ("Widget[]?", "Widget"),
            ("Box<Widget>?", "Box"),
            ("Outer<A>.Inner<B>[]?", "Outer.Inner"),
        ] {
            let source = format!("class C {{ {spelling} field; }}");
            let tree = crate::test_support::parse_raw_csharp(&source);
            assert!(!tree.root_node().has_error());
            let nodes = grammar_nodes(tree.root_node());
            let declaration = nodes
                .iter()
                .find(|n| n.kind() == "variable_declaration")
                .copied()
                .unwrap();
            let declared_type = declaration.child_by_field_name("type").unwrap();
            assert_eq!(
                declared_type.utf8_text(source.as_bytes()).unwrap(),
                spelling
            );
            assert_eq!(normalize_csharp_type_node(declared_type, &source), expected);
        }
    }

    #[test]
    fn argument_grammar_distinguishes_recovered_declarations_from_bindings() {
        for (argument, declared, recovered) in [
            ("Width * Height", false, false),
            ("Width?* Height", true, true),
            ("out Width?* Height", true, false),
        ] {
            let source = format!("class C {{ void M() {{ Sink({argument}); }} }}");
            let tree = crate::test_support::parse_raw_csharp(&source);
            assert!(!tree.root_node().has_error());
            let nodes = grammar_nodes(tree.root_node());
            let height = nodes
                .iter()
                .find(|n| {
                    n.kind() == "identifier" && n.utf8_text(source.as_bytes()).unwrap() == "Height"
                })
                .copied()
                .unwrap();
            let parent = height.parent().unwrap();
            assert_eq!(parent.kind() == "declaration_expression", declared);
            if declared {
                assert_eq!(
                    parent.child_by_field_name("type").unwrap().kind(),
                    "pointer_type"
                );
                assert_eq!(parent.child_by_field_name("name"), Some(height));
                assert_eq!(
                    csharp_declaration_expression_is_multiplication(parent),
                    recovered
                );
            }
            // Only a syntactic declaration with an argument modifier introduces a binder.
            assert_eq!(csharp_local_binder_name(height), declared && !recovered);
            if recovered {
                let width = nodes
                    .iter()
                    .find(|n| {
                        n.kind() == "identifier"
                            && n.utf8_text(source.as_bytes()).unwrap() == "Width"
                    })
                    .copied()
                    .unwrap();
                assert_eq!(csharp_type_reference_root(width), None);
            }
        }
    }

    #[test]
    fn relational_call_candidate_grammar_preserves_operator_and_cast_slots() {
        // These comparisons force the ambiguous grammar forms explicitly. A
        // candidate still needs the resolver's type/call applicability proof.
        let source = "class C { object M() => receiver.Convert < Payload > (Handler)operand; }";
        let tree = crate::test_support::parse_raw_csharp(source);
        assert!(!tree.root_node().has_error());
        let nodes = grammar_nodes(tree.root_node());
        let member = nodes
            .iter()
            .find(|n| n.kind() == "member_access_expression")
            .copied()
            .unwrap();
        let less = member.parent().unwrap();
        assert_eq!(less.kind(), "binary_expression");
        assert_eq!(less.child_by_field_name("operator").unwrap().kind(), "<");
        let greater = less.parent().unwrap();
        assert_eq!(greater.child_by_field_name("operator").unwrap().kind(), ">");
        let container = greater.child_by_field_name("right").unwrap();
        assert_eq!(container.kind(), "cast_expression");
        let argument = container.child_by_field_name("type").unwrap();
        assert_eq!(argument.utf8_text(source.as_bytes()).unwrap(), "Handler");
        assert_eq!(
            container
                .child_by_field_name("value")
                .unwrap()
                .utf8_text(source.as_bytes())
                .unwrap(),
            "operand"
        );
        let call = csharp_relational_generic_call(member)
            .expect("relational candidate has a member and a type slot");
        assert_eq!(
            call.type_argument,
            less.child_by_field_name("right").unwrap()
        );
        assert_eq!(call.argument, argument);
        let from_argument = csharp_relational_generic_call_for_argument(argument).unwrap();
        assert_eq!(from_argument.member_access, member);
        assert_eq!(
            (
                from_argument.explicit_generic_arity,
                from_argument.call_arity
            ),
            (1, 1)
        );

        let source = "class C { object M() => (Result)Convert < (Payload) > (Handler); }";
        let tree = crate::test_support::parse_raw_csharp(source);
        assert!(!tree.root_node().has_error());
        let nodes = grammar_nodes(tree.root_node());
        let name = nodes
            .iter()
            .find(|n| {
                n.kind() == "identifier" && n.utf8_text(source.as_bytes()).unwrap() == "Convert"
            })
            .copied()
            .unwrap();
        let cast = name.parent().unwrap();
        assert_eq!(cast.kind(), "cast_expression");
        assert_eq!(cast.child_by_field_name("value"), Some(name));
        let less = cast.parent().unwrap();
        assert_eq!(less.child_by_field_name("operator").unwrap().kind(), "<");
        assert_eq!(
            less.parent()
                .unwrap()
                .child_by_field_name("operator")
                .unwrap()
                .kind(),
            ">"
        );
        let call = csharp_cast_relational_generic_call_for_name(name).unwrap();
        assert_eq!(call.function, name);
        assert_eq!(
            call.type_argument.utf8_text(source.as_bytes()).unwrap(),
            "(Payload)"
        );
        assert_eq!(
            call.argument.utf8_text(source.as_bytes()).unwrap(),
            "Handler"
        );
        assert_eq!((call.explicit_generic_arity, call.call_arity), (1, 1));

        for spelling in ["int", "string", "Payload"] {
            let source = format!("class C {{ void M() {{ Convert<{spelling}>(Handler); }} }}");
            let tree = crate::test_support::parse_raw_csharp(&source);
            let nodes = grammar_nodes(tree.root_node());
            let list = nodes
                .iter()
                .find(|n| n.kind() == "type_argument_list")
                .copied()
                .unwrap();
            let argument = list.named_child(0).unwrap();
            assert_eq!(
                argument.kind(),
                if spelling == "Payload" {
                    "identifier"
                } else {
                    "predefined_type"
                }
            );
            assert_eq!(csharp_type_leftmost_identifier(argument), Some(argument));
        }
    }

    #[test]
    fn legacy_metadata_spelling_agrees_with_named_type_grammar() {
        for spelling in ["Widget?", "Widget[]?", "Box<Widget>?", "Widget[][]"] {
            let source = format!("class C {{ {spelling} field; }}");
            let tree = crate::test_support::parse_raw_csharp(&source);
            let nodes = grammar_nodes(tree.root_node());
            let declaration = nodes
                .iter()
                .find(|n| n.kind() == "variable_declaration")
                .copied()
                .unwrap();
            let node = declaration.child_by_field_name("type").unwrap();
            assert_eq!(
                normalize_csharp_type_fragment(spelling),
                normalize_csharp_type_node(node, &source)
            );
        }
        for separator in ['+', '$'] {
            let metadata = format!("Namespace.Outer`1{separator}Inner`2");
            assert_eq!(
                csharp_normalize_full_name(&metadata),
                "Namespace.Outer.Inner"
            );
        }
    }
}
