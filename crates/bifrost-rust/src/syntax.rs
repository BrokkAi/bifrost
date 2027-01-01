use tree_sitter::{Node, TreeCursor};

/// The colon bounds and direct `where Self: ...` bounds of an item. The
/// latter are also used on impls by resolution. Node order is source order.
pub fn rust_declared_self_bounds<'tree>(
    owner: Node<'tree>,
    source: &str,
) -> (Option<Node<'tree>>, Vec<Node<'tree>>) {
    let colon = (owner.kind() == "trait_item")
        .then(|| owner.child_by_field_name("bounds"))
        .flatten();
    let mut self_bounds = Vec::new();
    let mut cursor = owner.walk();
    for clause in owner.named_children(&mut cursor) {
        if clause.kind() != "where_clause" {
            continue;
        }
        let mut cursor = clause.walk();
        for predicate in clause.named_children(&mut cursor) {
            if predicate.kind() != "where_predicate" {
                continue;
            }
            let Some(mut left) = predicate.child_by_field_name("left") else {
                continue;
            };
            loop {
                if left.kind() == "higher_ranked_trait_bound" {
                    let Some(inner) = left.child_by_field_name("type") else {
                        break;
                    };
                    left = inner;
                } else if let Some(inner) = crate::type_syntax::rust_parenthesized_type_inner(left)
                {
                    left = inner;
                } else {
                    break;
                }
            }
            if matches!(left.kind(), "type_identifier" | "identifier")
                && brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                    crate::declarations::rust_node_text(left, source).trim(),
                ) == "Self"
                && let Some(bounds) = predicate.child_by_field_name("bounds")
            {
                self_bounds.push(bounds);
            }
        }
    }
    (colon, self_bounds)
}

/// Entries that may contribute a supertrait edge, in source order. Unknown
/// shapes remain candidates so callers cannot certify absence from them.
pub fn rust_supertrait_bound_entries<'tree, 'cursor>(
    bounds: Node<'tree>,
    cursor: &'cursor mut TreeCursor<'tree>,
) -> impl Iterator<Item = Node<'tree>> + 'cursor {
    bounds.named_children(cursor).filter(|bound| {
        !bound.is_extra()
            && !matches!(
                bound.kind(),
                "lifetime" | "use_bounds" | "removed_trait_bound"
            )
    })
}

/// Direct tuple-field types and their optional preceding visibility modifiers.
/// Other named children, including grouped attributes, are not fields.
pub struct RustPositionalFields<'tree> {
    cursor: TreeCursor<'tree>,
    pending_visibility: Option<Node<'tree>>,
    finished: bool,
}

/// Iterate only AST `type` fields in an ordered positional field list.
pub fn rust_positional_fields(body: Node<'_>) -> RustPositionalFields<'_> {
    assert_eq!(body.kind(), "ordered_field_declaration_list");
    let mut cursor = body.walk();
    let finished = !cursor.goto_first_child();
    RustPositionalFields {
        cursor,
        pending_visibility: None,
        finished,
    }
}

impl<'tree> Iterator for RustPositionalFields<'tree> {
    type Item = (Node<'tree>, Option<Node<'tree>>);

    fn next(&mut self) -> Option<Self::Item> {
        while !self.finished {
            let child = self.cursor.node();
            let field_name = self.cursor.field_name();
            if child.kind() == "visibility_modifier" {
                self.pending_visibility = Some(child);
            } else if field_name == Some("type") {
                assert!(child.is_named());
                let visibility = self.pending_visibility.take();
                if !self.cursor.goto_next_sibling() {
                    self.finished = true;
                }
                return Some((child, visibility));
            }
            if !self.cursor.goto_next_sibling() {
                self.finished = true;
            }
        }
        None
    }
}

/// Node kinds the grammar uses to attach outer attributes to an item or
/// expression. The payload is under a field, while the attributes themselves
/// are grouped under the `attributes` field.
const ATTRIBUTE_WRAPPER_KINDS: [&str; 3] = [
    "declaration_with_attribute",
    "expression_with_attribute",
    "block_expression_with_attribute",
];

/// Follow attribute wrappers to the declaration or expression they carry.
///
/// For any other node, this returns the node unchanged.
pub fn unwrap_attributes(mut node: Node<'_>) -> Node<'_> {
    while let Some(child) = attribute_payload(node) {
        node = child;
    }
    node
}

/// Follow attribute wrappers with a check for every inspected node.
#[doc(hidden)]
pub fn unwrap_attributes_bounded<'tree, E>(
    mut node: Node<'tree>,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<Node<'tree>, E> {
    loop {
        charge(1)?;
        let Some(child) = attribute_payload(node) else {
            return Ok(node);
        };
        node = child;
    }
}

/// The direct declaration or expression carried by one attribute wrapper.
pub(crate) fn attribute_payload(node: Node<'_>) -> Option<Node<'_>> {
    if !ATTRIBUTE_WRAPPER_KINDS.contains(&node.kind()) {
        return None;
    }
    node.child_by_field_name("declaration")
        .or_else(|| node.child_by_field_name("expression"))
}

/// Read an expression through inert attributes only. Each wrapper layer is
/// checked on its own; the first wrapper whose configuration or expansion could
/// change the expression is kept as an unknown operand.
pub fn inert_expression_payload<'tree>(node: Node<'tree>, source: &str) -> Node<'tree> {
    let mut current = node;
    while current.kind() == "expression_with_attribute" {
        let inert = !current.has_error()
            && !crate::rust_attributes_have_cfg(outer_attributes(current), source)
            && crate::rust_effective_attributes(outer_attributes(current), source).is_some_and(
                |attrs| {
                    !attrs.is_empty()
                        && attrs
                            .iter()
                            .all(|attr| crate::rust_effective_attribute_is_inert(attr, source))
                },
            );
        let Some(payload) = attribute_payload(current).filter(|_| inert) else {
            return current;
        };
        current = payload;
    }
    current
}

/// A const value has no identity when its declared type is built only from
/// primitive scalars and shared `str` references, through arrays and tuples:
/// such a value holds no reference to a place, no function and no interior
/// mutability. Any other type (a path, a non-str reference, a slice, a
/// function pointer, a generic) is not proved identity-free. Rust lets an item
/// or import shadow a primitive name (`type u8 = &'static AtomicUsize;`), so
/// `primitive_unbound` must confirm that each written primitive, `str`
/// included, names the built-in type at its own site.
pub fn const_type_is_identity_free<'tree, E>(
    ty: Node<'tree>,
    source: &str,
    mut primitive_unbound: impl FnMut(Node<'tree>) -> Result<bool, E>,
) -> Result<bool, E> {
    let mut pending = vec![ty];
    while let Some(ty) = pending.pop() {
        match ty.kind() {
            "primitive_type" => {
                if !matches!(
                    crate::declarations::rust_node_text(ty, source),
                    "bool"
                        | "char"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "i128"
                        | "isize"
                        | "u8"
                        | "u16"
                        | "u32"
                        | "u64"
                        | "u128"
                        | "usize"
                        | "f32"
                        | "f64"
                ) || !primitive_unbound(ty)?
                {
                    return Ok(false);
                }
            }
            "reference_type" => {
                let referent = ty.child_by_field_name("type").filter(|referent| {
                    referent.kind() == "primitive_type"
                        && crate::declarations::rust_node_text(*referent, source) == "str"
                });
                let shared = !ty
                    .named_children(&mut ty.walk())
                    .any(|child| child.kind() == "mutable_specifier");
                match referent {
                    Some(referent) if shared && primitive_unbound(referent)? => {}
                    _ => return Ok(false),
                }
            }
            "array_type" => match ty.child_by_field_name("element") {
                Some(element) => pending.push(element),
                None => return Ok(false),
            },
            "tuple_type" => pending.extend(ty.named_children(&mut ty.walk())),
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// The containing syntax node outside an attribute wrapper owned by `node`.
/// Payload and wrapper expose the same attributes, so ancestry consumers must
/// cross that boundary once rather than applying its predicates twice.
pub fn parent_outside_attributes(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if ATTRIBUTE_WRAPPER_KINDS.contains(&parent.kind())
            && unwrap_attributes(parent) == unwrap_attributes(node)
        {
            node = parent;
        } else {
            return Some(parent);
        }
    }
    None
}

/// Return the outer `attribute_item`s attached to `node`.
///
/// `node` may be either the wrapper written by the grammar or the item returned
/// by [`unwrap_attributes`]. The grouped `attributes` field is read directly; no
/// ungrouped sibling scan or pre-0.24 fallback is involved. Inline member and
/// parameter groups follow the exact owning list production.
pub fn outer_attributes<'tree>(node: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
    let parent = (!ATTRIBUTE_WRAPPER_KINDS.contains(&node.kind()))
        .then(|| node.parent())
        .flatten();
    outer_attributes_with_parent(node, parent)
}

pub fn outer_attributes_with_parent<'tree>(
    node: Node<'tree>,
    parent: Option<Node<'tree>>,
) -> impl Iterator<Item = Node<'tree>> {
    RustOuterAttributes {
        cursor: attached_attributes(node, parent).map(|attributes| attributes.walk()),
        started: false,
    }
}

pub(crate) fn rust_path_root(mut node: Node<'_>) -> Node<'_> {
    while matches!(node.kind(), "scoped_identifier" | "scoped_type_identifier") {
        let Some(path) = node.child_by_field_name("path") else {
            break;
        };
        node = path;
    }
    node
}

/// Indexed view over an associated `attributes` group, avoiding allocation in
/// this declaration-walk hot path.
struct RustOuterAttributes<'tree> {
    cursor: Option<tree_sitter::TreeCursor<'tree>>,
    started: bool,
}

impl<'tree> Iterator for RustOuterAttributes<'tree> {
    type Item = Node<'tree>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let cursor = self.cursor.as_mut()?;
            let advanced = if self.started {
                cursor.goto_next_sibling()
            } else {
                self.started = true;
                cursor.goto_first_child()
            };
            if !advanced {
                self.cursor = None;
                return None;
            }
            let attribute_item = cursor.node();
            if attribute_item.kind() == "attribute_item" {
                return Some(attribute_item);
            }
        }
    }
}

fn attached_attributes<'tree>(
    node: Node<'tree>,
    parent: Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    attached_attributes_with_predecessor(node, parent, || {
        let mut previous = node.prev_sibling();
        while let Some(sibling) = previous {
            match sibling.kind() {
                "line_comment" | "block_comment" => previous = sibling.prev_sibling(),
                _ => return Some(sibling),
            }
        }
        None
    })
}

/// Return an item's attribute group using a caller-tracked preceding sibling.
/// The predecessor must skip comments and must not skip punctuation.
#[doc(hidden)]
pub fn attached_attributes_with_predecessor<'tree>(
    node: Node<'tree>,
    parent: Option<Node<'tree>>,
    previous: impl FnOnce() -> Option<Node<'tree>>,
) -> Option<Node<'tree>> {
    // A wrapper owns its group. Payload nodes inherit only from the wrapper
    // that names them as its declaration/expression field.
    if ATTRIBUTE_WRAPPER_KINDS.contains(&node.kind()) {
        return node.child_by_field_name("attributes");
    }
    if let Some(parent) = parent
        && ATTRIBUTE_WRAPPER_KINDS.contains(&parent.kind())
        && (parent.child_by_field_name("declaration") == Some(node)
            || parent.child_by_field_name("expression") == Some(node))
    {
        return parent.child_by_field_name("attributes");
    }
    // These productions carry an unnamed attributes child on the owner.
    if matches!(
        node.kind(),
        "enum_variant"
            | "match_arm"
            | "field_initializer"
            | "shorthand_field_initializer"
            | "field_pattern"
    ) {
        let mut cursor = node.walk();
        return node
            .named_children(&mut cursor)
            .find(|child| child.kind() == "attributes");
    }
    // Delimited lists put one grouped attribute node before its owned entry.
    // Require the exact list production, and never cross a comma or item.
    let parent = parent?;
    if !matches!(
        parent.kind(),
        "field_declaration_list"
            | "ordered_field_declaration_list"
            | "parameters"
            | "type_parameters"
            | "array_expression"
            | "tuple_expression"
    ) {
        return None;
    }
    previous().filter(|sibling| sibling.kind() == "attributes")
}

/// Request-local attribute ownership, prepared with one sibling cursor per
/// owner. Canonical callers must not rediscover predecessors or parents for
/// every tuple element/parameter: Tree-sitter searches those from the root.
pub(crate) struct RustAttributeGroups<'tree> {
    groups: brokk_bifrost_core::hash::HashMap<usize, Node<'tree>>,
}

enum AttributeGroupEvent<'tree, 'map> {
    Charge(usize),
    Insert(
        &'map mut brokk_bifrost_core::hash::HashMap<usize, Node<'tree>>,
        usize,
        Node<'tree>,
    ),
}

impl<'tree> RustAttributeGroups<'tree> {
    pub(crate) fn prepare<F, E>(nodes: &[Node<'tree>], charge: &mut F) -> Result<Self, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        Self::prepare_with(nodes, &mut |event| match event {
            AttributeGroupEvent::Charge(amount) => charge(amount),
            AttributeGroupEvent::Insert(groups, key, value) => {
                groups.insert(key, value);
                Ok(())
            }
        })
    }

    pub(crate) fn prepare_admitted(
        nodes: &[Node<'tree>],
        work: &mut crate::lexical_scope::RustPreparationWork<'_>,
    ) -> Result<Self, crate::lexical_scope::RustPreparationStop> {
        Self::prepare_with(nodes, &mut |event| match event {
            AttributeGroupEvent::Charge(amount) => work.charge(amount),
            AttributeGroupEvent::Insert(groups, key, value) => work.insert(groups, key, value),
        })
    }

    fn prepare_with<E>(
        nodes: &[Node<'tree>],
        event: &mut impl for<'map> FnMut(AttributeGroupEvent<'tree, 'map>) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut groups = brokk_bifrost_core::hash::HashMap::default();
        if let Some(&root) = nodes.first()
            && let Some(group) = attached_attributes_with_predecessor(root, None, || None)
        {
            event(AttributeGroupEvent::Insert(&mut groups, root.id(), group))?;
        }
        for &parent in nodes {
            event(AttributeGroupEvent::Charge(1))?;
            let mut previous = None;
            let mut cursor = parent.walk();
            for child in parent.children(&mut cursor) {
                event(AttributeGroupEvent::Charge(1))?;
                if child.is_named()
                    && let Some(group) =
                        attached_attributes_with_predecessor(child, Some(parent), || previous)
                {
                    event(AttributeGroupEvent::Insert(&mut groups, child.id(), group))?;
                }
                if !matches!(child.kind(), "line_comment" | "block_comment") {
                    previous = Some(child);
                }
            }
        }
        Ok(Self { groups })
    }

    pub(crate) fn attributes(&self, node: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
        RustOuterAttributes {
            cursor: self.groups.get(&node.id()).map(|group| group.walk()),
            started: false,
        }
    }
}

/// Whether an `attribute_item`'s path is exactly `expected`.
pub fn attribute_item_has_path(attribute_item: Node<'_>, source: &str, expected: &str) -> bool {
    let Some(attribute) = attribute_item
        .named_child(0)
        .filter(|child| child.kind() == "attribute")
    else {
        return false;
    };
    let Some(path) = attribute.named_child(0) else {
        return false;
    };
    rust_attribute_path_is(path, source, expected)
}

pub(crate) fn rust_attribute_path_is(path: Node<'_>, source: &str, expected: &str) -> bool {
    source.get(path.start_byte()..path.end_byte()) == Some(expected)
}

pub(crate) fn rust_identifier_kind_like(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "reserved_identifier" | "_reserved_identifier"
    )
}

/// Rust token-tree identifiers include keyword tokens. Inspect the value only
/// after the grammar selected one token; literals keep their quoted spelling.
pub(crate) fn rust_token_is_identifier(kind: &str, spelling: &str) -> bool {
    spelling != "_"
        && ((rust_identifier_kind_like(kind)
            || matches!(kind, "type_identifier" | "primitive_type" | "_"))
            || matches!(
                spelling,
                "abstract"
                    | "as"
                    | "async"
                    | "await"
                    | "become"
                    | "box"
                    | "break"
                    | "const"
                    | "continue"
                    | "crate"
                    | "default"
                    | "do"
                    | "dyn"
                    | "else"
                    | "enum"
                    | "extern"
                    | "false"
                    | "final"
                    | "fn"
                    | "for"
                    | "gen"
                    | "if"
                    | "impl"
                    | "in"
                    | "let"
                    | "loop"
                    | "macro"
                    | "match"
                    | "mod"
                    | "move"
                    | "mut"
                    | "override"
                    | "priv"
                    | "pub"
                    | "raw"
                    | "ref"
                    | "return"
                    | "safe"
                    | "Self"
                    | "self"
                    | "static"
                    | "struct"
                    | "super"
                    | "trait"
                    | "true"
                    | "try"
                    | "type"
                    | "typeof"
                    | "union"
                    | "unsafe"
                    | "unsized"
                    | "use"
                    | "virtual"
                    | "where"
                    | "while"
                    | "yield"
            ))
}

/// Whether `node` has an attached attribute whose path is exactly `expected`.
pub fn item_has_path_attribute(node: Node<'_>, source: &str, expected: &str) -> bool {
    outer_attributes(node)
        .any(|attribute_item| attribute_item_has_path(attribute_item, source, expected))
}

/// Whether `attribute_item` is a `#[cfg(..)]` attribute (including qualified
/// `core::cfg` / `std::cfg`) or a `#[cfg_attr(..)]` that expands to `cfg` or
/// cannot be structurally parsed.
pub fn attribute_item_is_cfg(attribute_item: Node<'_>, source: &str) -> bool {
    if attribute_item.kind() != "attribute_item" {
        return false;
    }
    let Some(effective) =
        crate::resolution::rust_effective_attributes(std::iter::once(attribute_item), source)
    else {
        return true;
    };
    effective.iter().any(|attribute| {
        let segments: Vec<&str> = attribute
            .path
            .iter()
            .map(|segment| crate::declarations::rust_node_text(*segment, source).trim())
            .collect();
        matches!(
            segments.as_slice(),
            ["cfg"] | ["core", "cfg"] | ["std", "cfg"]
        )
    })
}

/// Whether `node` carries an attached `#[cfg(..)]` attribute.
pub fn node_has_cfg_attribute(node: Node<'_>, source: &str) -> bool {
    outer_attributes(node).any(|attribute_item| attribute_item_is_cfg(attribute_item, source))
}

/// Whether a Rust `parameters` or `closure_parameters` container carries any
/// `#[cfg(..)]` attribute on a formal parameter.
pub fn rust_parameter_list_has_cfg_attribute(parameters: Node<'_>, source: &str) -> bool {
    let mut cursor = parameters.walk();
    for child in parameters.named_children(&mut cursor) {
        match child.kind() {
            "attribute_item" => {
                if attribute_item_is_cfg(child, source) {
                    return true;
                }
            }
            "attributes" => {
                let mut attr_cursor = child.walk();
                if child
                    .named_children(&mut attr_cursor)
                    .any(|item| attribute_item_is_cfg(item, source))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::{Parser, Tree};

    fn parse(source: &str) -> Tree {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("Rust grammar");
        let tree = parser.parse(source, None).expect("parse Rust source");
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        tree
    }

    #[test]
    #[hardwon("#22745: a file the parser recovers as one `ERROR` root panicked the prelude check")]
    fn implicit_prelude_reads_an_error_root() {
        for (attribute, retained) in [("", true), ("#![no_implicit_prelude]\n", false)] {
            let source = format!("{attribute}fn f() -> bool {{");
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(tree.root_node().is_error(), "{source}");
            assert_eq!(
                rust_implicit_prelude_contains_type(tree.root_node(), &source, "Vec"),
                retained,
                "{source}"
            );
        }
    }

    #[test]
    fn cfg_final_statement_attachment() {
        let source = "fn f() { #[cfg(any())] return; }";
        let tree = parse(source);
        let statement = named_descendant(tree.root_node(), "expression_statement");
        let expression = statement.named_child(0).expect("statement expression");
        assert_eq!(expression.kind(), "expression_with_attribute");
        assert_eq!(attribute_paths(expression, source), ["cfg"]);
    }

    fn named_descendant<'tree>(root: Node<'tree>, kind: &str) -> Node<'tree> {
        brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(
            root, kind,
        )
        .unwrap_or_else(|| panic!("expected {kind}"))
    }

    fn attribute_paths<'tree>(node: Node<'tree>, source: &str) -> Vec<String> {
        outer_attributes(node)
            .map(|item| {
                let attribute = item.named_child(0).expect("attribute");
                let path = attribute.named_child(0).expect("attribute path");
                source[path.start_byte()..path.end_byte()].to_string()
            })
            .collect()
    }

    #[test]
    fn attribute_meta_token_tree_grammar_boundary() {
        let source = "#[fixture::test(flavor = \"x\", start, nested(key), path::key, \"lit\", crate = \"c\", default)] fn run() {}";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let mut pending = vec![tree.root_node()];
        let attribute = loop {
            let node = pending.pop().unwrap();
            if node.kind() == "attribute" {
                break node;
            }
            pending.extend(node.named_children(&mut node.walk()));
        };
        assert_eq!(
            attribute.named_child(0).unwrap().kind(),
            "scoped_identifier"
        );
        let arguments = attribute.child_by_field_name("arguments").unwrap();
        let groups = crate::resolution::rust_attribute_argument_groups(arguments).unwrap();
        assert_eq!(
            groups
                .iter()
                .map(|group| group
                    .iter()
                    .map(tree_sitter::Node::kind)
                    .collect::<Vec<_>>())
                .collect::<Vec<_>>(),
            vec![
                vec!["identifier", "=", "string_literal"],
                vec!["identifier"],
                vec!["identifier", "token_tree"],
                vec!["identifier", "::", "identifier"],
                vec!["string_literal"],
                vec!["crate", "=", "string_literal"],
                vec!["default"]
            ]
        );
        for (shape, source, body_kind) in [
            (
                "named struct field",
                "struct Named { #[fx(skip)] value: String }",
                "field_declaration_list",
            ),
            (
                "tuple struct field",
                "struct Tuple(#[fx(skip)] String);",
                "ordered_field_declaration_list",
            ),
            (
                "enum variant named field",
                "enum Choice { Variant { #[fx(skip)] value: String } }",
                "field_declaration_list",
            ),
        ] {
            let tree = parse(source);
            println!("{shape}: {}", tree.root_node().to_sexp());
            let body = named_descendant(tree.root_node(), body_kind);
            let attributes = body.named_child(0).unwrap();
            assert_eq!(attributes.kind(), "attributes", "{shape}");
            assert_eq!(
                attributes.named_child(0).unwrap().kind(),
                "attribute_item",
                "{shape}"
            );
        }
        let tree = parse("#[fixture::test()] fn empty() {}");
        let attribute = named_descendant(tree.root_node(), "attribute");
        let arguments = attribute.child_by_field_name("arguments").unwrap();
        assert!(
            crate::resolution::rust_attribute_argument_groups(arguments)
                .unwrap()
                .is_empty()
        );
        let tree = parse("#[cfg_attr()] struct Invalid;");
        let attribute = named_descendant(tree.root_node(), "attribute_item");
        assert!(
            crate::resolution::rust_effective_attributes(
                std::iter::once(attribute),
                "#[cfg_attr()] struct Invalid;"
            )
            .is_none()
        );
    }

    #[test]
    fn prelude_disabling_attributes_use_structured_paths() {
        for (source, disabled) in [
            (
                r#"#[doc = "no_implicit_prelude no_core"] mod child {}"#,
                false,
            ),
            (r#"#![doc = "no_implicit_prelude"] fn f() {}"#, false),
            ("#[no_implicit_prelude] mod child {}", true),
            ("#[no_core] mod child {}", true),
            ("#[custom::no_core] mod child {}", false),
            (
                r#"#[cfg_attr(feature = "x", no_implicit_prelude)] mod child {}"#,
                true,
            ),
            (
                r#"#[cfg_attr(all(), doc = "no_implicit_prelude")] mod child {}"#,
                false,
            ),
            (
                "#[cfg_attr(all(), cfg_attr(any(), no_core))] mod child {}",
                true,
            ),
        ] {
            let tree = parse(source);
            let root = tree.root_node();
            let attribute =
                brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(
                    root,
                    "inner_attribute_item",
                )
                .unwrap_or_else(|| named_descendant(root, "attribute_item"));
            assert_eq!(
                rust_attribute_may_disable_implicit_prelude(attribute, source),
                disabled,
                "{source}"
            );
        }
    }

    #[test]
    fn grammar_positional_attribute_trivia_ownership() {
        let source = "struct Tuple(#[allow(dead_code)] /* attached trivia */ pub Item, Other);";
        let tree = parse(source);
        let fields = named_descendant(tree.root_node(), "ordered_field_declaration_list");
        let entries = rust_positional_fields(fields).collect::<Vec<_>>();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0.kind(), "type_identifier");
        // The visibility token follows the attributes in this production.
        let visibility = entries[0].1.unwrap();
        assert_eq!(attribute_paths(visibility, source), ["allow"]);
        assert!(attribute_paths(entries[1].0, source).is_empty());
        assert_eq!(parent_outside_attributes(entries[0].0), Some(fields));
        assert_eq!(parent_outside_attributes(fields), fields.parent());

        let tree = parse("#[marker] struct Item;");
        let wrapper = tree.root_node().named_child(0).unwrap();
        let attributes = wrapper.child_by_field_name("attributes").unwrap();
        let payload = unwrap_attributes(wrapper);
        // An attribute group is a child of the wrapper but is not its payload.
        assert_eq!(parent_outside_attributes(attributes), Some(wrapper));
        assert_eq!(parent_outside_attributes(payload), Some(tree.root_node()));
    }

    #[test]
    fn unwraps_and_reads_declaration_attributes() {
        let source = "#[first] #[cfg(test)] static ITEM: u8 = 0;";
        let tree = parse(source);
        let wrapped = named_descendant(tree.root_node(), "declaration_with_attribute");
        let item = unwrap_attributes(wrapped);
        assert_eq!(item.kind(), "static_item");
        assert_eq!(attribute_paths(item, source), ["first", "cfg"]);
    }

    #[test]
    fn nested_items_receive_only_their_nearest_wrapper_attributes() {
        let source = "#[outer] mod wrapped { #[inner] fn item() {} }";
        let tree = parse(source);
        let root_item = tree.root_node().named_child(0).expect("root item");
        let module = unwrap_attributes(root_item);
        let body = module.child_by_field_name("body").expect("module body");
        let function = body.named_child(0).expect("function");
        assert_eq!(attribute_paths(function, source), ["inner"]);
    }

    #[test]
    #[hardwon("#5133: grouped tuple-field attributes were counted as phantom native fields")]
    fn positional_fields_select_only_direct_type_fields_after_grouped_attributes() {
        let source = "struct S(#[first] pub u8, #[second] #[third] u16);";
        let tree = parse(source);
        let body = named_descendant(tree.root_node(), "ordered_field_declaration_list");
        let fields = rust_positional_fields(body)
            .enumerate()
            .map(|(ordinal, (ty, visibility))| {
                (ordinal, ty.kind(), visibility.map(|node| node.kind()))
            })
            .collect::<Vec<_>>();

        assert_eq!(
            fields,
            [
                (0, "primitive_type", Some("visibility_modifier")),
                (1, "primitive_type", None),
            ]
        );
    }

    #[test]
    fn reads_inline_grouped_member_and_parameter_attributes() {
        let source = "enum E { #[variant] A, B } struct S { #[field] value: u8, clean: u8 } fn function(#[parameter] value: u8, clean: u8) {}";
        let tree = parse(source);
        let variant = named_descendant(tree.root_node(), "enum_variant");
        let parameter = named_descendant(tree.root_node(), "parameter");
        assert_eq!(attribute_paths(variant, source), ["variant"]);
        assert_eq!(attribute_paths(parameter, source), ["parameter"]);
        let field = named_descendant(tree.root_node(), "field_declaration");
        assert_eq!(attribute_paths(field, source), ["field"]);
        for owner in [variant, parameter, field] {
            let mut next = owner.next_named_sibling();
            while let Some(node) = next {
                assert!(
                    outer_attributes(node).next().is_none(),
                    "attributes leaked to {}",
                    node.to_sexp()
                );
                next = node.next_named_sibling();
            }
        }
    }

    #[test]
    #[hardwon("deb7edda43fc: valid cfg attributes on struct-pattern fields caused parser recovery")]
    fn struct_pattern_fields_own_attributes_and_preserve_binding_fields() {
        let source = r#"fn inspect(value: Pair) {
            let Pair {
                #[cfg(test)] left,
                #[cfg(feature = "probe")] right: renamed,
                plain,
                ..
            } = value;
        }"#;
        let tree = parse(source);
        let pattern = named_descendant(tree.root_node(), "struct_pattern");
        let fields = brokk_bifrost_core::analyzer::tree_walk::named_children_iter(pattern)
            .filter(|node| node.kind() == "field_pattern")
            .collect::<Vec<_>>();
        assert_eq!(fields.len(), 3);
        for (field, expected_name, expected_kind) in [
            (fields[0], "left", "shorthand_field_identifier"),
            (fields[1], "right", "field_identifier"),
            (fields[2], "plain", "shorthand_field_identifier"),
        ] {
            let name = field
                .child_by_field_name("name")
                .expect("pattern field name");
            assert_eq!(name.kind(), expected_kind);
            assert_eq!(name.utf8_text(source.as_bytes()).unwrap(), expected_name);
            assert!(outer_attributes(name).next().is_none());
        }
        assert_eq!(attribute_paths(fields[0], source), ["cfg"]);
        assert_eq!(attribute_paths(fields[1], source), ["cfg"]);
        assert!(outer_attributes(fields[2]).next().is_none());
        let renamed = fields[1]
            .child_by_field_name("pattern")
            .expect("renamed binding");
        assert_eq!(renamed.kind(), "identifier");
        assert_eq!(renamed.utf8_text(source.as_bytes()).unwrap(), "renamed");

        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let malformed = parser
            .parse(
                "fn inspect(value: Pair) { let Pair { #[cfg(test)] left plain } = value; }",
                None,
            )
            .unwrap();
        assert!(malformed.root_node().has_error());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#11830: field owners were classified as field names")]
    fn grammar_field_name_layout() {
        use crate::field_roles::{
            RustFieldNameRole, RustStructFieldContainer, classify_rust_field_name,
            rust_is_field_declaration_name,
        };

        let source = "// \u{e9}\nstruct S { r#type: T, caf\u{e9}: U }\nfn f() { S { r#type: value, caf\u{e9} }; let S { r#type: ref mut renamed, ref caf\u{e9} } = value; }\n";
        let tree = parse(source);
        // Original UTF-8 coordinates, independently counted from the fixture.
        // Shorthand initializers have an unnamed first child; the other names
        // are carried by the explicit grammar field listed here.
        for (kind, field, name_kind, span, owner_span, extra_field, extra_span) in [
            (
                "field_declaration",
                Some("name"),
                "field_identifier",
                17..23,
                None,
                Some("type"),
                Some(25..26),
            ),
            (
                "field_declaration",
                Some("name"),
                "field_identifier",
                28..33,
                None,
                Some("type"),
                Some(35..36),
            ),
            (
                "field_initializer",
                Some("field"),
                "field_identifier",
                52..58,
                Some(48..49),
                Some("value"),
                Some(60..65),
            ),
            (
                "shorthand_field_initializer",
                None,
                "identifier",
                67..72,
                Some(48..49),
                None,
                None,
            ),
            (
                "field_pattern",
                Some("name"),
                "field_identifier",
                84..90,
                Some(80..81),
                Some("pattern"),
                Some(92..107),
            ),
            (
                "field_pattern",
                Some("name"),
                "shorthand_field_identifier",
                113..118,
                Some(80..81),
                None,
                None,
            ),
        ] {
            let focused = tree
                .root_node()
                .descendant_for_byte_range(span.start, span.end)
                .unwrap();
            assert_eq!(focused.kind(), name_kind);
            assert_eq!(focused.byte_range(), span);
            let mut node = focused;
            while node.kind() != kind {
                node = node.parent().expect("field owner");
            }
            let name = field
                .map_or_else(
                    || node.named_child(0),
                    |field| node.child_by_field_name(field),
                )
                .unwrap();
            assert_eq!(name, focused);
            if let Some(field) = extra_field {
                assert_eq!(
                    node.child_by_field_name(field).unwrap().byte_range(),
                    extra_span.unwrap()
                );
            }
            assert!(matches!(
                classify_rust_field_name(node),
                RustFieldNameRole::Other
            ));
            assert_eq!(
                crate::field_roles::rust_focus_resolves_lexically(focused),
                kind == "shorthand_field_initializer"
            );
            {
                let focus = focused;
                let declared = match classify_rust_field_name(focus) {
                    RustFieldNameRole::Declaration { name } => {
                        assert_eq!(name, focused);
                        assert!(owner_span.is_none());
                        true
                    }
                    RustFieldNameRole::Reference {
                        owner_type,
                        name,
                        container,
                    } => {
                        assert_eq!(name, focused);
                        assert_eq!(owner_type.byte_range(), owner_span.clone().unwrap());
                        assert_eq!(
                            container,
                            if kind == "field_pattern" {
                                RustStructFieldContainer::Pattern
                            } else {
                                RustStructFieldContainer::Literal
                            }
                        );
                        let owner = if kind == "field_pattern" {
                            node.parent().unwrap()
                        } else {
                            node.parent().unwrap().parent().unwrap()
                        };
                        assert_eq!(
                            owner.child_by_field_name(if kind == "field_pattern" {
                                "type"
                            } else {
                                "name"
                            }),
                            Some(owner_type)
                        );
                        if kind != "field_pattern" {
                            assert_eq!(owner.child_by_field_name("body"), node.parent());
                        }
                        false
                    }
                    RustFieldNameRole::Other => panic!("unclassified {kind}"),
                };
                assert_eq!(
                    rust_is_field_declaration_name(focus, span.start, span.end),
                    declared
                );
                assert!(!rust_is_field_declaration_name(
                    focus,
                    span.start,
                    span.end - 1
                ));
            }
        }
    }

    #[test]
    fn grammar_declaration_original_byte_ranges() {
        use crate::graph_support::inspect_rust_named_declaration_node;
        use brokk_bifrost_core::analyzer::model::CodeUnitType;
        use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, Language, ProjectFile, Range};
        use std::collections::BTreeSet;

        // The only index input used by the adapter is a navigation range.
        struct RangeIndex(Range);
        impl CodeUnitIndex for RangeIndex {
            fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project {
                unimplemented!()
            }
            fn languages(&self) -> BTreeSet<Language> {
                unimplemented!()
            }
            fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
                unimplemented!()
            }
            fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
                unimplemented!()
            }
            fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
                unimplemented!()
            }
            fn enclosing_code_unit_for_lines(
                &self,
                _: &ProjectFile,
                _: usize,
                _: usize,
            ) -> Option<CodeUnit> {
                unimplemented!()
            }
            fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
                unimplemented!()
            }
            fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
                unimplemented!()
            }
            fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
                unimplemented!()
            }
            fn ranges(&self, _: &CodeUnit) -> Vec<Range> {
                vec![self.0]
            }
        }

        let source = "// \u{e9}\n#[tag]\nstruct Caf\u{e9} { field: u8 }\nouter! { inner! { #[tag] fn r\u{e9}sum\u{e9}() {} } }\n";
        let tree = parse(source);
        let file = ProjectFile::new(std::env::current_dir().unwrap(), "grammar.rs");
        // name, declaration/name/body/attribute byte spans and grammar kind.
        for (name, kind, declaration, name_span, body, attributes, interiors) in [
            (
                "Caf\u{e9}",
                "struct_item",
                13..39,
                20..25,
                26..39,
                6..12,
                &[][..],
            ),
            (
                "r\u{e9}sum\u{e9}",
                "function_item",
                65..81,
                68..76,
                79..81,
                58..64,
                &[48..84, 57..82][..],
            ),
        ] {
            let mut region_tree = tree.clone();
            for interior in interiors {
                let invocation = named_descendant(region_tree.root_node(), "macro_invocation");
                let arguments =
                    crate::declarations::rust_macro_invocation_arguments(invocation).unwrap();
                assert_eq!(arguments.kind(), "token_tree");
                assert_eq!(arguments.child(0).unwrap().end_byte(), interior.start);
                assert_eq!(
                    arguments
                        .child(arguments.child_count() - 1)
                        .unwrap()
                        .start_byte(),
                    interior.end
                );
                region_tree = crate::lexical_scope::parse_rust_region_tree(
                    source,
                    interior.start,
                    interior.end,
                )
                .unwrap();
                assert!(!region_tree.root_node().has_error());
            }
            let unit = CodeUnit::new(file.clone(), CodeUnitType::Class, "", name);
            // Probe even the final continuation byte of each UTF-8 name.
            for probe in [
                name_span.clone(),
                name_span.start..name_span.start + 1,
                name_span.end - 1..name_span.end,
            ] {
                let index = RangeIndex(Range {
                    start_byte: probe.start,
                    end_byte: probe.end,
                    start_line: 0,
                    end_line: 0,
                });
                let actual = inspect_rust_named_declaration_node(
                    &index,
                    &unit,
                    tree.root_node(),
                    source,
                    |node, original| {
                        assert_eq!(original, source);
                        assert_eq!(node.kind(), kind);
                        assert_eq!(node.byte_range(), declaration);
                        let name_node = node.child_by_field_name("name").unwrap();
                        assert_eq!(name_node.byte_range(), name_span);
                        assert_eq!(&original[name_node.byte_range()], name);
                        assert_eq!(node.child_by_field_name("body").unwrap().byte_range(), body);
                        let wrapper = node.parent().unwrap();
                        assert_eq!(wrapper.kind(), "declaration_with_attribute");
                        assert_eq!(wrapper.child_by_field_name("declaration"), Some(node));
                        assert_eq!(
                            wrapper
                                .child_by_field_name("attributes")
                                .unwrap()
                                .byte_range(),
                            attributes
                        );
                        node.byte_range()
                    },
                );
                assert_eq!(actual, Some(declaration.clone()));
            }
        }
        // Macro invocation names cannot be interpreted as embedded declarations.
        let unit = CodeUnit::new(file, CodeUnitType::Class, "", "r\u{e9}sum\u{e9}");
        let index = RangeIndex(Range {
            start_byte: 40,
            end_byte: 45,
            start_line: 0,
            end_line: 0,
        });
        assert!(
            inspect_rust_named_declaration_node(&index, &unit, tree.root_node(), source, |_, _| ())
                .is_none()
        );
    }
}

/// What a literal token fixes about its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustLiteralType {
    /// A primitive, behind this many reference layers (`"x"` is `&str`).
    Exact {
        primitive: &'static str,
        reference_layers: i8,
    },
    /// An unsuffixed integer or float: inference picks its type.
    InferredNumeric,
    /// A literal kind the model has no type for, such as a byte string.
    Unsupported,
}

/// The type a literal's own token fixes, or `None` for a non-literal.
///
/// tree-sitter keeps a literal's suffix and prefix inside its one token, so
/// they are read from the token's spelling against Rust's fixed vocabularies,
/// as the Java producer reads an integer literal's `L`. A hexadecimal integer
/// takes no float suffix: `0x1f32` is an unsuffixed integer whose digits end
/// in `f32`.
pub fn rust_literal_type(node: Node<'_>, source: &str) -> Option<RustLiteralType> {
    const INTEGER_SUFFIXES: [&str; 12] = [
        "u128", "usize", "u16", "u32", "u64", "u8", "i128", "isize", "i16", "i32", "i64", "i8",
    ];
    const FLOAT_SUFFIXES: [&str; 2] = ["f32", "f64"];
    let token = crate::declarations::rust_node_text(node, source);
    let exact = |primitive, reference_layers| RustLiteralType::Exact {
        primitive,
        reference_layers,
    };
    let suffixed = |suffixes: &[&'static str]| {
        suffixes
            .iter()
            .copied()
            .find(|suffix| token.ends_with(suffix))
            .map_or(RustLiteralType::InferredNumeric, |suffix| exact(suffix, 0))
    };
    Some(match node.kind() {
        "boolean_literal" => exact("bool", 0),
        "char_literal" if token.starts_with('\'') => exact("char", 0),
        "string_literal" | "raw_string_literal"
            if token.starts_with('"') || token.starts_with('r') =>
        {
            exact("str", 1)
        }
        "char_literal" | "string_literal" | "raw_string_literal" => RustLiteralType::Unsupported,
        "integer_literal" if token.starts_with("0x") || token.starts_with("0X") => {
            suffixed(&INTEGER_SUFFIXES)
        }
        "integer_literal" => {
            let suffixes = INTEGER_SUFFIXES
                .iter()
                .chain(&FLOAT_SUFFIXES)
                .copied()
                .collect::<Vec<_>>();
            suffixed(&suffixes)
        }
        "float_literal" => suffixed(&FLOAT_SUFFIXES),
        _ => return None,
    })
}

/// Whether an outer or inner attribute can disable the implicit prelude.
/// Conditional attributes are expanded conservatively, and malformed
/// attributes leave the prelude unproven. Attribute values are not paths.
pub fn rust_attribute_may_disable_implicit_prelude(attribute_item: Node<'_>, source: &str) -> bool {
    debug_assert!(matches!(
        attribute_item.kind(),
        "attribute_item" | "inner_attribute_item"
    ));
    let Some(attributes) =
        crate::resolution::rust_effective_attributes(std::iter::once(attribute_item), source)
    else {
        return true;
    };
    attributes.iter().any(|attribute| {
        matches!(attribute.path.as_slice(), [name]
            if name.kind() == "identifier"
                && matches!(crate::declarations::rust_node_text(*name, source), "no_implicit_prelude" | "no_core"))
    })
}

/// Identify root prelude controls nested in cfg_attr without evaluating cfg.
pub fn rust_conditional_macro_prelude_controls(root: Node<'_>, source: &str) -> [bool; 3] {
    let Some(attributes) = crate::resolution::rust_effective_attributes(
        root.named_children(&mut root.walk())
            .filter(|node| node.kind() == "inner_attribute_item"),
        source,
    ) else {
        return [true; 3];
    };
    let mut controls = [false; 3];
    for attribute in attributes {
        if !attribute.from_cfg_attr || attribute.path.len() != 1 {
            continue;
        }
        let name = crate::declarations::rust_node_text(attribute.path[0], source);
        let name = name.strip_prefix("r#").unwrap_or(name);
        match name {
            "no_std" => controls[0] = true,
            "no_core" => controls[1] = true,
            "no_implicit_prelude" => controls[2] = true,
            _ => {}
        }
    }
    controls
}

pub(crate) fn rust_feature_attribute_names(
    arguments: Node<'_>,
    source: &str,
    matches: impl Fn(&str) -> bool,
) -> bool {
    let mut stack = vec![arguments];
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier" && matches(crate::declarations::rust_node_text(node, source))
        {
            return true;
        }
        stack.extend(node.named_children(&mut node.walk()));
    }
    false
}

/// Whether a crate root's effective inner attributes retain a canonical
/// standard type in its implicit prelude. Conditional disabling attributes
/// conservatively disable the proof as well.
pub fn rust_implicit_prelude_contains_type(root: Node<'_>, source: &str, name: &str) -> bool {
    let Some(attributes) = crate::resolution::rust_effective_attributes(
        root.named_children(&mut root.walk())
            .filter(|node| node.kind() == "inner_attribute_item"),
        source,
    ) else {
        return false;
    };
    let has = |name| {
        attributes.iter().any(|attribute| {
            attribute.path.len() == 1
                && crate::declarations::rust_node_text(attribute.path[0], source) == name
        })
    };
    if has("no_implicit_prelude") || has("no_core") {
        return false;
    }
    matches!(name, "Option" | "Result")
        || (!has("no_std") && matches!(name, "String" | "Vec" | "Box"))
}

/// Lifetime parameters cannot change owned payload types or introduce Drop.
pub fn rust_item_has_type_or_const_parameters(item: Node<'_>) -> bool {
    let Some(parameters) = item.child_by_field_name("type_parameters") else {
        return false;
    };
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .any(|parameter| !parameter.is_extra() && parameter.kind() != "lifetime_parameter")
}

/// The pattern a parenthesized pattern wraps. tree-sitter-rust parses `(p)` as
/// a `tuple_pattern` with one pattern child and no `,` token; `(p,)` keeps the
/// comma and is a 1-tuple.
pub fn rust_parenthesized_pattern_inner(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "tuple_pattern" {
        return None;
    }
    let mut cursor = node.walk();
    let mut inner = None;
    for child in node.children(&mut cursor) {
        if child.kind() == "," {
            return None;
        }
        if child.is_named() && !child.is_extra() && inner.replace(child).is_some() {
            return None;
        }
    }
    inner
}
