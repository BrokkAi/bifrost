use crate::syntax::{
    clause_binding_names, clause_statement_list, declared_names, is_clause,
    is_definition_identifier, parameter_names, selector_parts,
};
use brokk_bifrost_core::analyzer::common::node_source_text as node_text;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    linear_chain_tokens_with_scope, qualified_chain_top_with_scope,
};
use brokk_bifrost_core::analyzer::tree_walk::{
    WalkControl, named_children_iter, push_named_children_reversed_where_as_with_scope,
    walk_named_tree_preorder_with_scope,
};
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::reference_site::{
    ResolvedReferenceSite, smallest_named_node_covering_with_scope,
};
use tree_sitter::Node;

const GO_SELECTOR_CHAIN: &[(&str, Option<&str>)] = &[
    ("selector_expression", Some("field")),
    ("qualified_type", Some("name")),
];

#[derive(Debug, Clone)]
pub struct GoSelectorDescriptor<'tree> {
    pub base: Node<'tree>,
    pub members: Vec<Node<'tree>>,
    pub focus_segment: usize,
}

impl GoSelectorDescriptor<'_> {
    pub fn focused_node(&self) -> Node<'_> {
        if self.focus_segment == 0 {
            self.base
        } else {
            self.members[self.focus_segment - 1]
        }
    }

    pub fn member_name<'source>(&self, source: &'source str, index: usize) -> Option<&'source str> {
        let member = *self.members.get(index)?;
        matches!(
            member.kind(),
            "field_identifier" | "type_identifier" | "identifier"
        )
        .then(|| node_text(member, source))
    }
}

pub fn go_selector_descriptor<'tree>(
    root: Node<'tree>,
    site: &ResolvedReferenceSite,
) -> Option<GoSelectorDescriptor<'tree>> {
    go_selector_descriptor_with_scope(root, site, || true)
}

pub fn go_selector_descriptor_with_scope<'tree>(
    root: Node<'tree>,
    site: &ResolvedReferenceSite,
    mut scope_step: impl FnMut() -> bool,
) -> Option<GoSelectorDescriptor<'tree>> {
    let selected = smallest_named_node_covering_with_scope(
        root,
        site.focus_start_byte,
        site.focus_end_byte,
        &mut scope_step,
    )?;
    let top = qualified_chain_top_with_scope(selected, GO_SELECTOR_CHAIN, &mut scope_step)?;
    if !GO_SELECTOR_CHAIN
        .iter()
        .any(|(kind, _)| *kind == top.kind())
    {
        return None;
    }
    let tokens = linear_chain_tokens_with_scope(top, GO_SELECTOR_CHAIN, &[], &mut scope_step)?;
    let (&base, members) = tokens.split_first()?;
    let members = members.to_vec();

    let contains_focus = |node: Node<'_>| {
        node.start_byte() <= site.focus_start_byte && node.end_byte() >= site.focus_end_byte
    };
    let focus_segment = if contains_focus(base)
        && matches!(
            base.kind(),
            "identifier" | "package_identifier" | "type_identifier"
        ) {
        0
    } else {
        members.iter().position(|member| contains_focus(*member))? + 1
    };

    Some(GoSelectorDescriptor {
        base,
        members,
        focus_segment,
    })
}

/// Whether `node` is a top-level declaration (a direct child of the source file),
/// i.e. package scope rather than a function/block-local binding.
pub fn go_is_top_level_decl(node: Node<'_>) -> bool {
    node.parent()
        .is_some_and(|parent| parent.kind() == "source_file")
}

enum GoShadowFrame<'tree> {
    Visit(Node<'tree>),
    ExitScope,
}

/// Whether a lexical Go declaration hides `name` at `byte`.
///
/// Package and import declarations are resolved by their own namespaces. This
/// walk owns parameters, block locals, local types and range-variable scope.
///
/// The walk is iterative even for arbitrarily nested blocks and expressions.
/// `scope_step` is charged for visited and enumerated syntax nodes; denial
/// returns `None`, allowing an exactness consumer to abstain rather than turn
/// an incomplete prefix walk into a negative shadow fact.
pub fn go_name_shadowed_at_with_scope(
    root: Node<'_>,
    source: &str,
    byte: usize,
    name: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    let mut locals = LocalInferenceEngine::new(LocalInferenceConfig::default());
    let mut frames = vec![GoShadowFrame::Visit(root)];
    while let Some(frame) = frames.pop() {
        match frame {
            GoShadowFrame::ExitScope => {
                locals.exit_scope();
                continue;
            }
            GoShadowFrame::Visit(node) => {
                if !scope_step() {
                    return None;
                }
                if node.start_byte() >= byte {
                    if node.start_byte() == byte {
                        return Some(locals.is_shadowed(name));
                    }
                    continue;
                }

                match node.kind() {
                    "import_declaration" => continue,
                    "func_literal" | "function_declaration" | "method_declaration" => {
                        if !(node.start_byte() <= byte && byte < node.end_byte()) {
                            continue;
                        }
                        locals.enter_scope();
                        if node
                            .child_by_field_name("body")
                            .is_some_and(|body| body.start_byte() <= byte && byte < body.end_byte())
                        {
                            seed_go_parameters(node, source, &mut locals, &mut scope_step)?;
                        }
                        frames.push(GoShadowFrame::ExitScope);
                    }
                    "for_statement"
                    | "if_statement"
                    | "expression_switch_statement"
                    | "type_switch_statement"
                    | "select_statement"
                    | "block"
                    | "block_statement" => {
                        if !(node.start_byte() <= byte && byte < node.end_byte()) {
                            continue;
                        }
                        // Go's implicit blocks (each if/for/switch/select
                        // statement) own their initializers and a RangeClause
                        // `:=`; an explicit block owns its preceding
                        // declarations. Clauses are handled below. Only scopes
                        // containing the cutoff are entered.
                        locals.enter_scope();
                        frames.push(GoShadowFrame::ExitScope);
                    }
                    _ if is_clause(node) => {
                        let body = clause_statement_list(node);
                        if let Some(body) = body
                            && body.start_byte() <= byte
                            && byte < body.end_byte()
                        {
                            locals.enter_scope();
                            declare_shadow_names(
                                &mut locals,
                                clause_binding_names(node, source),
                                &mut scope_step,
                            )?;
                            frames.push(GoShadowFrame::ExitScope);
                            frames.push(GoShadowFrame::Visit(body));
                            continue;
                        }
                        if node.start_byte() <= byte && byte < node.end_byte() {
                            push_named_children_reversed_where_as_with_scope(
                                node,
                                &mut frames,
                                &mut scope_step,
                                |child| child.start_byte() <= byte && Some(child) != body,
                                GoShadowFrame::Visit,
                            )?;
                        }
                        // Clause bodies are implicit lexical blocks. A clause
                        // that does not contain the cutoff cannot contribute
                        // declarations to a sibling or the post-switch scope.
                        continue;
                    }
                    "short_var_declaration"
                        if node.end_byte() <= byte && !go_is_top_level_decl(node) =>
                    {
                        declare_shadow_names(
                            &mut locals,
                            declared_names(node, source),
                            &mut scope_step,
                        )?;
                    }
                    "range_clause" if node.end_byte() <= byte => {
                        declare_shadow_names(
                            &mut locals,
                            declared_names(node, source),
                            &mut scope_step,
                        )?;
                    }
                    "var_declaration" if !go_is_top_level_decl(node) => {
                        declare_shadow_names(
                            &mut locals,
                            local_value_declaration_names(
                                node,
                                "var_spec",
                                source,
                                byte,
                                &mut scope_step,
                            )?,
                            &mut scope_step,
                        )?;
                    }
                    "const_declaration" if !go_is_top_level_decl(node) => {
                        declare_shadow_names(
                            &mut locals,
                            local_value_declaration_names(
                                node,
                                "const_spec",
                                source,
                                byte,
                                &mut scope_step,
                            )?,
                            &mut scope_step,
                        )?;
                    }
                    "type_declaration" if !go_is_top_level_decl(node) => {
                        declare_shadow_names(
                            &mut locals,
                            local_type_declaration_names(node, source, byte, &mut scope_step)?,
                            &mut scope_step,
                        )?;
                    }
                    "selector_expression" | "qualified_type" => {
                        if selector_is_lookup_target(node, source, byte) {
                            return Some(locals.is_shadowed(name));
                        }
                    }
                    "identifier" | "type_identifier" | "package_identifier"
                        if node.start_byte() == byte || is_definition_identifier(node, source) =>
                    {
                        if node.start_byte() == byte {
                            return Some(locals.is_shadowed(name));
                        }
                        continue;
                    }
                    _ => {}
                }
                push_named_children_reversed_where_as_with_scope(
                    node,
                    &mut frames,
                    &mut scope_step,
                    |child| child.start_byte() <= byte,
                    GoShadowFrame::Visit,
                )?;
            }
        }
    }
    Some(locals.is_shadowed(name))
}

fn declare_shadow_names(
    locals: &mut LocalInferenceEngine<String>,
    names: Vec<String>,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<()> {
    for name in names {
        if !scope_step() {
            return None;
        }
        locals.declare_shadow(name);
    }
    Some(())
}

fn local_value_declaration_names(
    node: Node<'_>,
    spec_kind: &str,
    source: &str,
    cutoff_start: usize,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Vec<String>> {
    let mut names = Vec::new();
    walk_named_tree_preorder_with_scope(node, scope_step, |current, scope_step| {
        if current.kind() == spec_kind {
            if current.end_byte() <= cutoff_start {
                let mut cursor = current.walk();
                for name in current.children_by_field_name("name", &mut cursor) {
                    if !scope_step() {
                        return None;
                    }
                    names.push(node_text(name, source).to_owned());
                }
            }
            Some(WalkControl::SkipChildren)
        } else {
            Some(WalkControl::Continue)
        }
    })?;
    Some(names)
}

fn local_type_declaration_names(
    node: Node<'_>,
    source: &str,
    cutoff_start: usize,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Vec<String>> {
    let mut names = Vec::new();
    walk_named_tree_preorder_with_scope(node, scope_step, |current, _| {
        if matches!(current.kind(), "type_spec" | "type_alias") {
            if let Some(name) = current
                .child_by_field_name("name")
                .filter(|name| name.start_byte() <= cutoff_start)
            {
                names.push(node_text(name, source).to_owned());
            }
            Some(WalkControl::SkipChildren)
        } else {
            Some(WalkControl::Continue)
        }
    })?;
    Some(names)
}

fn seed_go_parameters(
    node: Node<'_>,
    source: &str,
    locals: &mut LocalInferenceEngine<String>,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<()> {
    if node.kind() == "method_declaration"
        && let Some(receiver) = node.child_by_field_name("receiver")
    {
        walk_named_tree_preorder_with_scope(receiver, scope_step, |current, scope_step| {
            if current.kind() != "type_arguments" {
                return Some(WalkControl::Continue);
            }
            // Every identifier inside the receiver's type arguments names a
            // receiver type parameter. Walk the arguments here, carrying that
            // context, with the same per-child charge the outer walk would
            // pay for descending into them.
            for argument in named_children_iter(current) {
                scope_step().then_some(())?;
                walk_named_tree_preorder_with_scope(argument, scope_step, |inner, _| {
                    if matches!(inner.kind(), "identifier" | "type_identifier") {
                        locals.declare_shadow(node_text(inner, source).to_owned());
                        Some(WalkControl::SkipChildren)
                    } else {
                        Some(WalkControl::Continue)
                    }
                })?;
            }
            Some(WalkControl::SkipChildren)
        })?;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !scope_step() {
            return None;
        }
        match child.kind() {
            "parameter_list" | "type_parameter_list" => {
                let mut params = child.walk();
                for parameter in child.named_children(&mut params) {
                    if !scope_step() {
                        return None;
                    }
                    if matches!(
                        parameter.kind(),
                        "parameter_declaration"
                            | "variadic_parameter_declaration"
                            | "type_parameter_declaration"
                    ) {
                        declare_shadow_names(
                            locals,
                            parameter_names(parameter, source),
                            scope_step,
                        )?;
                    }
                }
            }
            _ => {}
        }
    }
    Some(())
}

fn selector_is_lookup_target(node: Node<'_>, source: &str, cutoff_start: usize) -> bool {
    selector_parts(node, source)
        .map(|(_, _, field)| field.start_byte() == cutoff_start)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
        linear_chain_tokens, qualified_chain_root,
    };
    use brokk_bifrost_core::analyzer::tree_walk::{
        push_named_children_reversed_where_as, walk_named_tree_preorder,
    };
    use brokk_bifrost_test_macros::hardwon;

    fn parse_go(source: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("Go grammar loads");
        parser.parse(source, None).expect("source parses")
    }

    /// Contract of the shared metered child push: every enumerated named child
    /// is charged, rejected ones included; accepted children pop in source
    /// order; denial leaves the stack as it was.
    #[test]
    fn metered_child_push_charges_every_child_and_restores_on_denial() {
        let tree = parse_go("package p\nvar a, b, c int");
        let root = tree.root_node();
        let children: Vec<_> = named_children_iter(root).collect();
        let accepted = |node: Node<'_>| node.kind() != "package_clause";
        let mut stack = vec![root];
        let mut charges = 0;
        push_named_children_reversed_where_as_with_scope(
            root,
            &mut stack,
            || {
                charges += 1;
                true
            },
            accepted,
            |node| node,
        )
        .expect("an unbounded push is never denied");
        assert_eq!(charges, children.len());
        let mut unmetered = vec![root];
        push_named_children_reversed_where_as(root, &mut unmetered, accepted, |node| node);
        assert_eq!(stack, unmetered);
        let popped: Vec<_> =
            std::iter::from_fn(|| (stack.len() > 1).then(|| stack.pop().expect("nonempty")))
                .collect();
        let expected: Vec<_> = children
            .into_iter()
            .filter(|node| accepted(*node))
            .collect();
        assert_eq!(popped, expected);

        let mut charges = 0;
        assert!(
            push_named_children_reversed_where_as_with_scope(
                root,
                &mut stack,
                || {
                    charges += 1;
                    charges < 2
                },
                |_| true,
                |node| node,
            )
            .is_none()
        );
        assert_eq!(stack, vec![root]);
    }

    /// Contract of the shared metered chain climb and decomposition: one
    /// charge per examined parent and per chain node, a non-chain head (here
    /// a call) is kept as the base, and denial yields `None`.
    #[test]
    fn metered_chain_helpers_charge_per_parent_and_per_chain_node() {
        let source = "package p\nfunc f() { x := a.b().c.d; var y pkg.Type; _, _ = x, y }";
        let tree = parse_go(source);
        for (text, climb_charges, chain_charges, head_kind) in [
            ("d;", 2, 2, "call_expression"),
            ("Type;", 2, 1, "package_identifier"),
        ] {
            let offset = source.find(text).expect("fixture token");
            let token = tree
                .root_node()
                .named_descendant_for_byte_range(offset, offset + text.len() - 1)
                .expect("token node");
            let mut charges = 0;
            let top = qualified_chain_top_with_scope(token, GO_SELECTOR_CHAIN, || {
                charges += 1;
                true
            })
            .expect("an unbounded climb is never denied");
            assert_eq!(charges, climb_charges);
            assert_eq!(qualified_chain_root(token, GO_SELECTOR_CHAIN), Some(top));

            let mut charges = 0;
            let tokens = linear_chain_tokens_with_scope(top, GO_SELECTOR_CHAIN, &[], || {
                charges += 1;
                true
            })
            .expect("an unbounded chain walk is never denied");
            assert_eq!(charges, chain_charges);
            assert_eq!(tokens[0].kind(), head_kind);
            assert_eq!(tokens, linear_chain_tokens(top, GO_SELECTOR_CHAIN, &[]));

            assert!(qualified_chain_top_with_scope(token, GO_SELECTOR_CHAIN, || false).is_none());
            assert!(
                linear_chain_tokens_with_scope(top, GO_SELECTOR_CHAIN, &[], || false).is_none()
            );
        }
    }

    /// Contract of the shared metered preorder walk: source preorder, one
    /// charge per visited node plus one per named child of each node the
    /// visitor descends into, SkipChildren prunes both, and denial from the
    /// meter or the visitor stops the walk with `None`.
    #[test]
    fn metered_preorder_walk_charges_visits_and_descents() {
        let tree = parse_go("package p\nvar a, b int");
        let root = tree.root_node();
        let control = |node: Node<'_>| {
            if node.kind() == "package_clause" {
                WalkControl::SkipChildren
            } else {
                WalkControl::Continue
            }
        };
        let mut expected = Vec::new();
        walk_named_tree_preorder(root, true, |node| {
            expected.push(node);
            control(node)
        });
        let mut visited = Vec::new();
        let mut charges = 0;
        walk_named_tree_preorder_with_scope(
            root,
            &mut || {
                charges += 1;
                true
            },
            |node, _| {
                visited.push(node);
                Some(control(node))
            },
        )
        .expect("an unbounded walk is never denied");
        assert_eq!(visited, expected);
        let descended_children: usize = visited
            .iter()
            .filter(|node| control(**node) == WalkControl::Continue)
            .map(|node| node.named_child_count())
            .sum();
        assert_eq!(charges, visited.len() + descended_children);

        let mut calls = 0;
        assert!(
            walk_named_tree_preorder_with_scope(root, &mut || false, |_, _| {
                calls += 1;
                Some(WalkControl::Continue)
            })
            .is_none()
        );
        assert_eq!(calls, 0);
        assert!(
            walk_named_tree_preorder_with_scope(root, &mut || true, |_, step| {
                assert!(step(), "the visitor may charge its own work");
                None
            })
            .is_none()
        );
    }

    #[test]
    #[hardwon(
        "aa501216592e: A declaration in a grouped Go type spec becomes visible only after the earlier RHS is resolved."
    )]
    fn later_local_type_spec_does_not_shadow_an_earlier_spec_rhs() {
        let source = r#"package main
import embedded "embed"
func f() {
    type (
        earlier = embedded.FS
        embedded = earlier
    )
    _ = embedded.Open
}
"#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("Go grammar loads");
        let tree = parser.parse(source, None).expect("source parses");
        let import_use = source.find("embedded.FS").expect("earlier spec RHS");
        let method_use = source.rfind("embedded.Open").expect("later type use");

        assert!(
            !go_name_shadowed_at_with_scope(
                tree.root_node(),
                source,
                import_use,
                "embedded",
                || true,
            )
            .expect("unmetered shadow check")
        );
        assert!(
            go_name_shadowed_at_with_scope(
                tree.root_node(),
                source,
                method_use,
                "embedded",
                || true,
            )
            .expect("unmetered shadow check")
        );
    }

    #[test]
    #[hardwon(
        "aa501216592e: A receiver type parameter named like an import shadows that package inside the method."
    )]
    fn generic_method_receiver_type_argument_shadows_an_import() {
        let source = r#"package main
import T "embed"
var _ T.FS
type Generic[U interface { Open(string) (int, error) }] struct{}
func (generic Generic[T]) openTheme(receiver T) {
    _, _ = T.Open(receiver, "theme.xml")
}
"#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("Go grammar loads");
        let tree = parser.parse(source, None).expect("source parses");
        let method_use = source.rfind("T.Open").expect("method expression");

        assert!(
            go_name_shadowed_at_with_scope(tree.root_node(), source, method_use, "T", || true,)
                .expect("unmetered shadow check")
        );
    }

    #[test]
    #[hardwon(
        "499616c60cc3: Range := binders activate after the clause and stay confined to the loop body."
    )]
    fn range_short_declarations_shadow_only_after_the_clause_and_inside_the_loop() {
        let source = r#"package main
import T "embed"
func f() {
    for _, T := range []T.FS{} {
        _, _ = T.Open("theme.xml")
    }
    _ = T.FS{}
    for T.Slot = range []int{} {
        _ = T.Open
    }
}
"#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("Go grammar loads");
        let tree = parser.parse(source, None).expect("source parses");
        let range_rhs = source.find("T.FS{}").expect("range RHS import use");
        let range_body = source
            .find("T.Open(\"theme.xml\")")
            .expect("range local use");
        let after_loop = source.rfind("T.FS{}").expect("post-loop import use");
        let assignment_body = source.rfind("T.Open").expect("assignment-range import use");

        assert!(
            !go_name_shadowed_at_with_scope(tree.root_node(), source, range_rhs, "T", || true,)
                .expect("unmetered shadow check")
        );
        assert!(
            go_name_shadowed_at_with_scope(tree.root_node(), source, range_body, "T", || true,)
                .expect("unmetered shadow check")
        );
        assert!(
            !go_name_shadowed_at_with_scope(tree.root_node(), source, after_loop, "T", || true,)
                .expect("unmetered shadow check")
        );
        assert!(
            !go_name_shadowed_at_with_scope(tree.root_node(), source, assignment_body, "T", || {
                true
            },)
            .expect("unmetered shadow check")
        );

        let mut ranges = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "range_clause" {
                ranges.push(node);
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        ranges.sort_by_key(Node::start_byte);
        assert_eq!(declared_names(ranges[0], source), ["T"]);
        assert!(declared_names(ranges[1], source).is_empty());
    }
}
