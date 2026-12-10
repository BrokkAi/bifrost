use super::{syntax::*, *};
use brokk_bifrost_semantic::analyzer::semantic::constant_eval::{
    Binary, ConstantLanguage, Expression, Unary, Value, evaluate,
};

#[derive(Default)]
pub(super) struct NameInventory {
    name_counts: HashMap<Box<str>, usize>,
    other_leaf_counts: HashMap<Box<str>, usize>,
    has_module: bool,
    has_unvisited_decorator: bool,
}

impl NameInventory {
    pub(super) fn record(&mut self, node: Node<'_>, source: &str) {
        self.has_module |= matches!(node.kind(), "internal_module" | "module");
        // Procedure enumeration does not visit decorator subtrees.
        self.has_unvisited_decorator |= node.kind() == "decorator";
        if let Some(name) = node
            .child_by_field_name("name")
            .and_then(|n| node_text(source, n))
        {
            *self.name_counts.entry(Box::<str>::from(name)).or_insert(0) += 1;
        }
        if node.child_count() == 0
            && node.kind() != "identifier"
            && node.kind().contains("identifier")
            && let Some(text) = node_text(source, node)
        {
            *self
                .other_leaf_counts
                .entry(Box::<str>::from(text))
                .or_insert(0) += 1;
        }
    }
}

struct JsConstants<'a, 'tree> {
    source: &'a str,
    root: Node<'tree>,
    bindings: &'a JsTsLexicalBindingIndex,
    name_inventory: &'a NameInventory,
    unstable: bool,
}

impl<'tree> ConstantLanguage for JsConstants<'_, 'tree> {
    type Node = Node<'tree>;
    type Domain = ();

    fn expression(&mut self, node: Self::Node) -> Option<Expression<Self::Node, ()>> {
        Some(match node.kind() {
            "true" => Expression::Value(Value::Boolean(true)),
            "false" => Expression::Value(Value::Boolean(false)),
            "number" => {
                let n = numeric_literal_value(self.source, node)?;
                if !n.is_finite() || n.fract() != 0.0 || n.abs() > 9_007_199_254_740_991.0 {
                    return None;
                }
                Expression::Value(Value::Integer(n as i128, ()))
            }
            "identifier" => {
                if self.unstable {
                    return None;
                }
                let name = node_text(self.source, node)?;
                // Every non-arrow function has an implicit `arguments`
                // binding that neither the lexical index nor the name
                // inventory records.
                if name == "arguments" {
                    return None;
                }
                let ranges = self
                    .bindings
                    .binding_identifier_ranges_at(name, node.start_byte());
                let [range] = ranges.as_slice() else {
                    return None;
                };
                let binder = self
                    .root
                    .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
                if binder.start_byte() != range.start_byte || binder.end_byte() != range.end_byte {
                    return None;
                }
                let declarator = binder.parent()?;
                if declarator.kind() != "variable_declarator"
                    || declarator.child_by_field_name("name")? != binder
                {
                    return None;
                }
                let declaration = declarator.parent()?;
                if declaration.kind() != "lexical_declaration"
                    || !has_child_kind(declaration, "const")
                {
                    return None;
                }
                // Only a unique declarator and plain identifier occurrences
                // leave name resolution to the lexical index. Other leaf kinds
                // may hide binders, and namespaces can merge scopes.
                let inventory = self.name_inventory;
                if inventory.has_module
                    || inventory.has_unvisited_decorator
                    || inventory.name_counts.get(name) != Some(&1)
                    || inventory.other_leaf_counts.contains_key(name)
                {
                    return None;
                }
                let mut statement = declaration;
                let mut block = statement.parent()?;
                if block.kind() == "export_statement" {
                    statement = block;
                    block = statement.parent()?;
                    if block.kind() != "program" {
                        return None;
                    }
                }
                if !matches!(block.kind(), "program" | "statement_block") {
                    return None;
                }
                // The containing statement must execute after the declaration,
                // and none of its intervening nodes may defer execution.
                let mut ancestor = node;
                loop {
                    if super::syntax::is_callable_kind(ancestor.kind())
                        || matches!(
                            ancestor.kind(),
                            "function"
                                | "class"
                                | "class_declaration"
                                | "class_body"
                                | "class_static_block"
                                | "field_definition"
                                | "module"
                                | "internal_module"
                                | "enum_declaration"
                        )
                    {
                        return None;
                    }
                    let parent = ancestor.parent()?;
                    if parent == block {
                        break;
                    }
                    ancestor = parent;
                }
                if statement.end_byte() > ancestor.start_byte() {
                    return None;
                }
                Expression::ConstantBinding(declarator.child_by_field_name("value")?)
            }
            "parenthesized_expression" => Expression::Inner(first_named_child(node)?),
            "unary_expression" => {
                let op = match node.child_by_field_name("operator")?.kind() {
                    "+" => Unary::Plus,
                    "-" => Unary::Minus,
                    "!" => Unary::Not,
                    _ => return None,
                };
                Expression::Unary(op, node.child_by_field_name("argument")?)
            }
            "binary_expression" => {
                let op = match node.child_by_field_name("operator")?.kind() {
                    "+" => Binary::Add,
                    "-" => Binary::Subtract,
                    "*" => Binary::Multiply,
                    "/" => Binary::Divide,
                    "%" => Binary::Remainder,
                    "===" | "==" => Binary::Equal,
                    "!==" | "!=" => Binary::NotEqual,
                    "<" => Binary::Less,
                    "<=" => Binary::LessEqual,
                    ">" => Binary::Greater,
                    ">=" => Binary::GreaterEqual,
                    _ => return None,
                };
                Expression::Binary(
                    op,
                    node.child_by_field_name("left")?,
                    node.child_by_field_name("right")?,
                )
            }
            _ => return None,
        })
    }
    fn binding_domain(&self, _: (), _: ()) -> Option<()> {
        Some(())
    }
    fn default_domain(&self, _: (), _: ()) {}
    fn binary_domain(&self, _: (), _: ()) -> Option<()> {
        Some(())
    }
    fn fits(&self, _: (), value: i128) -> bool {
        value.abs() <= 9_007_199_254_740_991
    }
    fn divide(&self, _: (), _: i128, _: i128) -> Option<i128> {
        None
    }
    fn remainder(&self, _: (), left: i128, right: i128) -> Option<i128> {
        if left < 0 || right < 0 {
            None
        } else {
            left.checked_rem(right)
        }
    }
    fn complement(&self, _: (), _: i128) -> Option<i128> {
        None
    }
    fn shift(&self, _: Binary, _: (), _: i128, _: (), _: i128, _: bool) -> Option<i128> {
        None
    }
}

pub(super) fn condition<'tree>(
    source: &str,
    root: Node<'tree>,
    bindings: &JsTsLexicalBindingIndex,
    name_inventory: &NameInventory,
    unstable: bool,
    node: Node<'tree>,
) -> Option<bool> {
    match evaluate(
        &mut JsConstants {
            source,
            root,
            bindings,
            name_inventory,
            unstable,
        },
        node,
    )? {
        Value::Boolean(value) => Some(value),
        Value::Integer(value, ()) => Some(value != 0),
    }
}
